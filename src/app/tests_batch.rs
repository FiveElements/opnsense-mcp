//! Lot d'écritures (`batch`) contre un OPNsense à état : une confirmation, exécution, rollback du lot.
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{Map, Value, json};

use super::*;
use crate::{
    backup::memory::MemoryBackupStore,
    domain::kinds::{CrudVerb, KindId, KindSpec},
    opnsense::fake::{Fault, ModelApi},
};

fn res() -> &'static KindSpec {
    KindId::of("kea.reservation").spec()
}

struct Recorder {
    answer: Confirmation,
    asked: Mutex<Vec<String>>,
    /// Effet de bord pendant la question (modification d'un tiers dans la GUI).
    meanwhile: Option<Box<dyn Fn() + Send + Sync>>,
}

impl Recorder {
    fn new(answer: Confirmation) -> Self {
        Self { answer, asked: Mutex::new(vec![]), meanwhile: None }
    }
    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

#[async_trait]
impl Confirmer for Recorder {
    async fn confirm(&self, message: &str) -> Confirmation {
        self.asked.lock().unwrap().push(message.into());
        if let Some(f) = &self.meanwhile {
            f();
        }
        self.answer.clone()
    }
}

fn model() -> ModelApi {
    ModelApi::new()
        .collection(res())
        .collection(KindId::of("unbound.host_override").spec())
        .collection(KindId::of("wireguard.client").spec())
        .collection(KindId::of("firewall.alias").spec())
        .collection(KindId::of("firewall.rule").spec())
        .on("kea/service/reconfigure", json!({"status": "ok"}))
        .row(res(), "r1", json!({"hostname": "tv", "hw_address": "aa:bb:cc:dd:ee:01", "description": ""}))
        .row(res(), "r2", json!({"hostname": "nas", "hw_address": "aa:bb:cc:dd:ee:02", "description": "old"}))
        .row(res(), "r3", json!({"hostname": "cam", "hw_address": "aa:bb:cc:dd:ee:03", "description": ""}))
}

fn svc(api: ModelApi) -> (OpnsenseService, Arc<ModelApi>, Arc<MemoryBackupStore>) {
    let api = Arc::new(api);
    let backups = Arc::new(MemoryBackupStore::default());
    let svc =
        OpnsenseService::new(api.clone(), backups.clone(), ServicePolicy { allow_writes: true, redact_pubkeys: false });
    (svc, api, backups)
}

fn op(v: Value) -> BatchOp {
    serde_json::from_value(v).unwrap()
}

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

fn three_ops() -> Vec<BatchOp> {
    vec![
        op(
            json!({"op": "create", "kind": "kea.reservation", "item": {"hostname": "new", "hw_address": "aa:bb:cc:dd:ee:09"}}),
        ),
        op(json!({"op": "update", "kind": "kea.reservation", "uuid": "r2", "item": {"description": "salon"}})),
        op(json!({"op": "delete", "kind": "kea.reservation", "uuid": "r3"})),
    ]
}

#[tokio::test]
async fn one_question_lists_every_operation_then_all_are_written() {
    let (svc, api, backups) = svc(model());
    let confirm = Recorder::new(Confirmation::Approved);
    let out = svc.batch(three_ops(), false, &confirm).await.unwrap();
    let asked = confirm.asked();
    assert_eq!(asked.len(), 1, "une seule question pour le lot");
    let q = &asked[0];
    for needle in [
        "lot de 3 écriture(s)",
        "1. créer kea.dhcpv4.reservation : hostname=«new», hw_address=«aa:bb:cc:dd:ee:09»",
        "2. modifier kea.dhcpv4.reservation r2 (description=old, hostname=nas",
        "description : «old» → «salon»",
        "3. supprimer kea.dhcpv4.reservation r3 (hostname=cam",
        "Empreinte : ",
    ] {
        assert!(q.contains(needle), "{needle} absent de : {q}");
    }
    assert_eq!(out.status, "written");
    assert_eq!(out.fingerprint.as_deref().map(str::len), Some(12));
    assert!(q.contains(out.fingerprint.as_deref().unwrap()));
    let rows = api.rows(res());
    let created = out.ops[0].uuid.clone().unwrap();
    assert_eq!(rows[&created]["hostname"], "new");
    assert_eq!(rows["r2"]["description"], "salon");
    assert!(!rows.contains_key("r3"));
    assert_eq!(backups.stored.lock().unwrap().len(), 1, "une sauvegarde pour tout le lot");
    assert!(out.next_step.contains("apply(kind=\"kea.dhcpv4.reservation\")"), "{}", out.next_step);
    assert!(!api.posts().iter().any(|p| p.contains("reconfigure")), "rien n'est appliqué");
}

#[tokio::test]
async fn dry_run_and_refusal_write_nothing() {
    let (svc, api, backups) = svc(model());
    let confirm = Recorder::new(Confirmation::Approved);
    let preview = svc.batch(three_ops(), true, &confirm).await.unwrap();
    assert_eq!(preview.status, "preview");
    assert!(confirm.asked().is_empty(), "dry_run : aucune question");
    assert_eq!(preview.ops[1].changes[0].after, "salon");
    for answer in [Confirmation::Declined, Confirmation::Deferred, Confirmation::Unavailable("x".into())] {
        let no = Recorder::new(answer);
        assert!(svc.batch(three_ops(), false, &no).await.is_err());
        assert_eq!(no.asked().len(), 1);
    }
    assert!(api.posts().iter().all(|p| p.contains("search")), "{:?}", api.posts());
    assert!(backups.stored.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_failure_in_the_middle_undoes_the_batch_but_keeps_earlier_pending_writes() {
    let (svc, api, backups) = svc(model());
    let yes = Recorder::new(Confirmation::Approved);
    // Écriture en attente d'avant le lot : conservée.
    svc.update(KindId::of("kea.reservation"), "r1", obj(json!({"description": "avant"})), false, &yes).await.unwrap();
    api.fail("kea/dhcpv4/set_reservation/r2", Fault::Rejected("validation"));
    let err = svc.batch(three_ops(), false, &yes).await.unwrap_err();
    let ServiceError::BatchFailed { index, total, state, report, reference, cause, .. } = &err else { panic!("{err}") };
    assert_eq!((*index, *total), (2, 3));
    assert_eq!(*state, ChangesetState::Partial);
    assert_eq!(*cause, "api_error");
    assert_eq!(reference.as_deref(), Some("mem-1"), "référence des écritures en attente");
    assert_eq!(report.mutations.len(), 1, "seule la création du lot est défaite");
    assert_eq!(report.mutations[0].rollback.as_ref().unwrap().status, changeset::RollbackStatus::RolledBack);
    let rows = api.rows(res());
    assert_eq!(rows.len(), 3, "objet créé supprimé, r3 jamais supprimé");
    assert_eq!(rows["r1"]["description"], "avant", "écriture d'avant le lot conservée");
    assert_eq!(rows["r2"]["description"], "old");
    assert!(!api.posts().iter().any(|p| p.contains("del_reservation/r3")), "opération 3 jamais tentée");
    assert_eq!(*backups.pinned.lock().unwrap(), vec!["mem-1".to_owned()], "changeset d'avant le lot encore ouvert");
    let json = err.to_json();
    assert_eq!(json["code"], "batch_failed");
    assert_eq!(json["failed_index"], 2);
    assert_eq!(json["status"], "partial");
    assert!(json["error"].as_str().unwrap().contains("défaites"), "{json}");
    // L'écriture d'avant le lot est toujours défaisable.
    let pending = svc.rollback_pending(KindId::of("kea.reservation"), &yes).await.unwrap();
    assert_eq!(pending.status, "not_loaded");
    assert_eq!(api.rows(res())["r1"]["description"], "");
}

#[tokio::test]
async fn first_batch_on_a_target_closes_its_changeset_when_undone() {
    let (svc, api, backups) = svc(model());
    api.fail("kea/dhcpv4/del_reservation/r3", Fault::Rejected("in use"));
    let err = svc.batch(three_ops(), false, &Recorder::new(Confirmation::Approved)).await.unwrap_err();
    let ServiceError::BatchFailed { index, state, report, .. } = &err else { panic!("{err}") };
    assert_eq!((*index, *state), (3, ChangesetState::Partial));
    assert_eq!(report.mutations.len(), 2);
    let rows = api.rows(res());
    assert_eq!(rows.len(), 3);
    assert_eq!(rows["r2"]["description"], "old");
    assert!(backups.pinned.lock().unwrap().is_empty(), "rien en attente : référence rendue à la rotation");
}

/// Un objet modifié par un tiers pendant que l'humain lit la question : rien n'est écrit pour lui, le lot est défait.
#[tokio::test]
async fn an_object_changed_during_the_question_aborts_and_undoes_the_batch() {
    let (svc, api, _) = svc(model());
    let shared = api.clone();
    let mut confirm = Recorder::new(Confirmation::Approved);
    confirm.meanwhile =
        Some(Box::new(move || shared.external_set(res(), "r3", "description", "GUI", "root@192.0.2.9")));
    let err = svc.batch(three_ops(), false, &confirm).await.unwrap_err();
    let ServiceError::BatchFailed { index, cause, .. } = &err else { panic!("{err}") };
    assert_eq!((*index, *cause), (3, "concurrent_modification"));
    let rows = api.rows(res());
    assert_eq!(rows["r3"]["description"], "GUI", "objet du tiers intact");
    assert_eq!(rows["r2"]["description"], "old", "écritures du lot défaites");
    assert_eq!(rows.len(), 3);
}

/// L'empreinte suit l'état lu : un accord MRTR donné avant une modification ne correspond plus à la question.
#[tokio::test]
async fn the_fingerprint_changes_when_a_target_object_changes() {
    let (svc, api, _) = svc(model());
    let first = Recorder::new(Confirmation::Deferred);
    let _ = svc.batch(three_ops(), false, &first).await;
    let again = Recorder::new(Confirmation::Deferred);
    let _ = svc.batch(three_ops(), false, &again).await;
    assert_eq!(first.asked(), again.asked(), "même lot, même état : même question");
    api.external_set(res(), "r3", "description", "GUI", "root@192.0.2.9");
    let changed = Recorder::new(Confirmation::Deferred);
    let _ = svc.batch(three_ops(), false, &changed).await;
    assert_ne!(first.asked(), changed.asked());
}

#[tokio::test]
async fn values_are_shown_in_full_and_secrets_masked() {
    let (svc, _, _) = svc(model());
    let long = "x".repeat(300);
    let ops = vec![op(
        json!({"op": "create", "kind": "wireguard.client", "item": {"name": "p", "pubkey": "PUB", "psk": "TOPSECRET", "description": long}}),
    )];
    let confirm = Recorder::new(Confirmation::Declined);
    let _ = svc.batch(ops, false, &confirm).await;
    let q = &confirm.asked()[0];
    assert!(q.contains(&long), "valeur longue montrée en entier");
    assert!(!q.contains("TOPSECRET") && q.contains("psk=«<set> (modifié)»"), "{q}");
}

#[tokio::test]
async fn no_question_when_no_operation_needs_one() {
    let (svc, api, _) = svc(model());
    let confirm = Recorder::new(Confirmation::Declined);
    let ops = vec![op(json!({"op": "update", "kind": "kea.reservation", "uuid": "r2", "item": {"description": "x"}}))];
    let out = svc.batch(ops, false, &confirm).await.unwrap();
    assert!(confirm.asked().is_empty());
    assert_eq!(out.fingerprint, None);
    assert_eq!(api.rows(res())["r2"]["description"], "x");
}

#[tokio::test]
async fn invalid_batches_are_refused_before_any_read() {
    let (svc, api, _) = svc(model());
    let yes = Recorder::new(Confirmation::Approved);
    let del = |u: &str| op(json!({"op": "delete", "kind": "kea.reservation", "uuid": u}));
    let cases: Vec<(Vec<BatchOp>, &str)> = vec![
        (vec![], "de 1 à 50"),
        ((0..51).map(|i| del(&format!("u{i}"))).collect(), "de 1 à 50"),
        (vec![del("r1"), del("r1")], "deux fois"),
        (
            vec![del("r1"), op(json!({"op": "delete", "kind": "unbound.host_override", "uuid": "h1"}))],
            "une seule cible d'apply",
        ),
        (vec![op(json!({"op": "update", "kind": "syslog.settings.settings", "item": {"x": "1"}}))], "settings"),
    ];
    for (ops, needle) in cases {
        let err = svc.batch(ops, false, &yes).await.unwrap_err();
        assert!(err.to_string().contains(needle), "{needle} : {err}");
    }
    assert!(api.calls().is_empty(), "{:?}", api.calls());
    // Contrôles des outils unitaires, avant toute question : "<generate>", champs manquants.
    for (o, needle) in [
        (json!({"op": "create", "kind": "wireguard.client", "item": {"name": "p", "psk": "<generate>"}}), "<generate>"),
        (json!({"op": "update", "kind": "kea.reservation", "uuid": "r1"}), "item requis"),
        (json!({"op": "create", "kind": "kea.reservation", "uuid": "r1", "item": {"hostname": "x"}}), "ni uuid"),
    ] {
        let err = svc.batch(vec![op(o)], false, &yes).await.unwrap_err();
        assert!(err.to_string().contains(needle), "{needle} : {err}");
    }
    assert!(yes.asked().is_empty());
    assert!(api.posts().iter().all(|p| p.contains("search")));
}

/// Alias et règles du pare-feu : deux cibles, mais un seul apply les charge toutes deux (accepté).
#[tokio::test]
async fn firewall_alias_and_rules_may_share_a_batch() {
    let (svc, _, _) = svc(model());
    let ops = vec![
        op(
            json!({"op": "create", "kind": "firewall.alias", "item": {"name": "SRC", "type": "host", "content": "198.51.100.7"}}),
        ),
        op(
            json!({"op": "create", "kind": "firewall.rule", "item": {"action": "pass", "interface": "wan", "source_net": "SRC"}}),
        ),
    ];
    let out = svc.batch(ops, true, &Recorder::new(Confirmation::Approved)).await.unwrap();
    assert_eq!(out.targets.len(), 2, "{:?}", out.targets);
}

fn alias() -> &'static KindSpec {
    KindId::of("firewall.alias").spec()
}

fn rule() -> &'static KindSpec {
    KindId::of("firewall.rule").spec()
}

/// Règle, alias A (qui cite B) et alias B, lus comme OPNsense : `content` en select de tous les alias.
fn aliases() -> ModelApi {
    model()
        .select_of_names(alias(), "content")
        .row(alias(), "a1", json!({"name": "A", "type": "network", "content": "B", "description": ""}))
        .row(alias(), "a2", json!({"name": "B", "type": "host", "content": "192.0.2.1", "description": ""}))
        .row(rule(), "f1", json!({"action": "pass", "interface": "lan", "source_net": "A", "description": "x"}))
}

fn delete_rule_then_aliases() -> Vec<BatchOp> {
    vec![
        op(json!({"op": "delete", "kind": "firewall.rule", "uuid": "f1"})),
        op(json!({"op": "delete", "kind": "firewall.alias", "uuid": "a1"})),
        op(json!({"op": "delete", "kind": "firewall.alias", "uuid": "a2"})),
    ]
}

/// Supprimer l'alias A retire A des options lues de l'alias B sans changer B : le lot n'y voit pas une modification
/// pendant la confirmation (régression : `concurrent_modification` sur B).
#[tokio::test]
async fn deleting_an_alias_does_not_look_like_a_change_of_the_next_one() {
    let (svc, api, _) = svc(aliases());
    let confirm = Recorder::new(Confirmation::Approved);
    let out = svc.batch(delete_rule_then_aliases(), false, &confirm).await.unwrap();
    assert_eq!(out.status, "written");
    assert!(out.ops.iter().all(|o| o.status == "written"), "{:?}", out.ops);
    assert!(api.rows(alias()).is_empty() && api.rows(rule()).is_empty());
    assert!(confirm.asked()[0].contains("jamais réordonnées"), "{}", confirm.asked()[0]);
}

/// Suppression unitaire : un alias créé par un tiers pendant la question ajoute une option aux selects des autres
/// alias sans les changer ; la revérification compare les valeurs enregistrées, comme le lot (pas de faux
/// `concurrent_modification`). Une vraie modification de l'objet reste détectée.
#[tokio::test]
async fn unit_delete_ignores_select_options_added_meanwhile() {
    let (svc, api, _) = svc(aliases());
    let shared = api.clone();
    let mut confirm = Recorder::new(Confirmation::Approved);
    confirm.meanwhile = Some(Box::new(move || shared.external_set(alias(), "a9", "name", "C", "root@192.0.2.9")));
    svc.delete(KindId::of("firewall.alias"), "a2", &confirm).await.unwrap();
    assert!(!api.rows(alias()).contains_key("a2"), "supprimé malgré l'option ajoutée ailleurs");
    let shared = api.clone();
    let mut confirm = Recorder::new(Confirmation::Approved);
    confirm.meanwhile =
        Some(Box::new(move || shared.external_set(alias(), "a1", "description", "tiers", "root@192.0.2.9")));
    let err = svc.delete(KindId::of("firewall.alias"), "a1", &confirm).await.unwrap_err();
    assert!(matches!(err, ServiceError::ConcurrentModification { .. }), "{err}");
    assert!(api.rows(alias()).contains_key("a1"), "rien n'est supprimé");
}

/// Une vraie modification de B pendant la question reste détectée ; le rollback recrée A puis la règle, et
/// `mutations[]` suit l'ordre d'exécution, rang de l'opération compris, d'une cible à l'autre.
#[tokio::test]
async fn a_real_change_of_a_later_alias_is_still_detected() {
    let (svc, api, _) = svc(aliases());
    let shared = api.clone();
    let mut confirm = Recorder::new(Confirmation::Approved);
    confirm.meanwhile =
        Some(Box::new(move || shared.external_set(alias(), "a2", "content", "192.0.2.2", "root@192.0.2.9")));
    let err = svc.batch(delete_rule_then_aliases(), false, &confirm).await.unwrap_err();
    let ServiceError::BatchFailed { index, cause, state, report, .. } = &err else { panic!("{err}") };
    assert_eq!((*index, *cause, *state), (3, "concurrent_modification", ChangesetState::Partial));
    let ranks: Vec<Option<usize>> = report.mutations.iter().map(|m| m.index).collect();
    assert_eq!(ranks, vec![Some(1), Some(2)], "{:?}", report.mutations);
    let names: Vec<String> =
        api.rows(alias()).values().map(|r| r["name"].as_str().unwrap_or_default().to_owned()).collect();
    assert_eq!(names.len(), 2, "A recréé : {names:?}");
    assert_eq!(api.rows(rule()).len(), 1, "règle recréée");
    let json = err.to_json();
    assert_eq!(
        (json["written"].clone(), json["rolled_back"].clone(), json["not_rolled_back"].clone()),
        (json!(2), json!(2), json!(0))
    );
    assert_eq!(json["mutations"][0]["index"], 1);
}

/// Lot interrompu par une modification concurrente : le message dit exactement ce qui a été fait et défait. La
/// pre-image d'un objet portant un select sans option (`[]`) est recréée (régression : HTTP 500 à chaque recréation).
#[tokio::test]
async fn an_interrupted_batch_says_exactly_what_was_done_and_undone() {
    let api = model().row(
        res(),
        "r4",
        json!({"hostname": "box", "hw_address": "aa:bb:cc:dd:ee:04", "description": "", "categories": [], "tags": {}}),
    );
    let (svc, api, _) = svc(api);
    let shared = api.clone();
    let mut confirm = Recorder::new(Confirmation::Approved);
    confirm.meanwhile =
        Some(Box::new(move || shared.external_set(res(), "r3", "description", "GUI", "root@192.0.2.9")));
    let ops = vec![
        op(json!({"op": "delete", "kind": "kea.reservation", "uuid": "r4"})),
        op(json!({"op": "delete", "kind": "kea.reservation", "uuid": "r1"})),
        op(json!({"op": "delete", "kind": "kea.reservation", "uuid": "r3"})),
    ];
    let err = svc.batch(ops, false, &confirm).await.unwrap_err();
    let msg = err.to_string();
    assert!(!msg.contains("rien n'a été modifié"), "{msg}");
    assert!(msg.contains("cette opération n'a pas été exécutée"), "{msg}");
    assert!(msg.contains("les 2 écriture(s) du lot déjà faites ont été défaites"), "{msg}");
    let rows = api.rows(res());
    assert_eq!(rows.len(), 4, "r4 et r1 recréés : {rows:?}");
    let box_row = rows.values().find(|r| r["hostname"] == "box").expect("r4 recréé");
    assert_eq!((box_row["categories"].clone(), box_row["tags"].clone()), (json!(""), json!("")));
}

/// Recréations refusées : l'état laissé en place est dit tel quel (faites, défaites, NON défaites).
#[tokio::test]
async fn a_failed_rollback_is_reported_with_its_counts() {
    let (svc, api, _) = svc(model());
    let shared = api.clone();
    let mut confirm = Recorder::new(Confirmation::Approved);
    confirm.meanwhile =
        Some(Box::new(move || shared.external_set(res(), "r3", "description", "GUI", "root@192.0.2.9")));
    api.fail_always("kea/dhcpv4/add_reservation", Fault::Http(500));
    let ops = vec![
        op(json!({"op": "delete", "kind": "kea.reservation", "uuid": "r1"})),
        op(json!({"op": "delete", "kind": "kea.reservation", "uuid": "r2"})),
        op(json!({"op": "delete", "kind": "kea.reservation", "uuid": "r3"})),
    ];
    let err = svc.batch(ops, false, &confirm).await.unwrap_err();
    let msg = err.to_string();
    assert!(!msg.contains("rien n'a été modifié"), "{msg}");
    assert!(
        msg.contains("ROLLBACK INCOMPLET du lot : 2 écriture(s) faite(s), 0 défaite(s), 2 NON défaite(s)"),
        "{msg}"
    );
    let json = err.to_json();
    assert_eq!(json["status"], "partial_rollback_failed");
    assert_eq!(json["not_rolled_back"], 2);
    let step = json["next_step"].as_str().unwrap_or_default();
    assert!(step.contains("NE PAS appeler apply") && step.contains("rollback_pending=true"), "{step}");
}

// ---------- toggles, suppressions en cascade et réponses perdues dans un lot ----------

fn ho() -> &'static KindSpec {
    KindId::of("unbound.host_override").spec()
}

fn ha() -> &'static KindSpec {
    KindId::of("unbound.host_alias").spec()
}

/// Surcharges Unbound (h1 activée, portant l'alias a1 ; h2 désactivée ; h3 activée).
fn overrides() -> ModelApi {
    model()
        .collection(ha())
        .cascade(ho(), ha(), "host")
        .row(ho(), "h1", json!({"hostname": "nas", "domain": "lan", "server": "192.0.2.5", "enabled": "1"}))
        .row(ho(), "h2", json!({"hostname": "tv", "domain": "lan", "server": "192.0.2.6", "enabled": "0"}))
        .row(ho(), "h3", json!({"hostname": "cam", "domain": "lan", "server": "192.0.2.7", "enabled": "1"}))
        .row(ha(), "a1", json!({"host": "h1", "hostname": "files", "domain": "lan"}))
}

fn toggle(uuid: &str, enabled: bool) -> BatchOp {
    op(json!({"op": "toggle", "kind": "unbound.host_override", "uuid": uuid, "enabled": enabled}))
}

/// Activer hors module critique : sans question (comme l'outil unitaire) ; déjà dans l'état demandé : rien
/// d'écrit ; désactiver : question, avec l'état avant → après.
#[tokio::test]
async fn toggles_in_a_batch_are_confirmed_only_when_disabling() {
    let (svc, api, backups) = svc(overrides());
    let no = Recorder::new(Confirmation::Declined);
    let out = svc.batch(vec![toggle("h2", true), toggle("h3", true)], false, &no).await.unwrap();
    assert!(no.asked().is_empty(), "activation hors module critique : pas de question");
    assert_eq!(out.status, "written");
    assert_eq!((out.ops[0].status, out.ops[1].status), ("written", "unchanged"));
    assert_eq!(out.ops[1].note.as_deref(), Some("aucun changement : déjà activé"));
    assert_eq!(api.rows(ho())["h2"]["enabled"], "1");
    // Rien à écrire du tout : ni question ni sauvegarde.
    let stored = backups.stored.lock().unwrap().len();
    let out = svc.batch(vec![toggle("h3", true)], false, &no).await.unwrap();
    assert_eq!(out.status, "unchanged");
    assert_eq!(backups.stored.lock().unwrap().len(), stored);
    // Désactiver : refusé sans accord, puis écrit avec.
    let err = svc.batch(vec![toggle("h1", false)], false, &no).await.unwrap_err();
    assert!(matches!(err, ServiceError::Declined), "{err}");
    assert_eq!(api.rows(ho())["h1"]["enabled"], "1", "rien d'écrit sans accord");
    let q = &no.asked()[0];
    assert!(q.contains("désactiver unbound.settings.host_override h1") && q.contains("activé → désactivé"), "{q}");
    let yes = Recorder::new(Confirmation::Approved);
    svc.batch(vec![toggle("h1", false)], false, &yes).await.unwrap();
    assert_eq!(yes.asked().len(), 1);
    assert_eq!(api.rows(ho())["h1"]["enabled"], "0");
}

/// Suppression avec objets rattachés : la question les liste ; un échec plus loin dans le lot recrée le parent et
/// ses rattachés (sous le nouvel uuid).
#[tokio::test]
async fn a_cascading_delete_is_shown_and_fully_undone_with_the_batch() {
    let (svc, api, _) = svc(overrides());
    let set_h2 = ho().crud_path(CrudVerb::Set).unwrap().arg("h2").unwrap().to_string();
    api.fail(&set_h2, Fault::Rejected("validation"));
    let confirm = Recorder::new(Confirmation::Approved);
    let ops = vec![
        op(json!({"op": "delete", "kind": "unbound.host_override", "uuid": "h1"})),
        op(json!({"op": "update", "kind": "unbound.host_override", "uuid": "h2", "item": {"description": "x"}})),
    ];
    let err = svc.batch(ops, false, &confirm).await.unwrap_err();
    let q = &confirm.asked()[0];
    assert!(
        q.contains("ATTENTION : 1 objet(s) rattaché(s) supprimé(s) avec lui : unbound.settings.host_alias a1"),
        "{q}"
    );
    let ServiceError::BatchFailed { index, state, report, .. } = &err else { panic!("{err}") };
    assert_eq!((*index, *state), (2, ChangesetState::Partial));
    let new_host = report.mutations[0].rollback.as_ref().and_then(|r| r.new_uuid.clone()).expect("parent recréé");
    let hosts = api.rows(ho());
    assert_eq!(hosts.len(), 3);
    assert_eq!(hosts[&new_host]["hostname"], "nas");
    let aliases = api.rows(ha());
    assert_eq!(aliases.len(), 1);
    assert_eq!(aliases.values().next().unwrap()["host"], json!(new_host), "alias rattaché au parent recréé");
}

/// Objets rattachés illisibles : le lot est refusé avant toute question et toute écriture.
#[tokio::test]
async fn unreadable_attached_objects_refuse_the_batch() {
    let (svc, api, _) = svc(overrides());
    api.fail_always(&ha().search_path().unwrap().to_string(), Fault::Http(500));
    let confirm = Recorder::new(Confirmation::Approved);
    let ops = vec![op(json!({"op": "delete", "kind": "unbound.host_override", "uuid": "h1"}))];
    let err = svc.batch(ops, false, &confirm).await.unwrap_err();
    assert!(err.to_string().contains("rattachés (suppression en cascade) illisibles"), "{err}");
    assert!(confirm.asked().is_empty());
    assert!(api.rows(ho()).contains_key("h1"));
    assert!(api.posts().iter().all(|p| p.contains("search")), "{:?}", api.posts());
}

/// Réponse perdue au milieu du lot : l'écriture est vérifiée par relecture (jamais renvoyée) et le lot continue.
#[tokio::test]
async fn a_lost_response_in_a_batch_is_verified_by_rereading() {
    let (svc, api, _) = svc(model());
    api.fail_after_effect("kea/dhcpv4/set_reservation/r2", Fault::Interrupted);
    let out = svc.batch(three_ops(), false, &Recorder::new(Confirmation::Approved)).await.unwrap();
    assert_eq!(out.status, "written");
    assert!(out.ops[1].warnings.iter().any(|w| w.contains("confirmée par relecture")), "{:?}", out.ops[1]);
    let rows = api.rows(res());
    assert_eq!(rows["r2"]["description"], "salon");
    assert!(!rows.contains_key("r3"), "le lot a continué après la réponse perdue");
    assert_eq!(api.posts().iter().filter(|p| p.ends_with("set_reservation/r2")).count(), 1, "jamais renvoyée");
}

/// Écriture du lot dont la réponse est perdue et qui n'a pas eu lieu (relecture) : le lot échoue, ses écritures
/// précédentes sont défaites.
#[tokio::test]
async fn a_batch_write_that_did_not_happen_fails_and_undoes_the_batch() {
    let (svc, api, _) = svc(model());
    api.fail("kea/dhcpv4/set_reservation/r2", Fault::Interrupted);
    let err = svc.batch(three_ops(), false, &Recorder::new(Confirmation::Approved)).await.unwrap_err();
    let ServiceError::BatchFailed { index, cause, .. } = &err else { panic!("{err}") };
    assert_eq!((*index, *cause), (2, "not_applied"));
    let rows = api.rows(res());
    assert_eq!(rows.len(), 3, "création du lot défaite, r3 jamais supprimé");
    assert_eq!(rows["r2"]["description"], "old");
}

/// Lot en échec alors que d'autres écritures restent en attente : l'objet supprimé par le lot est recréé sous un
/// nouvel uuid et l'empreinte de départ le suit ; l'apply suivant n'y voit aucune dérive (pas de refused_stale).
#[tokio::test]
async fn object_recreated_by_a_batch_rollback_is_not_drift() {
    let (svc, api, _) = svc(model());
    let yes = Recorder::new(Confirmation::Approved);
    let k = KindId::of("kea.reservation");
    svc.update(k, "r1", obj(json!({"description": "avant"})), false, &yes).await.unwrap();
    api.fail("kea/dhcpv4/set_reservation/r2", Fault::Rejected("validation"));
    let ops = vec![
        op(json!({"op": "delete", "kind": "kea.reservation", "uuid": "r3"})),
        op(json!({"op": "update", "kind": "kea.reservation", "uuid": "r2", "item": {"description": "salon"}})),
    ];
    let err = svc.batch(ops, false, &yes).await.unwrap_err();
    let ServiceError::BatchFailed { state, report, .. } = &err else { panic!("{err}") };
    assert_eq!(*state, ChangesetState::Partial);
    let readded = report.mutations[0].rollback.as_ref().unwrap().new_uuid.clone().unwrap();
    assert_eq!(api.rows(res())[&readded]["hostname"], "cam");
    let out = svc.apply(k, &yes).await.unwrap();
    assert_eq!(out.status, "applied");
    assert!(out.report.drift.is_empty(), "{:?}", out.report.drift);
}

/// Objet créé plus tôt par le MCP (en attente), supprimé par un lot en échec puis recréé par son rollback : la
/// création en attente suit le nouvel uuid. L'apply n'y voit aucune dérive ; un rollback ultérieur supprime l'objet
/// recréé (et non l'uuid disparu).
#[tokio::test]
async fn own_create_recreated_by_a_batch_rollback_follows_its_new_uuid() {
    let yes = Recorder::new(Confirmation::Approved);
    let k = KindId::of("kea.reservation");
    let item = obj(json!({"hostname": "nouveau", "hw_address": "aa:bb:cc:dd:ee:09", "ip_address": "192.0.2.9"}));
    for rollback in [false, true] {
        let (svc, api, _) = svc(model());
        let created = svc.create(k, item.clone(), false, &yes).await.unwrap().uuid.unwrap();
        api.fail("kea/dhcpv4/set_reservation/r2", Fault::Rejected("validation"));
        let ops = vec![
            op(json!({"op": "delete", "kind": "kea.reservation", "uuid": created})),
            op(json!({"op": "update", "kind": "kea.reservation", "uuid": "r2", "item": {"description": "salon"}})),
        ];
        let err = svc.batch(ops, false, &yes).await.unwrap_err();
        let ServiceError::BatchFailed { state, report, .. } = &err else { panic!("{err}") };
        assert_eq!(*state, ChangesetState::Partial);
        let readded = report.mutations[0].rollback.as_ref().unwrap().new_uuid.clone().unwrap();
        assert_ne!(readded, created);
        if rollback {
            let opts = ApplyOptions { rollback_pending: true, ..Default::default() };
            svc.apply_with(k, opts, &yes, &NoProgress).await.unwrap();
            let rows = api.rows(res());
            assert!(!rows.contains_key(&readded), "objet recréé supprimé par le rollback : {rows:?}");
            assert_eq!(rows.len(), 3);
        } else {
            let out = svc.apply(k, &yes).await.unwrap();
            assert_eq!(out.status, "applied");
            assert!(out.report.drift.is_empty(), "{:?}", out.report.drift);
        }
    }
}
