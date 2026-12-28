//! Objets touchés par nous puis par un tiers, rollback entre objets liés et réponses perdues pendant un rollback, contre
//! [`ModelApi`].
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{Map, Value, json};

use super::*;
use crate::{
    backup::memory::MemoryBackupStore,
    domain::kinds::{CrudVerb, KindId, KindSpec},
    opnsense::fake::{Fault, ModelApi},
};

const GUI: &str = "root@10.0.0.9";
const RES: &str = "kea.reservation";
const SUBNET: &str = "kea.subnet";
const HOST: &str = "unbound.host_override";
const ALIAS_OF_HOST: &str = "unbound.host_alias";
const RULE: &str = "firewall.rule";
const FW_ALIAS: &str = "firewall.alias";
const CLIENT: &str = "wireguard.client";
const SERVER: &str = "wireguard.server";

fn spec(kind: &str) -> &'static KindSpec {
    KindId::of(kind).spec()
}

/// Chemin d'une commande CRUD.
fn path(kind: &str, verb: CrudVerb) -> String {
    spec(kind).crud_path(verb).unwrap().to_string()
}

#[derive(Default)]
struct Human {
    asked: Mutex<Vec<String>>,
    #[allow(clippy::type_complexity)]
    meanwhile: Option<Box<dyn Fn() + Send + Sync>>,
}

impl Human {
    fn last(&self) -> String {
        self.asked.lock().unwrap().last().cloned().unwrap_or_default()
    }
}

#[async_trait]
impl Confirmer for Human {
    async fn confirm(&self, message: &str) -> Confirmation {
        self.asked.lock().unwrap().push(message.into());
        if let Some(f) = &self.meanwhile {
            f();
        }
        Confirmation::Approved
    }
}

fn yes() -> Human {
    Human::default()
}

fn model(kinds: &[&str]) -> ModelApi {
    kinds.iter().fold(ModelApi::new().on("core/system/status", json!({"status": "ok"})), |api, k| {
        api.collection(spec(k)).on(&spec(k).apply_label(), json!({"status": "ok"}))
    })
}

/// Deux réservations rattachées à un subnet, intégrité référentielle comprise.
fn kea() -> ModelApi {
    model(&[RES, SUBNET])
        .reference(spec(RES), "subnet", spec(SUBNET))
        .row(spec(SUBNET), "s1", json!({"subnet": "10.0.0.0/24", "description": ""}))
        .row(spec(RES), "r1", json!({"hostname": "tv", "subnet": "s1", "ip_address": "10.0.0.5", "description": ""}))
        .row(spec(RES), "r2", json!({"hostname": "nas", "subnet": "s1", "ip_address": "10.0.0.6", "description": ""}))
}

fn unbound() -> ModelApi {
    model(&[HOST, ALIAS_OF_HOST])
        .cascade(spec(HOST), spec(ALIAS_OF_HOST), "host")
        .row(spec(HOST), "h1", json!({"hostname": "nas", "domain": "lan", "description": "", "enabled": "1"}))
        .row(spec(HOST), "h2", json!({"hostname": "tv", "domain": "lan", "description": "", "enabled": "1"}))
        .row(spec(ALIAS_OF_HOST), "a1", json!({"host": "h1", "hostname": "files", "domain": "", "description": ""}))
        .row(spec(ALIAS_OF_HOST), "a2", json!({"host": "h1", "hostname": "media", "domain": "", "description": ""}))
}

fn svc(api: ModelApi) -> (OpnsenseService, Arc<ModelApi>) {
    let api = Arc::new(api);
    let policy = ServicePolicy { allow_writes: true, redact_pubkeys: false };
    (OpnsenseService::new(api.clone(), Arc::new(MemoryBackupStore::default()), policy), api)
}

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

async fn create(svc: &OpnsenseService, kind: &str, item: Value) -> String {
    svc.create(KindId::of(kind), obj(item), false, &yes()).await.unwrap().uuid.unwrap()
}

async fn update(svc: &OpnsenseService, kind: &str, uuid: &str, patch: Value) -> WriteOutcome {
    svc.update(KindId::of(kind), uuid, obj(patch), false, &yes()).await.unwrap()
}

async fn delete(svc: &OpnsenseService, kind: &str, uuid: &str) {
    svc.delete(KindId::of(kind), uuid, &yes()).await.unwrap();
}

async fn apply(svc: &OpnsenseService, kind: &str) -> Result<ApplyOutcome, ServiceError> {
    svc.apply(KindId::of(kind), &yes()).await
}

async fn rollback(svc: &OpnsenseService, kind: &str) -> ApplyOutcome {
    svc.rollback_pending(KindId::of(kind), &yes()).await.unwrap()
}

fn ops(v: Value) -> Vec<BatchOp> {
    serde_json::from_value(v).unwrap()
}

/// Dérive d'un apply refusé : (uuid, nature, champs).
fn drift_of(r: Result<ApplyOutcome, ServiceError>) -> Vec<(String, &'static str, Vec<String>)> {
    match r {
        Err(ServiceError::Stale { report, .. }) => {
            report.drift.iter().map(|d| (d.uuid.clone(), d.change, d.fields.clone())).collect()
        }
        other => panic!("refused_stale attendu : {other:?}"),
    }
}

fn detail(out: &ApplyOutcome, i: usize) -> String {
    out.report.mutations[i].rollback.as_ref().and_then(|r| r.detail.clone()).unwrap_or_default()
}

/// Contenu d'une collection sans les uuid, trié.
fn contents(api: &ModelApi, kind: &str) -> Vec<String> {
    let mut v: Vec<String> = api.rows(spec(kind)).into_values().map(|r| Value::Object(r).to_string()).collect();
    v.sort();
    v
}

// ---------- objet touché par nous puis par un tiers ----------

/// Update, toggle, création, lot : un autre champ changé par un tiers après notre écriture est une dérive, et le
/// rollback laisse l'objet tel quel.
#[tokio::test]
async fn a_foreign_change_of_another_field_is_drift_and_survives_the_rollback() {
    for how in ["update", "toggle", "create", "batch"] {
        let (svc, api) = svc(unbound());
        let uuid = match how {
            "update" => {
                update(&svc, HOST, "h1", json!({"description": "ours"})).await;
                "h1".to_owned()
            }
            "toggle" => {
                svc.toggle(KindId::of(HOST), "h1", Some(false), &yes()).await.unwrap();
                "h1".to_owned()
            }
            "create" => create(&svc, HOST, json!({"hostname": "new", "domain": "lan"})).await,
            _ => {
                let op = json!([{"op": "update", "kind": HOST, "uuid": "h1", "item": {"description": "ours"}}]);
                svc.batch(ops(op), false, &yes()).await.unwrap();
                "h1".to_owned()
            }
        };
        api.external_set(spec(HOST), &uuid, "domain", "gui.lan", GUI);
        let drift = drift_of(apply(&svc, HOST).await);
        assert_eq!(drift, [(uuid.clone(), "own_write_overwritten", vec!["domain".to_owned()])], "{how}");
        let out = rollback(&svc, HOST).await;
        assert_eq!(out.status, "partial_rollback_failed", "{how}");
        assert!(detail(&out, 0).contains("champ(s) domain"), "{how} : {}", detail(&out, 0));
        assert_eq!(api.rows(spec(HOST))[&uuid]["domain"], "gui.lan", "{how} : modification du tiers gardée");
        // L'humain peut l'accepter : le champ lui est montré.
        let human = yes();
        let opts = ApplyOptions { accept_drift: true, ..Default::default() };
        let out = svc.apply_with(KindId::of(HOST), opts, &human, &NoProgress).await.unwrap();
        assert_eq!(out.status, "applied", "{how}");
        assert!(human.last().contains("(own_write_overwritten : domain)"), "{how} : {}", human.last());
    }
}

/// Valeur d'un tiers posée entre deux de nos écritures du même objet : signalée à l'apply, gardée par le rollback, qui
/// ne défait que nos champs ; pour un objet créé par nous, la suppression est refusée.
#[tokio::test]
async fn a_foreign_change_between_two_of_our_writes_is_kept() {
    for last in ["update", "delete"] {
        let (svc, api) = svc(unbound());
        update(&svc, HOST, "h2", json!({"description": "un"})).await;
        api.external_set(spec(HOST), "h2", "domain", "gui.lan", GUI);
        if last == "update" {
            update(&svc, HOST, "h2", json!({"description": "deux"})).await;
            let drift = drift_of(apply(&svc, HOST).await);
            assert_eq!(drift, [("h2".to_owned(), "own_write_overwritten", vec!["domain".to_owned()])]);
        } else {
            delete(&svc, HOST, "h2").await;
        }
        let out = rollback(&svc, HOST).await;
        assert_eq!(out.status, "not_loaded", "{last} : {:?}", out.report.mutations);
        assert!(detail(&out, 0).contains("gardée(s) : domain"), "{last} : {}", detail(&out, 0));
        let rows = api.rows(spec(HOST));
        let row = rows.values().find(|r| r["hostname"] == "tv").unwrap();
        assert_eq!((&row["domain"], &row["description"]), (&json!("gui.lan"), &json!("")), "{last}");
    }
    let (svc, api) = svc(unbound());
    let new = create(&svc, HOST, json!({"hostname": "new", "domain": "lan"})).await;
    api.external_set(spec(HOST), &new, "domain", "gui.lan", GUI);
    update(&svc, HOST, &new, json!({"description": "x"})).await;
    assert_eq!(rollback(&svc, HOST).await.status, "partial_rollback_failed");
    assert!(api.rows(spec(HOST)).contains_key(&new), "objet repris par un tiers : gardé");
}

/// Écriture en attente, changement d'un tiers sur le même objet, puis lot en échec qui le modifie ou le supprime : une
/// fois le lot défait (objet recréé, références traduites), l'apply voit le changement du tiers, et lui seul.
#[tokio::test]
async fn a_failed_batch_does_not_hide_an_earlier_foreign_change() {
    for op in ["update", "delete"] {
        for foreign in [false, true] {
            let (svc, api) = svc(unbound());
            update(&svc, ALIAS_OF_HOST, "a1", json!({"description": "ours"})).await;
            if foreign {
                api.external_set(spec(ALIAS_OF_HOST), "a1", "hostname", "gui", GUI);
            }
            api.fail(&format!("{}/h2", path(HOST, CrudVerb::Set)), Fault::Rejected("refus"));
            let first = if op == "update" {
                json!({"op": op, "kind": ALIAS_OF_HOST, "uuid": "a1", "item": {"description": "lot"}})
            } else {
                json!({"op": op, "kind": HOST, "uuid": "h1"})
            };
            let fails = json!({"op": "update", "kind": HOST, "uuid": "h2", "item": {"description": "x"}});
            let err = svc.batch(ops(json!([first, fails])), false, &yes()).await.unwrap_err();
            assert_eq!(err.to_json()["status"], "partial", "{err}");
            let out = apply(&svc, HOST).await;
            if foreign {
                let drift = drift_of(out);
                assert_eq!(drift.len(), 1, "{op} : {drift:?}");
                assert_eq!((drift[0].1, &drift[0].2), ("own_write_overwritten", &vec!["hostname".to_owned()]), "{op}");
            } else {
                assert_eq!(out.unwrap_or_else(|e| panic!("{op} : {}", e.to_json())).status, "applied", "{op}");
            }
        }
    }
}

/// Dérive acceptée : elle ne vaut pas pour une seconde modification du même objet pendant la question.
#[tokio::test]
async fn an_accepted_drift_does_not_cover_a_later_change() {
    let (svc, api) = svc(unbound());
    update(&svc, HOST, "h1", json!({"description": "ours"})).await;
    api.external_set(spec(HOST), "h1", "domain", "gui.lan", GUI);
    let shared = api.clone();
    let meanwhile = move || shared.external_set(spec(HOST), "h1", "domain", "autre.lan", GUI);
    let human = Human { meanwhile: Some(Box::new(meanwhile)), ..Default::default() };
    let opts = ApplyOptions { accept_drift: true, ..Default::default() };
    let out = svc.apply_with(KindId::of(HOST), opts, &human, &NoProgress).await;
    assert_eq!(drift_of(out).len(), 1);
    assert!(!api.posts().iter().any(|p| p.contains("reconfigure")), "rien n'est chargé");
}

/// Réglages globaux : le champ que nous avons écrit puis qu'un tiers a changé est une dérive, et n'est pas restauré.
#[tokio::test]
async fn a_setting_overwritten_by_a_third_party_is_drift() {
    let s =
        KindId::all().map(KindId::spec).find(|s| s.singleton && s.apply != crate::domain::kinds::Apply::None).unwrap();
    let key = s.crud.as_ref().unwrap().body_key.clone();
    let get = s.crud_path(CrudVerb::Get).unwrap().to_string();
    let read = |a: &str| json!({ key.as_str(): {"general": {"a": a, "b": "0"}} });
    let api = crate::opnsense::fake::FakeApi::new()
        .with_defaults()
        .on(&get, read("1"))
        .on(&s.crud_path(CrudVerb::Set).unwrap().to_string(), json!({"result": "saved"}))
        .on(&s.apply_label(), json!({"status": "ok"}));
    let api = Arc::new(api);
    let policy = ServicePolicy { allow_writes: true, redact_pubkeys: false };
    let svc = OpnsenseService::new(api.clone(), Arc::new(MemoryBackupStore::default()), policy);
    let kind = KindId::of(&s.id);
    svc.update(kind, "", obj(json!({"general.a": "0"})), false, &yes()).await.unwrap();
    // Le faux statique garde l'ancienne valeur : c'est elle que l'écriture a laissée en place ; un tiers la change.
    api.set(&get, read("2"));
    let drift = drift_of(svc.apply(kind, &yes()).await);
    assert_eq!(drift.len(), 1, "{drift:?}");
    assert_eq!((drift[0].1, &drift[0].2), ("own_write_overwritten", &vec!["general.a".to_owned()]));
    let out = svc.rollback_pending(kind, &yes()).await.unwrap();
    assert_eq!(out.status, "partial_rollback_failed", "{:?}", out.report.mutations);
}

// ---------- relecture après écriture ----------

/// Relecture impossible : l'écriture reste réussie, le contrôle retombe sur les champs envoyés, et c'est dit.
#[tokio::test]
async fn an_unreadable_object_does_not_fail_the_write() {
    let (svc, api) = svc(unbound());
    let get = spec(HOST).crud_path(CrudVerb::Get).unwrap().arg("h1").unwrap().to_string();
    let shared = api.clone();
    // La première lecture (avant la question) passe ; celle d'après l'écriture échoue.
    let human = Human { meanwhile: Some(Box::new(move || shared.fail(&get, Fault::Http(500)))), ..Default::default() };
    // Désactiver est confirmé ; la relecture d'après l'accord prend la panne.
    let err = svc.toggle(KindId::of(HOST), "h1", Some(false), &human).await.unwrap_err();
    assert!(matches!(err, ServiceError::Api(_)), "{err}");
    let new_get = |u: &str| spec(HOST).crud_path(CrudVerb::Get).unwrap().arg(u).unwrap().to_string();
    // Création : la seule lecture de l'objet est celle d'après l'écriture. uuid du faux : prévisible.
    api.fail(&new_get("host-0001"), Fault::Http(500));
    let item = obj(json!({"hostname": "new", "domain": "lan"}));
    let out = svc.create(KindId::of(HOST), item, false, &yes()).await.unwrap();
    assert_eq!(out.uuid.as_deref(), Some("host-0001"));
    assert!(out.warnings.iter().any(|w| w.contains("non relu après l'écriture")), "{:?}", out.warnings);
    let human = yes();
    assert_eq!(svc.apply(KindId::of(HOST), &human).await.unwrap().status, "applied");
    assert!(human.last().contains("non relu après l'écriture"), "{}", human.last());
}

/// Valeur complétée par OPNsense : signalée une fois, jamais une dérive, et le rollback passe.
#[tokio::test]
async fn a_value_normalized_by_opnsense_is_not_drift() {
    for undo in [false, true] {
        let (svc, api) = svc(kea().normalized(spec(RES), "ip_address", "/32"));
        let out = update(&svc, RES, "r1", json!({"ip_address": "10.0.0.9"})).await;
        assert!(out.warnings.iter().any(|w| w.contains("valeur inattendue de ip_address")), "{:?}", out.warnings);
        let out = update(&svc, RES, "r1", json!({"description": "x"})).await;
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
        if undo {
            assert_eq!(rollback(&svc, RES).await.status, "not_loaded");
            assert_eq!(api.rows(spec(RES))["r1"]["description"], "");
        } else {
            assert_eq!(apply(&svc, RES).await.unwrap().status, "applied");
        }
    }
}

/// Un tiers écrit entre notre POST et la relecture : signalé sans conclure, montré dans la question d'apply et celle du
/// rollback.
#[tokio::test]
async fn a_write_slipped_before_the_reread_is_reported() {
    let (svc, api) = svc(kea());
    let set = format!("{}/r1", path(RES, CrudVerb::Set));
    api.external_after(&set, spec(RES), Some("r1"), "ip_address", "10.0.0.99");
    let out = update(&svc, RES, "r1", json!({"description": "x"})).await;
    assert!(out.warnings.iter().any(|w| w.contains("valeur inattendue de ip_address")), "{:?}", out.warnings);
    let human = yes();
    svc.rollback_pending(KindId::of(RES), &human).await.unwrap();
    assert!(human.last().contains("valeur inattendue de ip_address"), "{}", human.last());
    // Champ envoyé, ou objet créé.
    api.external_after(&set, spec(RES), Some("r1"), "description", "gui");
    let out = update(&svc, RES, "r1", json!({"description": "x"})).await;
    assert!(out.warnings.iter().any(|w| w.contains("de description")), "{:?}", out.warnings);
    api.external_after(&path(RES, CrudVerb::Add), spec(RES), None, "hostname", "gui");
    let item = obj(json!({"hostname": "new", "subnet": "s1"}));
    let out = svc.create(KindId::of(RES), item, false, &yes()).await.unwrap();
    assert!(out.warnings.iter().any(|w| w.contains("de hostname")), "{:?}", out.warnings);
    let human = yes();
    svc.apply(KindId::of(RES), &human).await.unwrap();
    assert!(human.last().contains("de hostname") && human.last().contains("de description"), "{}", human.last());
}

// ---------- champs liés et décorations ----------

/// `peers` d'une instance et `servers` d'un pair changent par nos propres écritures dans l'autre kind : ni dérive, ni
/// obstacle au rollback.
#[tokio::test]
async fn own_writes_in_a_linked_kind_are_not_an_overwrite() {
    let api = || {
        model(&[CLIENT, SERVER])
            .row(spec(SERVER), "A", json!({"name": "a", "peers": "", "mtu": ""}))
            .row(spec(SERVER), "B", json!({"name": "b", "peers": "", "mtu": ""}))
            .row(spec(CLIENT), "p1", json!({"name": "p1"}))
    };
    for undo in [false, true] {
        let (svc, model) = svc(api());
        // `peers` envoyé par nous, puis changé par la création d'un pair ; `servers` réinjecté par l'update d'un pair,
        // puis changé par l'update d'une instance.
        update(&svc, SERVER, "A", json!({"peers": "p1"})).await;
        create(&svc, CLIENT, json!({"name": "p2", "servers": "A"})).await;
        update(&svc, CLIENT, "p1", json!({"name": "p1b"})).await;
        update(&svc, SERVER, "B", json!({"peers": "p1", "mtu": "1400"})).await;
        if undo {
            let out = rollback(&svc, SERVER).await;
            assert_eq!(out.status, "not_loaded", "{:?}", out.report.mutations);
            for kind in [CLIENT, SERVER] {
                assert_eq!(contents(&model, kind), contents(&api(), kind), "{kind}");
            }
        } else {
            let out = apply(&svc, SERVER).await.unwrap_or_else(|e| panic!("{}", e.to_json()));
            assert_eq!(out.status, "applied");
        }
    }
    // Un champ non lié reste contrôlé.
    let (svc, model) = svc(api());
    update(&svc, SERVER, "A", json!({"peers": "p1"})).await;
    create(&svc, CLIENT, json!({"name": "p2", "servers": "A"})).await;
    model.external_set(spec(SERVER), "A", "mtu", "1280", GUI);
    assert_eq!(drift_of(apply(&svc, SERVER).await)[0].2, ["mtu"]);
}

/// `alias_meta_*` d'une règle reprend la description des alias : modifier un alias ne modifie pas les règles.
#[tokio::test]
async fn alias_decorations_of_a_rule_are_not_drift() {
    let api = model(&[FW_ALIAS, RULE])
        .row(spec(FW_ALIAS), "a1", json!({"name": "SRV", "type": "host", "content": "10.0.0.5", "description": ""}))
        .row(spec(RULE), "f1", json!({"action": "pass", "interface": "lan", "source_net": "SRV", "description": ""}))
        .row(spec(RULE), "f2", json!({"action": "pass", "interface": "lan", "source_net": "any", "description": ""}));
    let (svc, _) = svc(api);
    update(&svc, RULE, "f2", json!({"description": "x"})).await;
    update(&svc, FW_ALIAS, "a1", json!({"description": "serveurs"})).await;
    let out = apply(&svc, FW_ALIAS).await.unwrap_or_else(|e| panic!("{}", e.to_json()));
    assert_eq!(out.status, "applied");
}

// ---------- réponses perdues ----------

/// La requête aboutit pendant les relectures : création confirmée. Après elles : issue inconnue ; un nouvel essai de
/// l'agent crée un doublon, que le rollback retrouve et supprime lui aussi.
#[tokio::test]
async fn a_late_create_is_found_or_undone() {
    let item = json!({"hostname": "new", "subnet": "s1"});
    let add = path(RES, CrudVerb::Add);
    let (svc, api) = self::svc(kea());
    api.fail_late(&add, Fault::Interrupted, 2);
    let out = svc.create(KindId::of(RES), obj(item.clone()), false, &yes()).await.unwrap();
    assert!(out.uuid.is_some() && out.warnings.iter().any(|w| w.contains("confirmée par relecture")));
    assert_eq!(rollback(&svc, RES).await.status, "not_loaded");
    assert_eq!(contents(&api, RES), contents(&kea(), RES));

    let (svc, api) = self::svc(kea());
    api.fail_late(&add, Fault::Http(504), 20);
    let err = svc.create(KindId::of(RES), obj(item.clone()), false, &yes()).await.unwrap_err();
    assert!(matches!(err, ServiceError::Indeterminate { .. }), "{err}");
    create(&svc, RES, item).await;
    while api.rows(spec(RES)).len() < 4 {
        svc.get(KindId::of(RES), "r1", false).await.unwrap();
    }
    let out = rollback(&svc, RES).await;
    assert_eq!(out.status, "not_loaded", "{:?}", out.report.mutations);
    assert_eq!(contents(&api, RES), contents(&kea(), RES), "les deux créations sont défaites");
}

/// Recréation (objet, puis objet rattaché) dont la réponse est perdue : jamais de doublon, que l'effet soit visible tout
/// de suite, qu'il arrive après le rollback, ou qu'il n'arrive jamais.
#[tokio::test]
async fn a_recreation_whose_answer_is_lost_is_never_duplicated() {
    for kind in [HOST, ALIAS_OF_HOST] {
        for when in ["now", "late", "never"] {
            let (svc, api) = svc(unbound());
            delete(&svc, HOST, "h1").await;
            let add = path(kind, CrudVerb::Add);
            match when {
                "now" => api.fail_after_effect(&add, Fault::Interrupted),
                "late" => api.fail_late(&add, Fault::Interrupted, 60),
                _ => api.fail(&add, Fault::Interrupted),
            }
            let first = rollback(&svc, HOST).await;
            let expected = if when == "now" { "not_loaded" } else { "partial_rollback_failed" };
            assert_eq!(first.status, expected, "{kind} {when} : {:?}", first.report.mutations);
            if when != "now" {
                assert!(detail(&first, 0).contains("issue inconnue"), "{kind} {when} : {}", detail(&first, 0));
                for _ in 0..60 {
                    svc.get(KindId::of(HOST), "h2", false).await.unwrap();
                }
                let second = rollback(&svc, HOST).await;
                assert_eq!(second.status, "not_loaded", "{kind} {when} : {:?}", second.report.mutations);
            }
            assert_eq!(contents(&api, HOST), contents(&unbound(), HOST), "{kind} {when}");
            let hosts = api.rows(spec(HOST));
            let nas = hosts.iter().find(|(_, r)| r["hostname"] == "nas").unwrap().0;
            let aliases = api.rows(spec(ALIAS_OF_HOST));
            assert_eq!(aliases.len(), 2, "{kind} {when} : {aliases:?}");
            assert!(aliases.values().all(|a| a["host"] == json!(nas)), "{kind} {when} : {aliases:?}");
        }
    }
}

/// Restauration ou suppression dont la réponse est perdue : vérifiée par relecture.
#[tokio::test]
async fn a_lost_undo_is_verified() {
    let (svc, api) = svc(kea());
    update(&svc, RES, "r1", json!({"description": "x"})).await;
    let new = create(&svc, RES, json!({"hostname": "new", "subnet": "s1"})).await;
    api.fail_after_effect(&format!("{}/r1", path(RES, CrudVerb::Set)), Fault::Interrupted);
    api.fail_after_effect(&format!("{}/{new}", path(RES, CrudVerb::Del)), Fault::Interrupted);
    let out = rollback(&svc, RES).await;
    assert_eq!(out.status, "not_loaded", "{:?}", out.report.mutations);
    assert_eq!(contents(&api, RES), contents(&kea(), RES));
}

// ---------- dépendances entre objets ----------

/// Réservation puis subnet supprimés : le subnet recréé change d'uuid, la réservation est recréée avec le nouveau,
/// aussi quand le rollback s'y reprend à deux fois.
#[tokio::test]
async fn references_follow_a_recreated_object() {
    for interrupted in [false, true] {
        let (svc, api) = svc(kea());
        delete(&svc, RES, "r1").await;
        delete(&svc, RES, "r2").await;
        delete(&svc, SUBNET, "s1").await;
        if interrupted {
            api.fail(&path(RES, CrudVerb::Add), Fault::Connect);
            assert_eq!(rollback(&svc, RES).await.status, "partial_rollback_failed");
        }
        let out = rollback(&svc, RES).await;
        assert_eq!(out.status, "not_loaded", "{:?}", out.report.mutations);
        let subnets = api.rows(spec(SUBNET));
        let subnet = subnets.keys().next().unwrap();
        let rows = api.rows(spec(RES));
        assert_eq!((subnets.len(), rows.len()), (1, 2));
        assert!(rows.values().all(|r| r["subnet"] == json!(subnet)), "{rows:?}");
    }
}

/// Créer S, créer R qui le référence, modifier S ; ou créer S puis R et ne les relier qu'ensuite : un seul rollback
/// suffit, malgré le refus de supprimer un objet référencé.
#[tokio::test]
async fn created_objects_that_reference_each_other_are_undone_at_once() {
    let (svc, api) = svc(kea());
    let s = create(&svc, SUBNET, json!({"subnet": "10.1.0.0/24"})).await;
    create(&svc, RES, json!({"hostname": "new", "subnet": s})).await;
    update(&svc, SUBNET, &s, json!({"description": "x"})).await;
    let dels = |api: &ModelApi| api.posts().iter().filter(|p| p.contains("/del_")).count();
    let out = rollback(&svc, RES).await;
    assert_eq!(out.status, "not_loaded", "{:?}", out.report.mutations);
    assert_eq!(dels(&api), 2, "bon ordre du premier coup");
    // Référence ajoutée après coup dans l'objet créé le premier : refus, puis nouvel essai une fois l'autre défait.
    let r = create(&svc, RES, json!({"hostname": "new"})).await;
    let s = create(&svc, SUBNET, json!({"subnet": "10.1.0.0/24"})).await;
    update(&svc, RES, &r, json!({"subnet": s})).await;
    let out = rollback(&svc, RES).await;
    assert_eq!(out.status, "not_loaded", "{:?}", out.report.mutations);
    for kind in [RES, SUBNET] {
        assert_eq!(contents(&api, kind), contents(&kea(), kind), "{kind}");
    }
}

/// Objet rattaché modifié (ou créé) par nous, puis supprimé avec son parent : le rollback suit l'uuid sous lequel il
/// est recréé, et le ramène à son état d'avant.
#[tokio::test]
async fn a_child_written_before_its_parent_was_deleted_is_restored() {
    let (svc, api) = svc(unbound());
    update(&svc, ALIAS_OF_HOST, "a1", json!({"description": "ours"})).await;
    create(&svc, ALIAS_OF_HOST, json!({"host": "h1", "hostname": "new", "domain": ""})).await;
    delete(&svc, HOST, "h1").await;
    let out = rollback(&svc, HOST).await;
    assert_eq!(out.status, "not_loaded", "{:?}", out.report.mutations);
    let mut names: Vec<(String, String)> = api
        .rows(spec(ALIAS_OF_HOST))
        .values()
        .map(|a| (a["hostname"].as_str().unwrap().to_owned(), a["description"].as_str().unwrap().to_owned()))
        .collect();
    names.sort();
    assert_eq!(names, [("files".to_owned(), String::new()), ("media".to_owned(), String::new())]);
}

fn alias_and_rule() -> ModelApi {
    model(&[FW_ALIAS, RULE]).cited_by_name(spec(RULE), "source_net", spec(FW_ALIAS))
}

fn new_alias() -> Value {
    json!({"name": "SRV", "type": "host", "content": "10.0.0.5"})
}

fn new_rule() -> Value {
    json!({"action": "pass", "interface": "lan", "source_net": "SRV", "description": "x"})
}

/// Alias et règle qui le cite, en attente dans deux cibles : l'alias ne peut pas être défait d'abord. L'ordre à suivre
/// est donné, dans la question et dans le compte rendu, et il marche.
#[tokio::test]
async fn an_alias_cited_by_a_pending_rule_names_the_order_to_follow() {
    let (svc, api) = svc(alias_and_rule());
    create(&svc, FW_ALIAS, new_alias()).await;
    create(&svc, RULE, new_rule()).await;
    api.fail("firewall/alias/reconfigure", Fault::Rejected("refus"));
    let err = apply(&svc, FW_ALIAS).await.unwrap_err();
    let ServiceError::ApplyFailed { state, report, .. } = &err else { panic!("{err}") };
    assert_eq!(*state, ChangesetState::PartialRollbackFailed);
    let order = "apply(kind=\"firewall.filter.rule\", rollback_pending=true), puis apply(kind=\"firewall.alias.item\", rollback_pending=true)";
    assert!(report.warnings.iter().any(|w| w.contains(order)), "{:?}", report.warnings);
    let human = yes();
    svc.rollback_pending(KindId::of(FW_ALIAS), &human).await.unwrap();
    assert!(human.last().contains(order), "{}", human.last());
    assert_eq!(rollback(&svc, RULE).await.status, "not_loaded");
    let human = yes();
    let out = svc.rollback_pending(KindId::of(FW_ALIAS), &human).await.unwrap();
    assert_eq!(out.status, "not_loaded");
    assert!(!human.last().contains("Ordre à suivre"), "{}", human.last());
    assert!(api.rows(spec(FW_ALIAS)).is_empty() && api.rows(spec(RULE)).is_empty());
}

/// Lot sur deux cibles : défait dans l'ordre inverse des écritures toutes cibles confondues, quelle que soit la
/// dernière cible touchée.
#[tokio::test]
async fn a_batch_over_two_targets_is_undone_in_reverse_order() {
    let (svc, api) = svc(alias_and_rule().row(spec(FW_ALIAS), "z", json!({"name": "Z", "description": ""})));
    api.fail(&format!("{}/z", path(FW_ALIAS, CrudVerb::Set)), Fault::Rejected("refus"));
    let lot = ops(json!([
        {"op": "create", "kind": FW_ALIAS, "item": new_alias()},
        {"op": "create", "kind": RULE, "item": new_rule()},
        {"op": "create", "kind": FW_ALIAS, "item": {"name": "B", "type": "host", "content": "10.0.0.6"}},
        {"op": "update", "kind": FW_ALIAS, "uuid": "z", "item": {"description": "x"}},
    ]));
    let err = svc.batch(lot, false, &yes()).await.unwrap_err();
    let ServiceError::BatchFailed { state, report, .. } = &err else { panic!("{err}") };
    assert_eq!(*state, ChangesetState::Partial, "{:?}", report.mutations);
    assert_eq!(report.mutations.iter().map(|m| m.index).collect::<Vec<_>>(), [Some(1), Some(2), Some(3)]);
    assert_eq!((api.rows(spec(FW_ALIAS)).len(), api.rows(spec(RULE)).len()), (1, 0));
    assert_eq!(api.posts().iter().filter(|p| p.contains("/del_")).count(), 3, "aucun refus en chemin");
}

// ---------- lot « enfant puis parent » ----------

/// Alias puis override dans le même lot (alias supprimé, ou modifié) : pas de faux `concurrent_modification` ; un échec
/// plus loin recrée chaque objet une seule fois, avec ses valeurs d'avant.
#[tokio::test]
async fn a_batch_may_write_a_child_then_delete_its_parent() {
    for child in [
        json!({"op": "delete", "kind": ALIAS_OF_HOST, "uuid": "a1"}),
        json!({"op": "update", "kind": ALIAS_OF_HOST, "uuid": "a1", "item": {"description": "x"}}),
        json!({"op": "create", "kind": ALIAS_OF_HOST, "item": {"host": "h1", "hostname": "new", "domain": ""}}),
    ] {
        let parent = json!({"op": "delete", "kind": HOST, "uuid": "h1"});
        let (svc, api) = self::svc(unbound());
        let human = yes();
        let out = svc.batch(ops(json!([child, parent])), false, &human).await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(out.status, "written");
        assert!(api.rows(spec(ALIAS_OF_HOST)).is_empty() && api.rows(spec(HOST)).len() == 1);
        if child["op"] == "delete" {
            assert!(human.last().contains("1 objet(s) rattaché(s) supprimé(s) avec lui"), "{}", human.last());
        }
        assert_eq!(apply(&svc, HOST).await.unwrap().status, "applied");

        let (svc, api) = self::svc(unbound());
        api.fail(&format!("{}/h2", path(HOST, CrudVerb::Set)), Fault::Rejected("refus"));
        let fails = json!({"op": "update", "kind": HOST, "uuid": "h2", "item": {"description": "x"}});
        let err = svc.batch(ops(json!([child, parent, fails])), false, &yes()).await.unwrap_err();
        let ServiceError::BatchFailed { index, state, report, .. } = &err else { panic!("{err}") };
        assert_eq!((*index, *state), (3, ChangesetState::Partial), "{:?}", report.mutations);
        assert_eq!(contents(&api, HOST), contents(&unbound(), HOST));
        let hosts = api.rows(spec(HOST));
        let nas = hosts.iter().find(|(_, r)| r["hostname"] == "nas").unwrap().0;
        let mut aliases: Vec<(String, String, String)> = api
            .rows(spec(ALIAS_OF_HOST))
            .values()
            .map(|a| ["host", "hostname", "description"].map(|f| a[f].as_str().unwrap_or_default().to_owned()).into())
            .collect();
        aliases.sort();
        let wanted = |n: &str| (nas.clone(), n.to_owned(), String::new());
        assert_eq!(aliases, [wanted("files"), wanted("media")], "{child}");
    }
    // Un rattaché que le lot n'a pas touché reste contrôlé.
    let (svc, api) = self::svc(unbound());
    let shared = api.clone();
    let meanwhile = move || shared.external_set(spec(ALIAS_OF_HOST), "a2", "description", "gui", GUI);
    let human = Human { meanwhile: Some(Box::new(meanwhile)), ..Default::default() };
    let lot =
        json!([{"op": "delete", "kind": ALIAS_OF_HOST, "uuid": "a1"}, {"op": "delete", "kind": HOST, "uuid": "h1"}]);
    let err = svc.batch(ops(lot), false, &human).await.unwrap_err();
    assert_eq!(err.to_json()["cause"], "concurrent_modification", "{err}");
}
