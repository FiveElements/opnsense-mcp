//! Sûreté transactionnelle des écritures contre un OPNsense à état ([`ModelApi`]) : dérive, rollback
//! rejoué objet par objet, écritures indéterminées, cibles en attente, révisions et diff masqué, confirmations.
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{Map, Value, json};

use super::*;
use crate::{
    backup::memory::MemoryBackupStore,
    domain::kinds::{CrudVerb, KindId, KindSpec},
    opnsense::{
        ApiError, ApiPath,
        fake::{Fault, MCP_USER, ModelApi},
    },
};

const GUI_USER: &str = "root@10.0.0.9";

fn res() -> &'static KindSpec {
    KindId::of("kea.reservation").spec()
}

struct Recorder {
    answer: Confirmation,
    asked: Mutex<Vec<String>>,
}

#[async_trait]
impl Confirmer for Recorder {
    async fn confirm(&self, message: &str) -> Confirmation {
        self.asked.lock().unwrap().push(message.into());
        self.answer.clone()
    }
}

fn yes() -> Recorder {
    Recorder { answer: Confirmation::Approved, asked: Mutex::new(vec![]) }
}

fn model() -> ModelApi {
    ModelApi::new()
        .collection(res())
        .collection(KindId::of("kea.subnet").spec())
        .collection(KindId::of("unbound.host_override").spec())
        .collection(KindId::of("unbound.host_alias").spec())
        .cascade(KindId::of("unbound.host_override").spec(), KindId::of("unbound.host_alias").spec(), "host")
        .on("kea/service/reconfigure", json!({"status": "ok"}))
        .on("unbound/service/reconfigure", json!({"status": "ok"}))
        .row(res(), "r1", json!({"hostname": "tv", "hw_address": "aa:bb:cc:dd:ee:01", "description": ""}))
        .row(res(), "r2", json!({"hostname": "nas", "hw_address": "aa:bb:cc:dd:ee:02", "description": "old"}))
}

fn svc(api: ModelApi) -> (OpnsenseService, Arc<ModelApi>, Arc<MemoryBackupStore>) {
    let api = Arc::new(api);
    let backups = Arc::new(MemoryBackupStore::default());
    let svc =
        OpnsenseService::new(api.clone(), backups.clone(), ServicePolicy { allow_writes: true, redact_pubkeys: false });
    (svc, api, backups)
}

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

fn hostnames(api: &ModelApi) -> Vec<String> {
    let mut v: Vec<String> =
        api.rows(res()).values().map(|r| r["hostname"].as_str().unwrap_or_default().to_owned()).collect();
    v.sort();
    v
}

// ---------- dérive ----------

#[tokio::test]
async fn drift_outside_mcp_refuses_apply_without_writing_anything() {
    let (svc, api, _) = svc(model());
    svc.update(KindId::of("kea.reservation"), "r1", obj(json!({"description": "salon"})), false, &yes()).await.unwrap();
    // Nos propres écritures ne sont pas de la dérive…
    let posts_before = api.posts().len();
    // …une modification GUI d'un autre objet de la collection, si.
    api.external_set(res(), "r2", "hostname", "nas-gui", GUI_USER);
    let confirm = yes();
    let err = svc.apply(KindId::of("kea.reservation"), &confirm).await.unwrap_err();
    let ServiceError::Stale { report, .. } = &err else { panic!("{err}") };
    assert_eq!(report.drift.len(), 1);
    assert_eq!((report.drift[0].uuid.as_str(), report.drift[0].change), ("r2", "modified"));
    assert_eq!(report.fingerprints.len(), 1);
    assert_ne!(report.fingerprints[0].baseline, report.fingerprints[0].current);
    let json = err.to_json();
    assert_eq!(json["status"], "refused_stale");
    assert!(confirm.asked.lock().unwrap().is_empty(), "refus avant toute question à l'humain");
    let new_posts: Vec<String> = api.posts().into_iter().skip(posts_before).collect();
    assert!(new_posts.iter().all(|p| p.contains("search_")), "rien d'écrit ni chargé : {new_posts:?}");
    // L'humain peut accepter explicitement la dérive : elle lui est montrée.
    let confirm = yes();
    let out = svc
        .apply_with(
            KindId::of("kea.reservation"),
            ApplyOptions { accept_drift: true, ..Default::default() },
            &confirm,
            &NoProgress,
        )
        .await
        .unwrap();
    assert_eq!(out.status, "applied");
    let asked = confirm.asked.lock().unwrap()[0].clone();
    assert!(asked.contains("r2 (modified)") && asked.contains("hors de ce MCP"), "{asked}");
    assert_eq!(out.report.drift.len(), 1);
}

#[tokio::test]
async fn own_writes_of_every_kind_are_not_drift() {
    let (svc, api, backups) = svc(model());
    let created =
        svc.create(KindId::of("kea.reservation"), obj(json!({"hostname": "new"})), false, &yes()).await.unwrap();
    svc.update(KindId::of("kea.reservation"), "r1", obj(json!({"description": "x"})), false, &yes()).await.unwrap();
    svc.delete(KindId::of("kea.reservation"), "r2", &yes()).await.unwrap();
    svc.create(KindId::of("kea.subnet"), obj(json!({"subnet": "10.0.9.0/24"})), false, &yes()).await.unwrap();
    assert_eq!(*backups.pinned.lock().unwrap(), vec!["mem-1".to_owned()]);
    let out = svc.apply(KindId::of("kea.reservation"), &yes()).await.unwrap();
    assert_eq!(out.status, "applied");
    assert_eq!(out.report.mutations.len(), 4);
    assert_eq!(out.report.fingerprints.len(), 2, "une empreinte par collection touchée");
    assert!(out.report.drift.is_empty());
    assert!(backups.pinned.lock().unwrap().is_empty(), "référence rendue à la rotation");
    assert!(api.rows(res()).contains_key(created.uuid.as_deref().unwrap()));
}

#[tokio::test]
async fn incomplete_listing_refuses_the_write() {
    use crate::opnsense::fake::FakeApi;
    let api = Arc::new(
        FakeApi::new()
            .on("core/backup/download/this", json!(crate::opnsense::fake::MODEL_XML))
            .on("core/backup/backups/this", json!({"items": []}))
            .on("kea/dhcpv4/search_reservation", json!({"rows": [{"uuid": "a"}], "total": 3}))
            .on("kea/dhcpv4/add_reservation", json!({"result": "saved", "uuid": "n"})),
    );
    let backups = Arc::new(MemoryBackupStore::default());
    let svc =
        OpnsenseService::new(api.clone(), backups.clone(), ServicePolicy { allow_writes: true, redact_pubkeys: false });
    let err =
        svc.create(KindId::of("kea.reservation"), obj(json!({"hostname": "x"})), false, &yes()).await.unwrap_err();
    assert!(matches!(err, ServiceError::IncompleteListing { .. }), "{err}");
    assert!(!api.paths().iter().any(|p| p.contains("add_reservation")), "rien n'est écrit");
    assert!(backups.pinned.lock().unwrap().is_empty(), "changeset refermé");
    // total absent : refus aussi
    api.set("kea/dhcpv4/search_reservation", json!({"rows": []}));
    assert!(matches!(
        svc.create(KindId::of("kea.reservation"), obj(json!({"hostname": "x"})), false, &yes()).await,
        Err(ServiceError::IncompleteListing { .. })
    ));
}

// ---------- rollback rejoué ----------

#[tokio::test]
async fn failed_apply_replays_preimages_in_reverse_order() {
    let (svc, api, backups) = svc(model());
    let before = api.rows(res());
    let created =
        svc.create(KindId::of("kea.reservation"), obj(json!({"hostname": "new"})), false, &yes()).await.unwrap();
    let new_uuid = created.uuid.unwrap();
    svc.update(KindId::of("kea.reservation"), "r1", obj(json!({"description": "changed"})), false, &yes())
        .await
        .unwrap();
    svc.delete(KindId::of("kea.reservation"), "r2", &yes()).await.unwrap();
    api.fail("kea/service/reconfigure", Fault::Rejected("template error"));
    let posts_before = api.posts().len();
    let err = svc.apply(KindId::of("kea.reservation"), &yes()).await.unwrap_err();
    let ServiceError::ApplyFailed { state, report, reference, .. } = &err else { panic!("{err}") };
    assert_eq!(*state, ChangesetState::NotLoaded);
    assert_eq!(reference.as_deref(), Some("mem-1"));
    let statuses: Vec<_> = report.mutations.iter().map(|m| m.rollback.as_ref().unwrap().status).collect();
    assert_eq!(statuses, vec![changeset::RollbackStatus::RolledBack; 3]);
    let readded = report.mutations[2].rollback.as_ref().unwrap().new_uuid.clone().unwrap();
    // Ordre inverse : re-création de r2, restauration de r1, suppression de l'objet créé.
    let replay: Vec<String> = api.posts().into_iter().skip(posts_before).filter(|p| !p.contains("search_")).collect();
    assert_eq!(
        replay,
        vec![
            "kea/service/reconfigure".to_owned(),
            "kea/dhcpv4/add_reservation".to_owned(),
            "kea/dhcpv4/set_reservation/r1".to_owned(),
            format!("kea/dhcpv4/del_reservation/{new_uuid}"),
            // Le reconfigure refusé a pu arrêter Kea : relancé avec la configuration restaurée.
            "kea/service/reconfigure".to_owned(),
        ]
    );
    // Contenu revenu à l'état de départ (r2 recréé sous un nouvel uuid).
    let after = api.rows(res());
    assert_eq!(after["r1"], before["r1"]);
    assert_eq!(after[&readded], before["r2"]);
    assert!(!after.contains_key(&new_uuid) && !after.contains_key("r2"));
    assert!(backups.pinned.lock().unwrap().is_empty(), "tout est défait : changeset fermé");
    let json = err.to_json();
    assert_eq!(json["status"], "not_loaded");
    assert_eq!(json["mutations"][1]["action"], "update");
}

#[tokio::test]
async fn rollback_failure_is_reported_and_keeps_the_reference() {
    let (svc, api, backups) = svc(model());
    svc.update(KindId::of("kea.reservation"), "r1", obj(json!({"description": "changed"})), false, &yes())
        .await
        .unwrap();
    let created =
        svc.create(KindId::of("kea.reservation"), obj(json!({"hostname": "new"})), false, &yes()).await.unwrap();
    let new_uuid = created.uuid.unwrap();
    api.fail("kea/service/reconfigure", Fault::Rejected("template error"));
    api.fail_always(&format!("kea/dhcpv4/del_reservation/{new_uuid}"), Fault::Rejected("locked"));
    let err = svc.apply(KindId::of("kea.reservation"), &yes()).await.unwrap_err();
    let ServiceError::ApplyFailed { state, report, .. } = &err else { panic!("{err}") };
    assert_eq!(*state, ChangesetState::PartialRollbackFailed);
    let steps: Vec<_> = report.mutations.iter().map(|m| m.rollback.as_ref().unwrap().status).collect();
    assert_eq!(steps, vec![changeset::RollbackStatus::RolledBack, changeset::RollbackStatus::RollbackFailed]);
    assert!(report.mutations[1].rollback.as_ref().unwrap().detail.as_ref().unwrap().contains("locked"));
    assert_eq!(err.to_json()["status"], "partial_rollback_failed");
    assert_eq!(api.rows(res())["r1"]["description"], "", "l'update a bien été défait");
    // La mutation non défaite reste en attente, avec sa sauvegarde de référence protégée.
    assert_eq!(*backups.pinned.lock().unwrap(), vec!["mem-1".to_owned()]);
    let pending = svc.rollback_pending(KindId::of("kea.reservation"), &yes()).await.unwrap();
    assert_eq!(pending.status, "partial_rollback_failed", "toujours bloquée");
}

#[tokio::test]
async fn rollback_pending_undoes_unapplied_writes_after_confirmation() {
    let (svc, api, backups) = svc(model());
    svc.update(KindId::of("kea.reservation"), "r1", obj(json!({"description": "changed"})), false, &yes())
        .await
        .unwrap();
    let no = Recorder { answer: Confirmation::Declined, asked: Mutex::new(vec![]) };
    assert!(matches!(svc.rollback_pending(KindId::of("kea.reservation"), &no).await, Err(ServiceError::Declined)));
    assert_eq!(api.rows(res())["r1"]["description"], "changed");
    let out = svc.rollback_pending(KindId::of("kea.reservation"), &yes()).await.unwrap();
    assert_eq!(out.status, "not_loaded");
    assert_eq!(api.rows(res())["r1"]["description"], "");
    assert!(backups.pinned.lock().unwrap().is_empty());
    assert!(!api.posts().iter().any(|p| p.contains("reconfigure")), "rien n'est appliqué");
}

#[tokio::test]
async fn deleted_host_override_is_recreated_with_its_cascaded_aliases() {
    let ho = KindId::of("unbound.host_override").spec();
    let ha = KindId::of("unbound.host_alias").spec();
    let api = model().row(ho, "h1", json!({"hostname": "nas", "domain": "lan", "server": "10.0.0.5"})).row(
        ha,
        "a1",
        json!({"host": "h1", "hostname": "files", "domain": "lan"}),
    );
    let (svc, api, _) = svc(api);
    let confirm = yes();
    svc.delete(KindId::of("unbound.host_override"), "h1", &confirm).await.unwrap();
    assert!(confirm.asked.lock().unwrap()[0].contains("1 objet(s) unbound.settings.host_alias"));
    assert!(api.rows(ha).is_empty(), "cascade côté OPNsense");
    api.fail("unbound/service/reconfigure", Fault::Rejected("unbound-checkconf"));
    let err = svc.apply(KindId::of("unbound.host_override"), &yes()).await.unwrap_err();
    let ServiceError::ApplyFailed { state, report, .. } = &err else { panic!("{err}") };
    assert_eq!(*state, ChangesetState::NotLoaded, "{:?}", report.mutations);
    let new_host = report.mutations[0].rollback.as_ref().unwrap().new_uuid.clone().unwrap();
    let aliases = api.rows(ha);
    assert_eq!(aliases.len(), 1);
    let alias = aliases.values().next().unwrap();
    assert_eq!(alias["host"], json!(new_host), "alias rattaché au nouvel uuid du parent");
    assert_eq!(alias["hostname"], "files");
}

// ---------- écritures indéterminées ----------

#[tokio::test]
async fn indeterminate_create_that_happened_is_found_by_rereading() {
    let (svc, api, _) = svc(model());
    api.fail_after_effect("kea/dhcpv4/add_reservation", Fault::Interrupted);
    let out = svc.create(KindId::of("kea.reservation"), obj(json!({"hostname": "new"})), false, &yes()).await.unwrap();
    let uuid = out.uuid.clone().expect("uuid retrouvé par comparaison avant/après");
    assert_eq!(api.rows(res())[&uuid]["hostname"], "new");
    assert!(out.warnings.iter().any(|w| w.contains("confirmée par relecture")), "{:?}", out.warnings);
    let adds = api.posts().iter().filter(|p| p.ends_with("add_reservation")).count();
    assert_eq!(adds, 1, "jamais de nouvel essai d'un POST");
    // L'écriture fait partie du changeset : rollback possible, apply sans dérive.
    assert_eq!(svc.apply(KindId::of("kea.reservation"), &yes()).await.unwrap().report.mutations[0].uuid, Some(uuid));
}

/// Réponse perdue sans effet visible : la requête est partie, OPNsense a pu la traiter après nos relectures. Issue
/// inconnue, suivie comme telle, jamais « nouvel essai possible » ; le rollback constate qu'il n'y a rien à défaire.
#[tokio::test]
async fn lost_create_without_visible_effect_stays_unknown() {
    let (svc, api, backups) = svc(model());
    api.fail("kea/dhcpv4/add_reservation", Fault::Http(504));
    let err =
        svc.create(KindId::of("kea.reservation"), obj(json!({"hostname": "new"})), false, &yes()).await.unwrap_err();
    assert!(matches!(err, ServiceError::Indeterminate { .. }), "{err}");
    assert!(err.to_string().contains("aucun effet visible après 4 relectures"), "{err}");
    assert!(!err.to_string().contains("nouvel essai est possible"), "{err}");
    assert_eq!(err.to_json()["indeterminate"], true);
    assert_eq!(hostnames(&api), vec!["nas", "tv"]);
    assert_eq!(api.posts().iter().filter(|p| p.ends_with("add_reservation")).count(), 1);
    assert_eq!(*backups.pinned.lock().unwrap(), vec!["mem-1".to_owned()], "suivie comme écriture incertaine");
    let out = svc.rollback_pending(KindId::of("kea.reservation"), &yes()).await.unwrap();
    assert_eq!(out.status, "not_loaded", "{:?}", out.report.mutations);
    assert_eq!(hostnames(&api), vec!["nas", "tv"]);
    assert!(backups.pinned.lock().unwrap().is_empty(), "rien à défaire : changeset fermé");
}

#[tokio::test]
async fn connection_failure_is_not_indeterminate() {
    let (svc, api, _) = svc(model());
    api.fail("kea/dhcpv4/add_reservation", Fault::Connect);
    let searches_before = api.posts().iter().filter(|p| p.contains("search_")).count();
    let err =
        svc.create(KindId::of("kea.reservation"), obj(json!({"hostname": "new"})), false, &yes()).await.unwrap_err();
    assert!(matches!(err, ServiceError::Api(crate::opnsense::ApiError::Connect(_))), "{err}");
    let searches = api.posts().iter().filter(|p| p.contains("search_")).count() - searches_before;
    assert_eq!(searches, 2, "empreinte et uuid connus avant le POST seulement, aucune relecture de vérification");
}

#[tokio::test]
async fn indeterminate_update_and_delete_are_verified() {
    let (svc, api, _) = svc(model());
    api.fail_after_effect("kea/dhcpv4/set_reservation/r1", Fault::Interrupted);
    let out =
        svc.update(KindId::of("kea.reservation"), "r1", obj(json!({"description": "x"})), false, &yes()).await.unwrap();
    assert!(out.warnings[0].contains("confirmée par relecture"));
    api.fail("kea/dhcpv4/del_reservation/r2", Fault::Interrupted);
    let err = svc.delete(KindId::of("kea.reservation"), "r2", &yes()).await.unwrap_err();
    // Objet encore présent à la relecture : jamais « non appliquée » (la suppression a pu être traitée après).
    assert!(matches!(err, ServiceError::Indeterminate { .. }), "{err}");
    assert!(api.rows(res()).contains_key("r2"));
    // Suivie comme écriture d'issue inconnue : l'apply n'y voit pas de dérive.
    let out = svc.apply(KindId::of("kea.reservation"), &yes()).await.unwrap();
    assert_eq!(out.status, "applied");
}

/// Réponse perdue d'une suppression qu'OPNsense traite après notre relecture (« error sending request ») : la
/// suppression reste suivie (indéterminée), le nouvel essai répond not_found et l'apply n'est pas refusé en dérive.
#[tokio::test]
async fn delete_processed_after_the_reread_is_not_drift() {
    let (svc, api, _) = svc(model());
    let k = KindId::of("kea.reservation");
    api.fail("kea/dhcpv4/del_reservation/r2", Fault::Interrupted);
    let err = svc.delete(k, "r2", &yes()).await.unwrap_err();
    assert!(matches!(err, ServiceError::Indeterminate { .. }), "{err}");
    assert!(!err.to_string().contains("nouvel essai est possible"), "{err}");
    api.late_delete(res(), "r2");
    let again = svc.delete(k, "r2", &yes()).await.unwrap_err();
    assert_eq!(again.code(), "not_found");
    let out = svc.apply(k, &yes()).await.unwrap();
    assert_eq!(out.status, "applied", "suppression suivie, pas de refused_stale");
    assert!(!api.rows(res()).contains_key("r2"));
}

// ---------- cibles ----------

#[tokio::test]
async fn other_pending_targets_are_listed() {
    let (svc, _, _) = svc(model());
    svc.create(
        KindId::of("unbound.host_override"),
        obj(json!({"hostname": "a", "domain": "lan", "server": "10.0.0.1"})),
        false,
        &yes(),
    )
    .await
    .unwrap();
    // Apply d'une autre cible : les écritures Unbound restent en attente et sont signalées.
    svc.update(KindId::of("kea.reservation"), "r1", obj(json!({"description": "x"})), false, &yes()).await.unwrap();
    let confirm = yes();
    let out = svc.apply(KindId::of("kea.reservation"), &confirm).await.unwrap();
    assert_eq!(out.report.pending_targets.len(), 1);
    assert_eq!(out.report.pending_targets[0].target, "unbound/service/reconfigure");
    assert!(confirm.asked.lock().unwrap()[0].contains("unbound/service/reconfigure (1 écriture(s))"));
}

// ---------- révisions et diff ----------

#[tokio::test]
async fn recent_foreign_revision_and_redacted_diff_are_reported() {
    // lignes échappées en HTML comme celles d'OPNsense, bloc <revision> avec le jeton d'API du compte qui écrit
    let api = model().diff(&[
        "@@ -2,4 +2,4 @@",
        " &lt;revision&gt;",
        "-  &lt;user_apitoken&gt;APITOKENSECRET1&lt;/user_apitoken&gt;",
        "+  &lt;user_apitoken&gt;APITOKENSECRET2&lt;/user_apitoken&gt;",
        " &lt;/revision&gt;",
        "@@ -10,3 +10,3 @@",
        "-          <description>old</description>",
        "+          <description>salon</description>",
        "+          <psk>SUPERSECRET</psk>",
    ]);
    // Une révision GUI enregistrée (peut-être pas appliquée) précède notre première écriture.
    api.external_revision(GUI_USER, "/firewall_rules.php made changes");
    let (svc, api, _) = svc(api);
    let out = svc
        .update(KindId::of("kea.reservation"), "r1", obj(json!({"description": "salon"})), false, &yes())
        .await
        .unwrap();
    let reference = out.reference_backup.unwrap();
    let revision = reference.revision.expect("révision de référence enregistrée");
    assert_eq!(revision.username, GUI_USER);
    assert!(out.warnings.iter().any(|w| w.contains(GUI_USER) && w.contains("chargera")), "{:?}", out.warnings);
    // Une autre révision étrangère après notre écriture (sur une autre collection) : signalée à l'apply.
    api.external_revision(GUI_USER, "autre changement");
    let confirm = yes();
    let applied = svc.apply(KindId::of("kea.reservation"), &confirm).await.unwrap();
    assert!(confirm.asked.lock().unwrap()[0].contains(GUI_USER), "avertissement montré à l'humain");
    assert_eq!(applied.report.foreign_revisions.len(), 1);
    assert_ne!(applied.report.foreign_revisions[0].username, MCP_USER);
    let diff = applied.report.config_diff.as_ref().expect("diff référence → actuelle");
    assert_eq!(diff.from, revision.id);
    assert!(diff.lines.iter().any(|l| l.contains("salon")));
    let text = serde_json::to_string(&applied).unwrap();
    assert!(!text.contains("SUPERSECRET") && !text.contains("APITOKENSECRET"), "{text}");
    assert!(!text.contains("revision&gt;") && !text.contains("revision>"), "bloc <revision> retiré : {text}");
    assert!(text.contains("<psk><set></psk>"));
    // diff de l'ancienne révision (---) vers la nouvelle (+++) : OPNsense compare {b} → {a}
    let newest = applied.report.foreign_revisions[0].id.clone();
    assert_eq!(diff.to, newest);
    let wanted = format!("core/backup/diff/this/{newest}/{}", revision.id);
    assert!(api.calls().iter().any(|c| c.path == wanted), "{wanted}");
}

// ---------- confirmations ----------

#[tokio::test]
async fn deletion_and_drift_acceptance_never_bypass_the_human() {
    let (svc, api, backups) = svc(model());
    for answer in
        [Confirmation::Deferred, Confirmation::Declined, Confirmation::Unavailable("pas d'élicitation".into())]
    {
        let human = Recorder { answer, asked: Mutex::new(vec![]) };
        assert!(svc.delete(KindId::of("kea.reservation"), "r1", &human).await.is_err());
        assert_eq!(human.asked.lock().unwrap().len(), 1);
    }
    assert!(api.posts().is_empty(), "rien d'écrit ni lu en POST avant l'accord");
    assert!(backups.stored.lock().unwrap().is_empty(), "aucune sauvegarde avant l'accord");
    // accept_drift ne dispense pas de la confirmation.
    svc.update(KindId::of("kea.reservation"), "r1", obj(json!({"description": "x"})), false, &yes()).await.unwrap();
    api.external_set(res(), "r2", "hostname", "gui", GUI_USER);
    let no = Recorder { answer: Confirmation::Declined, asked: Mutex::new(vec![]) };
    let err = svc
        .apply_with(
            KindId::of("kea.reservation"),
            ApplyOptions { accept_drift: true, ..Default::default() },
            &no,
            &NoProgress,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ServiceError::Declined), "{err}");
    assert!(!api.posts().iter().any(|p| p.contains("reconfigure")));
}

// ---------- constats d'audit : rollback ----------

/// Création puis suppression du même objet, apply refusé : le rollback ne recrée pas l'objet (fantôme).
/// Reproduction audit1.
#[tokio::test]
async fn create_then_delete_is_not_recreated_by_rollback() {
    let (svc, api, _) = svc(model());
    let k = KindId::of("kea.reservation");
    let created = svc.create(k, obj(json!({"hostname": "new"})), false, &yes()).await.unwrap();
    svc.delete(k, created.uuid.as_deref().unwrap(), &yes()).await.unwrap();
    api.fail("kea/service/reconfigure", Fault::Rejected("refus"));
    let err = svc.apply(k, &yes()).await.unwrap_err();
    let ServiceError::ApplyFailed { state, .. } = &err else { panic!("{err}") };
    assert_eq!(*state, ChangesetState::NotLoaded);
    assert_eq!(hostnames(&api), vec!["nas".to_owned(), "tv".to_owned()], "objet fantôme après rollback");
}

/// Création à réponse perdue pendant qu'un tiers (GUI) ajoute un objet : l'objet du tiers n'est jamais adopté,
/// donc jamais supprimé par le rollback. Reproduction audit2 (apply simple, puis avec accept_drift).
#[tokio::test]
async fn foreign_object_created_meanwhile_is_never_adopted() {
    let (svc, api, _) = svc(model());
    let k = KindId::of("kea.reservation");
    svc.update(k, "r1", obj(json!({"description": "salon"})), false, &yes()).await.unwrap();
    api.external_set(res(), "gui-1", "hostname", "gui-printer", GUI_USER);
    let add = res().crud_path(CrudVerb::Add).unwrap().to_string();
    api.fail(&add, Fault::Interrupted);
    let _ = svc.create(k, obj(json!({"hostname": "new"})), false, &yes()).await;
    api.fail("kea/service/reconfigure", Fault::Rejected("refus"));
    // apply simple (comme la reproduction) : refusé ou défait, l'objet du tiers reste
    assert!(svc.apply(k, &yes()).await.is_err());
    assert!(hostnames(&api).contains(&"gui-printer".to_owned()), "objet GUI supprimé (apply simple)");
    api.fail("kea/service/reconfigure", Fault::Rejected("refus"));
    let _ = svc.apply_with(k, ApplyOptions { accept_drift: true, ..Default::default() }, &yes(), &NoProgress).await;
    assert!(hostnames(&api).contains(&"gui-printer".to_owned()), "objet GUI supprimé par le rollback");
}

/// Mise à jour puis suppression du même objet : il est recréé avec ses valeurs d'avant la mise à jour.
/// Reproduction audit3.
#[tokio::test]
async fn update_then_delete_is_restored_to_the_original_values() {
    let (svc, api, _) = svc(model());
    let k = KindId::of("kea.reservation");
    svc.update(k, "r2", obj(json!({"description": "new"})), false, &yes()).await.unwrap();
    svc.delete(k, "r2", &yes()).await.unwrap();
    api.fail("kea/service/reconfigure", Fault::Rejected("refus"));
    let err = svc.apply(k, &yes()).await.unwrap_err();
    let ServiceError::ApplyFailed { state, .. } = &err else { panic!("{err}") };
    assert_eq!(*state, ChangesetState::NotLoaded);
    let rows = api.rows(res());
    let nas: Vec<_> = rows.values().filter(|r| r["hostname"] == "nas").collect();
    assert_eq!(nas.len(), 1);
    assert_eq!(nas[0]["description"], "old", "valeur d'avant non restaurée");
}

/// Objet modifié par un tiers après notre écriture : le rollback ne l'écrase pas (échec signalé, reste en attente).
#[tokio::test]
async fn rollback_does_not_overwrite_a_later_foreign_change() {
    let (svc, api, backups) = svc(model());
    let k = KindId::of("kea.reservation");
    svc.update(k, "r1", obj(json!({"description": "ours"})), false, &yes()).await.unwrap();
    api.external_set(res(), "r1", "description", "gui", GUI_USER);
    let out = svc.rollback_pending(k, &yes()).await.unwrap();
    assert_eq!(out.status, "partial_rollback_failed");
    assert_eq!(api.rows(res())["r1"]["description"], "gui", "modification du tiers conservée");
    assert_eq!(*backups.pinned.lock().unwrap(), vec!["mem-1".to_owned()]);
}

/// Un objet écrasé par un tiers après notre écriture est une dérive : l'apply chargerait la valeur du tiers.
#[tokio::test]
async fn own_write_overwritten_by_a_third_party_is_drift() {
    let (svc, api, _) = svc(model());
    let k = KindId::of("kea.reservation");
    svc.update(k, "r1", obj(json!({"description": "ours"})), false, &yes()).await.unwrap();
    api.external_set(res(), "r1", "description", "gui", GUI_USER);
    let err = svc.apply(k, &yes()).await.unwrap_err();
    let ServiceError::Stale { report, .. } = &err else { panic!("{err}") };
    assert!(report.drift.iter().any(|d| d.uuid == "r1" && d.change == "own_write_overwritten"), "{:?}", report.drift);
}

/// Relance du reconfigure en échec après rollback : état service_maybe_stopped.
#[tokio::test]
async fn failed_relaunch_after_rollback_reports_service_maybe_stopped() {
    let (svc, api, _) = svc(model());
    let k = KindId::of("kea.reservation");
    svc.update(k, "r1", obj(json!({"description": "x"})), false, &yes()).await.unwrap();
    api.fail("kea/service/reconfigure", Fault::Rejected("refus"));
    api.fail_after_effect("kea/dhcpv4/set_reservation/r1", Fault::Interrupted);
    let posts = api.posts().len();
    // Le rollback (set) passe malgré la réponse perdue ; la relance échoue à son tour.
    api.fail_always("kea/service/reconfigure", Fault::Rejected("toujours"));
    let err = svc.apply(k, &yes()).await.unwrap_err();
    let ServiceError::ApplyFailed { state, report, .. } = &err else { panic!("{err}") };
    assert!(matches!(state, ChangesetState::ServiceMaybeStopped | ChangesetState::PartialRollbackFailed), "{state:?}");
    assert!(report.warnings.iter().any(|w| w.contains("arrêté")), "{:?}", report.warnings);
    assert!(api.posts().len() > posts);
}

/// Redémarrage du processus : le changeset est perdu ; la protection `.keep` orpheline est signalée à l'apply
/// (récente) ou levée (plus de 7 jours). Reproduction audit4 (création sans confirmation, redémarrage, apply).
#[tokio::test]
async fn orphan_reference_backups_are_reported_then_released() {
    let api = Arc::new(model());
    let backups = Arc::new(MemoryBackupStore::default());
    let p = ServicePolicy { allow_writes: true, redact_pubkeys: false };
    let svc1 = OpnsenseService::new(api.clone(), backups.clone(), p);
    svc1.create(KindId::of("kea.reservation"), obj(json!({"hostname": "agent"})), false, &yes()).await.unwrap();
    drop(svc1);
    let svc2 = OpnsenseService::new(api.clone(), backups.clone(), p);
    let c2 = yes();
    let out = svc2.apply(KindId::of("kea.reservation"), &c2).await.unwrap();
    assert_eq!(out.report.mutations.len(), 0);
    let asked = c2.asked.lock().unwrap()[0].clone();
    assert!(asked.contains("processus précédent") && asked.contains("mem-1"), "{asked}");
    assert!(asked.contains("Aucune écriture en attente connue"), "{asked}");
    assert_eq!(*backups.pinned.lock().unwrap(), vec!["mem-1".to_owned()], "récente : conservée");
    *backups.pin_age.lock().unwrap() = 8 * 24 * 3600;
    let svc3 = OpnsenseService::new(api.clone(), backups.clone(), p);
    svc3.apply(KindId::of("kea.reservation"), &yes()).await.unwrap();
    assert!(backups.pinned.lock().unwrap().is_empty(), "ancienne : protection levée");
}

// ---------- constats d'audit : confirmations ----------

/// La confirmation d'apply liste exactement les écritures chargées ; son empreinte change avec leur contenu
/// (un accord MRTR lié au message ne vaut plus pour un autre contenu).
#[tokio::test]
async fn apply_confirmation_lists_pending_writes_and_binds_their_content() {
    let (svc, _, _) = svc(model());
    let k = KindId::of("kea.reservation");
    svc.update(k, "r1", obj(json!({"description": "salon"})), false, &yes()).await.unwrap();
    let no = Recorder { answer: Confirmation::Declined, asked: Mutex::new(vec![]) };
    let _ = svc.apply(k, &no).await;
    let first = no.asked.lock().unwrap()[0].clone();
    assert!(first.contains("modifier kea.dhcpv4.reservation r1 : description : «» → «salon»"), "{first}");
    assert!(first.contains("1 écriture(s) chargée(s)"), "{first}");
    svc.update(k, "r1", obj(json!({"description": "cuisine"})), false, &yes()).await.unwrap();
    let _ = svc.apply(k, &no).await;
    let second = no.asked.lock().unwrap()[1].clone();
    let digest = |m: &str| m.rsplit("Empreinte du contenu chargé : ").next().unwrap().to_owned();
    assert_ne!(digest(&first), digest(&second));
}

/// Modification d'un objet : avant → après dans la confirmation (secrets masqués).
#[tokio::test]
async fn update_confirmation_shows_before_and_after_values() {
    let (svc, _, _) = svc(model());
    let k = KindId::of("kea.reservation");
    let out = svc.update(k, "r2", obj(json!({"description": "new"})), false, &yes()).await.unwrap();
    assert_eq!(out.changes[0].before.as_deref(), Some("old"));
    // la mutation en attente garde la ligne « avant → après » pour la confirmation d'apply
    let no = Recorder { answer: Confirmation::Declined, asked: Mutex::new(vec![]) };
    let _ = svc.apply(k, &no).await;
    assert!(no.asked.lock().unwrap()[0].contains("description : «old» → «new»"));
}

/// Annulation de la requête MCP pendant la question : rien n'est écrit, même avec un accord.
#[tokio::test]
async fn cancelled_request_has_no_effect_even_when_approved() {
    struct Cancelled(Confirmation);
    #[async_trait]
    impl Confirmer for Cancelled {
        async fn confirm(&self, _message: &str) -> Confirmation {
            self.0.clone()
        }
        fn is_cancelled(&self) -> bool {
            true
        }
    }
    // Declined : attente de la question interrompue par l'annulation (`Cancellable` côté MCP) ; même issue.
    for answer in [Confirmation::Approved, Confirmation::Declined] {
        let (svc, api, backups) = svc(model());
        let err = svc.delete(KindId::of("kea.reservation"), "r1", &Cancelled(answer)).await.unwrap_err();
        assert!(matches!(err, ServiceError::Cancelled), "{err}");
        assert_eq!(err.to_json()["code"], "cancelled");
        assert!(api.rows(res()).contains_key("r1"));
        assert!(backups.stored.lock().unwrap().is_empty());
    }
}

/// Une écriture qui attend le verrou au-delà du délai échoue (busy) sans rien faire.
#[tokio::test(start_paused = true)]
async fn waiting_writer_gives_up_with_busy() {
    struct Slow;
    #[async_trait]
    impl Confirmer for Slow {
        async fn confirm(&self, _message: &str) -> Confirmation {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            Confirmation::Declined
        }
    }
    let (svc, _, _) = svc(model());
    let svc = Arc::new(svc);
    let holder = {
        let svc = svc.clone();
        tokio::spawn(async move { svc.delete(KindId::of("kea.reservation"), "r1", &Slow).await })
    };
    tokio::task::yield_now().await;
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    let err = svc.delete(KindId::of("kea.reservation"), "r2", &yes()).await.unwrap_err();
    assert!(matches!(err, ServiceError::Busy), "{err}");
    assert!(matches!(holder.await.unwrap(), Err(ServiceError::Declined)));
}

/// Suppression : objets rattachés illisibles → refus ; rattachés modifiés pendant la question → rien n'est supprimé.
#[tokio::test]
async fn deletion_checks_cascade_before_and_after_the_question() {
    let ho = KindId::of("unbound.host_override").spec();
    let ha = KindId::of("unbound.host_alias").spec();
    let api = model().row(ho, "h1", json!({"hostname": "nas", "domain": "lan", "server": "10.0.0.5"})).row(
        ha,
        "a1",
        json!({"host": "h1", "hostname": "files", "domain": "lan"}),
    );
    let (svc, api, _) = svc(api);
    struct Meddler(Arc<ModelApi>, &'static KindSpec);
    #[async_trait]
    impl Confirmer for Meddler {
        async fn confirm(&self, _message: &str) -> Confirmation {
            self.0.external_set(self.1, "a1", "hostname", "files-gui", GUI_USER);
            Confirmation::Approved
        }
    }
    let err = svc.delete(KindId::of("unbound.host_override"), "h1", &Meddler(api.clone(), ha)).await.unwrap_err();
    assert!(matches!(err, ServiceError::ConcurrentModification { .. }), "{err}");
    assert!(api.rows(ho).contains_key("h1"), "rien n'est supprimé");
    let search = ha.search_path().unwrap().to_string();
    api.fail(&search, Fault::Http(500));
    let err = svc.delete(KindId::of("unbound.host_override"), "h1", &yes()).await.unwrap_err();
    assert!(err.to_string().contains("rattachés"), "{err}");
    assert!(api.rows(ho).contains_key("h1"));
}

// ---------- toggles et créations indéterminés, recréation en cascade interrompue ----------

fn dnat() -> &'static KindSpec {
    KindId::of("firewall.d_nat").spec()
}

fn haproxy() -> &'static KindSpec {
    KindId::of("haproxy.settings.server").spec()
}

/// Un objet par mode de toggle : NAT de destination (`Inverted`, porte aussi un champ `enabled` que le mode
/// inversé doit ignorer), surcharge Unbound (`Target`), serveur HAProxy (`Flip`).
fn toggles() -> ModelApi {
    model()
        .collection(dnat())
        .collection(haproxy())
        .row(dnat(), "n1", json!({"descr": "web", "disabled": "0", "enabled": "1"}))
        .row(
            KindId::of("unbound.host_override").spec(),
            "h1",
            json!({"hostname": "nas", "domain": "lan", "server": "192.0.2.5", "enabled": "1"}),
        )
        .row(haproxy(), "s1", json!({"name": "web", "enabled": "1"}))
}

/// (kind, uuid, état demandé, chemin envoyé, champ d'état, valeur du champ une fois l'écriture faite).
type ToggleCase = (&'static str, &'static str, Option<bool>, String, &'static str, &'static str);

fn toggle_cases() -> Vec<ToggleCase> {
    let path = |spec: &'static KindSpec, uuid: &str, bit: Option<&str>| {
        let p = spec.crud_path(CrudVerb::Toggle).unwrap().arg(uuid).unwrap();
        bit.map_or(p.clone(), |b| p.arg(b).unwrap()).to_string()
    };
    vec![
        // désactiver un NAT de destination : paramètre « disabled » = 1
        ("firewall.d_nat", "n1", Some(false), path(dnat(), "n1", Some("1")), "disabled", "1"),
        (
            "unbound.host_override",
            "h1",
            Some(false),
            path(KindId::of("unbound.host_override").spec(), "h1", Some("0")),
            "enabled",
            "0",
        ),
        ("haproxy.settings.server", "s1", None, path(haproxy(), "s1", None), "enabled", "0"),
    ]
}

#[tokio::test]
async fn indeterminate_toggle_that_happened_is_confirmed_by_rereading_in_every_mode() {
    for (kind, uuid, enabled, path, field, after) in toggle_cases() {
        let (svc, api, _) = svc(toggles());
        let k = KindId::of(kind);
        api.fail_after_effect(&path, Fault::Interrupted);
        let out = svc.toggle(k, uuid, enabled, &yes()).await.unwrap_or_else(|e| panic!("{kind} : {e}"));
        assert!(out.warnings.iter().any(|w| w.contains("confirmée par relecture")), "{kind} : {:?}", out.warnings);
        assert_eq!(api.rows(k.spec())[uuid][field], after, "{kind}");
        assert_eq!(api.posts().iter().filter(|p| **p == path).count(), 1, "{kind} : jamais de nouvel essai");
        // Écriture suivie : le rollback la défait (état d'avant restauré).
        let out = svc.rollback_pending(k, &yes()).await.unwrap_or_else(|e| panic!("{kind} : {e}"));
        assert_eq!(out.status, "not_loaded", "{kind} : {:?}", out.report.mutations);
        let before = toggles().rows(k.spec())[uuid][field].clone();
        assert_eq!(api.rows(k.spec())[uuid][field], before, "{kind} : état d'avant non restauré");
    }
}

#[tokio::test]
async fn lost_toggle_without_visible_effect_stays_unknown_in_every_mode() {
    for (kind, uuid, enabled, path, field, _) in toggle_cases() {
        let (svc, api, backups) = svc(toggles());
        let k = KindId::of(kind);
        let before = api.rows(k.spec())[uuid].clone();
        api.fail(&path, Fault::Interrupted);
        let err = svc.toggle(k, uuid, enabled, &yes()).await.unwrap_err();
        assert!(matches!(err, ServiceError::Indeterminate { .. }), "{kind} : {err}");
        assert_eq!(api.rows(k.spec())[uuid], before, "{kind} : {field} inchangé");
        assert_eq!(backups.pinned.lock().unwrap().len(), 1, "{kind} : suivie comme écriture incertaine");
        let out = svc.rollback_pending(k, &yes()).await.unwrap();
        assert_eq!(out.status, "not_loaded", "{kind} : {:?}", out.report.mutations);
        assert_eq!(api.rows(k.spec())[uuid][field], before[field], "{kind}");
    }
}

/// Relecture directe : mode inversé (`disabled` prime sur `enabled`), bascule seule, objet ou champ absent,
/// relecture en échec.
#[tokio::test]
async fn verify_toggle_reads_the_state_field_of_each_mode() {
    use changeset::{Verified, verify_toggle};
    let api = toggles().row(haproxy(), "s2", json!({"name": "sans état"}));
    let pre_nat = json!({"descr": "web", "disabled": "0", "enabled": "1"});
    // NAT relu non désactivé (champ enabled toujours à 1) : non appliqué ; puis désactivé : appliqué.
    assert_eq!(verify_toggle(&api, dnat(), "n1", Some(false), &pre_nat).await, Verified::NotApplied);
    api.external_set(dnat(), "n1", "disabled", "1", MCP_USER);
    assert_eq!(verify_toggle(&api, dnat(), "n1", Some(false), &pre_nat).await, Verified::Applied(None));
    assert_eq!(verify_toggle(&api, dnat(), "n1", Some(true), &pre_nat).await, Verified::NotApplied);
    // Bascule seule : comparée à l'état d'avant.
    let pre_on = json!({"name": "web", "enabled": "1"});
    assert_eq!(verify_toggle(&api, haproxy(), "s1", None, &pre_on).await, Verified::NotApplied);
    api.external_set(haproxy(), "s1", "enabled", "0", MCP_USER);
    assert_eq!(verify_toggle(&api, haproxy(), "s1", None, &pre_on).await, Verified::Applied(None));
    // Indéterminé : champ d'état absent, objet absent, relecture impossible.
    let unknown = |v: Verified, needle: &str| match v {
        Verified::Unknown(d) => assert!(d.contains(needle), "{d}"),
        other => panic!("{other:?}"),
    };
    unknown(verify_toggle(&api, haproxy(), "s2", None, &pre_on).await, "absent");
    unknown(verify_toggle(&api, haproxy(), "zz", None, &pre_on).await, "introuvable");
    let get = dnat().crud_path(CrudVerb::Get).unwrap().arg("n1").unwrap().to_string();
    api.fail(&get, Fault::Http(500));
    unknown(verify_toggle(&api, dnat(), "n1", Some(false), &pre_nat).await, "relecture impossible");
}

/// Création à réponse perdue : un nouvel objet sans nos valeurs (tiers), plusieurs candidats, ou une collection
/// illisible ne permettent pas de conclure ; un seul candidat parmi des objets de tiers est retrouvé.
#[tokio::test]
async fn verify_create_never_guesses_which_new_object_is_ours() {
    use changeset::{Verified, verify_create};
    let known: std::collections::BTreeSet<String> = ["r1".to_owned(), "r2".to_owned()].into();
    let sent = obj(json!({"hostname": "new", "hw_address": "aa:bb:cc:dd:ee:09"}));
    let unknown = |v: Verified, needle: &str| match v {
        Verified::Unknown(d) => assert!(d.contains(needle), "{d}"),
        other => panic!("{other:?}"),
    };
    let api = model();
    assert_eq!(verify_create(&api, res(), &known, &sent).await, Verified::NotApplied);
    api.external_set(res(), "gui-1", "hostname", "gui-printer", GUI_USER);
    unknown(verify_create(&api, res(), &known, &sent).await, "aucun ne porte les valeurs envoyées");
    api.external_set(res(), "ours", "hostname", "new", MCP_USER);
    assert_eq!(verify_create(&api, res(), &known, &sent).await, Verified::Applied(Some("ours".into())));
    api.external_set(res(), "twin", "hostname", "new", GUI_USER);
    unknown(verify_create(&api, res(), &known, &sent).await, "impossible d'identifier");
    api.fail_always(&res().search_path().unwrap().to_string(), Fault::Http(500));
    unknown(verify_create(&api, res(), &known, &sent).await, "relecture de la collection impossible");
}

/// Rollback d'une suppression en cascade dont un objet rattaché n'est pas recréé : le parent recréé et les seuls
/// rattachés manquants restent à défaire ; un second rollback termine sans recréer le parent une deuxième fois.
#[tokio::test]
async fn cascade_recreation_failing_halfway_is_resumed_by_a_second_rollback() {
    let ho = KindId::of("unbound.host_override").spec();
    let ha = KindId::of("unbound.host_alias").spec();
    let api = model()
        .row(ho, "h1", json!({"hostname": "nas", "domain": "lan", "server": "192.0.2.5"}))
        .row(ha, "a1", json!({"host": "h1", "hostname": "files", "domain": "lan"}))
        .row(ha, "a2", json!({"host": "h1", "hostname": "media", "domain": "lan"}));
    let (svc, api, backups) = svc(api);
    let k = KindId::of("unbound.host_override");
    svc.delete(k, "h1", &yes()).await.unwrap();
    assert!(api.rows(ha).is_empty(), "cascade côté OPNsense");
    let add_alias = ha.crud_path(CrudVerb::Add).unwrap().to_string();
    let add_host = ho.crud_path(CrudVerb::Add).unwrap().to_string();
    api.fail(&add_alias, Fault::Rejected("validation"));
    let first = svc.rollback_pending(k, &yes()).await.unwrap();
    assert_eq!(first.status, "partial_rollback_failed");
    let step = first.report.mutations[0].rollback.clone().unwrap();
    assert_eq!(step.status, changeset::RollbackStatus::RollbackFailed);
    let detail = step.detail.unwrap_or_default();
    assert!(detail.contains("objet recréé, mais") && detail.contains("non recréé"), "{detail}");
    let new_host = step.new_uuid.expect("nouvel uuid du parent recréé");
    assert_eq!(api.rows(ho).len(), 1);
    assert_eq!(api.rows(ha).len(), 1, "un seul alias recréé");
    assert_eq!(*backups.pinned.lock().unwrap(), vec!["mem-1".to_owned()], "reste à défaire : référence gardée");
    let second = svc.rollback_pending(k, &yes()).await.unwrap();
    assert_eq!(second.status, "not_loaded", "{:?}", second.report.mutations);
    assert_eq!(api.rows(ho).len(), 1, "parent jamais recréé deux fois");
    assert_eq!(api.posts().iter().filter(|p| **p == add_host).count(), 1);
    let aliases = api.rows(ha);
    let mut names: Vec<&str> = aliases.values().map(|a| a["hostname"].as_str().unwrap_or_default()).collect();
    names.sort_unstable();
    assert_eq!(names, vec!["files", "media"]);
    assert!(aliases.values().all(|a| a["host"] == json!(new_host)), "{aliases:?}");
    assert!(backups.pinned.lock().unwrap().is_empty(), "tout est défait : changeset fermé");
}

/// Type sans apply (écriture effective immédiatement) : aucun changeset ne reste ouvert ; rien n'est annoncé en
/// attente, ni gardé en mémoire (pre-images), et la sauvegarde de référence retourne dans la rotation.
#[tokio::test]
async fn writes_without_apply_leave_nothing_pending() {
    let cat = KindId::of("firewall.category");
    assert_eq!(cat.spec().apply, crate::domain::kinds::Apply::None);
    let (svc, api, backups) = svc(model().collection(cat.spec()));
    let created = svc.create(cat, obj(json!({"name": "web"})), false, &yes()).await.unwrap();
    let uuid = created.uuid.unwrap();
    svc.update(cat, &uuid, obj(json!({"color": "ff0000"})), false, &yes()).await.unwrap();
    let batch: BatchOp =
        serde_json::from_value(json!({"op": "create", "kind": "firewall.category", "item": {"name": "lan"}})).unwrap();
    svc.batch(vec![batch], false, &yes()).await.unwrap();
    assert!(backups.pinned.lock().unwrap().is_empty(), "aucune sauvegarde de référence épinglée");
    let err = svc.rollback_pending(cat, &yes()).await.unwrap_err();
    assert!(err.to_string().contains("aucune écriture non appliquée"), "aucune mutation (ni pre-image) gardée : {err}");
    assert_eq!(api.rows(cat.spec())[&uuid]["color"], "ff0000", "écriture faite");
    // L'apply d'un autre module ne les annonce pas en attente ; rien à défaire.
    svc.update(KindId::of("kea.reservation"), "r1", obj(json!({"description": "x"})), false, &yes()).await.unwrap();
    let confirm = yes();
    let out = svc.apply(KindId::of("kea.reservation"), &confirm).await.unwrap();
    assert!(out.report.pending_targets.is_empty(), "{:?}", out.report.pending_targets);
    assert!(!confirm.asked.lock().unwrap()[0].contains("aucune ("), "{:?}", confirm.asked.lock().unwrap());
    assert!(svc.rollback_pending(cat, &yes()).await.is_err());
    svc.delete(cat, &uuid, &yes()).await.unwrap();
    assert!(backups.pinned.lock().unwrap().is_empty());
}

/// Rollback d'une suppression d'issue inconnue dont la relecture échoue : la présence de l'objet est inconnue, rien
/// n'est recréé (doublon possible) et la suppression reste à défaire ; le nouvel essai constate l'objet présent.
#[tokio::test]
async fn uncertain_delete_with_unreadable_object_is_never_recreated() {
    let (svc, api, backups) = svc(model());
    let k = KindId::of("kea.reservation");
    api.fail("kea/dhcpv4/del_reservation/r2", Fault::Interrupted);
    let err = svc.delete(k, "r2", &yes()).await.unwrap_err();
    assert!(matches!(err, ServiceError::Indeterminate { .. }), "{err}");
    let get = res().crud_path(crate::domain::kinds::CrudVerb::Get).unwrap().arg("r2").unwrap().to_string();
    api.fail(&get, Fault::Http(502));
    let out = svc.rollback_pending(k, &yes()).await.unwrap();
    assert_eq!(out.status, "partial_rollback_failed", "{out:?}");
    let detail = out.report.mutations[0].rollback.as_ref().unwrap().detail.clone().unwrap();
    assert!(detail.contains("non recréé"), "{detail}");
    assert_eq!(hostnames(&api), vec!["nas", "tv"], "aucun doublon");
    assert!(!api.posts().iter().any(|p| p.contains("add_reservation")));
    let again = svc.rollback_pending(k, &yes()).await.unwrap();
    assert_eq!(again.status, "not_loaded", "{again:?}");
    assert_eq!(hostnames(&api), vec!["nas", "tv"]);
    assert!(backups.pinned.lock().unwrap().is_empty(), "tout est défait : changeset fermé");
}

/// Bascule confirmée : l'objet modifié pendant la question (GUI) n'est pas basculé (pre-image et résumé périmés).
#[tokio::test]
async fn toggle_rechecks_the_object_after_the_question() {
    let rule = KindId::of("firewall.rule");
    let api = model().collection(rule.spec()).row(
        rule.spec(),
        "f1",
        json!({"enabled": "1", "action": "pass", "description": "ssh"}),
    );
    let (svc, api, backups) = svc(api);
    struct Meddler(Arc<ModelApi>);
    #[async_trait]
    impl Confirmer for Meddler {
        async fn confirm(&self, _message: &str) -> Confirmation {
            self.0.external_set(KindId::of("firewall.rule").spec(), "f1", "description", "ssh-gui", GUI_USER);
            Confirmation::Approved
        }
    }
    let err = svc.toggle(rule, "f1", Some(false), &Meddler(api.clone())).await.unwrap_err();
    assert!(matches!(err, ServiceError::ConcurrentModification { .. }), "{err}");
    assert_eq!(api.rows(rule.spec())["f1"]["enabled"], "1", "rien n'est basculé");
    assert!(!api.posts().iter().any(|p| p.contains("toggle")));
    assert!(backups.stored.lock().unwrap().is_empty());
}

// ---------- question d'apply complète, annulation, avertissement d'orphelins, compte du MCP ----------

fn declines() -> Recorder {
    Recorder { answer: Confirmation::Declined, asked: Mutex::new(vec![]) }
}

/// Un update ordinaire de règle n'est montré qu'à l'apply : aucune écriture n'y est omise, quel que soit le nombre de
/// celles qui la précèdent, et ses valeurs y figurent en entier.
#[tokio::test]
async fn apply_question_never_omits_a_pending_write() {
    let rule = KindId::of("firewall.rule");
    let api = model()
        .collection(rule.spec())
        .row(rule.spec(), "f1", json!({"enabled": "1", "action": "pass", "description": "ssh", "source_net": "lan"}))
        .on("firewall/filter/apply", json!({"status": "OK"}));
    let (svc, _, _) = svc(api);
    let no = declines();
    for i in 0..20 {
        svc.update(rule, "f1", obj(json!({"description": format!("note {i}")})), false, &no).await.unwrap();
    }
    let wide = format!("{}any", "192.0.2.1,".repeat(30));
    svc.update(rule, "f1", obj(json!({"source_net": wide})), false, &no).await.unwrap();
    assert!(no.asked.lock().unwrap().is_empty(), "update ordinaire : pas de question (choix assumé)");
    let _ = svc.apply(rule, &no).await;
    let q = no.asked.lock().unwrap()[0].clone();
    assert!(q.contains("21 écriture(s) chargée(s)") && q.contains("«note 0»") && q.contains("«note 19»"), "{q}");
    assert!(q.contains("\n21. ") && q.contains(&format!("source_net : «lan» → «{wide}»")), "{q}");
    assert!(!q.contains("autre(s)"), "{q}");
}

/// Au-delà de la taille maximale : refus sans question, qui dit comment s'en sortir ; le rollback, lui, passe toujours.
#[tokio::test]
async fn an_apply_too_long_to_be_shown_is_refused_with_a_way_out() {
    let k = KindId::of("kea.reservation");
    let (svc, api, _) = svc(model());
    for c in ["a", "b"] {
        svc.update(k, "r2", obj(json!({"description": c.repeat(30_000)})), false, &yes()).await.unwrap();
    }
    let human = yes();
    let err = svc.apply(k, &human).await.unwrap_err();
    assert!(matches!(err, ServiceError::InvalidInput(_)), "{err}");
    let text = err.to_string();
    assert!(text.contains("apply(kind=\"kea.dhcpv4.reservation\", rollback_pending=true)"), "{text}");
    assert!(text.contains("lots plus petits"), "{text}");
    assert!(human.asked.lock().unwrap().is_empty() && !api.posts().iter().any(|p| p.contains("reconfigure")));
    svc.rollback_pending(k, &human).await.unwrap();
    let q = human.asked.lock().unwrap()[0].clone();
    assert!(q.contains("Valeurs non montrées") && q.contains("2. update kea.dhcpv4.reservation r2"), "{}", q.len());
    assert_eq!(api.rows(res())["r2"]["description"], "old");
    assert_eq!(svc.apply(k, &human).await.unwrap().status, "applied");
}

/// Longue liste (alias) : ajouts et retraits montrés sans recopier toutes les entrées, donc sans refus.
#[tokio::test]
async fn a_long_list_is_shown_by_its_additions_and_removals() {
    let alias = KindId::of("firewall.alias");
    let entries: Vec<String> = (0..6000).map(|i| format!("10.0.{}.{}", i / 250, i % 250)).collect();
    let row = json!({"enabled": "1", "name": "BLOCKED", "type": "host", "content": entries.join("\n")});
    let (svc, _, _) = svc(model().collection(alias.spec()).row(alias.spec(), "a1", row));
    let mut next = entries[1..].to_vec();
    next.push("203.0.113.9".into());
    svc.update(alias, "a1", obj(json!({"content": next.join("\n")})), false, &yes()).await.unwrap();
    let no = declines();
    let err = svc.apply(alias, &no).await.unwrap_err();
    assert!(matches!(err, ServiceError::Declined), "{err}");
    let q = no.asked.lock().unwrap()[0].clone();
    assert!(
        q.contains("content : liste de 6000 → 6000 entrées, ajoutées : «203.0.113.9», retirées : «10.0.0.0»"),
        "{}",
        q.chars().take(2000).collect::<String>()
    );
}

/// Requête annulée pendant l'attente du verrou : l'attente s'arrête aussitôt et rien n'est écrit, même pour une écriture
/// qui ne demande aucune confirmation.
#[tokio::test(start_paused = true)]
async fn cancelling_while_waiting_for_the_lock_writes_nothing() {
    struct Slow;
    #[async_trait]
    impl Confirmer for Slow {
        async fn confirm(&self, _message: &str) -> Confirmation {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            Confirmation::Declined
        }
    }
    /// Annulée 300 ms après sa création.
    struct CancelledSoon(tokio::time::Instant);
    #[async_trait]
    impl Confirmer for CancelledSoon {
        async fn confirm(&self, _message: &str) -> Confirmation {
            Confirmation::Approved
        }
        fn is_cancelled(&self) -> bool {
            self.0.elapsed() >= std::time::Duration::from_millis(300)
        }
    }
    let (svc, api, backups) = svc(model());
    let svc = Arc::new(svc);
    let holder = {
        let svc = svc.clone();
        tokio::spawn(async move { svc.delete(KindId::of("kea.reservation"), "r1", &Slow).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    let start = tokio::time::Instant::now();
    let patch = obj(json!({"description": "annulée"}));
    let err = svc
        .update(KindId::of("kea.reservation"), "r2", patch, false, &CancelledSoon(start))
        .await
        .expect_err("écriture annulée");
    assert!(matches!(err, ServiceError::Cancelled), "{err}");
    assert!(start.elapsed() < std::time::Duration::from_millis(900), "attente interrompue");
    assert!(!holder.is_finished(), "le verrou est encore tenu");
    let _ = holder.await.unwrap();
    assert_eq!(api.rows(res())["r2"]["description"], "old");
    assert!(backups.stored.lock().unwrap().is_empty());
}

/// Annulation reçue pendant les lectures qui précèdent l'écriture (verrou déjà obtenu) : revérifiée avant la
/// sauvegarde.
#[tokio::test]
async fn cancellation_is_checked_again_before_the_first_effect() {
    /// Annulée dès qu'OPNsense a été appelé.
    struct AfterFirstRead(Arc<ModelApi>);
    #[async_trait]
    impl Confirmer for AfterFirstRead {
        async fn confirm(&self, _message: &str) -> Confirmation {
            Confirmation::Approved
        }
        fn is_cancelled(&self) -> bool {
            !self.0.calls().is_empty()
        }
    }
    let k = KindId::of("kea.reservation");
    let patch = || obj(json!({"description": "annulée"}));
    let (svc1, api, backups) = svc(model());
    let err = svc1.update(k, "r2", patch(), false, &AfterFirstRead(api.clone())).await.unwrap_err();
    assert!(matches!(err, ServiceError::Cancelled), "{err}");
    assert!(backups.stored.lock().unwrap().is_empty());
    let (svc2, api, backups) = svc(model());
    let op = serde_json::from_value(json!({"op": "update", "kind": "kea.reservation", "uuid": "r2", "item": patch()}));
    let err = svc2.batch(vec![op.unwrap()], false, &AfterFirstRead(api.clone())).await.unwrap_err();
    assert!(matches!(err, ServiceError::Cancelled), "{err}");
    assert_eq!(api.rows(res())["r2"]["description"], "old");
    assert!(backups.stored.lock().unwrap().is_empty());
}

/// L'avertissement d'écritures d'un processus précédent fait partie de la question : il y reste d'un apply à l'autre
/// (les deux tours MRTR posent la même), jusqu'au premier apply réussi.
#[tokio::test]
async fn orphan_warning_stays_until_an_apply_succeeds() {
    let api = Arc::new(model());
    let backups = Arc::new(MemoryBackupStore::default());
    let p = ServicePolicy { allow_writes: true, redact_pubkeys: false };
    let k = KindId::of("kea.reservation");
    OpnsenseService::new(api.clone(), backups.clone(), p)
        .create(k, obj(json!({"hostname": "agent"})), false, &yes())
        .await
        .unwrap();
    let svc = OpnsenseService::new(api.clone(), backups.clone(), p);
    let first = Recorder { answer: Confirmation::Deferred, asked: Mutex::new(vec![]) };
    let _ = svc.apply(k, &first).await;
    let second = yes();
    svc.apply(k, &second).await.unwrap();
    let (first, second) = (first.asked.lock().unwrap()[0].clone(), second.asked.lock().unwrap()[0].clone());
    assert!(first.contains("processus précédent"), "{first}");
    assert_eq!(first, second, "même question aux deux tours");
    let third = yes();
    svc.apply(k, &third).await.unwrap();
    assert!(!third.asked.lock().unwrap()[0].contains("processus précédent"));
}

/// Toggle et update confirmés : la question est liée à l'objet exact, y compris les champs que son résumé ne montre pas
/// (un accord MRTR ne vaut plus si l'objet change entre les deux tours).
#[tokio::test]
async fn toggle_and_update_questions_bind_the_whole_object() {
    let rule = KindId::of("firewall.rule");
    let subnet = KindId::of("kea.subnet");
    let api = model()
        .collection(rule.spec())
        .row(rule.spec(), "f1", json!({"enabled": "0", "action": "pass", "description": "admin", "source_net": "lan"}))
        .row(
            subnet.spec(),
            "s1",
            json!({"subnet": "10.0.3.0/24", "description": "lan", "pools": "10.0.3.10-10.0.3.20"}),
        );
    let (svc, api, _) = svc(api);
    let no = declines();
    let ask = async || {
        let _ = svc.toggle(rule, "f1", Some(true), &no).await;
        let _ = svc.update(subnet, "s1", obj(json!({"description": "salon"})), false, &no).await;
    };
    ask().await;
    ask().await;
    api.external_set(rule.spec(), "f1", "source_net", "any", GUI_USER);
    api.external_set(subnet.spec(), "s1", "pools", "10.0.3.1-10.0.3.254", GUI_USER);
    ask().await;
    let asked = no.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 6);
    assert_eq!(asked[..2], asked[2..4], "objet inchangé : même question");
    assert_ne!(asked[0], asked[4], "toggle");
    assert_ne!(asked[1], asked[5], "update");
}

/// Compte du MCP appris de la révision de sa propre écriture, pas d'une révision GUI enregistrée juste après.
#[tokio::test]
async fn an_interleaved_gui_revision_is_not_taken_for_the_mcp_account() {
    /// Un administrateur enregistre dans la GUI juste après chaque écriture du MCP.
    struct Interleaved(ModelApi);
    #[async_trait]
    impl crate::opnsense::OpnsenseApi for Interleaved {
        async fn get(&self, path: &ApiPath) -> Result<Value, ApiError> {
            self.0.get(path).await
        }
        async fn post(&self, path: &ApiPath, body: Option<&Value>) -> Result<Value, ApiError> {
            let out = self.0.post(path, body).await;
            self.0.external_revision(GUI_USER, "/firewall_rules.php made changes");
            out
        }
        async fn post_read(&self, path: &ApiPath, body: Option<&Value>) -> Result<Value, ApiError> {
            self.0.post_read(path, body).await
        }
        async fn download(&self, path: &ApiPath) -> Result<Vec<u8>, ApiError> {
            self.0.download(path).await
        }
    }
    let api = model();
    api.external_revision(GUI_USER, "/firewall_rules.php made changes");
    let p = ServicePolicy { allow_writes: true, redact_pubkeys: false };
    let svc = OpnsenseService::new(Arc::new(Interleaved(api)), Arc::new(MemoryBackupStore::default()), p);
    let k = KindId::of("kea.reservation");
    let out = svc.update(k, "r1", obj(json!({"description": "salon"})), false, &yes()).await.unwrap();
    assert!(out.warnings.iter().any(|w| w.contains(GUI_USER)), "révision de départ étrangère : {:?}", out.warnings);
    let applied = svc.apply(k, &yes()).await.unwrap();
    assert!(applied.report.foreign_revisions.iter().all(|r| r.username == GUI_USER));
    assert!(!applied.report.foreign_revisions.is_empty(), "révisions GUI signalées comme étrangères");
}

// ---------- secrets en écriture seule, types sans apply ----------

/// Suppression d'un objet dont un secret requis est en écriture seule (Caddy basic_auth) : la question le dit ; le
/// rollback ne tente pas une recréation vouée à l'échec, le signale, et ne laisse pas de résidu qui échouerait en
/// boucle à chaque nouvel essai.
#[tokio::test]
async fn required_write_only_secret_is_never_claimed_restored() {
    let k = KindId::of("caddy.reverse_proxy.basic_auth");
    let api = model().collection(k.spec()).row(
        k.spec(),
        "b1",
        json!({"basicauthuser": "alice", "basicauthpass": "", "description": "x"}),
    );
    let (svc, api, _) = svc(api);
    let confirm = yes();
    svc.delete(k, "b1", &confirm).await.unwrap();
    let q = confirm.asked.lock().unwrap()[0].clone();
    assert!(q.contains("Secret(s) en écriture seule (basicauthpass)") && q.contains("ni recréer l'objet"), "{q}");
    let out = svc.rollback_pending(k, &yes()).await.unwrap();
    assert_eq!(out.status, "partial_rollback_failed");
    let detail = out.report.mutations[0].rollback.as_ref().unwrap().detail.clone().unwrap();
    assert!(detail.contains("requis mais en écriture seule") && detail.contains("à la main"), "{detail}");
    let add = k.spec().crud_path(CrudVerb::Add).unwrap().to_string();
    assert!(!api.posts().contains(&add), "aucune recréation tentée");
    let again = svc.rollback_pending(k, &yes()).await.unwrap_err();
    assert!(again.to_string().contains("aucune écriture non appliquée"), "pas d'échec en boucle : {again}");
}

/// DynDNS : le mot de passe (écriture seule) n'est jamais annoncé restauré. Mise à jour du seul secret : rien de
/// restaurable ; avec d'autres champs : ceux-ci sont restaurés et le secret signalé ; suppression : objet recréé
/// sans son secret, signalé (pas « défait »). Réponse perdue sur le seul secret : issue inconnue, pas « non
/// enregistrée ».
#[tokio::test]
async fn optional_write_only_secret_is_reported_not_restored() {
    let k = KindId::of("dyndns.accounts.item");
    let api = model().collection(k.spec()).row(
        k.spec(),
        "d1",
        json!({"hostnames": "h.example.org", "password": "", "description": "avant"}),
    );
    let (svc, api, _) = svc(api);
    // seul le secret
    svc.update(k, "d1", obj(json!({"password": "s3cret"})), false, &yes()).await.unwrap();
    let out = svc.rollback_pending(k, &yes()).await.unwrap();
    assert_eq!(out.status, "partial_rollback_failed");
    let step = out.report.mutations[0].rollback.clone().unwrap();
    assert_eq!(step.status, changeset::RollbackStatus::RollbackFailed);
    assert!(step.detail.unwrap().contains("non restauré(s) (password)"));
    // secret et autre champ
    svc.update(k, "d1", obj(json!({"password": "autre", "description": "apres"})), false, &yes()).await.unwrap();
    let out = svc.rollback_pending(k, &yes()).await.unwrap();
    let detail = out.report.mutations[0].rollback.as_ref().unwrap().detail.clone().unwrap();
    assert!(detail.contains("autres champs restaurés") && detail.contains("à ressaisir"), "{detail}");
    assert_eq!(api.rows(k.spec())["d1"]["description"], "avant");
    // suppression
    svc.delete(k, "d1", &yes()).await.unwrap();
    let out = svc.rollback_pending(k, &yes()).await.unwrap();
    let step = out.report.mutations[0].rollback.clone().unwrap();
    assert_eq!(step.status, changeset::RollbackStatus::RollbackFailed);
    let new_uuid = step.new_uuid.expect("objet recréé");
    assert!(step.detail.unwrap().contains("recréé avec un nouvel uuid"));
    assert_eq!(api.rows(k.spec())[&new_uuid]["hostnames"], "h.example.org");
    // réponse perdue, seul le secret envoyé
    let set = k.spec().crud_path(CrudVerb::Set).unwrap().arg(&new_uuid).unwrap().to_string();
    api.fail(&set, Fault::Interrupted);
    let err = svc.update(k, &new_uuid, obj(json!({"password": "x"})), false, &yes()).await.unwrap_err();
    assert!(matches!(err, ServiceError::Indeterminate { .. }), "{err}");
}

/// Type sans apply : ni référence, ni empreinte (une collection illisible ne refuse plus l'écriture) ; une écriture
/// d'issue inconnue dit qu'elle n'est pas gardée en attente.
#[tokio::test]
async fn writes_without_apply_skip_the_changeset_and_say_what_is_lost() {
    let cat = KindId::of("firewall.category");
    let (svc, api, _) = svc(model().collection(cat.spec()).row(cat.spec(), "c1", json!({"name": "web", "color": ""})));
    api.fail_always(&cat.spec().search_path().unwrap().to_string(), Fault::Http(500));
    let out = svc.update(cat, "c1", obj(json!({"color": "00ff00"})), false, &yes()).await.unwrap();
    assert!(out.reference_backup.is_none() && out.backup.is_some(), "{out:?}");
    // Création à réponse perdue, collection illisible : la relecture ne conclut pas.
    api.fail(&cat.spec().crud_path(CrudVerb::Add).unwrap().to_string(), Fault::Interrupted);
    let err = svc.create(cat, obj(json!({"name": "lan"})), false, &yes()).await.unwrap_err();
    assert!(matches!(err, ServiceError::Indeterminate { .. }), "{err}");
    assert!(err.to_string().contains("type sans apply") && err.to_string().contains("rollback_pending"), "{err}");
}
