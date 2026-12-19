//! Sûreté transactionnelle des écritures contre un OPNsense à état ([`ModelApi`]) : dérive, rollback
//! rejoué, écritures indéterminées, lot transactionnel, cibles en attente, révisions et diff masqué.
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{Map, Value, json};

use super::{changeset::MutationStatus, *};
use crate::{
    backup::memory::MemoryBackupStore,
    domain::kinds::{KindId, KindSpec},
    opnsense::fake::{Fault, MCP_USER, ModelApi},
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
        .apply_with(KindId::of("kea.reservation"), ApplyOptions { accept_drift: true }, &confirm, &NoProgress)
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

#[tokio::test]
async fn indeterminate_create_that_did_not_happen_is_reported_not_applied() {
    let (svc, api, backups) = svc(model());
    api.fail("kea/dhcpv4/add_reservation", Fault::Http(504));
    let err =
        svc.create(KindId::of("kea.reservation"), obj(json!({"hostname": "new"})), false, &yes()).await.unwrap_err();
    assert!(matches!(err, ServiceError::NotApplied { .. }), "{err}");
    assert!(err.to_string().contains("vérifié par relecture"), "{err}");
    assert_eq!(hostnames(&api), vec!["nas", "tv"]);
    assert_eq!(api.posts().iter().filter(|p| p.ends_with("add_reservation")).count(), 1);
    assert!(backups.pinned.lock().unwrap().is_empty(), "aucune écriture en attente");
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
    assert_eq!(searches, 1, "empreinte seulement, aucune relecture de vérification");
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
    assert!(matches!(err, ServiceError::NotApplied { .. }), "{err}");
    assert!(api.rows(res()).contains_key("r2"));
}

// ---------- lot transactionnel et cibles ----------

#[tokio::test]
async fn batch_write_failure_rolls_back_previous_writes() {
    let (svc, api, backups) = svc(model());
    let confirm = yes();
    let ops = vec![
        BatchOp::Create { kind: KindId::of("kea.reservation"), item: obj(json!({"hostname": "new"})) },
        BatchOp::Update {
            kind: KindId::of("kea.reservation"),
            uuid: "r1".into(),
            patch: obj(json!({"description": "x"})),
        },
        BatchOp::Update {
            kind: KindId::of("kea.reservation"),
            uuid: "r2".into(),
            patch: obj(json!({"description": "INVALID"})),
        },
        BatchOp::Delete { kind: KindId::of("kea.reservation"), uuid: "r1".into() },
    ];
    let err = svc.transaction(ops, &confirm, &NoProgress).await.unwrap_err();
    assert_eq!(confirm.asked.lock().unwrap().len(), 1, "une seule confirmation pour le lot");
    let ServiceError::ApplyFailed { state, report, .. } = &err else { panic!("{err}") };
    assert_eq!(*state, ChangesetState::Partial);
    let statuses: Vec<_> = report.mutations.iter().map(|m| m.status).collect();
    assert_eq!(
        statuses,
        vec![
            MutationStatus::Succeeded,
            MutationStatus::Succeeded,
            MutationStatus::Failed,
            MutationStatus::NotAttempted
        ]
    );
    assert!(report.mutations[2].error.as_ref().unwrap().contains("valeur invalide"));
    assert!(
        report.mutations[..2]
            .iter()
            .all(|m| m.rollback.as_ref().unwrap().status == changeset::RollbackStatus::RolledBack)
    );
    assert_eq!(hostnames(&api), vec!["nas", "tv"]);
    assert_eq!(api.rows(res())["r1"]["description"], "");
    assert!(!api.posts().iter().any(|p| p.contains("reconfigure")), "rien n'est appliqué");
    assert!(backups.pinned.lock().unwrap().is_empty());
}

#[tokio::test]
async fn batch_success_applies_once() {
    let (svc, api, _) = svc(model());
    let ops = vec![
        BatchOp::Create { kind: KindId::of("kea.reservation"), item: obj(json!({"hostname": "new"})) },
        BatchOp::Toggle { kind: KindId::of("kea.reservation"), uuid: "r1".into(), enabled: None },
    ];
    // kea.reservation n'a pas de toggle : refus avant tout effet.
    assert!(matches!(svc.transaction(ops, &yes(), &NoProgress).await, Err(ServiceError::InvalidInput(_))));
    assert!(api.posts().is_empty());
    let ops = vec![
        BatchOp::Create { kind: KindId::of("kea.reservation"), item: obj(json!({"hostname": "new"})) },
        BatchOp::Update {
            kind: KindId::of("kea.reservation"),
            uuid: "r1".into(),
            patch: obj(json!({"description": "x"})),
        },
    ];
    let out = svc.transaction(ops, &yes(), &NoProgress).await.unwrap();
    assert_eq!(out.status, "applied");
    assert_eq!(out.report.mutations.len(), 2);
    assert_eq!(api.posts().iter().filter(|p| p.contains("reconfigure")).count(), 1);
}

#[tokio::test]
async fn other_pending_targets_are_listed_and_block_a_batch() {
    let (svc, _, _) = svc(model());
    svc.create(
        KindId::of("unbound.host_override"),
        obj(json!({"hostname": "a", "domain": "lan", "server": "10.0.0.1"})),
        false,
        &yes(),
    )
    .await
    .unwrap();
    let ops = vec![BatchOp::Update {
        kind: KindId::of("kea.reservation"),
        uuid: "r1".into(),
        patch: obj(json!({"description": "x"})),
    }];
    let err = svc.transaction(ops, &yes(), &NoProgress).await.unwrap_err();
    assert!(err.to_string().contains("unbound/service/reconfigure"), "{err}");
    let mixed = vec![
        BatchOp::Update {
            kind: KindId::of("kea.reservation"),
            uuid: "r1".into(),
            patch: obj(json!({"description": "x"})),
        },
        BatchOp::Delete { kind: KindId::of("unbound.host_override"), uuid: "h".into() },
    ];
    assert!(svc.transaction(mixed, &yes(), &NoProgress).await.unwrap_err().to_string().contains("une cible d'apply"));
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
    let api = model().diff(&[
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
    assert!(!text.contains("SUPERSECRET"), "{text}");
    assert!(text.contains("<psk><set></psk>"));
}

// ---------- confirmations ----------

#[tokio::test]
async fn batch_and_drift_acceptance_never_bypass_the_human() {
    let (svc, api, backups) = svc(model());
    for answer in
        [Confirmation::Deferred, Confirmation::Declined, Confirmation::Unavailable("pas d'élicitation".into())]
    {
        let human = Recorder { answer, asked: Mutex::new(vec![]) };
        let ops = vec![BatchOp::Delete { kind: KindId::of("kea.reservation"), uuid: "r1".into() }];
        assert!(svc.transaction(ops, &human, &NoProgress).await.is_err());
        assert_eq!(human.asked.lock().unwrap().len(), 1);
    }
    assert!(api.posts().is_empty(), "rien d'écrit ni lu en POST avant l'accord");
    assert!(backups.stored.lock().unwrap().is_empty(), "aucune sauvegarde avant l'accord");
    // accept_drift ne dispense pas de la confirmation.
    svc.update(KindId::of("kea.reservation"), "r1", obj(json!({"description": "x"})), false, &yes()).await.unwrap();
    api.external_set(res(), "r2", "hostname", "gui", GUI_USER);
    let no = Recorder { answer: Confirmation::Declined, asked: Mutex::new(vec![]) };
    let err = svc
        .apply_with(KindId::of("kea.reservation"), ApplyOptions { accept_drift: true }, &no, &NoProgress)
        .await
        .unwrap_err();
    assert!(matches!(err, ServiceError::Declined), "{err}");
    assert!(!api.posts().iter().any(|p| p.contains("reconfigure")));
}
