//! Mode lecture seule (`allow_writes` faux) : chaque opération d'écriture est refusée avant tout effet.
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use async_trait::async_trait;
use serde_json::{Map, Value, json};

use super::*;
use crate::{
    backup::memory::MemoryBackupStore,
    domain::kinds::KindId,
    opnsense::fake::{Call, FakeApi},
};

const UUID: &str = "11111111-2222-3333-4444-555555555555";

/// Toutes les opérations qui écrivent : une nouvelle opération publique d'écriture s'ajoute ici.
const WRITES: &[&str] = &[
    "create",
    "update",
    "update settings",
    "delete",
    "toggle",
    "apply",
    "apply pare-feu",
    "batch create",
    "batch update",
    "batch delete",
    "batch toggle",
    "action",
    "action sans confirmation",
    "service_control start",
    "service_control stop",
    "service_control restart",
];

/// Approuve tout et compte les questions.
#[derive(Default)]
struct Yes(AtomicUsize);

#[async_trait]
impl Confirmer for Yes {
    async fn confirm(&self, _message: &str) -> Confirmation {
        self.0.fetch_add(1, Ordering::SeqCst);
        Confirmation::Approved
    }
}

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

/// OPNsense où chacune des opérations de [`WRITES`] aboutirait.
fn service(allow_writes: bool) -> (OpnsenseService, Arc<FakeApi>, Arc<MemoryBackupStore>) {
    let syslog = KindId::of("syslog.settings").spec().crud.as_ref().unwrap().body_key.clone();
    let api = FakeApi::new()
        .on(
            &format!("kea/dhcpv4/get_reservation/{UUID}"),
            json!({"reservation": {"hostname": "tv", "description": ""}}),
        )
        .on("kea/dhcpv4/add_reservation", json!({"result": "saved", "uuid": UUID}))
        .on(&format!("kea/dhcpv4/set_reservation/{UUID}"), json!({"result": "saved"}))
        .on(&format!("kea/dhcpv4/del_reservation/{UUID}"), json!({"result": "deleted"}))
        .on(&format!("unbound/settings/get_host_override/{UUID}"), json!({"host": {"hostname": "nas", "enabled": "0"}}))
        .on(&format!("unbound/settings/toggle_host_override/{UUID}/1"), json!({"result": "Enabled", "changed": true}))
        .on("syslog/settings/get", json!({ syslog: {"general": {"enabled": "1"}} }))
        .on("syslog/settings/set", json!({"result": "saved"}))
        .on("kea/service/reconfigure", json!({"status": "ok"}))
        .on("firewall/filter/apply", json!({"status": "OK"}))
        .on("diagnostics/firewall/kill_states", json!({"result": "ok"}))
        .on("core/firmware/check", json!({"status": "ok"}))
        .on("core/service/start/unbound", json!({"result": "ok"}))
        .on("core/service/stop/unbound", json!({"result": "ok"}))
        .on("core/service/restart/unbound", json!({"result": "ok"}))
        .with_defaults();
    let api = Arc::new(api);
    let backups = Arc::new(MemoryBackupStore::default());
    let svc = OpnsenseService::new(api.clone(), backups.clone(), ServicePolicy { allow_writes, redact_pubkeys: false });
    (svc, api, backups)
}

async fn run(svc: &OpnsenseService, name: &str, yes: &Yes) -> Result<(), ServiceError> {
    let (res, host) = (KindId::of("kea.reservation"), KindId::of("unbound.host_override"));
    let batch = |op: Value| vec![serde_json::from_value::<BatchOp>(op).unwrap()];
    match name {
        "create" => svc.create(res, obj(json!({"hostname": "tv"})), false, yes).await.map(drop),
        "update" => svc.update(res, UUID, obj(json!({"description": "TV"})), false, yes).await.map(drop),
        "update settings" => {
            let patch = obj(json!({"general.enabled": "0"}));
            svc.update(KindId::of("syslog.settings"), "", patch, false, yes).await.map(drop)
        }
        "delete" => svc.delete(res, UUID, yes).await.map(drop),
        "toggle" => svc.toggle(host, UUID, Some(true), yes).await.map(drop),
        "apply" => svc.apply(res, yes).await.map(drop),
        "apply pare-feu" => svc.apply(KindId::of("firewall.rule"), yes).await.map(drop),
        "batch create" => {
            let ops = batch(json!({"op": "create", "kind": "kea.reservation", "item": {"hostname": "tv"}}));
            svc.batch(ops, false, yes).await.map(drop)
        }
        "batch update" => {
            let ops =
                batch(json!({"op": "update", "kind": "kea.reservation", "uuid": UUID, "item": {"description": "TV"}}));
            svc.batch(ops, false, yes).await.map(drop)
        }
        "batch delete" => svc
            .batch(batch(json!({"op": "delete", "kind": "kea.reservation", "uuid": UUID})), false, yes)
            .await
            .map(drop),
        "batch toggle" => {
            let ops = batch(json!({"op": "toggle", "kind": "unbound.host_override", "uuid": UUID, "enabled": true}));
            svc.batch(ops, false, yes).await.map(drop)
        }
        "action" => {
            let body = Some(obj(json!({"filter": "192.0.2.10"})));
            svc.action("diagnostics/firewall/kill_states", body, false, yes).await.map(drop)
        }
        "action sans confirmation" => svc.action("core/firmware/check", None, false, yes).await.map(drop),
        "service_control start" => svc.service_control("unbound", None, ServiceAction::Start, yes).await.map(drop),
        "service_control stop" => svc.service_control("unbound", None, ServiceAction::Stop, yes).await.map(drop),
        "service_control restart" => svc.service_control("unbound", None, ServiceAction::Restart, yes).await.map(drop),
        other => panic!("opération inconnue : {other}"),
    }
}

/// Écritures envoyées (`post`) ; les recherches passent par `post_read`.
fn posts(api: &FakeApi) -> Vec<Call> {
    api.calls().into_iter().filter(|c| c.method == "POST").collect()
}

#[tokio::test]
async fn every_write_is_refused_without_any_effect_in_read_only_mode() {
    for name in WRITES {
        let (svc, api, backups) = service(false);
        let yes = Yes::default();
        let result = run(&svc, name, &yes).await;
        assert!(matches!(result, Err(ServiceError::WritesDisabled)), "{name} : {result:?}");
        assert_eq!(posts(&api), vec![], "{name} : aucun POST");
        assert!(backups.stored.lock().unwrap().is_empty(), "{name} : aucune sauvegarde");
        assert_eq!(yes.0.load(Ordering::SeqCst), 0, "{name} : aucune question");
    }
}

/// Contre-épreuve : les mêmes appels écrivent quand les écritures sont permises (le refus ci-dessus vient bien du mode
/// lecture seule, pas d'un scénario qui échouerait de toute façon).
#[tokio::test]
async fn the_same_writes_reach_opnsense_when_allowed() {
    for name in WRITES {
        let (svc, api, _) = service(true);
        let result = run(&svc, name, &Yes::default()).await;
        assert!(result.is_ok(), "{name} : {result:?}");
        assert!(!posts(&api).is_empty(), "{name} : POST attendu");
    }
}

/// Défaire les écritures en attente écrit aussi (rien n'est en attente ici : seul le refus est observable).
#[tokio::test]
async fn rollback_pending_is_refused_in_read_only_mode() {
    let (svc, api, backups) = service(false);
    let yes = Yes::default();
    let opts = ApplyOptions { rollback_pending: true, ..Default::default() };
    let result = svc.apply_with(KindId::of("kea.reservation"), opts, &yes, &NoProgress).await;
    assert!(matches!(result, Err(ServiceError::WritesDisabled)), "{result:?}");
    assert!(api.calls().is_empty() && backups.stored.lock().unwrap().is_empty());
    assert_eq!(yes.0.load(Ordering::SeqCst), 0);
}
