//! Tests de la couche applicative avec un faux OPNsense et un stockage mémoire.
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use pretty_assertions::assert_eq;
use serde_json::{Map, Value, json};

use super::*;
use crate::{
    backup::memory::MemoryBackupStore,
    domain::{actions::ActionRisk, kinds::KindId},
    opnsense::{ApiError, ApiPath, OpnsenseApi, fake::FakeApi},
};

const XML: &str = "<?xml version=\"1.0\"?><opnsense></opnsense>";
const UUID: &str = "11111111-2222-3333-4444-555555555555";

struct ScriptedConfirmer {
    answer: Confirmation,
    asked: Mutex<Vec<String>>,
}

impl ScriptedConfirmer {
    fn new(answer: Confirmation) -> Self {
        Self { answer, asked: Mutex::new(vec![]) }
    }
}

#[async_trait]
impl Confirmer for ScriptedConfirmer {
    async fn confirm(&self, message: &str) -> Confirmation {
        self.asked.lock().unwrap().push(message.into());
        self.answer.clone()
    }
}

fn service(api: FakeApi, allow_writes: bool) -> (OpnsenseService, Arc<FakeApi>, Arc<MemoryBackupStore>) {
    let api = Arc::new(api.with_defaults().on("core/backup/download/this", json!(XML)));
    let backups = Arc::new(MemoryBackupStore::default());
    let svc = OpnsenseService::new(api.clone(), backups.clone(), ServicePolicy { allow_writes, redact_pubkeys: false });
    (svc, api, backups)
}

fn yes() -> ScriptedConfirmer {
    ScriptedConfirmer::new(Confirmation::Approved)
}

fn reservation() -> Value {
    json!({"reservation": {
        "hostname": "tv",
        "hw_address": "aa:bb:cc:dd:ee:ff",
        "description": "",
        "subnet": {"s1": {"value": "10.0.3.0/24", "selected": 1}}
    }})
}

#[tokio::test]
async fn search_posts_paging_and_redacts_rows() {
    let api = FakeApi::new().on(
        "wireguard/client/search_client",
        json!({"rows": [{"uuid": "u", "name": "phone", "psk": "S"}], "total": 1, "rowCount": 1, "current": 1}),
    );
    let (svc, api, _) = service(api, false);
    let opts = SearchOptions { phrase: Some("pho".into()), rows: Some(10_000), ..Default::default() };
    let page = svc.search(KindId::of("wireguard.client"), &opts).await.unwrap();
    assert_eq!(page.rows, vec![json!({"uuid": "u", "name": "phone", "psk": "<set>"})]);
    assert_eq!(page.total, 1);
    assert_eq!(page.rows_per_page, 500, "borné");
    let call = &api.calls()[0];
    // wireguard/client porte des secrets (psk, privkey) : phrase appliquée localement, jamais transmise
    assert_eq!(call.body.as_ref().unwrap()["searchPhrase"], "");
    assert_eq!(
        call.body.as_ref().unwrap()["rowCount"],
        50,
        "jamais plus de 50 lignes par requête (bug chunked > 64 Ko)"
    );
}

#[tokio::test]
async fn search_fetches_large_pages_in_chunks_of_50() {
    let rows: Vec<Value> =
        (0..50).map(|i| json!({"uuid": format!("u{i}"), "sort_address": 1, "eval_match": 0, "action": "pass", "%action": "Pass", "%orphan": "x"})).collect();
    let api = FakeApi::new().on("kea/leases4/search", json!({"rows": rows, "total": 120}));
    let (svc, api, _) = service(api, false);
    let page =
        svc.search(KindId::of("kea.lease"), &SearchOptions { rows: Some(120), ..Default::default() }).await.unwrap();
    let pages: Vec<Value> = api.calls().iter().map(|c| c.body.clone().unwrap()["current"].clone()).collect();
    assert_eq!(pages, vec![json!(1), json!(2), json!(3)]);
    assert!(api.calls().iter().all(|c| c.body.as_ref().unwrap()["rowCount"] == 50));
    assert_eq!(page.total, 120);
    assert_eq!(
        page.rows[0],
        json!({"uuid": "u0", "action": "pass", "%orphan": "x"}),
        "colonnes de tri et compteurs retirées hors full"
    );
}

#[tokio::test]
async fn get_flattens_selects() {
    let api = FakeApi::new().on(&format!("kea/dhcpv4/get_reservation/{UUID}"), reservation());
    let (svc, _, _) = service(api, false);
    let item = svc.get(KindId::of("kea.reservation"), UUID, false).await.unwrap();
    assert_eq!(item["subnet"], "s1");
}

#[tokio::test]
async fn get_unknown_uuid_is_not_found() {
    let api = FakeApi::new().on(&format!("kea/dhcpv4/get_reservation/{UUID}"), json!([]));
    let (svc, _, _) = service(api, false);
    let err = svc.get(KindId::of("kea.reservation"), UUID, false).await.unwrap_err();
    assert!(matches!(err, ServiceError::NotFound { .. }), "{err}");
}

#[tokio::test]
async fn get_rejects_path_injection() {
    let (svc, api, _) = service(FakeApi::new(), false);
    assert!(svc.get(KindId::of("kea.reservation"), "../../core/backup", false).await.is_err());
    assert!(api.calls().is_empty());
}

#[tokio::test]
async fn writes_are_refused_in_read_only_mode() {
    let api = FakeApi::new().on(&format!("kea/dhcpv4/get_reservation/{UUID}"), reservation());
    let (svc, api, backups) = service(api, false);
    let patch = json!({"description": "TV"}).as_object().unwrap().clone();
    let err = svc.update(KindId::of("kea.reservation"), UUID, patch, false, &yes()).await.unwrap_err();
    assert!(matches!(err, ServiceError::WritesDisabled));
    assert!(backups.stored.lock().unwrap().is_empty());
    assert!(api.paths().iter().all(|p| p.starts_with("GET")));
}

#[tokio::test]
async fn dry_run_update_shows_diff_without_writing() {
    let api = FakeApi::new().on(&format!("kea/dhcpv4/get_reservation/{UUID}"), reservation());
    let (svc, api, _) = service(api, false);
    let patch = json!({"description": "TV salon", "hostname": "tv"}).as_object().unwrap().clone();
    let out = svc.update(KindId::of("kea.reservation"), UUID, patch, true, &yes()).await.unwrap();
    assert!(out.dry_run);
    assert_eq!(out.changes.len(), 1);
    assert_eq!(out.changes[0].field, "description");
    assert_eq!(api.calls().len(), 1, "seulement le GET");
}

#[tokio::test]
async fn update_backs_up_then_posts_wrapped_body() {
    let api = FakeApi::new()
        .on(&format!("kea/dhcpv4/get_reservation/{UUID}"), reservation())
        .on(&format!("kea/dhcpv4/set_reservation/{UUID}"), json!({"result": "saved"}));
    let (svc, api, backups) = service(api, true);
    let patch = json!({"description": "TV"}).as_object().unwrap().clone();
    let out = svc.update(KindId::of("kea.reservation"), UUID, patch, false, &yes()).await.unwrap();
    assert_eq!(
        api.paths(),
        vec![
            format!("GET kea/dhcpv4/get_reservation/{UUID}"),
            "GET core/backup/download/this".to_string(),
            // Première écriture non appliquée : révision de référence, puis empreinte de la collection.
            "GET core/backup/backups/this".to_string(),
            "POST_READ kea/dhcpv4/search_reservation".to_string(),
            format!("POST kea/dhcpv4/set_reservation/{UUID}"),
            // Image de l'objet tel qu'enregistré.
            format!("GET kea/dhcpv4/get_reservation/{UUID}"),
        ]
    );
    assert_eq!(api.calls()[3].body.as_ref().unwrap()["rowCount"], 50);
    assert_eq!(api.calls()[4].body, Some(json!({"reservation": {"description": "TV"}})));
    assert_eq!(backups.stored.lock().unwrap().len(), 1);
    assert_eq!(*backups.pinned.lock().unwrap(), vec!["mem-1".to_owned()], "référence protégée de la rotation");
    assert!(out.backup.is_some());
    assert!(out.next_step.contains("apply"));
}

#[tokio::test]
async fn update_without_changes_is_a_no_op() {
    let api = FakeApi::new().on(&format!("kea/dhcpv4/get_reservation/{UUID}"), reservation());
    let (svc, api, _) = service(api, true);
    let patch = json!({"hostname": "tv"}).as_object().unwrap().clone();
    let out = svc.update(KindId::of("kea.reservation"), UUID, patch, false, &yes()).await.unwrap();
    assert!(out.changes.is_empty());
    assert_eq!(api.calls().len(), 1);
}

#[tokio::test]
async fn create_surfaces_validations() {
    let api = FakeApi::new().on(
        "kea/dhcpv4/add_reservation",
        json!({"result": "failed", "validations": {"reservation.ip_address": "Address in use"}}),
    );
    let (svc, _, _) = service(api, true);
    let item = json!({"hw_address": "aa:bb:cc:dd:ee:ff", "ip_address": "10.0.3.10"}).as_object().unwrap().clone();
    let err = svc.create(KindId::of("kea.reservation"), item, false, &yes()).await.unwrap_err();
    let json = err.to_json();
    assert_eq!(json["validations"]["reservation.ip_address"], "Address in use");
    assert!(err.to_string().contains("Address in use"));
}

#[tokio::test]
async fn create_returns_uuid() {
    let api = FakeApi::new().on("unbound/settings/add_host_override", json!({"result": "saved", "uuid": "new"}));
    let (svc, api, _) = service(api, true);
    let item = json!({"hostname": "nas", "domain": "lan", "server": "10.0.0.5"}).as_object().unwrap().clone();
    let out = svc.create(KindId::of("unbound.host_override"), item, false, &yes()).await.unwrap();
    assert_eq!(out.uuid.as_deref(), Some("new"));
    assert_eq!(api.last_write().body.as_ref().unwrap()["host"]["hostname"], "nas");
}

#[tokio::test]
async fn create_dry_run_needs_no_write_permission() {
    let (svc, api, _) = service(FakeApi::new(), false);
    let item = json!({"name": "x"}).as_object().unwrap().clone();
    let out = svc.create(KindId::of("firewall.alias"), item, true, &yes()).await.unwrap();
    assert!(out.dry_run);
    assert!(api.calls().is_empty());
}

#[tokio::test]
async fn delete_requires_user_confirmation() {
    let api = FakeApi::new().on(&format!("kea/dhcpv4/get_reservation/{UUID}"), reservation());
    let (svc, api, _) = service(api, true);
    let confirmer = ScriptedConfirmer::new(Confirmation::Declined);
    let err = svc.delete(KindId::of("kea.reservation"), UUID, &confirmer).await.unwrap_err();
    assert!(matches!(err, ServiceError::Declined));
    assert!(confirmer.asked.lock().unwrap()[0].contains("hostname=tv"));
    assert!(api.paths().iter().all(|p| !p.contains("del_")));
}

#[tokio::test]
async fn delete_refused_without_elicitation() {
    let api = FakeApi::new().on(&format!("kea/dhcpv4/get_reservation/{UUID}"), reservation());
    let (svc, _, _) = service(api, true);
    let confirmer = ScriptedConfirmer::new(Confirmation::Unavailable("pas d'élicitation".into()));
    let err = svc.delete(KindId::of("kea.reservation"), UUID, &confirmer).await.unwrap_err();
    assert!(matches!(err, ServiceError::ConfirmationUnavailable(_)));
}

/// Pas de réponse dans le délai : erreur dédiée (`confirmation_timeout`), rien n'est supprimé.
#[tokio::test]
async fn delete_refused_when_the_confirmation_times_out() {
    let api = FakeApi::new().on(&format!("kea/dhcpv4/get_reservation/{UUID}"), reservation());
    let (svc, api, _) = service(api, true);
    let confirmer = ScriptedConfirmer::new(Confirmation::TimedOut { secs: 120 });
    let err = svc.delete(KindId::of("kea.reservation"), UUID, &confirmer).await.unwrap_err();
    assert!(matches!(err, ServiceError::ConfirmationTimeout { secs: 120 }), "{err}");
    let json = err.to_json();
    assert_eq!(json["code"], "confirmation_timeout");
    let msg = json["error"].as_str().unwrap();
    assert!(msg.contains("120 s") && msg.contains("rien n'a été modifié") && msg.contains("relancer"), "{msg}");
    assert!(api.paths().iter().all(|p| !p.contains("del_")));
}

#[tokio::test]
async fn delete_confirmed() {
    let api = FakeApi::new()
        .on(&format!("kea/dhcpv4/get_reservation/{UUID}"), reservation())
        .on(&format!("kea/dhcpv4/del_reservation/{UUID}"), json!({"result": "deleted"}));
    let (svc, _, backups) = service(api, true);
    let out =
        svc.delete(KindId::of("kea.reservation"), UUID, &ScriptedConfirmer::new(Confirmation::Approved)).await.unwrap();
    assert_eq!(out.action, "delete");
    assert_eq!(backups.stored.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn toggle_with_state_and_without() {
    let api = FakeApi::new()
        .on(&format!("firewall/filter/toggle_rule/{UUID}/0"), json!({"result": "Disabled", "changed": true}))
        .on(&format!("firewall/filter/get_rule/{UUID}"), json!({"rule": {"description": "r"}}))
        .on(&format!("wireguard/client/get_client/{UUID}"), json!({"client": {"name": "p"}}))
        .on(&format!("wireguard/client/toggle_client/{UUID}"), json!({"result": "Enabled"}))
        .on(&format!("wireguard/client/toggle_client/{UUID}/1"), json!({"result": "Enabled"}));
    let (svc, api, _) = service(api, true);
    svc.toggle(KindId::of("firewall.rule"), UUID, Some(false), &yes()).await.unwrap();
    svc.toggle(KindId::of("wireguard.client"), UUID, None, &yes()).await.unwrap();
    svc.toggle(KindId::of("wireguard.client"), UUID, Some(true), &yes()).await.unwrap();
    let posts: Vec<String> =
        api.paths().into_iter().filter(|p| p.starts_with("POST") && !p.contains("/search_")).collect();
    assert_eq!(
        posts,
        vec![
            format!("POST firewall/filter/toggle_rule/{UUID}/0"),
            format!("POST wireguard/client/toggle_client/{UUID}"),
            format!("POST wireguard/client/toggle_client/{UUID}/1"),
        ]
    );
}

#[tokio::test]
async fn toggle_refused_for_kinds_without_toggle_before_backup() {
    let (svc, api, backups) = service(FakeApi::new(), true);
    let err = svc.toggle(KindId::of("kea.reservation"), UUID, None, &yes()).await.unwrap_err();
    assert!(matches!(err, ServiceError::InvalidInput(_)));
    assert!(api.calls().is_empty());
    assert!(backups.stored.lock().unwrap().is_empty());
}

#[tokio::test]
async fn toggle_on_automatic_rule_is_not_found_before_backup() {
    let api = FakeApi::new().on("firewall/filter/get_rule/lockout_1", json!([]));
    let (svc, api, backups) = service(api, true);
    let err = svc.toggle(KindId::of("firewall.rule"), "lockout_1", Some(false), &yes()).await.unwrap_err();
    assert!(matches!(err, ServiceError::NotFound { .. }));
    assert!(backups.stored.lock().unwrap().is_empty());
    assert!(api.paths().iter().all(|p| !p.contains("toggle_rule") && !p.contains("backup")));
}

#[tokio::test]
async fn read_only_kinds_reject_writes() {
    let (svc, _, _) = service(FakeApi::new(), true);
    let item = json!({"a": 1}).as_object().unwrap().clone();
    assert!(matches!(
        svc.create(KindId::of("kea.lease"), item, false, &yes()).await,
        Err(ServiceError::ReadOnlyKind("kea.leases4.lease"))
    ));
}

#[tokio::test]
async fn apply_reconfigure_requires_confirmation_for_every_service() {
    let api = FakeApi::new()
        .on("kea/service/reconfigure", json!({"status": "ok"}))
        .on("wireguard/service/reconfigure", json!({"status": "ok"}))
        .on("unbound/service/reconfigure", json!({"status": "ok"}));
    let (svc, api, _) = service(api, true);
    let never = ScriptedConfirmer::new(Confirmation::Declined);
    for k in [
        KindId::of("kea.reservation"),
        KindId::of("kea.subnet"),
        KindId::of("wireguard.client"),
        KindId::of("unbound.host_override"),
    ] {
        assert!(matches!(svc.apply(k, &never).await, Err(ServiceError::Declined)), "{k:?}");
    }
    assert!(api.calls().is_empty(), "rien d'envoyé sans accord");
    let asked = never.asked.lock().unwrap().clone();
    assert!(asked[0].contains("DHCP"), "{}", asked[0]);
    assert!(asked[2].contains("WireGuard"), "{}", asked[2]);
    let yes = yes();
    let out = svc.apply(KindId::of("kea.reservation"), &yes).await.unwrap();
    assert_eq!(out.status, "applied");
}

fn firewall_api() -> FakeApi {
    FakeApi::new()
        .on("firewall/filter/apply", json!({"status": "OK\n\n"}))
        .on("core/system/status", json!({"metadata": {}}))
}

#[tokio::test]
async fn firewall_apply_confirmed_backs_up_then_reloads() {
    let (svc, api, backups) = service(firewall_api(), true);
    let out = svc.apply(KindId::of("firewall.rule"), &ScriptedConfirmer::new(Confirmation::Approved)).await.unwrap();
    assert_eq!(out.status, "applied");
    assert_eq!(
        api.paths(),
        vec!["GET core/backup/download/this", "POST firewall/filter/apply", "GET core/system/status"]
    );
    assert_eq!(backups.stored.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn firewall_apply_declined_touches_nothing() {
    let (svc, api, _) = service(firewall_api(), true);
    let err =
        svc.apply(KindId::of("firewall.rule"), &ScriptedConfirmer::new(Confirmation::Declined)).await.unwrap_err();
    assert!(matches!(err, ServiceError::Declined));
    assert!(api.calls().is_empty());
}

#[tokio::test]
async fn firewall_apply_lost_api_points_to_reference_backup() {
    let api = firewall_api()
        .on_error("core/system/status", "timeout")
        .on(&format!("firewall/filter/get_rule/{UUID}"), json!({"rule": {"description": "r", "enabled": "1"}}))
        .on(&format!("firewall/filter/set_rule/{UUID}"), json!({"result": "saved"}));
    let (svc, api, _) = service(api, true);
    let patch = json!({"description": "r2"}).as_object().unwrap().clone();
    let w = svc.update(KindId::of("firewall.rule"), UUID, patch, false, &yes()).await.unwrap();
    assert_eq!(w.reference_backup.as_ref().unwrap().file, "mem-1");
    let out = svc.apply(KindId::of("firewall.rule"), &yes()).await.unwrap();
    assert_eq!(out.status, "api_unreachable");
    assert!(out.detail.contains("de référence mem-1"), "{}", out.detail);
    assert!(out.detail.contains("mem-2"), "la sauvegarde d'apply contient déjà le changement");
    assert_eq!(out.reference_backup.unwrap().file, "mem-1");
    let probes = api.paths().iter().filter(|p| p.ends_with("core/system/status")).count();
    assert_eq!(probes, 3, "plusieurs sondes");
}

#[tokio::test]
async fn firewall_apply_requires_ok_status() {
    for status in ["error", "", "pending"] {
        let api = firewall_api().on("firewall/filter/apply", json!({"status": status}));
        let (svc, _, _) = service(api, true);
        let err = svc.apply(KindId::of("firewall.rule"), &yes()).await.unwrap_err();
        assert!(matches!(err, ServiceError::ApplyFailed { .. }), "{status}: {err}");
    }
}

#[tokio::test]
async fn firewall_apply_post_failure_still_probes_and_cites_reference() {
    let api = firewall_api()
        .on_error("firewall/filter/apply", "connexion coupée")
        .on(&format!("firewall/filter/get_rule/{UUID}"), json!({"rule": {"description": "r"}}))
        .on(&format!("firewall/filter/toggle_rule/{UUID}/1"), json!({"result": "Enabled"}));
    let (svc, api, _) = service(api, true);
    svc.toggle(KindId::of("firewall.rule"), UUID, Some(true), &yes()).await.unwrap();
    let err = svc.apply(KindId::of("firewall.rule"), &yes()).await.unwrap_err();
    assert!(api.paths().iter().any(|p| p.ends_with("core/system/status")), "sonde malgré l'échec du POST");
    let ServiceError::ApplyFailed { reference, .. } = &err else { panic!("{err}") };
    assert_eq!(reference.as_deref(), Some("mem-1"));
    assert_eq!(err.to_json()["reference_backup"], "mem-1");
    // POST en échec et API muette : api_unreachable
    let api = firewall_api().on_error("firewall/filter/apply", "x").on_error("core/system/status", "timeout");
    let (svc, _, _) = service(api, true);
    assert_eq!(svc.apply(KindId::of("firewall.rule"), &yes()).await.unwrap().status, "api_unreachable");
}

#[tokio::test]
async fn backup_failure_aborts_write() {
    let api = Arc::new(FakeApi::new().on("core/backup/download/this", json!("<html>login</html>")));
    let svc = OpnsenseService::new(
        api.clone(),
        Arc::new(MemoryBackupStore::default()),
        ServicePolicy { allow_writes: true, redact_pubkeys: false },
    );
    let item = json!({"name": "x"}).as_object().unwrap().clone();
    let err = svc.create(KindId::of("firewall.alias"), item, false, &yes()).await.unwrap_err();
    assert!(matches!(err, ServiceError::Backup(_)));
    assert!(!api.paths().iter().any(|p| p.contains("add_item")));
}

#[tokio::test]
async fn service_control_refuses_protected_services() {
    let (svc, api, _) = service(FakeApi::new().on("core/service/start/webgui", json!({"result": "ok"})), true);
    let yes = yes();
    for (name, action) in [
        ("webgui", ServiceAction::Restart),
        ("configd", ServiceAction::Stop),
        ("pf", ServiceAction::Stop),
        ("syslog-ng", ServiceAction::Restart),
        ("openssh", ServiceAction::Stop),
        ("login", ServiceAction::Restart),
    ] {
        let err = svc.service_control(name, None, action, &yes).await.unwrap_err();
        assert!(matches!(err, ServiceError::ProtectedService(_)), "{name}");
        assert_eq!(err.to_json()["code"], "protected_service");
    }
    assert!(yes.asked.lock().unwrap().is_empty());
    assert!(api.calls().is_empty());
    svc.service_control("webgui", None, ServiceAction::Start, &yes).await.unwrap();
}

#[tokio::test]
async fn service_control_warns_for_critical_services() {
    let (svc, _, _) = service(FakeApi::new().on("core/service/restart/kea", json!({"result": "ok"})), true);
    let yes = yes();
    svc.service_control("kea", None, ServiceAction::Restart, &yes).await.unwrap();
    assert!(yes.asked.lock().unwrap()[0].contains("ATTENTION"));
}

#[tokio::test]
async fn service_control_stop_requires_confirmation() {
    let api = FakeApi::new().on("core/service/stop/unbound", json!({"result": "ok"}));
    let (svc, _, _) = service(api, true);
    let no = ScriptedConfirmer::new(Confirmation::Declined);
    assert!(svc.service_control("unbound", None, ServiceAction::Stop, &no).await.is_err());
    let yes = ScriptedConfirmer::new(Confirmation::Approved);
    assert!(svc.service_control("unbound", None, ServiceAction::Stop, &yes).await.is_ok());
}

#[tokio::test]
async fn api_get_enforces_catalog_policy_and_redacts() {
    let api =
        FakeApi::new().on("wireguard/client/get", json!({"client": {"clients": {"client": {"u": {"psk": "x"}}}}}));
    let (svc, api, _) = service(api, false);
    let v = svc.api_get("/api/wireguard/client/get", &Map::new()).await.unwrap();
    assert_eq!(v["client"]["clients"]["client"]["u"]["psk"], "<set>");
    assert!(svc.api_get("core/backup/download/this", &Map::new()).await.is_err());
    assert!(svc.api_get("core/system/reboot", &Map::new()).await.is_err());
    assert_eq!(api.calls().len(), 1);
}

#[tokio::test]
async fn search_compacts_and_scopes_firewall_rules() {
    let api = FakeApi::new().on(
        "firewall/filter/search_rule",
        json!({"rows": [
            {"uuid": "u1", "description": "user", "legacy": false, "is_automatic": false, "option_data.x": ""},
            {"uuid": "lockout", "description": "anti-lockout", "legacy": true, "is_automatic": true}
        ], "total": 2}),
    );
    let (svc, _, _) = service(api, false);
    let user = svc.search(KindId::of("firewall.rule"), &SearchOptions::default()).await.unwrap();
    assert_eq!(user.rows.len(), 1);
    assert_eq!(user.hidden_rows, 1);
    assert!(user.rows[0].get("option_data.x").is_none(), "champs vides omis");
    let auto = svc
        .search(KindId::of("firewall.rule"), &SearchOptions { scope: RuleScope::Automatic, ..Default::default() })
        .await
        .unwrap();
    assert_eq!(auto.rows[0]["uuid"], "lockout");
    assert_eq!(auto.rows[0]["read_only"], true);
    let all = svc
        .search(KindId::of("firewall.rule"), &SearchOptions { scope: RuleScope::All, full: true, ..Default::default() })
        .await
        .unwrap();
    assert_eq!(all.rows.len(), 2);
    assert_eq!(all.rows[0]["option_data.x"], "");
}

#[tokio::test]
async fn service_control_variants() {
    let api = FakeApi::new()
        .on("core/service/start/dhcrelay/1", json!({"result": "ok"}))
        .on("core/service/restart/unbound", json!({"result": "ok"}));
    let (svc, api, _) = service(api, true);
    let never = ScriptedConfirmer::new(Confirmation::Declined);
    // start (service qui ne recharge pas pf) : pas de confirmation ; « name/instance » découpé
    svc.service_control("dhcrelay/1", None, ServiceAction::Start, &never).await.unwrap();
    assert!(never.asked.lock().unwrap().is_empty());
    let yes = ScriptedConfirmer::new(Confirmation::Approved);
    svc.service_control("unbound", None, ServiceAction::Restart, &yes).await.unwrap();
    assert_eq!(api.paths(), vec!["POST core/service/start/dhcrelay/1", "POST core/service/restart/unbound"]);
    assert!(svc.service_control("a/../b", None, ServiceAction::Start, &yes).await.is_err());
    let (ro, _, _) = service(FakeApi::new(), false);
    assert!(matches!(
        ro.service_control("x", None, ServiceAction::Start, &yes).await,
        Err(ServiceError::WritesDisabled)
    ));
}

#[tokio::test]
async fn delete_not_found_result() {
    let api = FakeApi::new()
        .on(&format!("kea/dhcpv4/get_reservation/{UUID}"), reservation())
        .on(&format!("kea/dhcpv4/del_reservation/{UUID}"), json!({"result": "not found"}));
    let (svc, _, _) = service(api, true);
    let err = svc
        .delete(KindId::of("kea.reservation"), UUID, &ScriptedConfirmer::new(Confirmation::Approved))
        .await
        .unwrap_err();
    assert!(matches!(err, ServiceError::NotFound { .. }));
}

#[tokio::test]
async fn services_are_normalized() {
    let api = FakeApi::new().on(
        "core/service/search",
        json!({"rows": [{"id": "unbound", "name": "unbound", "description": "Unbound DNS", "running": 1, "locked": 0}], "total": 1}),
    );
    let (svc, _, _) = service(api, false);
    let v = svc.services().await.unwrap();
    assert_eq!(v["services"][0]["running"], true);
    assert_eq!(v["services"][0]["name"], "unbound");
}

#[tokio::test]
async fn wireguard_status_splits_peers() {
    let api = FakeApi::new().on(
        "wireguard/service/show",
        json!({"rows": [
            {"type": "interface", "if": "wg0", "private-key": "SECRET"},
            {"type": "peer", "if": "wg0", "name": "phone", "latest-handshake": 1700000000, "preshared-key": "SECRET"}
        ]}),
    );
    let (svc, _, _) = service(api, false);
    let v = svc.wireguard_status().await.unwrap();
    assert_eq!(v["peers"][0]["name"], "phone");
    assert_eq!(v["peers"][0]["pending"], false);
    assert_eq!(v["pending_changes"], json!([]));
    assert_eq!(v["peers"][0]["preshared-key"], "<set>");
    assert_eq!(v["interfaces"][0]["private-key"], "<set>");
    assert!(!v.to_string().contains("SECRET"));
}

#[tokio::test]
async fn wireguard_orphan_peer_is_pending() {
    let api = FakeApi::new().on(
        "wireguard/service/show",
        json!({"rows": [{"type": "peer", "if": "wg0", "name": "", "public-key": "PK", "latest-handshake": 0}]}),
    );
    let (svc, _, _) = service(api, false);
    let v = svc.wireguard_status().await.unwrap();
    assert_eq!(v["peers"][0]["pending"], true);
    assert_eq!(v["pending_changes"][0]["public-key"], "PK");
}

fn wg_client() -> Value {
    json!({"client": {
        "name": "phone",
        "psk": "OLD",
        "enabled": "1",
        "servers": {"s1": {"value": "wg0", "selected": 1}, "s2": {"value": "wg1", "selected": 1}, "s3": {"value": "wg2", "selected": 0}}
    }})
}

#[tokio::test]
async fn wireguard_client_update_keeps_servers() {
    let api = FakeApi::new()
        .on(&format!("wireguard/client/get_client/{UUID}"), wg_client())
        .on(&format!("wireguard/client/set_client/{UUID}"), json!({"result": "saved"}));
    let (svc, api, _) = service(api, true);
    let patch = json!({"psk": "NEW"}).as_object().unwrap().clone();
    let out = svc.update(KindId::of("wireguard.client"), UUID, patch, false, &yes()).await.unwrap();
    assert_eq!(out.changes.len(), 1, "servers inchangé : absent du diff");
    let body = api.last_write().body.clone().unwrap();
    assert_eq!(body, json!({"client": {"psk": "NEW", "servers": "s1,s2"}}));
    // servers explicite (tableau) : normalisé en chaîne, non écrasé
    let patch = json!({"servers": ["s3"]}).as_object().unwrap().clone();
    svc.update(KindId::of("wireguard.client"), UUID, patch, false, &yes()).await.unwrap();
    assert_eq!(api.last_write().body.clone().unwrap(), json!({"client": {"servers": "s3"}}));
}

#[tokio::test]
async fn update_normalizes_values_before_sending() {
    let api = FakeApi::new()
        .on(&format!("wireguard/client/get_client/{UUID}"), wg_client())
        .on(&format!("wireguard/client/set_client/{UUID}"), json!({"result": "saved"}));
    let (svc, api, _) = service(api, true);
    let patch = json!({"enabled": false, "keepalive": 25, "tunneladdress": ["10.0.0.2/32", "fd00::2/128"]})
        .as_object()
        .unwrap()
        .clone();
    let out = svc.update(KindId::of("wireguard.client"), UUID, patch, false, &yes()).await.unwrap();
    let body = api.last_write().body.clone().unwrap();
    assert_eq!(body["client"]["enabled"], "0");
    assert_eq!(body["client"]["keepalive"], "25");
    assert_eq!(body["client"]["tunneladdress"], "10.0.0.2/32,fd00::2/128");
    let enabled = out.changes.iter().find(|c| c.field == "enabled").unwrap();
    assert_eq!(enabled.after, "0", "le diff montre exactement ce qui est envoyé");
    let bad = json!({"name": {"nested": 1}}).as_object().unwrap().clone();
    assert!(matches!(
        svc.update(KindId::of("wireguard.client"), UUID, bad, true, &yes()).await,
        Err(ServiceError::InvalidInput(_))
    ));
}

#[tokio::test]
async fn create_normalizes_values() {
    let api = FakeApi::new().on("wireguard/client/add_client", json!({"result": "saved", "uuid": "n"}));
    let (svc, api, _) = service(api, true);
    let item = json!({"name": "p", "enabled": true, "servers": ["s1", "s2"]}).as_object().unwrap().clone();
    svc.create(KindId::of("wireguard.client"), item, false, &yes()).await.unwrap();
    assert_eq!(
        api.last_write().body.clone().unwrap(),
        json!({"client": {"name": "p", "enabled": "1", "servers": "s1,s2"}})
    );
}

fn alias() -> Value {
    json!({"alias": {
        "name": "IOT",
        "type": {"host": {"value": "Host(s)", "selected": 1}, "network": {"value": "Network(s)", "selected": 0}},
        "content": {"10.0.0.1": {"value": "10.0.0.1", "selected": 1}, "10.0.0.2": {"value": "10.0.0.2", "selected": 1}}
    }})
}

#[tokio::test]
async fn firewall_alias_content_uses_newlines() {
    let api = FakeApi::new()
        .on(&format!("firewall/alias/get_item/{UUID}"), alias())
        .on(&format!("firewall/alias/set_item/{UUID}"), json!({"result": "saved"}));
    let (svc, api, _) = service(api, true);
    let shown = svc.get(KindId::of("firewall.alias"), UUID, false).await.unwrap();
    assert_eq!(shown["content"], "10.0.0.1\n10.0.0.2");
    // Renvoyer la valeur lue : aucun changement.
    let same = json!({"content": shown["content"]}).as_object().unwrap().clone();
    assert!(svc.update(KindId::of("firewall.alias"), UUID, same, false, &yes()).await.unwrap().changes.is_empty());
    // Liste : jointe par retour ligne.
    let patch = json!({"content": ["10.0.0.1", "10.0.0.2", "10.0.0.3"]}).as_object().unwrap().clone();
    svc.update(KindId::of("firewall.alias"), UUID, patch, false, &yes()).await.unwrap();
    assert_eq!(api.last_write().body.clone().unwrap()["alias"]["content"], "10.0.0.1\n10.0.0.2\n10.0.0.3");
}

#[tokio::test]
async fn masked_placeholders_are_not_written_back() {
    let api = FakeApi::new()
        .on(&format!("wireguard/client/get_client/{UUID}"), wg_client())
        .on(&format!("wireguard/client/set_client/{UUID}"), json!({"result": "saved"}));
    let (svc, api, _) = service(api, true);
    let patch = json!({"psk": "<set>", "name": "phone2"}).as_object().unwrap().clone();
    let out = svc.update(KindId::of("wireguard.client"), UUID, patch, false, &yes()).await.unwrap();
    assert_eq!(out.ignored_fields, vec!["psk"]);
    let body = api.last_write().body.clone().unwrap();
    assert!(body["client"].get("psk").is_none());
}

#[tokio::test]
async fn dry_run_secret_always_reported_changed() {
    let api = FakeApi::new().on(&format!("wireguard/client/get_client/{UUID}"), wg_client());
    let (svc, _, _) = service(api, false);
    let same = json!({"psk": "OLD"}).as_object().unwrap().clone();
    let other = json!({"psk": "NEW"}).as_object().unwrap().clone();
    let a = svc.update(KindId::of("wireguard.client"), UUID, same, true, &yes()).await.unwrap();
    let b = svc.update(KindId::of("wireguard.client"), UUID, other, true, &yes()).await.unwrap();
    assert_eq!(a.changes, b.changes, "pas d'oracle d'égalité");
    assert_eq!(a.changes.len(), 1);
}

#[tokio::test]
async fn reference_backup_spans_pending_writes_and_resets_after_apply() {
    let api = FakeApi::new()
        .on(&format!("kea/dhcpv4/get_reservation/{UUID}"), reservation())
        .on(&format!("kea/dhcpv4/set_reservation/{UUID}"), json!({"result": "saved"}))
        .on("kea/dhcpv4/add_reservation", json!({"result": "saved", "uuid": "n"}))
        .on("kea/service/reconfigure", json!({"status": "ok"}));
    let (svc, api, backups) = service(api, true);
    let patch = || json!({"description": "x"}).as_object().unwrap().clone();
    let w1 = svc.update(KindId::of("kea.reservation"), UUID, patch(), false, &yes()).await.unwrap();
    let w2 = svc.create(KindId::of("kea.subnet"), patch(), false, &yes()).await;
    assert!(w2.is_err(), "pas de réponse programmée pour add_subnet");
    let w3 = svc.create(KindId::of("kea.reservation"), patch(), false, &yes()).await.unwrap();
    // La collection relue à l'apply contient l'objet créé : pas de dérive.
    api.set("kea/dhcpv4/search_reservation", json!({"rows": [{"uuid": "n", "description": "x"}], "total": 1}));
    assert_eq!(w1.reference_backup.as_ref().unwrap().file, "mem-1");
    assert_eq!(w3.backup.as_ref().unwrap().file, "mem-3");
    assert_eq!(w3.reference_backup.as_ref().unwrap().file, "mem-1", "même service Kea : même référence");
    let applied = svc.apply(KindId::of("kea.reservation"), &yes()).await.unwrap();
    assert_eq!(applied.reference_backup.unwrap().file, "mem-1");
    assert!(backups.pinned.lock().unwrap().is_empty(), "référence rendue à la rotation après apply");
    let w4 = svc.update(KindId::of("kea.reservation"), UUID, patch(), false, &yes()).await.unwrap();
    assert_eq!(w4.reference_backup.unwrap().file, w4.backup.unwrap().file, "nouvelle référence après apply");
}

#[tokio::test]
async fn failed_reconfigure_cites_reference_backup() {
    let api = FakeApi::new()
        .on(&format!("kea/dhcpv4/get_reservation/{UUID}"), reservation())
        .on(&format!("kea/dhcpv4/set_reservation/{UUID}"), json!({"result": "saved"}))
        .on("kea/service/reconfigure", json!({"result": "failed"}));
    let (svc, api, _) = service(api, true);
    let patch = json!({"description": "x"}).as_object().unwrap().clone();
    svc.update(KindId::of("kea.reservation"), UUID, patch, false, &yes()).await.unwrap();
    let err = svc.apply(KindId::of("kea.reservation"), &yes()).await.unwrap_err();
    assert!(err.to_string().contains("mem-1"), "{err}");
    let json = err.to_json();
    assert_eq!(json["reference_backup"], "mem-1");
    // Apply refusé par OPNsense : l'écriture est défaite (pre-image rejouée), puis Kea est relancé ; la relance
    // échoue aussi ici (réponse programmée) : le service a pu rester arrêté.
    assert_eq!(json["status"], "service_maybe_stopped");
    assert_eq!(api.paths().iter().filter(|p| p.ends_with("kea/service/reconfigure")).count(), 2, "relance");
    assert_eq!(json["mutations"][0]["rollback"]["status"], "rolled_back");
    let posts: Vec<String> = api.paths().into_iter().filter(|p| p.contains("set_reservation")).collect();
    assert_eq!(posts.len(), 2, "écriture puis rejeu de la pre-image");
    // Tout est défait : plus de référence ni d'écriture en attente.
    let err2 = svc.apply(KindId::of("kea.reservation"), &yes()).await.unwrap_err();
    assert!(err2.to_string().contains("aucune sauvegarde de référence"), "{err2}");
}

/// Confirmeur qui tente une écriture concurrente pendant la question : elle doit attendre le verrou.
struct RacingConfirmer {
    svc: Arc<OpnsenseService>,
    blocked: Mutex<Option<bool>>,
}

#[async_trait]
impl Confirmer for RacingConfirmer {
    async fn confirm(&self, _message: &str) -> Confirmation {
        let item = json!({"name": "x"}).as_object().unwrap().clone();
        let race = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            self.svc.create(KindId::of("firewall.alias"), item, false, &yes()),
        )
        .await;
        *self.blocked.lock().unwrap() = Some(race.is_err());
        Confirmation::Declined
    }
}

#[tokio::test]
async fn write_lock_is_held_during_confirmation() {
    let api = Arc::new(
        FakeApi::new()
            .on("core/backup/download/this", json!(XML))
            .on("firewall/alias/add_item", json!({"result": "saved"})),
    );
    let svc = Arc::new(OpnsenseService::new(
        api.clone(),
        Arc::new(MemoryBackupStore::default()),
        ServicePolicy { allow_writes: true, redact_pubkeys: false },
    ));
    let racer = RacingConfirmer { svc: svc.clone(), blocked: Mutex::new(None) };
    assert!(matches!(svc.apply(KindId::of("firewall.rule"), &racer).await, Err(ServiceError::Declined)));
    assert_eq!(*racer.blocked.lock().unwrap(), Some(true), "l'écriture concurrente attend la décision");
    assert!(api.calls().is_empty());
}

#[tokio::test]
async fn delete_host_override_warns_about_cascading_aliases() {
    let api = FakeApi::new()
        .on(&format!("unbound/settings/get_host_override/{UUID}"), json!({"host": {"hostname": "nas", "domain": "lan"}}))
        .on(
            "unbound/settings/search_host_alias",
            json!({"rows": [{"uuid": "a1", "host": UUID}, {"uuid": "a2", "host": UUID}, {"uuid": "a3", "host": "other"}], "total": 3}),
        )
        .on("unbound/settings/get_host_alias/a1", json!({"alias": {"host": UUID, "hostname": "files"}}))
        .on("unbound/settings/get_host_alias/a2", json!({"alias": {"host": UUID, "hostname": "media"}}));
    let (svc, _, _) = service(api, true);
    let no = ScriptedConfirmer::new(Confirmation::Declined);
    let _ = svc.delete(KindId::of("unbound.host_override"), UUID, &no).await;
    let msg = no.asked.lock().unwrap()[0].clone();
    assert!(msg.contains("2 objet(s) unbound.settings.host_alias") && msg.contains("cascade"), "{msg}");
}

#[tokio::test]
async fn delete_aborts_when_object_changed_during_confirmation() {
    struct Mutating(Arc<FakeApi>);
    #[async_trait]
    impl Confirmer for Mutating {
        async fn confirm(&self, _: &str) -> Confirmation {
            self.0.set(&format!("kea/dhcpv4/get_reservation/{UUID}"), json!({"reservation": {"hostname": "autre"}}));
            Confirmation::Approved
        }
    }
    let api = FakeApi::new()
        .on(&format!("kea/dhcpv4/get_reservation/{UUID}"), reservation())
        .on(&format!("kea/dhcpv4/del_reservation/{UUID}"), json!({"result": "deleted"}));
    let (svc, api, backups) = service(api, true);
    let err = svc.delete(KindId::of("kea.reservation"), UUID, &Mutating(api.clone())).await.unwrap_err();
    assert!(matches!(err, ServiceError::ConcurrentModification { .. }), "{err}");
    assert!(!api.paths().iter().any(|p| p.contains("del_")));
    assert!(backups.stored.lock().unwrap().is_empty());
}

#[tokio::test]
async fn critical_updates_and_disabling_toggles_need_confirmation() {
    let api = FakeApi::new()
        .on(&format!("kea/dhcpv4/get_subnet/{UUID}"), json!({"subnet4": {"subnet": "10.0.3.0/24", "description": ""}}))
        .on(&format!("wireguard/client/get_client/{UUID}"), wg_client())
        .on(&format!("wireguard/server/get_server/{UUID}"), json!({"server": {"name": "wg0"}}));
    let (svc, api, _) = service(api, true);
    let no = ScriptedConfirmer::new(Confirmation::Declined);
    let patch = json!({"description": "LAN"}).as_object().unwrap().clone();
    assert!(matches!(svc.update(KindId::of("kea.subnet"), UUID, patch, false, &no).await, Err(ServiceError::Declined)));
    assert!(matches!(
        svc.toggle(KindId::of("wireguard.client"), UUID, Some(false), &no).await,
        Err(ServiceError::Declined)
    ));
    assert!(matches!(svc.toggle(KindId::of("wireguard.client"), UUID, None, &no).await, Err(ServiceError::Declined)));
    assert!(matches!(
        svc.toggle(KindId::of("wireguard.server"), UUID, Some(true), &no).await,
        Err(ServiceError::Declined)
    ));
    assert_eq!(no.asked.lock().unwrap().len(), 4);
    assert!(api.paths().iter().all(|p| p.starts_with("GET") && !p.contains("backup")));
    // Activer un pair ordinaire : pas de question.
    let api = FakeApi::new()
        .on(&format!("wireguard/client/get_client/{UUID}"), wg_client())
        .on(&format!("wireguard/client/toggle_client/{UUID}/1"), json!({"result": "Enabled"}));
    let (svc, _, _) = service(api, true);
    svc.toggle(KindId::of("wireguard.client"), UUID, Some(true), &no).await.unwrap();
}

#[tokio::test]
async fn system_rules_are_refused_explicitly() {
    let api = FakeApi::new()
        .on("firewall/filter/get_rule/lockout_1", json!([]))
        .on(
            "firewall/filter/search_rule",
            json!({"rows": [{"uuid": "lockout_1", "description": "anti-lockout", "is_automatic": true}], "total": 1}),
        )
        .on(&format!("firewall/filter/get_rule/{UUID}"), json!({"rule": {"description": "x", "legacy": "1"}}));
    let (svc, api, backups) = service(api, true);
    let err = svc.toggle(KindId::of("firewall.rule"), "lockout_1", Some(false), &yes()).await.unwrap_err();
    assert!(err.to_string().contains("lecture seule"), "{err}");
    let patch = json!({"description": "y"}).as_object().unwrap().clone();
    let err = svc.update(KindId::of("firewall.rule"), UUID, patch, true, &yes()).await.unwrap_err();
    assert!(err.to_string().contains("lecture seule"), "{err}");
    let err = svc.delete(KindId::of("firewall.rule"), UUID, &yes()).await.unwrap_err();
    assert!(err.to_string().contains("lecture seule"), "{err}");
    assert!(backups.stored.lock().unwrap().is_empty());
    assert!(!api.paths().iter().any(|p| p.contains("toggle_rule") || p.contains("set_rule") || p.contains("del_rule")));
}

#[tokio::test]
async fn firewall_rule_scope_filters_then_paginates_locally() {
    let rows: Vec<Value> = (1..=5)
        .map(|i| json!({"uuid": format!("u{i}"), "description": format!("r{i}")}))
        .chain([json!({"uuid": "auto", "is_automatic": true})])
        .collect();
    let api = FakeApi::new().on("firewall/filter/search_rule", json!({"rows": rows, "total": "6"}));
    let (svc, api, _) = service(api, false);
    let opts = SearchOptions { page: Some(2), rows: Some(2), ..Default::default() };
    let page = svc.search(KindId::of("firewall.rule"), &opts).await.unwrap();
    assert_eq!(page.total, 5);
    assert_eq!(page.rows.iter().map(|r| r["uuid"].clone()).collect::<Vec<_>>(), vec![json!("u3"), json!("u4")]);
    assert_eq!(page.hidden_rows, 1);
    assert!(!page.truncated);
    let body = api.calls()[0].body.clone().unwrap();
    assert_eq!((body["current"].clone(), body["rowCount"].clone()), (json!(1), json!(50)));
    // total serveur au-delà de ce qui a été chargé : signalé
    let api = FakeApi::new().on("firewall/filter/search_rule", json!({"rows": [], "total": 900}));
    let (svc, _, _) = service(api, false);
    assert!(svc.search(KindId::of("firewall.rule"), &SearchOptions::default()).await.unwrap().truncated);
}

/// Observateur qui enregistre progression et événements.
#[derive(Default)]
struct Recorder {
    progress: Mutex<Vec<(u32, u32, String)>>,
    events: Mutex<Vec<(EventLevel, String)>>,
}

#[async_trait]
impl ProgressSink for Recorder {
    async fn progress(&self, done: u32, total: u32, message: &str) {
        self.progress.lock().unwrap().push((done, total, message.into()));
    }
    async fn event(&self, level: EventLevel, message: &str) {
        self.events.lock().unwrap().push((level, message.into()));
    }
}

impl Recorder {
    fn assert_monotonic_and_complete(&self) {
        let p = self.progress.lock().unwrap().clone();
        assert!(!p.is_empty());
        assert!(p.windows(2).all(|w| w[0].0 < w[1].0), "progression strictement croissante : {p:?}");
        let (done, total, _) = p.last().unwrap();
        assert_eq!(done, total, "terminée : {p:?}");
    }
    fn texts(&self) -> String {
        let p = self.progress.lock().unwrap().iter().map(|(_, _, m)| m.clone()).collect::<Vec<_>>().join("\n");
        let e = self.events.lock().unwrap().iter().map(|(_, m)| m.clone()).collect::<Vec<_>>().join("\n");
        format!("{p}\n{e}")
    }
}

#[tokio::test]
async fn firewall_apply_reports_steps_and_probes() {
    let (svc, _, _) = service(firewall_api(), true);
    let rec = Recorder::default();
    let out = svc.apply_observed(KindId::of("firewall.rule"), &yes(), &rec).await.unwrap();
    assert_eq!(out.status, "applied");
    rec.assert_monotonic_and_complete();
    let p = rec.progress.lock().unwrap().clone();
    assert_eq!(p[0].1, 6, "confirmation, sauvegarde, rechargement + 3 sondes");
    let events = rec.events.lock().unwrap().clone();
    assert_eq!(events[0].0, EventLevel::Info);
    assert!(events[0].1.contains("mem-1"), "nom de la sauvegarde : {events:?}");
    assert_eq!(events.last().unwrap().0, EventLevel::Notice);
    assert!(!rec.texts().contains("<opnsense"), "jamais de contenu de config.xml");
}

#[tokio::test]
async fn firewall_apply_lost_api_reports_each_probe_and_warns() {
    let (svc, _, _) = service(firewall_api().on_error("core/system/status", "timeout"), true);
    let rec = Recorder::default();
    let out = svc.apply_observed(KindId::of("firewall.rule"), &yes(), &rec).await.unwrap();
    assert_eq!(out.status, "api_unreachable");
    rec.assert_monotonic_and_complete();
    let p = rec.progress.lock().unwrap().clone();
    assert_eq!(p.iter().filter(|(_, _, m)| m.contains("sonde")).count(), 3, "{p:?}");
    assert_eq!(rec.events.lock().unwrap().last().unwrap().0, EventLevel::Warning);
}

#[tokio::test]
async fn declined_apply_reports_nothing() {
    let (svc, _, _) = service(firewall_api(), true);
    let rec = Recorder::default();
    let never = ScriptedConfirmer::new(Confirmation::Declined);
    assert!(svc.apply_observed(KindId::of("firewall.rule"), &never, &rec).await.is_err());
    assert!(rec.progress.lock().unwrap().is_empty());
    assert!(rec.events.lock().unwrap().is_empty());
}

#[tokio::test]
async fn reconfigure_apply_reports_confirmation_backup_and_apply() {
    let (svc, _, _) = service(FakeApi::new().on("kea/service/reconfigure", json!({"status": "ok"})), true);
    let rec = Recorder::default();
    svc.apply_observed(KindId::of("kea.reservation"), &yes(), &rec).await.unwrap();
    rec.assert_monotonic_and_complete();
    let p = rec.progress.lock().unwrap().clone();
    assert_eq!(p.iter().map(|(d, t, _)| (*d, *t)).collect::<Vec<_>>(), vec![(1, 3), (2, 3), (3, 3)]);
}

#[tokio::test]
async fn reconfigure_apply_failure_is_reported_as_error_event() {
    let api = FakeApi::new().on_error("kea/service/reconfigure", "connexion coupée");
    let (svc, _, _) = service(api, true);
    let rec = Recorder::default();
    assert!(svc.apply_observed(KindId::of("kea.reservation"), &yes(), &rec).await.is_err());
    assert_eq!(rec.events.lock().unwrap().last().unwrap().0, EventLevel::Error);
}

#[tokio::test]
async fn delete_reports_four_steps() {
    let api = FakeApi::new()
        .on(&format!("kea/dhcpv4/get_reservation/{UUID}"), reservation())
        .on(&format!("kea/dhcpv4/del_reservation/{UUID}"), json!({"result": "deleted"}));
    let (svc, _, _) = service(api, true);
    let rec = Recorder::default();
    svc.delete_observed(KindId::of("kea.reservation"), UUID, &yes(), &rec).await.unwrap();
    rec.assert_monotonic_and_complete();
    assert_eq!(rec.progress.lock().unwrap().len(), 4);
    let events = rec.events.lock().unwrap().clone();
    assert_eq!(events.iter().map(|(l, _)| *l).collect::<Vec<_>>(), vec![EventLevel::Info, EventLevel::Notice]);
    assert!(!rec.texts().contains("aa:bb:cc"), "pas de contenu d'objet dans le journal");
}

/// Confirmation transmise hors bande (MRTR) : chaque opération confirmée s'arrête avant tout effet de bord.
#[tokio::test]
async fn deferred_confirmation_stops_every_operation_without_side_effects() {
    let api = firewall_api()
        .on(&format!("kea/dhcpv4/get_reservation/{UUID}"), reservation())
        .on(&format!("wireguard/client/get_client/{UUID}"), wg_client())
        .on("kea/service/reconfigure", json!({"status": "ok"}))
        .on("core/service/stop/unbound", json!({"result": "ok"}));
    let (svc, api, backups) = service(api, true);
    let later = ScriptedConfirmer::new(Confirmation::Deferred);
    let pending = |r: Result<(), ServiceError>| assert!(matches!(r, Err(ServiceError::ConfirmationPending)), "{r:?}");
    pending(svc.delete(KindId::of("kea.reservation"), UUID, &later).await.map(drop));
    pending(svc.toggle(KindId::of("wireguard.client"), UUID, Some(false), &later).await.map(drop));
    pending(svc.apply(KindId::of("firewall.rule"), &later).await.map(drop));
    pending(svc.apply(KindId::of("kea.reservation"), &later).await.map(drop));
    pending(svc.service_control("unbound", None, ServiceAction::Stop, &later).await.map(drop));
    assert_eq!(later.asked.lock().unwrap().len(), 5, "une question par opération");
    assert!(backups.stored.lock().unwrap().is_empty(), "aucune sauvegarde");
    assert!(api.paths().iter().all(|p| p.starts_with("GET")), "aucune écriture : {:?}", api.paths());
}

// ---------- registre générique (kinds générés), api_search, action ----------

#[tokio::test]
async fn dnat_toggle_is_inverted() {
    let path = format!("firewall/d_nat/get_rule/{UUID}");
    let api = FakeApi::new()
        .on(&path, json!({"rule": {"descr": "ssh", "disabled": "0"}}))
        .on(&format!("firewall/d_nat/toggle_rule/{UUID}/1"), json!({"result": "Disabled"}))
        .on(&format!("firewall/d_nat/toggle_rule/{UUID}/0"), json!({"result": "Enabled"}));
    let (svc, api, _) = service(api, true);
    let kind = KindId::of("firewall.d_nat");
    svc.toggle(kind, UUID, Some(false), &yes()).await.unwrap();
    // déjà désactivée : aucune écriture
    api.set(&path, json!({"rule": {"descr": "ssh", "disabled": "1"}}));
    let out = svc.toggle(kind, UUID, Some(false), &yes()).await.unwrap();
    assert!(out.next_step.contains("déjà désactivé"), "{}", out.next_step);
    svc.toggle(kind, UUID, Some(true), &yes()).await.unwrap();
    let posts: Vec<String> = api.paths().into_iter().filter(|p| p.contains("toggle_rule")).collect();
    // désactiver = disabled=1 ; activer = disabled=0
    assert_eq!(
        posts,
        vec![format!("POST firewall/d_nat/toggle_rule/{UUID}/1"), format!("POST firewall/d_nat/toggle_rule/{UUID}/0")]
    );
}

#[tokio::test]
async fn critical_kind_creation_needs_confirmation() {
    let api = FakeApi::new().on("firewall/d_nat/add_rule", json!({"result": "saved", "uuid": UUID}));
    let (svc, api, backups) = service(api, true);
    let mut item = Map::new();
    item.insert("descr".into(), json!("web"));
    let no = ScriptedConfirmer::new(Confirmation::Declined);
    let err = svc.create(KindId::of("firewall.d_nat.rule"), item.clone(), false, &no).await.unwrap_err();
    assert!(matches!(err, ServiceError::Declined));
    assert!(api.calls().is_empty() && backups.stored.lock().unwrap().is_empty(), "rien avant l'accord");
    assert!(no.asked.lock().unwrap()[0].contains("OPÉRATION SENSIBLE"));
    // dry_run : jamais de confirmation
    svc.create(KindId::of("firewall.d_nat.rule"), item.clone(), true, &no).await.unwrap();
    let out = svc.create(KindId::of("firewall.d_nat.rule"), item, false, &yes()).await.unwrap();
    assert_eq!(out.kind, "firewall.d_nat.rule");
    assert!(out.next_step.contains("recharge tout le pare-feu"));
    // non critique : pas de question
    let api = FakeApi::new().on("kea/dhcpv4/add_reservation", json!({"result": "saved", "uuid": UUID}));
    let (svc, _, _) = service(api, true);
    let never = ScriptedConfirmer::new(Confirmation::Declined);
    let mut r = Map::new();
    r.insert("hostname".into(), json!("tv"));
    svc.create(KindId::of("kea.reservation"), r, false, &never).await.unwrap();
    assert!(never.asked.lock().unwrap().is_empty());
}

#[tokio::test]
async fn generated_plugin_kind_masks_model_secrets() {
    // nut : champ « password » ; haproxy user : PasswordField
    let kind = KindId::all().find(|k| k.spec().group == "plugins" && !k.spec().secret_fields.is_empty()).unwrap();
    let spec = kind.spec();
    let secret = spec.secret_fields[0].rsplit('.').next().unwrap().to_owned();
    let search = spec.search_path().unwrap().to_string();
    let api = FakeApi::new().on(&search, json!({"rows": [{"uuid": "u", secret.as_str(): "hunter2"}], "total": 1}));
    let (svc, _, _) = service(api, false);
    let page = svc.search(kind, &SearchOptions::default()).await.unwrap();
    assert_eq!(page.rows[0][secret.as_str()], json!("<set>"), "{}", spec.id);
}

#[tokio::test]
async fn kind_without_action_is_explicit() {
    let api = FakeApi::new();
    let (svc, _, _) = service(api, true);
    // dnsmasq : pas de toggle
    let err = svc.toggle(KindId::of("dnsmasq.host"), UUID, Some(true), &yes()).await.unwrap_err();
    assert!(err.to_string().contains("toggle"), "{err}");
    // pas d'apply : erreur explicite, aucun appel
    let err = svc.apply(KindId::of("firewall.category"), &yes()).await.unwrap_err();
    assert!(err.to_string().contains("rien à appliquer"), "{err}");
}

#[tokio::test]
async fn api_search_pages_by_fifty_with_filters_and_redaction() {
    let rows: Vec<Value> = (0..50).map(|i| json!({"id": i, "secret": "s"})).collect();
    let api = FakeApi::new().on("diagnostics/log/core/system", json!({"rows": rows, "total": 120}));
    let (svc, api, _) = service(api, false);
    let mut filters = Map::new();
    filters.insert("severity".into(), json!(["error", "warning"]));
    let opts = SearchOptions { rows: Some(60), ..Default::default() };
    let page = svc.api_search("diagnostics/log/core/system", &opts, &filters).await.unwrap();
    assert_eq!(page.total, 120);
    assert_eq!(page.rows.len(), 60);
    assert_eq!(page.rows[0]["secret"], json!("<set>"));
    let calls = api.calls();
    assert_eq!(calls.len(), 2, "deux pages serveur de 50");
    let body = calls[0].body.clone().unwrap();
    assert_eq!(body["rowCount"], json!(50));
    assert_eq!(body["severity"], json!(["error", "warning"]));
}

#[tokio::test]
async fn api_search_refuses_writes_and_bad_filters() {
    let (svc, api, _) = service(FakeApi::new(), true);
    let opts = SearchOptions::default();
    for p in ["kea/dhcpv4/add_reservation", "auth/user/add", "diagnostics/log/core/system/clear", "core/system/reboot"]
    {
        assert!(svc.api_search(p, &opts, &Map::new()).await.is_err(), "{p}");
    }
    let mut bad = Map::new();
    bad.insert("rowCount".into(), json!(5000));
    assert!(svc.api_search("unbound/settings/search_forward", &opts, &bad).await.is_err());
    let mut nested = Map::new();
    nested.insert("x".into(), json!({"a": 1}));
    assert!(svc.api_search("unbound/settings/search_forward", &opts, &nested).await.is_err());
    assert!(api.calls().is_empty());
}

#[tokio::test]
async fn action_forbidden_and_dry_run_never_call_opnsense() {
    let (svc, api, backups) = service(FakeApi::new(), true);
    for p in ["core/system/halt", "core/defaults/reset", "diagnostics/log/core/system/clear", "core/service/stop/sshd"]
    {
        let err = svc.action(p, None, false, &yes()).await.unwrap_err();
        assert!(matches!(err, ServiceError::InvalidInput(_)), "{p}: {err}");
    }
    let out = svc.action("diagnostics/firewall/flush_states", None, true, &yes()).await.unwrap();
    assert_eq!(out.risk, ActionRisk::Critical);
    assert!(out.dry_run);
    // CRUD d'un kind : renvoi vers l'outil dédié
    let err = svc.action("kea/dhcpv4/del_reservation/x", None, false, &yes()).await.unwrap_err();
    assert!(err.to_string().contains("delete"), "{err}");
    assert!(api.calls().is_empty() && backups.stored.lock().unwrap().is_empty());
}

#[tokio::test]
async fn action_confirmed_takes_backup_then_posts_body() {
    let api = FakeApi::new().on("diagnostics/firewall/kill_states", json!({"result": "ok", "dropped_states": 3}));
    let (svc, api, backups) = service(api, true);
    let no = ScriptedConfirmer::new(Confirmation::Declined);
    let mut body = Map::new();
    body.insert("filter".into(), json!("192.168.1.10"));
    assert!(matches!(
        svc.action("diagnostics/firewall/kill_states", Some(body.clone()), false, &no).await,
        Err(ServiceError::Declined)
    ));
    assert!(api.calls().is_empty(), "rien avant l'accord");
    let out = svc.action("diagnostics/firewall/kill_states", Some(body), false, &yes()).await.unwrap();
    assert_eq!(out.risk, ActionRisk::Confirm);
    assert!(out.backup.is_some());
    assert_eq!(backups.stored.lock().unwrap().len(), 1);
    let post = api.calls().into_iter().find(|c| c.path == "diagnostics/firewall/kill_states").unwrap();
    assert_eq!(post.method, "POST");
    assert_eq!(post.body.unwrap()["filter"], json!("192.168.1.10"));
}

#[tokio::test]
async fn action_confirmation_lists_pending_writes() {
    let api = FakeApi::new()
        .on(&format!("kea/dhcpv4/get_reservation/{UUID}"), reservation())
        .on(&format!("kea/dhcpv4/set_reservation/{UUID}"), json!({"result": "saved"}))
        .on("diagnostics/firewall/kill_states", json!({"result": "ok"}));
    let (svc, _, _) = service(api, true);
    let patch = json!({"description": "x"}).as_object().unwrap().clone();
    svc.update(KindId::of("kea.reservation"), UUID, patch, false, &yes()).await.unwrap();
    let confirm = ScriptedConfirmer::new(Confirmation::Approved);
    let body = json!({"filter": "192.168.1.10"}).as_object().unwrap().clone();
    let out = svc.action("diagnostics/firewall/kill_states", Some(body), false, &confirm).await.unwrap();
    assert_eq!(out.pending_targets.len(), 1);
    assert_eq!(out.pending_targets[0].target, "kea/service/reconfigure");
    let asked = confirm.asked.lock().unwrap();
    assert!(asked[0].contains("kea/service/reconfigure (1 écriture(s)"), "{asked:?}");
}

#[tokio::test]
async fn action_without_risk_skips_confirmation_but_needs_writes() {
    let api = FakeApi::new().on("core/firmware/check", json!({"status": "ok"}));
    let (svc, _, _) = service(api, false);
    assert!(matches!(svc.action("core/firmware/check", None, false, &yes()).await, Err(ServiceError::WritesDisabled)));
    let api = FakeApi::new().on("core/firmware/check", json!({"status": "ok"}));
    let (svc, _, backups) = service(api, true);
    let never = ScriptedConfirmer::new(Confirmation::Declined);
    let out = svc.action("core/firmware/check", None, false, &never).await.unwrap();
    assert_eq!(out.risk, ActionRisk::None);
    assert!(never.asked.lock().unwrap().is_empty());
    assert!(backups.stored.lock().unwrap().is_empty());
}

#[tokio::test]
async fn critical_apply_uses_reinforced_message() {
    let api = FakeApi::new().on("routes/routes/reconfigure", json!({"status": "ok"}));
    let (svc, _, _) = service(api, true);
    let no = ScriptedConfirmer::new(Confirmation::Declined);
    let _ = svc.apply(KindId::of("routes.static"), &no).await;
    assert!(no.asked.lock().unwrap()[0].starts_with("OPÉRATION CRITIQUE"));
}

// ---------- retours des tests réels en lecture seule (26.7.11) ----------

/// Recherche marquée GET seulement par le catalogue : POST refusé par OPNsense (405), pages servies en GET.
#[derive(Default)]
struct GetOnlySearch {
    queries: Mutex<Vec<Vec<(String, String)>>>,
}

#[async_trait]
impl OpnsenseApi for GetOnlySearch {
    async fn get(&self, path: &ApiPath) -> Result<Value, ApiError> {
        self.get_query(path, &[]).await
    }
    async fn get_query(&self, _path: &ApiPath, query: &[(String, String)]) -> Result<Value, ApiError> {
        self.queries.lock().unwrap().push(query.to_vec());
        Ok(json!({"rows": [{"uuid": "r1", "description": "web"}], "total": 1}))
    }
    async fn post(&self, _path: &ApiPath, _body: Option<&Value>) -> Result<Value, ApiError> {
        Err(ApiError::Http { status: 405, message: "Method Not Allowed".into() })
    }
    async fn download(&self, _path: &ApiPath) -> Result<Vec<u8>, ApiError> {
        Ok(vec![])
    }
}

#[tokio::test]
async fn api_search_accepts_searches_the_catalog_marks_get_only() {
    // point 1 : firewall/filter/search_rule et unbound/overview/search_queries passent par api_search (POST)
    let api = FakeApi::new().on("firewall/filter/search_rule", json!({"rows": [{"uuid": "r1"}], "total": 1})).on(
        "unbound/overview/search_queries",
        json!({"rows": [{"client": "10.0.0.5", "domain": "example.org"}], "total": 1}),
    );
    let (svc, api, _) = service(api, false);
    for path in ["firewall/filter/search_rule", "unbound/overview/search_queries"] {
        let page = svc.api_search(path, &SearchOptions::default(), &Map::new()).await.unwrap();
        assert_eq!(page.rows.len(), 1, "{path}");
        assert_eq!(page.rows_per_page, 50);
    }
    let calls = api.calls();
    assert!(
        calls
            .iter()
            .all(|c| c.method == crate::opnsense::fake::POST_READ && c.body.as_ref().unwrap()["rowCount"] == 50),
        "{calls:?}"
    );
    // point 6 : le journal des requêtes DNS est lisible, par pages de 50
    assert_eq!(calls[1].path, "unbound/overview/search_queries");
}

#[tokio::test]
async fn api_search_falls_back_to_get_when_post_is_refused() {
    let api = Arc::new(GetOnlySearch::default());
    let svc = OpnsenseService::new(
        api.clone(),
        Arc::new(MemoryBackupStore::default()),
        ServicePolicy { allow_writes: false, redact_pubkeys: false },
    );
    let opts = SearchOptions { phrase: Some("web".into()), ..Default::default() };
    let page = svc.api_search("firewall/filter/search_rule", &opts, &Map::new()).await.unwrap();
    assert_eq!(page.rows[0]["uuid"], "r1");
    let q = api.queries.lock().unwrap().clone();
    assert_eq!(q.len(), 1);
    // B1 : `searchRecordsetBase` ignore la phrase en GET : elle n'est pas envoyée mais appliquée localement
    for kv in [("current", "1"), ("rowCount", "50"), ("searchPhrase", "")] {
        assert!(q[0].contains(&(kv.0.to_owned(), kv.1.to_owned())), "{kv:?} absent de {:?}", q[0]);
    }
    let other = SearchOptions { phrase: Some("absent".into()), ..Default::default() };
    let page = svc.api_search("firewall/filter/search_rule", &other, &Map::new()).await.unwrap();
    assert!(page.rows.is_empty() && page.total == 0, "{:?}", page.rows);
    // filtres ignorés en GET : refusés plutôt que des lignes non filtrées présentées comme filtrées
    let filters = json!({"category": "x"}).as_object().unwrap().clone();
    let err = svc.api_search("firewall/filter/search_rule", &SearchOptions::default(), &filters).await.unwrap_err();
    assert!(err.to_string().contains("ignore les filtres en GET"), "{err}");
    // pas de repli pour une recherche que le catalogue sait POST
    let err = svc.api_search("unbound/settings/search_forward", &opts, &Map::new()).await.unwrap_err();
    assert!(err.to_string().contains("405"), "{err}");
}

#[tokio::test]
async fn api_get_sends_whitelisted_query_and_never_a_question_mark() {
    // point 2 : paramètre query séparé, liste blanche, limit 50 par défaut sur les journaux
    let api = FakeApi::new()
        .on("diagnostics/firewall/log", json!([{"rid": "x", "action": "block"}]))
        .on("firewall/filter/search_rule", json!({"rows": [], "total": 0}))
        .on("core/system/status", json!({"ok": 1}));
    let (svc, api, _) = service(api, false);
    let q = |v: Value| v.as_object().unwrap().clone();
    svc.api_get("diagnostics/firewall/log", &Map::new()).await.unwrap();
    svc.api_get("diagnostics/firewall/log", &q(json!({"limit": 10, "digest": "abc123"}))).await.unwrap();
    svc.api_get("firewall/filter/search_rule", &q(json!({"current": 3}))).await.unwrap();
    svc.api_get("core/system/status", &Map::new()).await.unwrap();
    let pairs = |v: &[(&str, &str)]| v.iter().map(|(a, b)| ((*a).to_owned(), (*b).to_owned())).collect::<Vec<_>>();
    let sent = api.queries.lock().unwrap().clone();
    assert_eq!(sent[0], ("diagnostics/firewall/log".into(), pairs(&[("limit", "50")])));
    assert_eq!(sent[1].1, pairs(&[("digest", "abc123"), ("limit", "10")]));
    assert_eq!(sent[2].1, pairs(&[("current", "3"), ("rowCount", "50")]));
    assert!(sent[3].1.is_empty());
    let before = api.calls().len();
    for (path, query) in [
        ("diagnostics/firewall/log?limit=5", json!({})),
        ("diagnostics/firewall/log", json!({"limit": 100_000})),
        ("diagnostics/firewall/log", json!({"cmd": "x"})),
        ("diagnostics/firewall/log", json!({"limit": "5&digest=x"})),
        ("core/system/status", json!({"digest": "ab"})),
    ] {
        let err = svc.api_get(path, &q(query.clone())).await.unwrap_err();
        assert!(matches!(err, ServiceError::InvalidInput(_)), "{path} {query}: {err}");
    }
    assert_eq!(api.calls().len(), before, "refus avant tout appel");
}

#[tokio::test]
async fn oversized_read_gives_the_chunked_bug_error_and_is_not_indeterminate() {
    // points 2 et 3 : erreur claire, et jamais « indeterminate » sur une lecture
    let api = FakeApi::new()
        .on_fault("firewall/filter/search_rule", crate::opnsense::fake::Fault::Oversized)
        .on_fault("core/system/status", crate::opnsense::fake::Fault::Interrupted);
    let (svc, _, _) = service(api, false);
    let err = svc.api_get("firewall/filter/search_rule", &Map::new()).await.unwrap_err();
    assert!(
        err.to_string().contains("réponse > 64 Ko corrompue par OPNsense, paginer ou utiliser api_search"),
        "{err}"
    );
    let json = err.to_read_json();
    assert!(json.get("indeterminate").is_none(), "{json}");
    let err = svc.api_get("core/system/status", &Map::new()).await.unwrap_err();
    let json = err.to_read_json();
    assert!(json.get("indeterminate").is_none(), "{json}");
    assert!(!json["error"].as_str().unwrap().contains("issue inconnue"), "{json}");
    assert!(svc.system_status().await.unwrap_err().to_read_json().get("indeterminate").is_none());
}

#[tokio::test]
async fn empty_model_secret_reads_empty_not_set() {
    // point 4 : privkey vide de wireguard.client → <empty> (secret du modèle et du nom), psk renseignée → <set>
    let api = FakeApi::new()
        .on(
            &format!("wireguard/client/get_client/{UUID}"),
            json!({"client": {"name": "phone", "privkey": "", "psk": "c2VjcmV0", "pubkey": "PUB="}}),
        )
        .on("wireguard/client/search_client", json!({"rows": [{"uuid": UUID, "privkey": "", "psk": "x"}], "total": 1}));
    let (svc, _, _) = service(api, false);
    let kind = KindId::of("wireguard.client");
    assert!(kind.spec().secret_fields.iter().any(|f| f == "privkey"));
    let item = svc.get(kind, UUID, false).await.unwrap();
    assert_eq!(item["privkey"], "<empty>");
    assert_eq!(item["psk"], "<set>");
    assert_eq!(item["pubkey"], "PUB=");
    let raw = svc.get(kind, UUID, true).await.unwrap();
    assert_eq!(raw["privkey"], "<empty>");
    let page = svc.search(kind, &SearchOptions { full: true, ..Default::default() }).await.unwrap();
    assert_eq!(page.rows[0]["privkey"], "<empty>");
    assert_eq!(page.rows[0]["psk"], "<set>");
}

#[tokio::test]
async fn unbound_stats_counters_are_not_masked() {
    // point 5 : dnscrypt.cert d'unbound/diagnostics/stats est un compteur
    let api = FakeApi::new().on(
        "unbound/diagnostics/stats",
        json!({"data": {"dnscrypt": {"cert": 3, "cleartext": 0, "crypted": 0}, "key": {"cache": {"count": 12}}, "total": {"num": {"queries": 42}}}}),
    );
    let (svc, _, _) = service(api, false);
    let v = svc.api_get("unbound/diagnostics/stats", &Map::new()).await.unwrap();
    assert_eq!(v["data"]["dnscrypt"]["cert"], 3);
    assert_eq!(v["data"]["key"]["cache"]["count"], 12);
}

/// Toute réponse d'erreur porte `code` : l'agent teste le code, jamais le texte français.
#[test]
fn every_error_json_carries_its_code() {
    use super::changeset::{ApplyReport, ChangesetState};
    let rejected = || ApiError::Rejected { result: "failed".into(), validations: Default::default() };
    let report = || Box::new(ApplyReport::default());
    let cases = [
        (ServiceError::Api(rejected()), "api_error"),
        (ServiceError::Api(ApiError::Interrupted("x".into())), "api_error"),
        (ServiceError::ApiAt { path: "core/x/y".into(), source: rejected() }, "api_error"),
        (ServiceError::Stale { kind: "kea.reservation", report: report() }, "refused_stale"),
        (
            ServiceError::Indeterminate {
                kind: "kea.reservation",
                action: "add",
                message: "m".into(),
                detail: "d".into(),
            },
            "indeterminate",
        ),
        (
            ServiceError::ApplyFailed {
                kind: "kea.reservation",
                message: "m".into(),
                api: Some(Box::new(rejected().to_json())),
                reference: None,
                state: ChangesetState::NotLoaded,
                report: report(),
            },
            "apply_failed",
        ),
        (ServiceError::Declined, "declined"),
    ];
    for (err, code) in cases {
        assert_eq!(err.to_json()["code"], code, "{err}");
        assert_eq!(err.to_read_json()["code"], code, "{err}");
    }
    // Un code déjà posé n'est pas écrasé.
    let batch = ServiceError::BatchFailed {
        index: 1,
        total: 2,
        message: "m".into(),
        cause: "api_error",
        api: None,
        reference: None,
        state: ChangesetState::Partial,
        report: report(),
    };
    assert_eq!(batch.to_json()["code"], "batch_failed");
    // nouvelles erreurs : code propre, `indeterminate` gardé pour l'écriture
    let lost = ServiceError::ActionUnreachable {
        path: "tor/service/start".into(),
        source: ApiError::Interrupted("délai".into()),
        restore: "restaurer".into(),
    };
    let v = lost.to_json();
    assert_eq!((v["code"].clone(), v["indeterminate"].clone()), (json!("api_unreachable"), json!(true)));
    assert_eq!(ServiceError::Interrupted.to_json()["indeterminate"], true);
    assert!(ServiceError::Interrupted.to_read_json().get("indeterminate").is_none());
}

/// B3 : lot en échec d'issue inconnue et rollback incomplet : `indeterminate` de premier niveau et sortie indiquée.
#[test]
fn batch_failure_flags_indeterminate_and_points_to_rollback_pending() {
    use super::changeset::{
        ApplyReport, ChangesetState, MutationReport, MutationStatus, RollbackStatus, RollbackStep, WriteAction,
    };
    let mutation = |status| MutationReport {
        index: Some(1),
        kind: "kea.reservation",
        action: WriteAction::Delete,
        uuid: Some("u1".into()),
        status: MutationStatus::Succeeded,
        error: None,
        rollback: Some(RollbackStep { status, detail: None, new_uuid: None }),
    };
    let failed = |cause, status| ServiceError::BatchFailed {
        index: 2,
        total: 2,
        message: "m".into(),
        cause,
        api: None,
        reference: None,
        state: ChangesetState::Partial,
        report: Box::new(ApplyReport { mutations: vec![mutation(status)], ..Default::default() }),
    };
    let v = failed("indeterminate", RollbackStatus::RollbackFailed).to_json();
    assert_eq!(v["indeterminate"], true);
    let step = v["next_step"].as_str().unwrap_or_default();
    assert!(step.contains("rollback_pending=true") && step.contains("kea.reservation"), "{step}");
    let v = failed("api_error", RollbackStatus::RolledBack).to_json();
    assert!(v.get("indeterminate").is_none() && v.get("next_step").is_none(), "{v}");
}

/// H1 : le nombre de lignes demandé fixe la taille de page envoyée au serveur (plus de rowCount figé à 50).
#[tokio::test]
async fn requested_rows_are_the_server_page_size() {
    let api = FakeApi::new().on("wireguard/client/search_client", json!({"rows": [{"uuid": "u"}], "total": 21}));
    let (svc, api, _) = service(api, false);
    let opts = SearchOptions { rows: Some(10), page: Some(3), ..Default::default() };
    svc.api_search("wireguard/client/search_client", &opts, &Map::new()).await.unwrap();
    let body = api.calls()[0].body.clone().unwrap();
    assert_eq!((body["current"].clone(), body["rowCount"].clone()), (json!(3), json!(10)));
}

/// M3 : une recherche lue en GET qui ignore la pagination (searchRecordsetBase) est découpée localement.
#[tokio::test]
async fn api_get_slices_searches_that_ignore_paging() {
    let rows: Vec<Value> = (0..30).map(|i| json!({"id": i})).collect();
    let api = FakeApi::new().on("unbound/overview/search_queries", json!({"rows": rows, "total": 30}));
    let (svc, _, _) = service(api, false);
    let query = json!({"current": 2, "rowCount": 10}).as_object().unwrap().clone();
    let out = svc.api_get("unbound/overview/search_queries", &query).await.unwrap();
    let ids: Vec<i64> = out["rows"].as_array().unwrap().iter().map(|r| r["id"].as_i64().unwrap()).collect();
    assert_eq!(ids, (10..20).collect::<Vec<_>>());
    assert_eq!((out["total"].clone(), out["rowCount"].clone()), (json!(30), json!(10)));
    assert!(out["paging"].as_str().unwrap().contains("searchRecordsetBase"));
    // réponse déjà paginée : inchangée
    let api = FakeApi::new().on("unbound/overview/search_queries", json!({"rows": [{"id": 1}], "total": 30}));
    let (svc, _, _) = service(api, false);
    let out = svc.api_get("unbound/overview/search_queries", &query).await.unwrap();
    assert!(out.get("paging").is_none());
}

/// B1 : jeu complet plus petit qu'une page, page demandée au-delà de la fin : vide (`current` annoncé = 1).
#[tokio::test]
async fn api_get_page_past_the_end_of_an_ignored_paging_is_empty() {
    let rows: Vec<Value> = (0..5).map(|i| json!({"id": i})).collect();
    let api = FakeApi::new()
        .on("unbound/overview/search_queries", json!({"rows": rows, "total": 5, "current": 1, "rowCount": 5}));
    let (svc, _, _) = service(api, false);
    let query = json!({"current": 2, "rowCount": 10}).as_object().unwrap().clone();
    let out = svc.api_get("unbound/overview/search_queries", &query).await.unwrap();
    assert_eq!(out["rows"], json!([]), "{out}");
    assert_eq!((out["total"].clone(), out["current"].clone()), (json!(5), json!(2)));
}

/// B1 : searchPhrase refusée dans api_get (ignorée en GET par `searchRecordsetBase`) ; vide acceptée.
#[test]
fn api_get_refuses_a_search_phrase() {
    let q = |v: Value| v.as_object().unwrap().clone();
    use crate::domain::catalog::Catalog;
    let err =
        Catalog::check_query("unbound", "overview", "search_queries", &q(json!({"searchPhrase": "x"}))).unwrap_err();
    assert!(err.contains("api_search"), "{err}");
    assert!(Catalog::check_query("unbound", "overview", "search_queries", &q(json!({"searchPhrase": ""}))).is_ok());
}

/// B4 : ZeroTier n'enregistre que la configuration à la création et à la modification (join/leave par toggle).
#[test]
fn zerotier_writes_say_that_only_toggle_joins() {
    let step = OpnsenseService::saved_next_step(KindId::of("zerotier.network.network").spec());
    assert!(step.contains("toggle") && step.contains("n'est pas (re)joint"), "{step}");
    let other = OpnsenseService::saved_next_step(KindId::of("kea.reservation").spec());
    assert!(other.contains("apply"), "{other}");
}
