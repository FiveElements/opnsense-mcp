//! Tests de la couche applicative avec un faux OPNsense et un stockage mémoire.
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use pretty_assertions::assert_eq;
use serde_json::{Value, json};

use super::*;
use crate::{backup::memory::MemoryBackupStore, domain::kinds::KindId, opnsense::fake::FakeApi};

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
    let api = Arc::new(api.on("core/backup/download/this", json!(XML)));
    let backups = Arc::new(MemoryBackupStore::default());
    let svc = OpnsenseService::new(api.clone(), backups.clone(), ServicePolicy { allow_writes, redact_pubkeys: false });
    (svc, api, backups)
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
    let page = svc.search(KindId::WireguardClient, &opts).await.unwrap();
    assert_eq!(page.rows, vec![json!({"uuid": "u", "name": "phone", "psk": "<set>"})]);
    assert_eq!(page.total, 1);
    assert_eq!(page.rows_per_page, 500, "borné");
    let call = &api.calls()[0];
    assert_eq!(call.body.as_ref().unwrap()["searchPhrase"], "pho");
    assert_eq!(call.body.as_ref().unwrap()["rowCount"], 500);
}

#[tokio::test]
async fn get_flattens_selects() {
    let api = FakeApi::new().on(&format!("kea/dhcpv4/get_reservation/{UUID}"), reservation());
    let (svc, _, _) = service(api, false);
    let item = svc.get(KindId::KeaReservation, UUID, false).await.unwrap();
    assert_eq!(item["subnet"], "s1");
}

#[tokio::test]
async fn get_unknown_uuid_is_not_found() {
    let api = FakeApi::new().on(&format!("kea/dhcpv4/get_reservation/{UUID}"), json!([]));
    let (svc, _, _) = service(api, false);
    let err = svc.get(KindId::KeaReservation, UUID, false).await.unwrap_err();
    assert!(matches!(err, ServiceError::NotFound { .. }), "{err}");
}

#[tokio::test]
async fn get_rejects_path_injection() {
    let (svc, api, _) = service(FakeApi::new(), false);
    assert!(svc.get(KindId::KeaReservation, "../../core/backup", false).await.is_err());
    assert!(api.calls().is_empty());
}

#[tokio::test]
async fn writes_are_refused_in_read_only_mode() {
    let api = FakeApi::new().on(&format!("kea/dhcpv4/get_reservation/{UUID}"), reservation());
    let (svc, api, backups) = service(api, false);
    let patch = json!({"description": "TV"}).as_object().unwrap().clone();
    let err = svc.update(KindId::KeaReservation, UUID, patch, false).await.unwrap_err();
    assert!(matches!(err, ServiceError::WritesDisabled));
    assert!(backups.stored.lock().unwrap().is_empty());
    assert!(api.paths().iter().all(|p| p.starts_with("GET")));
}

#[tokio::test]
async fn dry_run_update_shows_diff_without_writing() {
    let api = FakeApi::new().on(&format!("kea/dhcpv4/get_reservation/{UUID}"), reservation());
    let (svc, api, _) = service(api, false);
    let patch = json!({"description": "TV salon", "hostname": "tv"}).as_object().unwrap().clone();
    let out = svc.update(KindId::KeaReservation, UUID, patch, true).await.unwrap();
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
    let out = svc.update(KindId::KeaReservation, UUID, patch, false).await.unwrap();
    assert_eq!(
        api.paths(),
        vec![
            format!("GET kea/dhcpv4/get_reservation/{UUID}"),
            "GET core/backup/download/this".to_string(),
            format!("POST kea/dhcpv4/set_reservation/{UUID}"),
        ]
    );
    assert_eq!(api.calls()[2].body, Some(json!({"reservation": {"description": "TV"}})));
    assert_eq!(backups.stored.lock().unwrap().len(), 1);
    assert!(out.backup.is_some());
    assert!(out.next_step.contains("apply"));
}

#[tokio::test]
async fn update_without_changes_is_a_no_op() {
    let api = FakeApi::new().on(&format!("kea/dhcpv4/get_reservation/{UUID}"), reservation());
    let (svc, api, _) = service(api, true);
    let patch = json!({"hostname": "tv"}).as_object().unwrap().clone();
    let out = svc.update(KindId::KeaReservation, UUID, patch, false).await.unwrap();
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
    let err = svc.create(KindId::KeaReservation, item, false).await.unwrap_err();
    let json = err.to_json();
    assert_eq!(json["validations"]["reservation.ip_address"], "Address in use");
    assert!(err.to_string().contains("Address in use"));
}

#[tokio::test]
async fn create_returns_uuid() {
    let api = FakeApi::new().on("unbound/settings/add_host_override", json!({"result": "saved", "uuid": "new"}));
    let (svc, api, _) = service(api, true);
    let item = json!({"hostname": "nas", "domain": "lan", "server": "10.0.0.5"}).as_object().unwrap().clone();
    let out = svc.create(KindId::UnboundHostOverride, item, false).await.unwrap();
    assert_eq!(out.uuid.as_deref(), Some("new"));
    assert_eq!(api.calls().last().unwrap().body.as_ref().unwrap()["host"]["hostname"], "nas");
}

#[tokio::test]
async fn create_dry_run_needs_no_write_permission() {
    let (svc, api, _) = service(FakeApi::new(), false);
    let item = json!({"name": "x"}).as_object().unwrap().clone();
    let out = svc.create(KindId::FirewallAlias, item, true).await.unwrap();
    assert!(out.dry_run);
    assert!(api.calls().is_empty());
}

#[tokio::test]
async fn delete_requires_user_confirmation() {
    let api = FakeApi::new().on(&format!("kea/dhcpv4/get_reservation/{UUID}"), reservation());
    let (svc, api, _) = service(api, true);
    let confirmer = ScriptedConfirmer::new(Confirmation::Declined);
    let err = svc.delete(KindId::KeaReservation, UUID, &confirmer).await.unwrap_err();
    assert!(matches!(err, ServiceError::Declined));
    assert!(confirmer.asked.lock().unwrap()[0].contains("hostname=tv"));
    assert!(api.paths().iter().all(|p| !p.contains("del_")));
}

#[tokio::test]
async fn delete_refused_without_elicitation() {
    let api = FakeApi::new().on(&format!("kea/dhcpv4/get_reservation/{UUID}"), reservation());
    let (svc, _, _) = service(api, true);
    let confirmer = ScriptedConfirmer::new(Confirmation::Unavailable("pas d'élicitation".into()));
    let err = svc.delete(KindId::KeaReservation, UUID, &confirmer).await.unwrap_err();
    assert!(matches!(err, ServiceError::ConfirmationUnavailable(_)));
}

#[tokio::test]
async fn delete_confirmed() {
    let api = FakeApi::new()
        .on(&format!("kea/dhcpv4/get_reservation/{UUID}"), reservation())
        .on(&format!("kea/dhcpv4/del_reservation/{UUID}"), json!({"result": "deleted"}));
    let (svc, _, backups) = service(api, true);
    let out = svc.delete(KindId::KeaReservation, UUID, &ScriptedConfirmer::new(Confirmation::Approved)).await.unwrap();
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
    svc.toggle(KindId::FirewallRule, UUID, Some(false)).await.unwrap();
    svc.toggle(KindId::WireguardClient, UUID, None).await.unwrap();
    svc.toggle(KindId::WireguardClient, UUID, Some(true)).await.unwrap();
    let posts: Vec<String> = api.paths().into_iter().filter(|p| p.starts_with("POST")).collect();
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
    let err = svc.toggle(KindId::KeaReservation, UUID, None).await.unwrap_err();
    assert!(matches!(err, ServiceError::InvalidInput(_)));
    assert!(api.calls().is_empty());
    assert!(backups.stored.lock().unwrap().is_empty());
}

#[tokio::test]
async fn toggle_on_automatic_rule_is_not_found_before_backup() {
    let api = FakeApi::new().on("firewall/filter/get_rule/lockout_1", json!([]));
    let (svc, api, backups) = service(api, true);
    let err = svc.toggle(KindId::FirewallRule, "lockout_1", Some(false)).await.unwrap_err();
    assert!(matches!(err, ServiceError::NotFound { .. }));
    assert!(backups.stored.lock().unwrap().is_empty());
    assert!(api.paths().iter().all(|p| p.starts_with("GET firewall")));
}

#[tokio::test]
async fn read_only_kinds_reject_writes() {
    let (svc, _, _) = service(FakeApi::new(), true);
    let item = json!({"a": 1}).as_object().unwrap().clone();
    assert!(matches!(svc.create(KindId::KeaLease, item, false).await, Err(ServiceError::ReadOnlyKind("kea.lease"))));
}

#[tokio::test]
async fn apply_reconfigure_and_confirmation_for_unbound() {
    let api = FakeApi::new()
        .on("kea/service/reconfigure", json!({"status": "ok"}))
        .on("unbound/service/reconfigure", json!({"status": "ok"}));
    let (svc, _, _) = service(api, true);
    let never = ScriptedConfirmer::new(Confirmation::Declined);
    // Kea : pas de confirmation requise.
    let out = svc.apply(KindId::KeaReservation, &never).await.unwrap();
    assert_eq!(out.status, "applied");
    assert!(never.asked.lock().unwrap().is_empty());
    // Unbound : confirmation requise.
    assert!(matches!(svc.apply(KindId::UnboundHostOverride, &never).await, Err(ServiceError::Declined)));
}

fn firewall_api() -> FakeApi {
    FakeApi::new()
        .on("firewall/filter/apply", json!({"status": "OK\n\n"}))
        .on("core/system/status", json!({"metadata": {}}))
}

#[tokio::test]
async fn firewall_apply_confirmed_backs_up_then_reloads() {
    let (svc, api, backups) = service(firewall_api(), true);
    let out = svc.apply(KindId::FirewallRule, &ScriptedConfirmer::new(Confirmation::Approved)).await.unwrap();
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
    let err = svc.apply(KindId::FirewallRule, &ScriptedConfirmer::new(Confirmation::Declined)).await.unwrap_err();
    assert!(matches!(err, ServiceError::Declined));
    assert!(api.calls().is_empty());
}

#[tokio::test]
async fn firewall_apply_lost_api_points_to_backup() {
    let api = firewall_api().on_error("core/system/status", "timeout");
    let (svc, _, _) = service(api, true);
    let out = svc.apply(KindId::FirewallRule, &ScriptedConfirmer::new(Confirmation::Approved)).await.unwrap();
    assert_eq!(out.status, "api_unreachable");
    assert!(out.detail.contains("mem-1"));
}

#[tokio::test]
async fn firewall_apply_error_status_fails() {
    let api = FakeApi::new().on("firewall/filter/apply", json!({"status": "error"}));
    let (svc, _, _) = service(api, true);
    assert!(svc.apply(KindId::FirewallRule, &ScriptedConfirmer::new(Confirmation::Approved)).await.is_err());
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
    let err = svc.create(KindId::FirewallAlias, item, false).await.unwrap_err();
    assert!(matches!(err, ServiceError::Backup(_)));
    assert!(!api.paths().iter().any(|p| p.contains("add_item")));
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
    let v = svc.api_get("/api/wireguard/client/get").await.unwrap();
    assert_eq!(v["client"]["clients"]["client"]["u"]["psk"], "<set>");
    assert!(svc.api_get("core/backup/download/this").await.is_err());
    assert!(svc.api_get("core/system/reboot").await.is_err());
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
    let user = svc.search(KindId::FirewallRule, &SearchOptions::default()).await.unwrap();
    assert_eq!(user.rows.len(), 1);
    assert_eq!(user.hidden_rows, 1);
    assert!(user.rows[0].get("option_data.x").is_none(), "champs vides omis");
    let auto = svc
        .search(KindId::FirewallRule, &SearchOptions { scope: RuleScope::Automatic, ..Default::default() })
        .await
        .unwrap();
    assert_eq!(auto.rows[0]["uuid"], "lockout");
    assert_eq!(auto.rows[0]["read_only"], true);
    let all = svc
        .search(KindId::FirewallRule, &SearchOptions { scope: RuleScope::All, full: true, ..Default::default() })
        .await
        .unwrap();
    assert_eq!(all.rows.len(), 2);
    assert_eq!(all.rows[0]["option_data.x"], "");
}

#[tokio::test]
async fn service_control_variants() {
    let api = FakeApi::new()
        .on("core/service/start/openvpn/1", json!({"result": "ok"}))
        .on("core/service/restart/unbound", json!({"result": "ok"}));
    let (svc, api, _) = service(api, true);
    let never = ScriptedConfirmer::new(Confirmation::Declined);
    // start : pas de confirmation ; « name/instance » découpé
    svc.service_control("openvpn/1", None, ServiceAction::Start, &never).await.unwrap();
    assert!(never.asked.lock().unwrap().is_empty());
    let yes = ScriptedConfirmer::new(Confirmation::Approved);
    svc.service_control("unbound", None, ServiceAction::Restart, &yes).await.unwrap();
    assert_eq!(api.paths(), vec!["POST core/service/start/openvpn/1", "POST core/service/restart/unbound"]);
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
    let err =
        svc.delete(KindId::KeaReservation, UUID, &ScriptedConfirmer::new(Confirmation::Approved)).await.unwrap_err();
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
