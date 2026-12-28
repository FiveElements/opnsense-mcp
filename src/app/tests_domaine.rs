//! Fidélité du modèle de domaine aux réponses d'OPNsense 26.7.11, de bout en bout contre [`ModelApi`] : selects en
//! liste JSON, ordre des listes, champs reflétés d'une autre collection, colonnes d'état des recherches, champs que les
//! contrôleurs recalculent depuis le corps posté, réponses d'apply en échec servies en HTTP 200.
use std::sync::Arc;

use serde_json::{Map, Value, json};

use super::*;
use crate::{
    app::confirm::AlwaysApprove,
    backup::memory::MemoryBackupStore,
    domain::kinds::{KindId, KindSpec},
    opnsense::fake::{Fault, ModelApi},
};

const GUI_USER: &str = "root@10.0.0.9";

fn spec(kind: &str) -> &'static KindSpec {
    KindId::of(kind).spec()
}

/// OPNsense à état avec les collections données et un apply qui réussit pour chacune.
fn model(kinds: &[&str]) -> ModelApi {
    kinds.iter().fold(ModelApi::new().on("core/system/status", json!({"status": "ok"})), |api, k| {
        let s = spec(k);
        api.collection(s).on(&s.apply_label(), json!({"status": "ok"}))
    })
}

fn svc(api: ModelApi) -> (OpnsenseService, Arc<ModelApi>) {
    let api = Arc::new(api);
    let policy = ServicePolicy { allow_writes: true, redact_pubkeys: false };
    (OpnsenseService::new(api.clone(), Arc::new(MemoryBackupStore::default()), policy), api)
}

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

async fn update(svc: &OpnsenseService, kind: &str, uuid: &str, patch: Value) -> WriteOutcome {
    svc.update(KindId::of(kind), uuid, obj(patch), false, &AlwaysApprove).await.unwrap()
}

async fn apply(svc: &OpnsenseService, kind: &str) -> Result<ApplyOutcome, ServiceError> {
    svc.apply(KindId::of(kind), &AlwaysApprove).await
}

async fn rollback(svc: &OpnsenseService, kind: &str) -> ApplyOutcome {
    let opts = ApplyOptions { rollback_pending: true, ..Default::default() };
    svc.apply_with(KindId::of(kind), opts, &AlwaysApprove, &NoProgress).await.unwrap()
}

// ---------- selects en liste JSON ----------

/// Un `OptionField` obligatoire de clés 0, 1, 2… arrive en liste : lu, appliqué, restauré et recréé comme un select.
#[tokio::test]
async fn selects_sent_as_a_json_list_survive_apply_and_rollback() {
    for (kind, field, options) in [
        ("ipsec.connections.connection", "version", 3),
        ("openvpn.instances.instance", "verb", 12),
        ("openvpn.instances.instance", "strictusercn", 3),
        ("caddy.reverse_proxy.reverse_proxy", "DisableTls", 2),
        ("caddy.reverse_proxy.handle", "HttpTls", 2),
    ] {
        let s = spec(kind);
        let row = json!({ field: "1", "description": "avant" });
        let kinds: Vec<&str> = std::iter::once(kind).chain(s.cascades.iter().map(|c| c.kind)).collect();
        let (svc, api) = svc(model(&kinds).indexed_select(s, field, options).row(s, "o1", row.clone()));
        assert_eq!(svc.get(KindId::of(kind), "o1", false).await.unwrap()[field], "1", "{kind}.{field}");
        update(&svc, kind, "o1", json!({ field: "0" })).await;
        let out = apply(&svc, kind).await.unwrap_or_else(|e| panic!("{kind}.{field} : {e}"));
        assert_eq!(out.status, "applied", "{kind}.{field}");
        // Restauration de l'ancienne valeur, puis recréation d'un objet supprimé.
        update(&svc, kind, "o1", json!({ field: "1" })).await;
        let out = rollback(&svc, kind).await;
        assert_eq!(out.status, "not_loaded", "{kind}.{field} : {:?}", out.report.mutations);
        assert_eq!(api.rows(s)["o1"][field], "0", "{kind}.{field}");
        svc.delete(KindId::of(kind), "o1", &AlwaysApprove).await.unwrap();
        let out = rollback(&svc, kind).await;
        assert_eq!(out.status, "not_loaded", "{kind}.{field} : {:?}", out.report.mutations);
        let rows = api.rows(s);
        assert_eq!(rows.values().map(|r| r[field].clone()).collect::<Vec<_>>(), ["0"], "{kind}.{field}");
    }
}

// ---------- ordre des listes ----------

#[tokio::test]
async fn stored_list_order_is_shown_compared_and_restored() {
    let frontend = spec("haproxy.frontend");
    let row = json!({"name": "web", "linkedActions": "b,a", "description": ""});
    let (svc, api) = svc(model(&["haproxy.frontend"]).stored_order(frontend, "linkedActions").row(frontend, "f1", row));
    let kind = KindId::of("haproxy.frontend");
    assert_eq!(svc.get(kind, "f1", false).await.unwrap()["linkedActions"], "b,a", "ordre enregistré");
    // Un rollback motivé par un autre champ ne réordonne pas les règles.
    update(&svc, "haproxy.frontend", "f1", json!({"description": "x"})).await;
    assert_eq!(rollback(&svc, "haproxy.frontend").await.status, "not_loaded");
    assert_eq!(api.rows(frontend)["f1"]["linkedActions"], "b,a");
    // Changer seulement l'ordre est une modification.
    let out = update(&svc, "haproxy.frontend", "f1", json!({"linkedActions": "a,b"})).await;
    assert_eq!(out.changes.len(), 1, "{:?}", out.next_step);
    assert_eq!(api.rows(frontend)["f1"]["linkedActions"], "a,b");
}

/// Réponse perdue d'un changement d'ordre : la relecture distingue l'ancien ordre du nouveau (sinon l'écriture serait
/// dite confirmée).
#[tokio::test]
async fn lost_reordering_is_verified_by_order() {
    let frontend = spec("haproxy.frontend");
    let row = json!({"name": "web", "linkedActions": "b,a"});
    let api = model(&["haproxy.frontend"]).stored_order(frontend, "linkedActions").row(frontend, "f1", row);
    api.fail("haproxy/settings/set_frontend/f1", Fault::Interrupted);
    let (svc, _) = svc(api);
    let patch = obj(json!({"linkedActions": "a,b"}));
    let err = svc.update(KindId::of("haproxy.frontend"), "f1", patch, false, &AlwaysApprove).await.unwrap_err();
    assert!(matches!(err, ServiceError::Indeterminate { .. }), "{err}");
    assert!(err.to_string().contains("aucun effet visible"), "{err}");
}

// ---------- champs reflétés d'une autre collection ----------

fn unbound() -> ModelApi {
    let (host, alias) = (spec("unbound.host_override"), spec("unbound.host_alias"));
    model(&["unbound.host_override", "unbound.host_alias"])
        .cascade(host, alias, "host")
        .row(host, "x", json!({"hostname": "x", "domain": "lan", "description": ""}))
        .row(host, "y", json!({"hostname": "y", "domain": "lan", "description": ""}))
        .row(alias, "a1", json!({"host": "x", "hostname": "www", "domain": "", "description": "un"}))
        .row(alias, "a2", json!({"host": "x", "hostname": "ftp", "domain": "", "description": "deux"}))
}

#[tokio::test]
async fn unbound_aliases_are_not_written_through_the_override() {
    let (svc, api) = svc(unbound());
    let kind = KindId::of("unbound.host_override");
    for dry_run in [true, false] {
        let patch = obj(json!({"aliases": "www.lan"}));
        let err = svc.update(kind, "x", patch, dry_run, &AlwaysApprove).await.unwrap_err();
        assert!(err.to_string().contains("unbound.host_alias"), "{err}");
    }
    let item = obj(json!({"hostname": "z", "domain": "lan", "aliases": ["a.lan"]}));
    assert!(svc.create(kind, item, false, &AlwaysApprove).await.is_err());
    assert_eq!(api.rows(spec("unbound.host_alias")).len(), 2);
    assert!(!api.posts().iter().any(|p| p.contains("set_") || p.contains("add_")), "{:?}", api.posts());
}

/// Override supprimé puis recréé : ses alias ne sont recréés qu'une fois (pas aussi par le reflet `aliases`).
#[tokio::test]
async fn deleted_override_is_recreated_with_each_alias_once() {
    let (svc, api) = svc(unbound());
    svc.delete(KindId::of("unbound.host_override"), "x", &AlwaysApprove).await.unwrap();
    assert!(api.rows(spec("unbound.host_alias")).is_empty());
    assert_eq!(rollback(&svc, "unbound.host_override").await.status, "not_loaded");
    let mut names: Vec<String> = api
        .rows(spec("unbound.host_alias"))
        .values()
        .map(|a| format!("{}:{}", a["hostname"].as_str().unwrap(), a["description"].as_str().unwrap()))
        .collect();
    names.sort();
    assert_eq!(names, ["ftp:deux", "www:un"]);
}

/// Nos écritures dans une collection changent les lignes d'une collection liée : pas une dérive. La même différence
/// sans écriture de notre part dans la collection liée en reste une.
#[tokio::test]
async fn own_writes_reflected_in_a_linked_kind_are_not_drift() {
    let (svc, _) = svc(unbound());
    update(&svc, "unbound.host_override", "x", json!({"description": "n"})).await;
    let alias = obj(json!({"host": "y", "hostname": "alias", "domain": ""}));
    svc.create(KindId::of("unbound.host_alias"), alias, false, &AlwaysApprove).await.unwrap();
    assert_eq!(apply(&svc, "unbound.host_override").await.unwrap().status, "applied");

    let servers = || {
        let (client, server) = (spec("wireguard.client"), spec("wireguard.server"));
        model(&["wireguard.client", "wireguard.server"])
            .row(server, "A", json!({"name": "a", "peers": "", "mtu": ""}))
            .row(server, "B", json!({"name": "b", "peers": "p1", "mtu": ""}))
            .row(client, "p1", json!({"name": "p1"}))
    };
    let (svc, _) = self::svc(servers());
    update(&svc, "wireguard.server", "A", json!({"mtu": "1400"})).await;
    let peer = obj(json!({"name": "p2", "servers": "B"}));
    svc.create(KindId::of("wireguard.client"), peer, false, &AlwaysApprove).await.unwrap();
    assert_eq!(apply(&svc, "wireguard.server").await.unwrap().status, "applied");
    // Sens inverse : une instance modifiée change le champ servers d'un autre pair.
    let (svc, _) = self::svc(servers().row(spec("wireguard.client"), "p2", json!({"name": "p2"})));
    update(&svc, "wireguard.client", "p2", json!({"name": "p2b"})).await;
    update(&svc, "wireguard.server", "A", json!({"peers": "p1"})).await;
    assert_eq!(apply(&svc, "wireguard.client").await.unwrap().status, "applied");
}

#[tokio::test]
async fn foreign_change_of_a_linked_field_is_still_drift() {
    let (svc, api) = svc(unbound());
    update(&svc, "unbound.host_override", "y", json!({"description": "n"})).await;
    api.external_set(spec("unbound.host_alias"), "a3", "host", "x", GUI_USER);
    let err = apply(&svc, "unbound.host_override").await.unwrap_err();
    let ServiceError::Stale { report, .. } = &err else { panic!("{err}") };
    assert_eq!((report.drift[0].uuid.as_str(), report.drift[0].change), ("x", "modified"));
}

// ---------- colonnes d'état des recherches ----------

#[tokio::test]
async fn live_columns_of_a_search_are_not_drift() {
    for (kind, columns) in [
        ("routing.settings.gateway", &["delay", "stddev", "loss", "status", "label_class", "defaultgw"][..]),
        ("routing.group_settings.gateway_group", &["gateways"][..]),
        ("dhcrelay.settings.relay", &["status"][..]),
        ("dyndns.accounts.item", &["current_ip", "current_mtime"][..]),
    ] {
        let s = spec(kind);
        let mut api = model(&[kind]).row(s, "g1", json!({"descr": "a"})).row(s, "g2", json!({"descr": "b"}));
        for c in columns {
            api = api.live_column(s, c);
        }
        let (svc, api) = svc(api);
        update(&svc, kind, "g1", json!({"descr": "c"})).await;
        let out = apply(&svc, kind).await.unwrap_or_else(|e| panic!("{kind} : {e}"));
        assert_eq!(out.status, "applied", "{kind}");
        // Une vraie modification d'un tiers reste une dérive.
        update(&svc, kind, "g1", json!({"descr": "d"})).await;
        api.external_set(s, "g2", "descr", "gui", GUI_USER);
        assert!(matches!(apply(&svc, kind).await, Err(ServiceError::Stale { .. })), "{kind}");
    }
}

/// `status` n'est une colonne d'état que pour les types déclarés.
#[tokio::test]
async fn live_columns_are_declared_per_kind() {
    let s = spec("kea.reservation");
    let (svc, api) =
        svc(model(&["kea.reservation"]).row(s, "r1", json!({"d": ""})).row(s, "r2", json!({"status": "a"})));
    update(&svc, "kea.reservation", "r1", json!({"d": "x"})).await;
    api.external_set(s, "r2", "status", "b", GUI_USER);
    assert!(matches!(apply(&svc, "kea.reservation").await, Err(ServiceError::Stale { .. })));
}

// ---------- champs recalculés par le contrôleur ----------

#[tokio::test]
async fn partial_vip_update_keeps_its_address() {
    let vip = spec("interfaces.vip");
    let row = json!({"interface": "lan", "network": "10.0.0.5/24", "mode": "ipalias", "descr": ""});
    let (svc, api) = svc(model(&["interfaces.vip"]).row(vip, "v1", row));
    update(&svc, "interfaces.vip", "v1", json!({"descr": "x"})).await;
    let stored = &api.rows(vip)["v1"];
    assert_eq!((&stored["network"], &stored["descr"]), (&json!("10.0.0.5/24"), &json!("x")));
    update(&svc, "interfaces.vip", "v1", json!({"network": "10.0.0.5/24", "descr": "y"})).await;
    assert!(api.todos().is_empty(), "retrait d'adresse planifié : {:?}", api.todos());
    // `subnet` serait écrasé par l'adresse réinjectée : refusé au lieu d'être ignoré.
    let patch = obj(json!({"subnet": "10.0.0.6"}));
    let err = svc.update(KindId::of("interfaces.vip"), "v1", patch, false, &AlwaysApprove).await.unwrap_err();
    assert!(err.to_string().contains("network"), "{err}");
}

#[tokio::test]
async fn partial_vlan_update_keeps_its_device_name() {
    let vlan = spec("interfaces.vlan");
    for (parent, device) in [("vlan01", "qinq03"), ("em0", "em0_vlan10"), ("em0", "vlan04")] {
        let row = json!({"if": parent, "tag": "10", "vlanif": device, "descr": ""});
        let (svc, api) = svc(model(&["interfaces.vlan"]).row(vlan, "v1", row));
        update(&svc, "interfaces.vlan", "v1", json!({"descr": "x"})).await;
        assert_eq!(api.rows(vlan)["v1"]["vlanif"], device);
    }
}

// ---------- réponses d'apply ----------

/// Échecs qu'OPNsense renvoie en HTTP 200 : jamais « applied », écritures défaites.
#[tokio::test]
async fn failed_reconfigure_answers_are_failures() {
    for (kind, answer) in [
        ("interfaces.vlan", json!({"status": "error (1)"})),
        ("routes.static", json!({"status": "error reloading routes (Error (1))"})),
        ("trafficshaper.pipe", json!({"status": "error reloading ipfw (Error (1))"})),
        ("proxy.acl.policy", json!({"status": "Error (99)"})),
        ("unbound.dnsbl", json!({"status": "Action not allowed or missing\n\n\n"})),
        ("wireguard.client", json!({"result": "error (1)"})),
    ] {
        let s = spec(kind);
        let (svc, api) = svc(model(&[kind]).on(&s.apply_label(), answer.clone()).row(s, "o1", json!({"descr": "a"})));
        update(&svc, kind, "o1", json!({"descr": "b"})).await;
        let err = apply(&svc, kind).await.expect_err(kind);
        let ServiceError::ApplyFailed { state, message, .. } = &err else { panic!("{kind} : {err}") };
        assert!(message.contains(&s.apply_label()), "{message}");
        // La relance du service donne la même réponse : elle n'est pas prise non plus pour un succès.
        assert_eq!(*state, ChangesetState::ServiceMaybeStopped, "{kind}");
        assert_eq!(api.rows(s)["o1"]["descr"], "a", "{kind} : écriture défaite");
    }
}

/// configd muet (délai de 120 s dépassé, démon injoignable) : l'apply tourne peut-être encore, rien n'est défait.
#[tokio::test]
async fn an_empty_apply_status_is_indeterminate() {
    for (kind, answer) in [
        ("unbound.dnsbl", json!({"status": ""})),
        ("firewall.rule", json!({"status": ""})),
        ("routes.static", json!({"status": "error reloading routes ()"})),
    ] {
        let s = spec(kind);
        let (svc, api) = svc(model(&[kind]).on(&s.apply_label(), answer).row(s, "o1", json!({"descr": "a"})));
        update(&svc, kind, "o1", json!({"descr": "b"})).await;
        let err = apply(&svc, kind).await.expect_err(kind);
        assert!(
            matches!(&err, ServiceError::ApplyFailed { state: ChangesetState::Indeterminate, .. }),
            "{kind} : {err}"
        );
        assert_eq!(api.rows(s)["o1"]["descr"], "b", "{kind}");
    }
}
