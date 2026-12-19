//! Bout en bout : client MCP ⇄ serveur (duplex mémoire) ⇄ client HTTP ⇄ faux OPNsense.
#![allow(clippy::unwrap_used)]
use std::{sync::Arc, time::Duration};

use axum::{body::Body, http::Request};
use opnsense_mcp::{
    app::{OpnsenseService, ServicePolicy},
    backup::FsBackupStore,
    config::SecretString,
    mcp::{OpnsenseMcp, http},
    opnsense::{HttpClient, HttpClientOptions},
};
use rmcp::{
    ServiceExt,
    model::{CallToolRequestParams, ReadResourceRequestParams},
};
use serde_json::{Value, json};
use tower::ServiceExt as _;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

async fn setup(allow_writes: bool) -> (MockServer, OpnsenseMcp, tempfile::TempDir) {
    setup_with(allow_writes, false).await
}

async fn setup_with(allow_writes: bool, skip_confirmation: bool) -> (MockServer, OpnsenseMcp, tempfile::TempDir) {
    let opn = MockServer::start().await;
    let client = HttpClient::new(HttpClientOptions {
        base_url: opn.uri(),
        api_key: SecretString::new("k"),
        api_secret: SecretString::new("s"),
        ca_cert: None,
        insecure: false,
        timeout: Duration::from_secs(5),
    })
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let svc = OpnsenseService::new(
        Arc::new(client),
        Arc::new(FsBackupStore::new(dir.path(), 5)),
        ServicePolicy { allow_writes, redact_pubkeys: false },
    );
    (opn, OpnsenseMcp::new(Arc::new(svc), skip_confirmation), dir)
}

async fn connect(server: OpnsenseMcp) -> rmcp::service::RunningService<rmcp::RoleClient, ()> {
    let (a, b) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let running = server.serve(a).await.unwrap();
        let _ = running.waiting().await;
    });
    ().serve(b).await.unwrap()
}

const UUID: &str = "3f0c6c1e-8a43-4f6b-9b1e-2d6a7c9e0f11";

fn args(v: Value) -> rmcp::model::JsonObject {
    v.as_object().unwrap().clone()
}

#[tokio::test]
async fn tools_are_few_and_correctly_annotated() {
    let (_opn, server, _dir) = setup(false).await;
    let client = connect(server).await;
    let tools = client.list_all_tools().await.unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    assert!(tools.len() <= 15, "surface d'outils compacte: {names:?}");
    for t in &tools {
        let ann = t.annotations.as_ref().unwrap_or_else(|| panic!("{} sans annotations", t.name));
        let read_only = ann.read_only_hint == Some(true);
        let expected_ro = matches!(
            t.name.as_ref(),
            "list_kinds"
                | "search"
                | "get"
                | "service_status"
                | "wireguard_status"
                | "system_status"
                | "find_endpoints"
                | "api_get"
        );
        assert_eq!(read_only, expected_ro, "{}", t.name);
        if matches!(t.name.as_ref(), "delete" | "apply" | "update" | "service_control") {
            assert_eq!(ann.destructive_hint, Some(true), "{}", t.name);
        }
        // Chaque apply recharge le service : jamais idempotent.
        if t.name == "apply" {
            assert_eq!(ann.idempotent_hint, Some(false));
        }
        if t.input_schema.get("properties").and_then(Value::as_object).is_some_and(|p| !p.is_empty()) {
            assert_eq!(
                t.input_schema.get("additionalProperties"),
                Some(&json!(false)),
                "{} : champs inconnus refusés",
                t.name
            );
        }
    }
    let prompts = client.list_all_prompts().await.unwrap();
    assert_eq!(prompts.len(), 4);
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn search_round_trip_masks_secrets() {
    let (opn, server, _dir) = setup(false).await;
    Mock::given(method("POST"))
        .and(path("/api/wireguard/client/search_client"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "rows": [{"uuid": "u1", "name": "phone", "psk": "TOPSECRET", "pubkey": "PUB"}],
            "total": 1
        })))
        .mount(&opn)
        .await;
    let client = connect(server).await;
    let res = client
        .call_tool(CallToolRequestParams::new("search").with_arguments(args(json!({"kind": "wireguard.client"}))))
        .await
        .unwrap();
    assert_ne!(res.is_error, Some(true));
    let s = res.structured_content.clone().unwrap();
    assert_eq!(s["rows"][0]["psk"], "<set>");
    assert_eq!(s["rows"][0]["pubkey"], "PUB");
    assert!(!format!("{res:?}").contains("TOPSECRET"));
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn validation_errors_reach_the_agent() {
    let (opn, server, _dir) = setup(true).await;
    Mock::given(path("/api/core/backup/download/this"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<?xml version=\"1.0\"?><opnsense></opnsense>"))
        .mount(&opn)
        .await;
    Mock::given(path("/api/kea/dhcpv4/add_reservation"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": "failed",
            "validations": {"reservation.ip_address": "Address is within the dynamic pool."}
        })))
        .mount(&opn)
        .await;
    let client = connect(server).await;
    let res = client
        .call_tool(CallToolRequestParams::new("create").with_arguments(args(json!({
            "kind": "kea.reservation",
            "item": {"hw_address": "aa:bb:cc:dd:ee:ff", "ip_address": "10.0.3.50"}
        }))))
        .await
        .unwrap();
    assert_eq!(res.is_error, Some(true));
    let s = res.structured_content.unwrap();
    assert_eq!(s["validations"]["reservation.ip_address"], "Address is within the dynamic pool.");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn delete_is_refused_when_client_cannot_confirm() {
    let (opn, server, _dir) = setup(true).await;
    Mock::given(path("/api/kea/dhcpv4/get_reservation/3f0c6c1e-8a43-4f6b-9b1e-2d6a7c9e0f11"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"reservation": {"hostname": "tv"}})))
        .mount(&opn)
        .await;
    Mock::given(path("/api/kea/dhcpv4/del_reservation/3f0c6c1e-8a43-4f6b-9b1e-2d6a7c9e0f11"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"result": "deleted"})))
        .expect(0)
        .mount(&opn)
        .await;
    let client = connect(server).await; // client sans capacité d'élicitation
    let res = client
        .call_tool(
            CallToolRequestParams::new("delete").with_arguments(args(json!({"kind": "kea.reservation", "uuid": UUID}))),
        )
        .await
        .unwrap();
    assert_eq!(res.is_error, Some(true));
    assert!(res.structured_content.unwrap()["error"].as_str().unwrap().contains("confirmation"));
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn read_only_mode_blocks_writes() {
    let (_opn, server, _dir) = setup(false).await;
    let client = connect(server).await;
    let res = client
        .call_tool(
            CallToolRequestParams::new("toggle").with_arguments(args(json!({"kind": "firewall.rule", "uuid": UUID}))),
        )
        .await
        .unwrap();
    assert_eq!(res.is_error, Some(true));
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn kinds_resource_is_readable() {
    let (_opn, server, _dir) = setup(false).await;
    let client = connect(server).await;
    let res = client.read_resource(ReadResourceRequestParams::new("opnsense://kinds")).await.unwrap();
    let text = format!("{res:?}");
    assert!(text.contains("kea.reservation"));
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn http_transport_requires_token() {
    let (_opn, server, _dir) = setup(false).await;
    let token = SecretString::new("t".repeat(40));
    let app = http::router(server, token, &[], tokio_util::sync::CancellationToken::new());
    let resp = app.clone().oneshot(Request::post("/mcp").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(resp.status(), 401);
    let resp = app
        .oneshot(
            Request::post("/mcp")
                .header("authorization", format!("Bearer {}", "t".repeat(40)))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(resp.status(), 401);
}

/// Client qui déclare l'élicitation et répond toujours la même chose (simule l'humain).
#[derive(Clone)]
struct Human(bool);

impl rmcp::ClientHandler for Human {
    fn get_info(&self) -> rmcp::model::ClientConfig {
        let mut info = rmcp::model::ClientConfig::default();
        info.capabilities.elicitation = Some(Default::default());
        info
    }

    async fn create_elicitation(
        &self,
        _request: rmcp::model::ElicitRequestParams,
        _ctx: rmcp::service::RequestContext<rmcp::RoleClient>,
    ) -> Result<rmcp::model::ElicitResult, rmcp::ErrorData> {
        Ok(rmcp::model::ElicitResult::new(rmcp::model::ElicitationAction::Accept)
            .with_content(json!({"confirm": self.0})))
    }
}

async fn connect_as(server: OpnsenseMcp, human: Human) -> rmcp::service::RunningService<rmcp::RoleClient, Human> {
    let (a, b) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let running = server.serve(a).await.unwrap();
        let _ = running.waiting().await;
    });
    human.serve(b).await.unwrap()
}

async fn mount_delete_fixture(opn: &MockServer, expected_deletes: u64) {
    Mock::given(path("/api/core/backup/download/this"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<?xml version=\"1.0\"?><opnsense></opnsense>"))
        .mount(opn)
        .await;
    Mock::given(path("/api/kea/dhcpv4/get_reservation/3f0c6c1e-8a43-4f6b-9b1e-2d6a7c9e0f11"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"reservation": {"hostname": "tv"}})))
        .mount(opn)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/kea/dhcpv4/del_reservation/3f0c6c1e-8a43-4f6b-9b1e-2d6a7c9e0f11"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"result": "deleted"})))
        .expect(expected_deletes)
        .mount(opn)
        .await;
}

fn delete_call() -> CallToolRequestParams {
    CallToolRequestParams::new("delete").with_arguments(args(json!({"kind": "kea.reservation", "uuid": UUID})))
}

#[tokio::test]
async fn delete_proceeds_when_human_confirms() {
    let (opn, server, dir) = setup(true).await;
    mount_delete_fixture(&opn, 1).await;
    let client = connect_as(server, Human(true)).await;
    let res = client.call_tool(delete_call()).await.unwrap();
    assert_ne!(res.is_error, Some(true), "{res:?}");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1, "une sauvegarde prise");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn delete_stops_when_human_declines() {
    let (opn, server, _dir) = setup(true).await;
    mount_delete_fixture(&opn, 0).await;
    let client = connect_as(server, Human(false)).await;
    let res = client.call_tool(delete_call()).await.unwrap();
    assert_eq!(res.is_error, Some(true));
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn skip_confirmation_is_a_user_setting() {
    let (opn, server, _dir) = setup_with(true, true).await;
    mount_delete_fixture(&opn, 1).await;
    let client = connect(server).await; // client sans élicitation
    let res = client.call_tool(delete_call()).await.unwrap();
    assert_ne!(res.is_error, Some(true), "{res:?}");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn http_rejects_wrong_token_and_serves_initialize() {
    let (_opn, server, _dir) = setup(false).await;
    let token = "t".repeat(40);
    let app = http::router(server, SecretString::new(token.clone()), &[], tokio_util::sync::CancellationToken::new());
    let wrong = app
        .clone()
        .oneshot(
            Request::post("/mcp")
                .header("authorization", format!("Bearer {}", "u".repeat(40)))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong.status(), 401);
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}});
    let ok = app
        .oneshot(
            Request::post("/mcp")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .header("accept", "application/json, text/event-stream")
                .header("host", "127.0.0.1:8765")
                .body(Body::from(init.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
}

#[tokio::test]
async fn server_info_names_this_server() {
    let (_opn, server, _dir) = setup(false).await;
    let client = connect(server).await;
    let info = client.peer_info().unwrap();
    assert_eq!(info.server_info.as_ref().unwrap().name, "opnsense-mcp");
    let instructions = info.instructions.clone().unwrap_or_default();
    for needle in ["alias", "Kea", "WireGuard", "redémarrage"] {
        assert!(instructions.contains(needle), "INSTRUCTIONS doit mentionner {needle}");
    }
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn search_schema_declares_bounds() {
    let (_opn, server, _dir) = setup(false).await;
    let client = connect(server).await;
    let tools = client.list_all_tools().await.unwrap();
    let search = tools.iter().find(|t| t.name == "search").unwrap();
    let props = search.input_schema.get("properties").unwrap();
    assert_eq!(props["rows"]["maximum"], 500);
    assert_eq!(props["rows"]["minimum"], 1);
    assert_eq!(props["page"]["minimum"], 1);
    let delete = tools.iter().find(|t| t.name == "delete").unwrap();
    assert!(delete.input_schema["properties"]["uuid"]["pattern"].is_string());
    client.cancel().await.unwrap();
}

async fn call(
    client: &rmcp::service::RunningService<rmcp::RoleClient, ()>,
    name: &'static str,
    a: Value,
) -> rmcp::model::CallToolResult {
    client.call_tool(CallToolRequestParams::new(name).with_arguments(args(a))).await.unwrap()
}

#[tokio::test]
async fn invalid_arguments_are_tool_errors_not_protocol_errors() {
    let (_opn, server, _dir) = setup(true).await;
    let client = connect(server).await;
    for (name, a) in [
        ("search", json!({"kind": "kea.reservation", "rowz": 10})),
        ("search", json!({"kind": "kea.reservation", "rows": 0})),
        ("search", json!({"kind": "kea.reservation", "rows": 501})),
        ("search", json!({"kind": "kea.reservation", "page": 0})),
        ("search", json!({"kind": "pas.un.kind"})),
        ("get", json!({})),
        ("delete", json!({"kind": "kea.reservation", "uuid": "u1"})),
        ("toggle", json!({"kind": "firewall.rule", "uuid": "../x"})),
        ("update", json!({"kind": "kea.reservation", "uuid": "u1", "item": {}})),
        ("find_endpoints", json!({"limit": 0})),
        ("find_endpoints", json!({"limit": 10_000})),
    ] {
        let res = call(&client, name, a.clone()).await;
        assert_eq!(res.is_error, Some(true), "{name} {a} : {res:?}");
        assert!(!res.content.is_empty() || res.structured_content.is_some(), "{name} {a} : message attendu");
    }
    // Un outil inconnu reste une erreur de protocole.
    assert!(client.call_tool(CallToolRequestParams::new("nope")).await.is_err());
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn leases_resource_flags_truncation() {
    let (opn, server, _dir) = setup(false).await;
    Mock::given(method("POST"))
        .and(path("/api/kea/leases4/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "rows": [{"address": "10.0.3.10", "hwaddr": "aa:bb:cc:dd:ee:ff"}],
            "total": 900
        })))
        .mount(&opn)
        .await;
    let client = connect(server).await;
    let res = client.read_resource(ReadResourceRequestParams::new("opnsense://kea/leases")).await.unwrap();
    let rmcp::model::ResourceContents::TextResourceContents { text, .. } = &res.contents[0] else { panic!("{res:?}") };
    let v: Value = serde_json::from_str(text).unwrap();
    assert_eq!(v["truncated"], true, "{v}");
    client.cancel().await.unwrap();
}

fn init_request(token: &str, origin: Option<&str>) -> Request<Body> {
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}});
    let mut b = Request::post("/mcp")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("host", "127.0.0.1:8765");
    if let Some(o) = origin {
        b = b.header("origin", o);
    }
    b.body(Body::from(init.to_string())).unwrap()
}

#[tokio::test]
async fn http_rejects_browser_origins_by_default() {
    let (_opn, server, _dir) = setup(false).await;
    let token = "t".repeat(40);
    let app = http::router(server, SecretString::new(token.clone()), &[], tokio_util::sync::CancellationToken::new());
    let evil = app.clone().oneshot(init_request(&token, Some("https://evil.example"))).await.unwrap();
    assert_eq!(evil.status(), 403);
    let local = app.clone().oneshot(init_request(&token, Some("http://localhost:6274"))).await.unwrap();
    assert_eq!(local.status(), 403, "aucune origine autorisée par défaut");
    let cli = app.oneshot(init_request(&token, None)).await.unwrap();
    assert_eq!(cli.status(), 200, "un client non navigateur n'envoie pas d'Origin");
}

#[tokio::test]
async fn http_accepts_configured_origin() {
    let (_opn, server, _dir) = setup(false).await;
    let token = "t".repeat(40);
    let allowed = ["http://localhost:6274".to_owned()];
    let app =
        http::router(server, SecretString::new(token.clone()), &allowed, tokio_util::sync::CancellationToken::new());
    let ok = app.clone().oneshot(init_request(&token, Some("http://localhost:6274"))).await.unwrap();
    assert_eq!(ok.status(), 200);
    let other = app.oneshot(init_request(&token, Some("http://localhost:9999"))).await.unwrap();
    assert_eq!(other.status(), 403);
}
