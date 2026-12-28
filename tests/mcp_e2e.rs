//! Bout en bout : client MCP ⇄ serveur (duplex mémoire) ⇄ client HTTP ⇄ faux OPNsense.
#![allow(clippy::unwrap_used)]
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{body::Body, http::Request};
use opnsense_mcp::{
    app::{OpnsenseService, ServicePolicy},
    backup::FsBackupStore,
    config::SecretString,
    mcp::{OpnsenseMcp, http},
    opnsense::{HttpClient, HttpClientOptions},
};
use rmcp::{
    ClientLifecycleMode, ClientServiceExt, ServiceExt,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, CancelTaskParams, ClientCapabilities,
        ElicitRequestParams, GetTaskParams, InputRequiredResult, InputResponses, ProtocolVersion,
        ReadResourceRequestParams, TaskPayload, TaskStatus, UpdateTaskParams,
    },
};
use serde_json::{Value, json};
use tower::ServiceExt as _;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path, path_regex},
};

/// Réponses par défaut (priorité basse) : collections vides pour les empreintes de départ, historique de
/// révisions vide.
/// Sauvegardes `config.xml` du répertoire (sans les marqueurs `.keep` des sauvegardes de référence protégées).
fn backup_count(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().ends_with(".xml"))
        .count()
}

async fn mount_defaults(opn: &MockServer) {
    Mock::given(method("POST"))
        .and(path_regex(r"^/api/[^/]+/[^/]+/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"rows": [], "total": 0})))
        .with_priority(10)
        .mount(opn)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/core/backup/backups/this"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": []})))
        .with_priority(10)
        .mount(opn)
        .await;
}

async fn setup(allow_writes: bool) -> (MockServer, OpnsenseMcp, tempfile::TempDir) {
    setup_with(allow_writes, false).await
}

async fn setup_with(allow_writes: bool, skip_confirmation: bool) -> (MockServer, OpnsenseMcp, tempfile::TempDir) {
    let opn = MockServer::start().await;
    mount_defaults(&opn).await;
    let client = HttpClient::new(HttpClientOptions {
        base_url: opn.uri(),
        api_key: SecretString::new("k"),
        api_secret: SecretString::new("s"),
        ca_cert: None,
        cert_sha256: None,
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
const OTHER: &str = "9a1b2c3d-4e5f-4a6b-8c7d-0e1f2a3b4c5d";

fn args(v: Value) -> rmcp::model::JsonObject {
    v.as_object().unwrap().clone()
}

#[tokio::test]
async fn tools_are_few_and_correctly_annotated() {
    let (_opn, server, _dir) = setup(false).await;
    let client = connect(server).await;
    let tools = client.list_all_tools().await.unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    // 17 outils génériques pour ~2500 endpoints : kinds (7) et leur lot (batch), lectures (api_get, api_search),
    // actions, état.
    assert!(tools.len() <= 17, "surface d'outils compacte: {names:?}");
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
                | "api_search"
        );
        assert_eq!(read_only, expected_ro, "{}", t.name);
        if matches!(t.name.as_ref(), "delete" | "apply" | "update" | "service_control" | "action" | "batch") {
            assert_eq!(ann.destructive_hint, Some(true), "{}", t.name);
        }
        // Chaque apply recharge le service ; update avec "<generate>" crée une nouvelle clé : jamais idempotents.
        if matches!(t.name.as_ref(), "apply" | "update") {
            assert_eq!(ann.idempotent_hint, Some(false), "{}", t.name);
        }
        // Pas de compte approximatif périmé (~200 kinds, ~2500 endpoints) : les nombres sont calculés.
        let description = t.description.as_deref().unwrap_or_default();
        assert!(!description.contains('~') && !description.contains("{kinds}"), "{}: {description}", t.name);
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
    assert_eq!(prompts.len(), 9);
    for name in [
        "block-host",
        "reserve-ip",
        "block-domain",
        "add-device",
        "rotate-psk",
        // skills servis aussi en prompts (repli)
        "firewall-change",
        "port-forward",
        "dns-dhcp-host",
        "wireguard-peer",
    ] {
        assert!(prompts.iter().any(|p| p.name == name), "prompt {name}");
    }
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
    assert_eq!(backup_count(dir.path()), 1, "une sauvegarde prise");
    let markers = std::fs::read_dir(dir.path())
        .unwrap()
        .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().ends_with(".xml.keep"))
        .count();
    assert_eq!(markers, 1, "sauvegarde de référence protégée de la rotation tant que rien n'est appliqué");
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
    // Honnêteté : les instructions et la réponse disent que rien n'a été demandé à l'humain.
    let instructions = client.peer_info().unwrap().instructions.clone().unwrap_or_default();
    assert!(instructions.starts_with("ATTENTION") && instructions.contains("DÉSACTIVÉES"), "{instructions}");
    // Descriptions honnêtes : les outils qui annoncent une confirmation disent qu'elle est désactivée.
    let tools = client.list_all_tools().await.unwrap();
    for name in ["delete", "apply", "service_control", "action"] {
        let d = tools.iter().find(|t| t.name == name).and_then(|t| t.description.clone()).unwrap_or_default();
        assert!(d.contains("OPNSENSE_SKIP_CONFIRMATION"), "{name} : {d}");
    }
    let res = client.call_tool(delete_call()).await.unwrap();
    assert_ne!(res.is_error, Some(true), "{res:?}");
    let structured = res.structured_content.clone().unwrap();
    assert_eq!(structured["confirmation"], "disabled");
    // le texte du résultat reflète aussi la désactivation
    let text = res.content.first().and_then(|c| c.as_text()).map(|t| t.text.clone()).unwrap_or_default();
    assert!(text.contains("\"confirmation\":\"disabled\""), "{text}");
    // next_step d'un dry_run d'action : n'annonce pas une question qui ne sera pas posée
    let dry = client
        .call_tool(
            CallToolRequestParams::new("action")
                .with_arguments(json!({"path": "core/system/reboot", "dry_run": true}).as_object().unwrap().clone()),
        )
        .await
        .unwrap();
    let step = dry.structured_content.unwrap()["next_step"].as_str().unwrap_or_default().to_owned();
    assert!(!step.contains("l'utilisateur devra confirmer") && step.contains("OPNSENSE_SKIP_CONFIRMATION"), "{step}");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn confirmations_are_not_reported_disabled_by_default() {
    let (_opn, server, _dir) = setup(false).await;
    let client = connect(server).await;
    let instructions = client.peer_info().unwrap().instructions.clone().unwrap_or_default();
    assert!(!instructions.contains("DÉSACTIVÉES"), "{instructions}");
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
    // Défi attendu par la spécification d'autorisation MCP.
    let challenge = wrong.headers().get("www-authenticate").and_then(|v| v.to_str().ok()).unwrap_or_default();
    assert!(challenge.starts_with("Bearer"), "{challenge:?}");
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}});
    let ok = app
        .oneshot(
            Request::post("/mcp")
                // Schéma insensible à la casse (RFC 6750).
                .header("authorization", format!("bearer {token}"))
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

// ---------- MCP 2026-07-28 : négociation, MRTR, Tasks ----------

/// Client 2026-07-28 qui simule l'humain : élicitation et extension Tasks au choix.
#[derive(Clone)]
struct Human2026 {
    confirm: bool,
    elicitation: bool,
    tasks: bool,
    asked: Arc<AtomicUsize>,
    task_notifications: Arc<AtomicUsize>,
}

impl Human2026 {
    fn new(confirm: bool) -> Self {
        Self { confirm, elicitation: true, tasks: false, asked: Arc::default(), task_notifications: Arc::default() }
    }
}

impl rmcp::ClientHandler for Human2026 {
    fn get_info(&self) -> rmcp::model::ClientConfig {
        let mut caps = ClientCapabilities::default();
        if self.elicitation {
            caps.elicitation = Some(Default::default());
        }
        if self.tasks {
            caps.extensions = ClientCapabilities::builder().enable_tasks().build().extensions;
        }
        rmcp::model::ClientConfig::new(caps, rmcp::model::Implementation::new("humain", "1"))
    }

    async fn create_elicitation(
        &self,
        request: ElicitRequestParams,
        _ctx: rmcp::service::RequestContext<rmcp::RoleClient>,
    ) -> Result<rmcp::model::ElicitResult, rmcp::ErrorData> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let ElicitRequestParams::FormElicitationParams { message, .. } = request else { panic!("formulaire attendu") };
        assert!(message.contains("Supprimer kea.dhcpv4.reservation"), "{message}");
        Ok(rmcp::model::ElicitResult::new(rmcp::model::ElicitationAction::Accept)
            .with_content(json!({"confirm": self.confirm})))
    }

    async fn on_task_status(
        &self,
        _params: rmcp::model::TaskStatusNotificationParams,
        _ctx: rmcp::service::NotificationContext<rmcp::RoleClient>,
    ) {
        self.task_notifications.fetch_add(1, Ordering::SeqCst);
    }
}

fn discover() -> ClientLifecycleMode {
    ClientLifecycleMode::Discover { preferred_versions: vec![ProtocolVersion::V_2026_07_28] }
}

async fn connect_2026(
    server: OpnsenseMcp,
    human: Human2026,
) -> rmcp::service::RunningService<rmcp::RoleClient, Human2026> {
    let (a, b) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let running = server.serve(a).await.unwrap();
        let _ = running.waiting().await;
    });
    human.serve_with_lifecycle(b, discover()).await.unwrap()
}

#[derive(Clone)]
struct Legacy(ProtocolVersion);

impl rmcp::ClientHandler for Legacy {
    fn get_info(&self) -> rmcp::model::ClientConfig {
        rmcp::model::ClientConfig::default().with_protocol_version(self.0.clone())
    }
}

#[tokio::test]
async fn protocol_versions_from_2025_06_18_to_2026_07_28() {
    for (requested, expected) in [
        (ProtocolVersion::V_2025_06_18, ProtocolVersion::V_2025_06_18),
        (ProtocolVersion::V_2025_11_25, ProtocolVersion::V_2025_11_25),
        // initialize n'existe plus en 2026-07-28 : la poignée de main redescend à 2025-11-25.
        (ProtocolVersion::V_2026_07_28, ProtocolVersion::V_2025_11_25),
    ] {
        let (_opn, server, _dir) = setup(false).await;
        let (a, b) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let running = server.serve(a).await.unwrap();
            let _ = running.waiting().await;
        });
        let client = Legacy(requested.clone()).serve(b).await.unwrap();
        assert_eq!(client.peer_info().unwrap().protocol_version, expected, "{requested}");
        client.cancel().await.unwrap();
    }
    // Révisions sans élicitation ni structuredContent : jamais retenues, le serveur propose 2025-11-25 (le client
    // décide alors de continuer ou non).
    for old in [ProtocolVersion::V_2024_11_05, ProtocolVersion::V_2025_03_26] {
        let (_opn, server, _dir) = setup(false).await;
        let (a, b) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            if let Ok(running) = server.serve(a).await {
                let _ = running.waiting().await;
            }
        });
        if let Ok(client) = Legacy(old.clone()).serve(b).await {
            assert_ne!(client.peer_info().unwrap().protocol_version, old, "{old} ne doit pas être négociée");
            client.cancel().await.unwrap();
        }
    }
    // Sans initialize (server/discover) : 2026-07-28, identité et extensions annoncées.
    let (_opn, server, _dir) = setup(false).await;
    let client = connect_2026(server, Human2026::new(true)).await;
    let info = client.peer_info().unwrap();
    assert_eq!(info.protocol_version, ProtocolVersion::V_2026_07_28);
    assert!(info.capabilities.supports_tasks(), "extension Tasks annoncée");
    let server_info = info.server_info.as_ref().unwrap();
    assert_eq!(server_info.title.as_deref(), Some("OPNsense"));
    assert!(server_info.icons.as_ref().is_some_and(|i| i[0].src.starts_with("data:image/svg+xml")));
    let tools = client.list_all_tools().await.unwrap();
    assert!(tools.iter().all(|t| t.title.is_some()), "chaque outil a un titre lisible");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn mrtr_delete_proceeds_once_when_human_confirms() {
    let (opn, server, dir) = setup(true).await;
    mount_delete_fixture(&opn, 1).await;
    let human = Human2026::new(true);
    let asked = human.asked.clone();
    let client = connect_2026(server, human).await;
    // call_tool de rmcp pilote les tours MRTR : élicitation chez le client, puis nouvel appel avec la réponse.
    let res = client.call_tool(delete_call()).await.unwrap();
    assert_ne!(res.is_error, Some(true), "{res:?}");
    assert_eq!(asked.load(Ordering::SeqCst), 1, "une seule question à l'humain");
    assert_eq!(backup_count(dir.path()), 1, "une sauvegarde prise, après l'accord");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn mrtr_delete_stops_when_human_declines() {
    let (opn, server, dir) = setup(true).await;
    mount_delete_fixture(&opn, 0).await;
    let client = connect_2026(server, Human2026::new(false)).await;
    let res = client.call_tool(delete_call()).await.unwrap();
    assert_eq!(res.is_error, Some(true));
    assert!(res.structured_content.unwrap()["error"].as_str().unwrap().contains("pas confirmé"));
    assert_eq!(backup_count(dir.path()), 0, "aucune sauvegarde");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn mrtr_without_elicitation_is_refused() {
    let (opn, server, _dir) = setup(true).await;
    mount_delete_fixture(&opn, 0).await;
    let human = Human2026 { elicitation: false, ..Human2026::new(true) };
    let client = connect_2026(server, human).await;
    let res = client.call_tool(delete_call()).await.unwrap();
    assert_eq!(res.is_error, Some(true));
    assert!(res.structured_content.unwrap()["error"].as_str().unwrap().contains("élicitation"));
    client.cancel().await.unwrap();
}

fn input_required(response: CallToolResponse) -> InputRequiredResult {
    match response {
        CallToolResponse::InputRequired(r) => r,
        other => panic!("input_required attendu : {other:?}"),
    }
}

fn accept(confirm: bool) -> InputResponses {
    InputResponses::from([("confirm".to_owned(), json!({"action": "accept", "content": {"confirm": confirm}}))])
}

/// Tours manuels : le requestState est lié aux arguments exacts, signé et à usage unique ; l'agent ne peut pas
/// fabriquer d'accord.
#[tokio::test]
async fn mrtr_request_state_is_bound_signed_and_single_use() {
    let (opn, server, _dir) = setup(true).await;
    mount_delete_fixture(&opn, 1).await;
    Mock::given(path(format!("/api/kea/dhcpv4/get_reservation/{OTHER}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"reservation": {"hostname": "nas"}})))
        .mount(&opn)
        .await;
    Mock::given(path(format!("/api/kea/dhcpv4/del_reservation/{OTHER}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"result": "deleted"})))
        .expect(0)
        .mount(&opn)
        .await;
    let client = connect_2026(server, Human2026::new(true)).await;

    // Tour 1 : rien n'est supprimé, une élicitation « confirm » est demandée.
    let first = input_required(client.call_tool_once(delete_call()).await.unwrap());
    let state = first.request_state.clone().unwrap();
    let req = serde_json::to_value(&first.input_requests.as_ref().unwrap()["confirm"]).unwrap();
    assert_eq!(req["method"], "elicitation/create");
    assert!(req["params"]["message"].as_str().unwrap().contains("hostname=tv"), "{req}");

    // Accord fabriqué sans requestState, ou avec un requestState falsifié : nouvelle question.
    let forged = delete_call().with_input_responses(accept(true));
    input_required(client.call_tool_once(forged).await.unwrap());
    let tampered = delete_call().with_input_responses(accept(true)).with_request_state(format!("{state}x"));
    input_required(client.call_tool_once(tampered).await.unwrap());

    // L'accord ne vaut pas pour un autre objet.
    let other = CallToolRequestParams::new("delete")
        .with_arguments(args(json!({"kind": "kea.reservation", "uuid": OTHER})))
        .with_input_responses(accept(true))
        .with_request_state(state.clone());
    input_required(client.call_tool_once(other).await.unwrap());

    // Rejeu correct : suppression effectuée.
    let ok = delete_call().with_input_responses(accept(true)).with_request_state(state.clone());
    match client.call_tool_once(ok).await.unwrap() {
        CallToolResponse::Complete(r) => assert_ne!(r.is_error, Some(true), "{r:?}"),
        other => panic!("résultat attendu : {other:?}"),
    }

    // Même jeton une seconde fois : refusé (usage unique), la question est reposée.
    let replay = delete_call().with_input_responses(accept(true)).with_request_state(state);
    input_required(client.call_tool_once(replay).await.unwrap());
    client.cancel().await.unwrap();
}

async fn mount_firewall_apply(opn: &MockServer, expected_applies: u64) {
    Mock::given(path("/api/core/backup/download/this"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<?xml version=\"1.0\"?><opnsense></opnsense>"))
        .mount(opn)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/firewall/filter/apply"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "OK\n"})))
        .expect(expected_applies)
        .mount(opn)
        .await;
    Mock::given(path("/api/core/system/status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"metadata": {}})))
        .mount(opn)
        .await;
    mount_lockout_reads(opn, json!([])).await;
}

/// Lectures du contrôle anti-lockout : l'API (127.0.0.1) est sur l'interface lan ; règles de filtrage données.
async fn mount_lockout_reads(opn: &MockServer, filter_rules: Value) {
    let rows = |v: Value| json!({"rows": v, "total": v.as_array().map_or(0, Vec::len)});
    for (p, body) in [
        ("/api/interfaces/overview/interfaces_info", rows(json!([{"identifier": "lan", "addr4": "127.0.0.1/8"}]))),
        ("/api/firewall/group/search_item", rows(json!([]))),
        ("/api/firewall/filter/search_rule", rows(filter_rules)),
        ("/api/firewall/d_nat/search_rule", rows(json!([]))),
        ("/api/firewall/one_to_one/search_rule", rows(json!([]))),
    ] {
        Mock::given(path(p)).respond_with(ResponseTemplate::new(200).set_body_json(body)).mount(opn).await;
    }
}

/// Une règle qui bloque certainement l'accès à l'API fait refuser le rechargement, sans question ni sauvegarde.
#[tokio::test]
async fn firewall_apply_is_refused_by_the_lockout_check() {
    let (opn, server, dir) = setup(true).await;
    let port = opn.address().port().to_string();
    mount_lockout_reads(
        &opn,
        json!([{"uuid": UUID, "enabled": "1", "action": "block", "interface": "lan", "direction": "in",
            "protocol": "TCP", "source_net": "any", "destination_net": "(self)", "destination_port": port}]),
    )
    .await;
    Mock::given(method("POST"))
        .and(path("/api/firewall/filter/apply"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&opn)
        .await;
    let client = connect_2026(server, Human2026::new(true)).await;
    let res = client.call_tool(apply_firewall()).await.unwrap();
    assert_eq!(res.is_error, Some(true));
    let error = res.structured_content.unwrap()["error"].as_str().unwrap().to_owned();
    assert!(error.contains("anti-lockout") && error.contains(UUID), "{error}");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0, "aucune sauvegarde");
    client.cancel().await.unwrap();
}

async fn wait_for(
    client: &rmcp::service::RunningService<rmcp::RoleClient, Human2026>,
    task_id: &str,
    done: impl Fn(&rmcp::model::DetailedTask) -> bool,
) -> rmcp::model::DetailedTask {
    for _ in 0..200 {
        let task = client.peer().get_task(GetTaskParams::new(task_id.to_owned())).await.unwrap().task;
        if done(&task) {
            return task;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("la tâche {task_id} n'a pas atteint l'état attendu");
}

fn apply_firewall() -> CallToolRequestParams {
    CallToolRequestParams::new("apply").with_arguments(args(json!({"kind": "firewall.rule"})))
}

#[tokio::test]
async fn firewall_apply_runs_as_a_task_with_in_task_confirmation() {
    let (opn, server, dir) = setup(true).await;
    mount_firewall_apply(&opn, 1).await;
    let human = Human2026 { tasks: true, ..Human2026::new(true) };
    let notes = human.task_notifications.clone();
    let client = connect_2026(server, human).await;
    let CallToolResponse::Task(created) = client.call_tool_once(apply_firewall()).await.unwrap() else {
        panic!("tâche attendue")
    };
    let id = created.task.task_id.clone();
    // La tâche attend l'humain : élicitation « confirm-0 » dans tasks/get.
    let waiting = wait_for(&client, &id, |t| t.status() == TaskStatus::InputRequired).await;
    let TaskPayload::InputRequired { input_requests } = &waiting.payload else { panic!("{waiting:?}") };
    let req = serde_json::to_value(&input_requests["confirm-0"]).unwrap();
    assert!(req["params"]["message"].as_str().unwrap().contains("pare-feu"), "{req}");
    assert_eq!(req["params"]["requestedSchema"]["properties"], json!({}), "formulaire sans champ : {req}");
    assert_eq!(backup_count(dir.path()), 0, "rien avant l'accord");
    // L'observateur échantillonne le statut toutes les 100 ms : attendre la notification input_required (et non une
    // durée fixe, sensible à la charge des runners) avant de répondre.
    for _ in 0..250 {
        if notes.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    client
        .peer()
        .update_task(UpdateTaskParams::new(
            id.clone(),
            // Accepter sans rien remplir vaut accord, dans une tâche comme ailleurs.
            InputResponses::from([("confirm-0".to_owned(), json!({"action": "accept"}))]),
        ))
        .await
        .unwrap();
    let done = wait_for(&client, &id, |t| t.status().is_terminal()).await;
    let TaskPayload::Completed { result } = done.payload else { panic!("{done:?}") };
    let result: CallToolResult = serde_json::from_value(Value::Object(result)).unwrap();
    assert_ne!(result.is_error, Some(true), "{result:?}");
    assert_eq!(result.structured_content.unwrap()["status"], "applied");
    assert_eq!(backup_count(dir.path()), 1, "sauvegarde avant rechargement");
    // notifications/tasks : au moins input_required puis completed (au mieux, sur une session).
    for _ in 0..50 {
        if notes.load(Ordering::SeqCst) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(notes.load(Ordering::SeqCst) >= 2, "notifications de statut reçues");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn task_cancelled_before_confirmation_applies_nothing() {
    let (opn, server, dir) = setup(true).await;
    mount_firewall_apply(&opn, 0).await;
    let client = connect_2026(server, Human2026 { tasks: true, ..Human2026::new(true) }).await;
    let CallToolResponse::Task(created) = client.call_tool_once(apply_firewall()).await.unwrap() else {
        panic!("tâche attendue")
    };
    let id = created.task.task_id.clone();
    wait_for(&client, &id, |t| t.status() == TaskStatus::InputRequired).await;
    client.peer().cancel_task(CancelTaskParams::new(id.clone())).await.unwrap();
    let done = wait_for(&client, &id, |t| t.status().is_terminal()).await;
    assert_eq!(done.status(), TaskStatus::Cancelled);
    assert_eq!(backup_count(dir.path()), 0);
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn without_tasks_extension_apply_stays_synchronous_with_mrtr() {
    let (opn, server, _dir) = setup(true).await;
    mount_firewall_apply(&opn, 0).await;
    let client = connect_2026(server, Human2026::new(true)).await;
    // Pas d'extension Tasks : réponse immédiate, ici une demande de confirmation MRTR.
    input_required(client.call_tool_once(apply_firewall()).await.unwrap());
    client.cancel().await.unwrap();
}

/// Même message montré à l'humain, valeurs différentes : l'accord est lié à l'empreinte des arguments.
#[tokio::test]
async fn mrtr_approval_does_not_carry_over_to_other_values() {
    let (opn, server, _dir) = setup(true).await;
    Mock::given(path("/api/core/backup/download/this"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<?xml version=\"1.0\"?><opnsense></opnsense>"))
        .mount(&opn)
        .await;
    Mock::given(path(format!("/api/kea/dhcpv4/get_subnet/{UUID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"subnet4": {"description": "lan"}})))
        .mount(&opn)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/kea/dhcpv4/set_subnet/{UUID}")))
        .and(wiremock::matchers::body_json(json!({"subnet4": {"description": "A"}})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"result": "saved"})))
        .expect(1)
        .mount(&opn)
        .await;
    let update = |value: &str| {
        CallToolRequestParams::new("update")
            .with_arguments(args(json!({"kind": "kea.subnet", "uuid": UUID, "item": {"description": value}})))
    };
    let client = connect_2026(server, Human2026::new(true)).await;
    let first = input_required(client.call_tool_once(update("A")).await.unwrap());
    let second = input_required(client.call_tool_once(update("B")).await.unwrap());
    let message = |r: &InputRequiredResult| {
        serde_json::to_value(&r.input_requests.as_ref().unwrap()["confirm"]).unwrap()["params"]["message"].clone()
    };
    // Le message cite les valeurs (avant → après) : un accord donné pour « A » ne vaut pas pour « B ».
    assert_ne!(message(&first), message(&second), "le message cite les valeurs");
    assert!(message(&first).as_str().unwrap().contains("«lan» → «A»"), "{}", message(&first));
    let state = first.request_state.unwrap();
    let swapped = update("B").with_input_responses(accept(true)).with_request_state(state.clone());
    input_required(client.call_tool_once(swapped).await.unwrap());
    let ok = update("A").with_input_responses(accept(true)).with_request_state(state);
    assert!(matches!(client.call_tool_once(ok).await.unwrap(), CallToolResponse::Complete(_)));
    client.cancel().await.unwrap();
}

/// Streamable HTTP en 2026-07-28 : pas de session, une instance de serveur par requête ; la clé de signature et le
/// registre des accords sont partagés, donc le second tour MRTR (autre requête HTTP) est bien reconnu.
#[tokio::test]
async fn mrtr_over_sessionless_streamable_http() {
    let (opn, server, dir) = setup(true).await;
    mount_delete_fixture(&opn, 1).await;
    let token = "0123456789abcdef".repeat(3);
    let ct = tokio_util::sync::CancellationToken::new();
    let app = http::router(server, SecretString::new(token.clone()), &[], ct.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let shutdown = ct.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).with_graceful_shutdown(shutdown.cancelled_owned()).await;
    });
    let transport = rmcp::transport::StreamableHttpClientTransport::from_config(
        rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig::with_uri(url).auth_header(token),
    );
    let human = Human2026::new(true);
    let asked = human.asked.clone();
    let client = human.serve_with_lifecycle(transport, discover()).await.unwrap();
    assert_eq!(client.peer_info().unwrap().protocol_version, ProtocolVersion::V_2026_07_28);
    let res = client.call_tool(delete_call()).await.unwrap();
    assert_ne!(res.is_error, Some(true), "{res:?}");
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(backup_count(dir.path()), 1);
    client.cancel().await.unwrap();
    ct.cancel();
}

// ---------- registre générique, api_search, action ----------

#[tokio::test]
async fn list_kinds_is_filterable_and_find_endpoints_names_the_tool() {
    let (_opn, server, _dir) = setup(false).await;
    let client = connect(server).await;
    let all = call(&client, "list_kinds", json!({})).await;
    let s = all.structured_content.unwrap();
    assert!(s["count"].as_u64().unwrap() > 150);
    assert!(s["modules"]["haproxy"].as_u64().unwrap() > 5, "plugins couverts");
    assert!(s.get("kinds").is_none(), "sans filtre : résumé par module seulement");
    let nat =
        call(&client, "list_kinds", json!({"module": "firewall", "query": "nat"})).await.structured_content.unwrap();
    let ids: Vec<&str> = nat["kinds"].as_array().unwrap().iter().map(|k| k["kind"].as_str().unwrap()).collect();
    assert!(ids.contains(&"firewall.d_nat.rule"), "{ids:?}");
    let dnat = nat["kinds"].as_array().unwrap().iter().find(|k| k["kind"] == "firewall.d_nat.rule").unwrap();
    assert_eq!(dnat["toggle"], "inverted");
    assert_eq!(dnat["apply_risk"], "critical");
    let eps =
        call(&client, "find_endpoints", json!({"query": "firewall flush_states"})).await.structured_content.unwrap();
    assert_eq!(eps["endpoints"][0]["usable_with"], "action (critical)");
    let eps = call(&client, "find_endpoints", json!({"query": "kea dhcpv4 add_reservation"}))
        .await
        .structured_content
        .unwrap();
    assert_eq!(eps["endpoints"][0]["usable_with"], "kind kea.dhcpv4.reservation");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn api_search_reads_paged_and_masked() {
    let (opn, server, _dir) = setup(false).await;
    Mock::given(method("POST"))
        .and(path("/api/diagnostics/firewall/query_states"))
        .and(wiremock::matchers::body_partial_json(json!({"rowCount": 50, "current": 1, "searchPhrase": "10.0.0.5"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "rows": [{"label": "x", "src_addr": "10.0.0.5", "password": "p4ss"}],
            "total": 1
        })))
        .expect(1)
        .mount(&opn)
        .await;
    let client = connect(server).await;
    let res =
        call(&client, "api_search", json!({"path": "diagnostics/firewall/query_states", "phrase": "10.0.0.5"})).await;
    assert_ne!(res.is_error, Some(true), "{res:?}");
    let s = res.structured_content.unwrap();
    assert_eq!(s["rows"][0]["password"], "<set>");
    let refused = call(&client, "api_search", json!({"path": "auth/user/add"})).await;
    assert_eq!(refused.is_error, Some(true));
    client.cancel().await.unwrap();
}

/// Les arguments de `prompts/get` sont des chaînes : `subdomains: "true"` est accepté.
#[tokio::test]
async fn block_domain_prompt_accepts_string_flags() {
    let (_opn, server, _dir) = setup(false).await;
    let client = connect(server).await;
    let get = |sub: &'static str| {
        rmcp::model::GetPromptRequestParams::new("block-domain")
            .with_arguments(args(json!({"domain": "ads.example", "subdomains": sub})))
    };
    let on = client.get_prompt(get("true")).await.unwrap();
    let text = serde_json::to_string(&on.messages).unwrap();
    assert!(text.contains("type: \\\"wildcards\\\"") && text.contains("sous-domaines"), "{text}");
    let off = client.get_prompt(get("false")).await.unwrap();
    assert!(serde_json::to_string(&off.messages).unwrap().contains("blocklists"));
    assert!(client.get_prompt(get("peut-être")).await.is_err(), "valeur inconnue refusée");
    client.cancel().await.unwrap();
}

/// `structuredContent` est toujours un objet : un tableau (table ARP) ou un corps vide renvoyé par OPNsense est
/// enveloppé dans `{"result": …}`.
#[tokio::test]
async fn api_get_wraps_non_object_bodies_in_an_object() {
    let (opn, server, _dir) = setup(false).await;
    let arp = json!([{"mac": "02:00:00:00:00:01", "ip": "192.0.2.10", "intf": "lan"}]);
    Mock::given(method("GET"))
        .and(path("/api/diagnostics/interface/get_arp"))
        .respond_with(ResponseTemplate::new(200).set_body_json(arp.clone()))
        .mount(&opn)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/diagnostics/interface/get_ndp"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&opn)
        .await;
    let client = connect(server).await;
    let res = call(&client, "api_get", json!({"path": "diagnostics/interface/get_arp"})).await;
    assert_ne!(res.is_error, Some(true), "{res:?}");
    let s = res.structured_content.unwrap();
    assert!(s.is_object(), "{s}");
    assert_eq!(s["result"], arp);
    let res = call(&client, "api_get", json!({"path": "diagnostics/interface/get_ndp"})).await;
    assert_ne!(res.is_error, Some(true), "{res:?}");
    assert_eq!(res.structured_content.unwrap(), json!({"result": null}));
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn api_get_passes_query_separately_and_reports_oversized_bodies() {
    let (opn, server, _dir) = setup(false).await;
    // journal du pare-feu : limit=50 par défaut, encodé par le client (jamais dans le chemin)
    Mock::given(method("GET"))
        .and(path("/api/diagnostics/firewall/log"))
        .and(wiremock::matchers::query_param("limit", "50"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{"rid": "r1", "action": "block"}])))
        .expect(1)
        .mount(&opn)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/diagnostics/firewall/log"))
        .and(wiremock::matchers::query_param("limit", "5"))
        .and(wiremock::matchers::query_param("digest", "ab12"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&opn)
        .await;
    // plus de 64 Ko de JSON tronqué : le bug chunked d'OPNsense 26.7
    let truncated = format!("{{\"rows\": [{}", "{\"uuid\": \"x\"},".repeat(5000));
    Mock::given(method("GET"))
        .and(path("/api/firewall/filter/search_rule"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(truncated, "application/json"))
        .mount(&opn)
        .await;
    let client = connect(server).await;
    let ok = call(&client, "api_get", json!({"path": "diagnostics/firewall/log"})).await;
    assert_ne!(ok.is_error, Some(true), "{ok:?}");
    let ok =
        call(&client, "api_get", json!({"path": "diagnostics/firewall/log", "query": {"limit": 5, "digest": "ab12"}}))
            .await;
    assert_ne!(ok.is_error, Some(true), "{ok:?}");
    for bad in [
        json!({"path": "diagnostics/firewall/log?limit=5"}),
        json!({"path": "diagnostics/firewall/log", "query": {"exec": "x"}}),
        json!({"path": "diagnostics/firewall/log", "query": {"limit": "5&exec=x"}}),
    ] {
        let res = call(&client, "api_get", bad.clone()).await;
        assert_eq!(res.is_error, Some(true), "{bad}");
    }
    let res = call(&client, "api_get", json!({"path": "firewall/filter/search_rule"})).await;
    assert_eq!(res.is_error, Some(true));
    let s = res.structured_content.unwrap();
    let msg = s["error"].as_str().unwrap();
    assert!(msg.contains("réponse > 64 Ko corrompue par OPNsense, paginer ou utiliser api_search"), "{msg}");
    assert!(s.get("indeterminate").is_none(), "lecture : jamais indeterminate ({s})");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn forbidden_action_never_reaches_opnsense() {
    let (opn, server, _dir) = setup_with(true, true).await;
    Mock::given(path("/api/core/system/halt")).respond_with(ResponseTemplate::new(200)).expect(0).mount(&opn).await;
    let client = connect(server).await;
    let res = call(&client, "action", json!({"path": "core/system/halt"})).await;
    assert_eq!(res.is_error, Some(true));
    assert!(res.structured_content.unwrap()["error"].as_str().unwrap().contains("jamais"));
    client.cancel().await.unwrap();
}

/// L'outil action suit les mêmes confirmations MRTR que delete : accord lié au chemin et au corps exacts.
#[tokio::test]
async fn mrtr_action_requires_the_human_and_binds_the_body() {
    let (opn, server, dir) = setup(true).await;
    Mock::given(path("/api/core/backup/download/this"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<?xml version=\"1.0\"?><opnsense></opnsense>"))
        .mount(&opn)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/diagnostics/firewall/kill_states"))
        .and(wiremock::matchers::body_json(json!({"filter": "10.0.0.5"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"result": "ok"})))
        .expect(1)
        .mount(&opn)
        .await;
    let kill = |ip: &str| {
        CallToolRequestParams::new("action")
            .with_arguments(args(json!({"path": "diagnostics/firewall/kill_states", "body": {"filter": ip}})))
    };
    let client = connect_2026(server, Human2026::new(true)).await;
    let first = input_required(client.call_tool_once(kill("10.0.0.5")).await.unwrap());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0, "rien avant l'accord");
    let state = first.request_state.unwrap();
    // accord rejoué sur un autre corps : la question est reposée
    let swapped = kill("10.0.0.6").with_input_responses(accept(true)).with_request_state(state.clone());
    input_required(client.call_tool_once(swapped).await.unwrap());
    let ok = kill("10.0.0.5").with_input_responses(accept(true)).with_request_state(state);
    assert!(matches!(client.call_tool_once(ok).await.unwrap(), CallToolResponse::Complete(_)));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1, "sauvegarde après l'accord");
    client.cancel().await.unwrap();
}

/// Écrivain de test : accumule les journaux formatés.
#[derive(Clone, Default)]
struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Captured {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

/// Un requestState falsifié ou rejoué est journalisé en warn (tentative à détecter), pas seulement en debug.
#[tokio::test]
async fn forged_or_replayed_mrtr_tokens_are_logged_as_warnings() {
    let logs = Captured::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let (opn, server, _dir) = setup(true).await;
    mount_delete_fixture(&opn, 0).await;
    let client = connect_2026(server, Human2026::new(true)).await;
    let first = input_required(client.call_tool_once(delete_call()).await.unwrap());
    let state = first.request_state.clone().unwrap();
    let tampered = delete_call().with_input_responses(accept(true)).with_request_state(format!("{state}x"));
    input_required(client.call_tool_once(tampered).await.unwrap());
    client.cancel().await.unwrap();
    let text = logs.text();
    assert!(text.contains("WARN") && text.contains("requestState de confirmation refusé"), "{text}");
    assert!(text.contains("delete"), "outil cité : {text}");
}

/// L'arrêt attend la fin d'une écriture en cours (ici une suppression dont OPNsense répond lentement).
#[tokio::test]
async fn shutdown_waits_for_in_flight_writes() {
    let (opn, server, _dir) = setup_with(true, true).await;
    Mock::given(path("/api/core/backup/download/this"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<?xml version=\"1.0\"?><opnsense></opnsense>"))
        .mount(&opn)
        .await;
    Mock::given(path(format!("/api/kea/dhcpv4/get_reservation/{UUID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"reservation": {"hostname": "tv"}})))
        .mount(&opn)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/kea/dhcpv4/del_reservation/{UUID}")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"result": "deleted"}))
                .set_delay(Duration::from_millis(600)),
        )
        .expect(1)
        .mount(&opn)
        .await;
    let drain = server.clone();
    let client = connect(server).await;
    let call = tokio::spawn(async move {
        let res = client.call_tool(delete_call()).await;
        (client, res)
    });
    // Attendre que la suppression soit partie vers OPNsense.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let requests = opn.received_requests().await.unwrap_or_default();
        if requests.iter().any(|r| r.url.path().contains("del_reservation")) {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "suppression jamais envoyée");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!drain.drain(Duration::from_millis(50)).await, "délai trop court : l'écriture tourne encore");
    assert!(drain.drain(Duration::from_secs(10)).await, "l'écriture se termine dans le délai");
    let (client, res) = call.await.unwrap();
    assert_ne!(res.unwrap().is_error, Some(true));
    client.cancel().await.unwrap();
}

/// Attend qu'OPNsense ait reçu un POST dont le chemin contient `fragment`.
async fn wait_for_post(opn: &MockServer, fragment: &str) {
    for _ in 0..1000 {
        let requests = opn.received_requests().await.unwrap_or_default();
        if requests.iter().any(|r| r.method.as_str() == "POST" && r.url.path().contains(fragment)) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("POST {fragment} jamais envoyé");
}

/// Chaque outil qui écrit retient l'arrêt : `drain` attend la fin du POST en cours.
#[tokio::test]
async fn shutdown_waits_for_every_writing_tool() {
    let reservation = json!({"kind": "kea.reservation", "uuid": UUID});
    let cases = [
        ("create", json!({"kind": "kea.reservation", "item": {"hostname": "tv"}}), "add_reservation"),
        ("update", json!({"kind": "kea.reservation", "uuid": UUID, "item": {"description": "TV"}}), "set_reservation"),
        ("delete", reservation.clone(), "del_reservation"),
        ("toggle", json!({"kind": "unbound.host_override", "uuid": UUID, "enabled": true}), "toggle_host_override"),
        ("batch", json!({"ops": [{"op": "delete", "kind": "kea.reservation", "uuid": UUID}]}), "del_reservation"),
        ("apply", json!({"kind": "kea.reservation"}), "kea/service/reconfigure"),
        ("service_control", json!({"name": "unbound", "action": "restart"}), "core/service/restart"),
        ("action", json!({"path": "diagnostics/firewall/kill_states", "body": {"filter": "10.0.0.5"}}), "kill_states"),
    ];
    for (tool, arguments, slow) in cases {
        let (opn, server, _dir) = setup_with(true, true).await;
        for (p, body) in [
            ("kea/dhcpv4/get_reservation", json!({"reservation": {"hostname": "tv", "description": ""}})),
            ("unbound/settings/get_host_override", json!({"host": {"hostname": "nas", "enabled": "0"}})),
        ] {
            Mock::given(path(format!("/api/{p}/{UUID}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&opn)
                .await;
        }
        Mock::given(path("/api/core/backup/download/this"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<?xml version=\"1.0\"?><opnsense></opnsense>"))
            .mount(&opn)
            .await;
        Mock::given(method("POST"))
            .and(path_regex(slow))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"result": "ok", "status": "ok", "uuid": UUID}))
                    .set_delay(Duration::from_millis(600)),
            )
            .with_priority(1)
            .mount(&opn)
            .await;
        let drain = server.clone();
        let client = connect(server).await;
        let running = tokio::spawn(async move { (call(&client, tool, arguments).await, client) });
        wait_for_post(&opn, slow).await;
        assert!(!drain.drain(Duration::from_millis(50)).await, "{tool} : l'arrêt n'attend pas l'opération en cours");
        assert!(drain.drain(Duration::from_secs(20)).await, "{tool} : opération jamais terminée");
        let (_, client) = running.await.unwrap();
        client.cancel().await.unwrap();
    }
}

/// À l'arrêt, une tâche qui attend une confirmation est annulée : plus personne ne peut répondre, et l'attendre
/// retiendrait l'arrêt jusqu'au délai de réponse (120 s).
#[tokio::test]
async fn shutdown_cancels_tasks_waiting_for_a_confirmation() {
    let (opn, server, dir) = setup(true).await;
    mount_firewall_apply(&opn, 0).await;
    let drain = server.clone();
    let client = connect_2026(server, Human2026 { tasks: true, ..Human2026::new(true) }).await;
    let CallToolResponse::Task(created) = client.call_tool_once(apply_firewall()).await.unwrap() else {
        panic!("tâche attendue")
    };
    wait_for(&client, &created.task.task_id, |t| t.status() == TaskStatus::InputRequired).await;
    client.cancel().await.unwrap();
    assert!(drain.drain(Duration::from_secs(20)).await, "la question sans réponse retient l'arrêt");
    assert_eq!(backup_count(dir.path()), 0, "rien n'a été fait");
}

/// L'annulation à l'arrêt reste coopérative : un apply déjà envoyé va à son terme.
#[tokio::test]
async fn shutdown_lets_a_started_task_finish() {
    let (opn, server, _dir) = setup(true).await;
    Mock::given(method("POST"))
        .and(path("/api/firewall/filter/apply"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"status": "OK\n"})).set_delay(Duration::from_millis(600)),
        )
        .with_priority(1)
        .expect(1)
        .mount(&opn)
        .await;
    mount_firewall_apply(&opn, 0).await;
    let drain = server.clone();
    let client = connect_2026(server, Human2026 { tasks: true, ..Human2026::new(true) }).await;
    let CallToolResponse::Task(created) = client.call_tool_once(apply_firewall()).await.unwrap() else {
        panic!("tâche attendue")
    };
    let id = created.task.task_id;
    wait_for(&client, &id, |t| t.status() == TaskStatus::InputRequired).await;
    let accepted = InputResponses::from([("confirm-0".to_owned(), json!({"action": "accept"}))]);
    client.peer().update_task(UpdateTaskParams::new(id.clone(), accepted)).await.unwrap();
    wait_for_post(&opn, "firewall/filter/apply").await;
    assert!(drain.drain(Duration::from_secs(20)).await);
    let done = client.peer().get_task(GetTaskParams::new(id)).await.unwrap().task;
    let TaskPayload::Completed { result } = done.payload else { panic!("{done:?}") };
    assert_eq!(result["structuredContent"]["status"], "applied", "{result:?}");
    client.cancel().await.unwrap();
}

/// Deux sessions HTTP du même jeton : la tâche de l'une reste inconnue de l'autre (lecture, confirmation, annulation).
#[tokio::test]
async fn tasks_are_isolated_between_http_sessions() {
    let (opn, server, dir) = setup(true).await;
    mount_firewall_apply(&opn, 0).await;
    let token = "0123456789abcdef".repeat(3);
    let ct = tokio_util::sync::CancellationToken::new();
    let app = http::router(server, SecretString::new(token.clone()), &[], ct.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let shutdown = ct.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).with_graceful_shutdown(shutdown.cancelled_owned()).await;
    });
    let session = || async {
        let config =
            rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig::with_uri(url.clone())
                .auth_header(token.clone());
        let transport = rmcp::transport::StreamableHttpClientTransport::from_config(config);
        Human2026 { tasks: true, ..Human2026::new(true) }.serve(transport).await.unwrap()
    };
    let (owner, other) = (session().await, session().await);
    let CallToolResponse::Task(created) = owner.call_tool_once(apply_firewall()).await.unwrap() else {
        panic!("tâche attendue")
    };
    let id = created.task.task_id;
    wait_for(&owner, &id, |t| t.status() == TaskStatus::InputRequired).await;

    let unknown = |e: rmcp::ServiceError| assert!(e.to_string().contains("tâche inconnue"), "{e}");
    unknown(other.peer().get_task(GetTaskParams::new(id.clone())).await.unwrap_err());
    let accepted = InputResponses::from([("confirm-0".to_owned(), json!({"action": "accept"}))]);
    unknown(other.peer().update_task(UpdateTaskParams::new(id.clone(), accepted)).await.unwrap_err());
    unknown(other.peer().cancel_task(CancelTaskParams::new(id.clone())).await.unwrap_err());

    // Ni confirmée ni annulée : elle attend toujours sa créatrice, qui garde la main.
    let task = owner.peer().get_task(GetTaskParams::new(id.clone())).await.unwrap().task;
    assert_eq!(task.status(), TaskStatus::InputRequired);
    owner.peer().cancel_task(CancelTaskParams::new(id.clone())).await.unwrap();
    let done = wait_for(&owner, &id, |t| t.status().is_terminal()).await;
    assert_eq!(done.status(), TaskStatus::Cancelled);
    assert_eq!(backup_count(dir.path()), 0);
    owner.cancel().await.unwrap();
    other.cancel().await.unwrap();
    ct.cancel();
}
