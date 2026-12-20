//! Bout en bout, domaine VPN et plugins : client MCP ⇄ serveur ⇄ client HTTP ⇄ faux OPNsense (wiremock).
#![allow(clippy::unwrap_used)]
use std::{sync::Arc, time::Duration};

use opnsense_mcp::{
    app::{OpnsenseService, ServicePolicy},
    backup::FsBackupStore,
    config::SecretString,
    mcp::OpnsenseMcp,
    opnsense::{HttpClient, HttpClientOptions},
};
use rmcp::{ServiceExt, model::CallToolRequestParams};
use serde_json::{Value, json};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

const PRIV: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
const PUB: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";

async fn setup() -> (MockServer, OpnsenseMcp, tempfile::TempDir) {
    let opn = MockServer::start().await;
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
        ServicePolicy { allow_writes: true, redact_pubkeys: false },
    );
    (opn, OpnsenseMcp::new(Arc::new(svc), false), dir)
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

fn call(name: &'static str, a: Value) -> CallToolRequestParams {
    CallToolRequestParams::new(name).with_arguments(a.as_object().unwrap().clone())
}

async fn mount_keygen(opn: &MockServer, expected: u64) {
    // changeset : historique des révisions et empreinte de la collection avant la première écriture
    Mock::given(path("/api/core/backup/backups/this"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": []})))
        .mount(opn)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/wireguard/server/search_server"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"rows": [], "total": 0})))
        .mount(opn)
        .await;
    Mock::given(path("/api/core/backup/download/this"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<?xml version=\"1.0\"?><opnsense></opnsense>"))
        .mount(opn)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/wireguard/server/key_pair"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"privkey": PRIV, "pubkey": PUB})))
        .expect(expected)
        .mount(opn)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/wireguard/server/add_server"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"result": "saved", "uuid": "u1"})))
        .expect(expected)
        .mount(opn)
        .await;
}

fn create_server() -> CallToolRequestParams {
    call(
        "create",
        json!({"kind": "wireguard.server", "item": {"name": "wg0", "tunneladdress": "10.9.0.1/24", "privkey": "<generate>"}}),
    )
}

#[tokio::test]
async fn wireguard_key_is_generated_after_human_confirmation_and_never_returned() {
    let (opn, server, _dir) = setup().await;
    mount_keygen(&opn, 1).await;
    let client = connect_as(server, Human(true)).await;
    let res = client.call_tool(create_server()).await.unwrap();
    assert_ne!(res.is_error, Some(true), "{res:?}");
    assert!(!format!("{res:?}").contains(PRIV), "clé privée renvoyée à l'agent");
    let sent: Vec<Value> = opn
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/api/wireguard/server/add_server")
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    assert_eq!(sent[0]["server"]["privkey"], PRIV, "la clé part directement vers OPNsense");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn wireguard_key_is_not_generated_when_human_declines() {
    let (opn, server, _dir) = setup().await;
    mount_keygen(&opn, 0).await;
    let client = connect_as(server, Human(false)).await;
    let res = client.call_tool(create_server()).await.unwrap();
    assert_eq!(res.is_error, Some(true));
    client.cancel().await.unwrap();
    opn.verify().await;
}

#[tokio::test]
async fn missing_plugin_is_reported_with_its_package() {
    let (opn, server, _dir) = setup().await;
    Mock::given(path("/api/haproxy/settings/search_backends"))
        .respond_with(
            ResponseTemplate::new(404)
                .set_body_json(json!({"errorMessage": "Endpoint not found", "errorTitle": "Error"})),
        )
        .mount(&opn)
        .await;
    let client = connect_as(server, Human(true)).await;
    let res = client.call_tool(call("search", json!({"kind": "haproxy.settings.backend"}))).await.unwrap();
    assert_eq!(res.is_error, Some(true));
    let text = format!("{res:?}");
    assert!(text.contains("os-haproxy") && text.contains("non installé"), "{text}");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn domain_kinds_are_listed_with_their_notes() {
    let (_opn, server, _dir) = setup().await;
    let client = connect_as(server, Human(true)).await;
    let res = client.call_tool(call("list_kinds", json!({"module": "wireguard"}))).await.unwrap();
    let text = format!("{res:?}");
    assert!(text.contains("<generate>"), "{text}");
    let res = client.call_tool(call("action", json!({"path": "wireguard/server/key_pair"}))).await.unwrap();
    assert_eq!(res.is_error, Some(true), "générateur jamais exposé : {res:?}");
    assert!(format!("{res:?}").contains("privkey=\\\"<generate>\\\""), "{res:?}");
    client.cancel().await.unwrap();
}
