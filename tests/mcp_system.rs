//! Domaine système de bout en bout : client MCP ⇄ serveur ⇄ client HTTP ⇄ faux OPNsense (wiremock).
//! Kinds « settings » (get et update sans uuid), confirmation impossible à contourner, diff de sauvegardes masqué.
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

async fn connect(server: OpnsenseMcp) -> rmcp::service::RunningService<rmcp::RoleClient, ()> {
    let (a, b) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let running = server.serve(a).await.unwrap();
        let _ = running.waiting().await;
    });
    ().serve(b).await.unwrap()
}

async fn call(client: &rmcp::service::RunningService<rmcp::RoleClient, ()>, tool: &str, args: Value) -> (bool, Value) {
    let res = client
        .call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(args.as_object().unwrap().clone()))
        .await
        .unwrap();
    (res.is_error == Some(true), res.structured_content.unwrap_or(Value::Null))
}

#[tokio::test]
async fn settings_kind_reads_and_diffs_without_uuid_but_never_writes_unconfirmed() {
    let (opn, server, _dir) = setup().await;
    Mock::given(method("GET"))
        .and(path("/api/syslog/settings/get"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"syslog": {
            "general": {"enabled": "1", "loglocal": "1", "maxpreserve": "31"},
            "destinations": {"destination": {"3f0c6c1e-8a43-4f6b-9b1e-2d6a7c9e0f11": {"hostname": "logs"}}}
        }})))
        .mount(&opn)
        .await;
    Mock::given(path("/api/core/backup/download/this"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<?xml version=\"1.0\"?><opnsense></opnsense>"))
        .mount(&opn)
        .await;
    Mock::given(path("/api/syslog/settings/set"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"result": "saved"})))
        .expect(0)
        .mount(&opn)
        .await;
    let client = connect(server).await; // client sans élicitation : aucune confirmation possible

    let (err, got) = call(&client, "get", json!({"kind": "syslog.settings"})).await;
    assert!(!err, "{got}");
    assert_eq!(got["fields"]["general.maxpreserve"], "31");
    assert_eq!(got["collections"]["destinations.destination"], 1);

    let (err, out) = call(
        &client,
        "update",
        json!({"kind": "syslog.settings", "item": {"general.maxpreserve": 7}, "dry_run": true}),
    )
    .await;
    assert!(!err, "{out}");
    assert_eq!(out["changes"][0], json!({"field": "general.maxpreserve", "before": "31", "after": "7"}));

    let (err, out) =
        call(&client, "update", json!({"kind": "syslog.settings", "item": {"general.maxpreserve": 7}})).await;
    assert!(err, "écriture sans confirmation possible : {out}");
    assert!(out["error"].as_str().unwrap().contains("confirmation"), "{out}");

    // uuid obligatoire pour un kind à collection, interdit pour un kind settings
    let (err, _) = call(&client, "get", json!({"kind": "syslog.destination"})).await;
    assert!(err);
    let (err, _) =
        call(&client, "get", json!({"kind": "syslog.settings", "uuid": "3f0c6c1e-8a43-4f6b-9b1e-2d6a7c9e0f11"})).await;
    assert!(err);
    let (err, _) = call(&client, "update", json!({"kind": "syslog.destination", "item": {"hostname": "x"}})).await;
    assert!(err);

    let (_, kinds) = call(&client, "list_kinds", json!({"query": "syslog.settings"})).await;
    let fiche = kinds["kinds"].as_array().unwrap().iter().find(|k| k["kind"] == "syslog.settings.settings").unwrap();
    assert!(fiche["singleton"].is_string(), "{fiche}");
    assert_eq!(fiche["operations"], json!(["get", "update", "apply"]));
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn backup_diff_is_masked_through_api_get() {
    let (opn, server, _dir) = setup().await;
    Mock::given(method("GET"))
        .and(path("/api/core/backup/diff/this/config-1.xml/config-2.xml"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [
            "@@ -10,3 +10,3 @@",
            "-        &lt;password&gt;hunter2&lt;/password&gt;",
            "+        &lt;password&gt;s3cret&lt;/password&gt;"
        ]})))
        .mount(&opn)
        .await;
    let client = connect(server).await;
    let (err, out) = call(&client, "api_get", json!({"path": "core/backup/diff/this/config-1.xml/config-2.xml"})).await;
    assert!(!err, "{out}");
    assert_eq!(out["items"][1], "-        <password><set></password>");
    assert!(!out.to_string().contains("hunter2") && !out.to_string().contains("s3cret"));
    let (err, _) = call(&client, "api_get", json!({"path": "core/backup/download/this"})).await;
    assert!(err, "téléchargement de config.xml toujours refusé");
    let (err, out) = call(&client, "action", json!({"path": "trust/cert/generate_file/u/prv"})).await;
    assert!(err && out["error"].as_str().unwrap().contains("jamais"), "{out}");
    client.cancel().await.unwrap();
}
