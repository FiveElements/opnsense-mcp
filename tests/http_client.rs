//! Client HTTP réel contre un faux OPNsense (wiremock).
#![allow(clippy::unwrap_used)]
use std::time::Duration;

use opnsense_mcp::{
    config::SecretString,
    opnsense::{ApiError, ApiPath, HttpClient, HttpClientOptions, OpnsenseApi},
};
use serde_json::json;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_json, header, method, path},
};

fn client(server: &MockServer) -> HttpClient {
    HttpClient::new(HttpClientOptions {
        base_url: server.uri(),
        api_key: SecretString::new("key"),
        api_secret: SecretString::new("secret"),
        ca_cert: None,
        insecure: false,
        timeout: Duration::from_secs(5),
    })
    .unwrap()
}

#[tokio::test]
async fn sends_basic_auth_and_parses_json() {
    let server = MockServer::start().await;
    // base64("key:secret") = a2V5OnNlY3JldA==
    Mock::given(method("GET"))
        .and(path("/api/core/system/status"))
        .and(header("authorization", "Basic a2V5OnNlY3JldA=="))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"metadata": {"system": {"status": 2}}})))
        .expect(1)
        .mount(&server)
        .await;
    let v = client(&server).get(&ApiPath::new("core", "system", "status")).await.unwrap();
    assert_eq!(v["metadata"]["system"]["status"], 2);
}

#[tokio::test]
async fn post_sends_json_body() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/kea/dhcpv4/add_reservation"))
        .and(body_json(json!({"reservation": {"hostname": "tv"}})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"result": "saved", "uuid": "u1"})))
        .mount(&server)
        .await;
    let body = json!({"reservation": {"hostname": "tv"}});
    let v = client(&server).post(&ApiPath::new("kea", "dhcpv4", "add_reservation"), Some(&body)).await.unwrap();
    assert_eq!(v["uuid"], "u1");
}

#[tokio::test]
async fn http_200_failure_keeps_validations() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/kea/dhcpv4/add_reservation"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "result": "failed",
            "validations": {"reservation.hw_address": "A valid MAC address is required."}
        })))
        .mount(&server)
        .await;
    let err = client(&server).post(&ApiPath::new("kea", "dhcpv4", "add_reservation"), None).await.unwrap_err();
    match err {
        ApiError::Rejected { validations, .. } => {
            assert_eq!(validations["reservation.hw_address"], "A valid MAC address is required.")
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn maps_http_errors() {
    let server = MockServer::start().await;
    Mock::given(path("/api/a/b/unauth")).respond_with(ResponseTemplate::new(401)).mount(&server).await;
    Mock::given(path("/api/a/b/missing"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({"errorMessage": "Endpoint not found"})))
        .mount(&server)
        .await;
    Mock::given(path("/api/a/b/html"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<html>"))
        .mount(&server)
        .await;
    let c = client(&server);
    assert!(matches!(c.get(&ApiPath::new("a", "b", "unauth")).await, Err(ApiError::Unauthorized(401))));
    match c.get(&ApiPath::new("a", "b", "missing")).await {
        Err(ApiError::Http { status: 404, message }) => assert_eq!(message, "Endpoint not found"),
        other => panic!("{other:?}"),
    }
    assert!(matches!(c.get(&ApiPath::new("a", "b", "html")).await, Err(ApiError::Decode(_))));
}

#[tokio::test]
async fn download_returns_raw_bytes() {
    let server = MockServer::start().await;
    Mock::given(path("/api/core/backup/download/this"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<?xml version=\"1.0\"?><opnsense/>"))
        .mount(&server)
        .await;
    let bytes =
        client(&server).download(&ApiPath::new("core", "backup", "download").arg("this").unwrap()).await.unwrap();
    assert!(bytes.starts_with(b"<?xml"));
}

#[tokio::test]
async fn transport_error_does_not_leak_url_credentials() {
    let c = HttpClient::new(HttpClientOptions {
        base_url: "http://127.0.0.1:9".into(),
        api_key: SecretString::new("key"),
        api_secret: SecretString::new("secret"),
        ca_cert: None,
        insecure: false,
        timeout: Duration::from_millis(500),
    })
    .unwrap();
    let err = c.get(&ApiPath::new("core", "system", "status")).await.unwrap_err();
    assert!(matches!(err, ApiError::Transport(_)));
    assert!(!err.to_string().contains("secret"));
}
