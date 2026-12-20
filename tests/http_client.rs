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
    client_for(server.uri())
}

fn client_for(base_url: String) -> HttpClient {
    HttpClient::new(HttpClientOptions {
        base_url,
        api_key: SecretString::new("key"),
        api_secret: SecretString::new("secret"),
        ca_cert: None,
        cert_sha256: None,
        insecure: false,
        timeout: Duration::from_secs(5),
    })
    .unwrap()
}

#[tokio::test]
async fn endpoint_is_the_host_and_port_of_the_url() {
    assert_eq!(client_for("https://192.168.1.1".into()).endpoint(), Some(("192.168.1.1".into(), 443)));
    assert_eq!(client_for("https://[fd00::1]:8443/".into()).endpoint(), Some(("fd00::1".into(), 8443)));
    assert_eq!(client_for("https://localhost:8080".into()).endpoint(), Some(("localhost".into(), 8080)));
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
        cert_sha256: None,
        insecure: false,
        timeout: Duration::from_millis(500),
    })
    .unwrap();
    let err = c.get(&ApiPath::new("core", "system", "status")).await.unwrap_err();
    assert!(matches!(err, ApiError::Connect(_) | ApiError::Interrupted(_)), "{err:?}");
    assert!(!err.to_string().contains("secret"));
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let server = MockServer::start().await;
    Mock::given(path("/api/core/system/status"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", "https://attacker.example/steal"))
        .expect(1)
        .mount(&server)
        .await;
    match client(&server).get(&ApiPath::new("core", "system", "status")).await {
        Err(ApiError::Http { status: 302, message }) => assert!(message.contains("redirection"), "{message}"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn oversized_json_is_refused() {
    let server = MockServer::start().await;
    let big = format!("{{\"data\":\"{}\"}}", "x".repeat(4 * 1024 * 1024));
    Mock::given(path("/api/core/big/get"))
        .respond_with(ResponseTemplate::new(200).set_body_string(big))
        .mount(&server)
        .await;
    match client(&server).get(&ApiPath::new("core", "big", "get")).await {
        Err(ApiError::Decode(m)) => assert!(m.contains("volumineuse"), "{m}"),
        other => panic!("{:?}", other.map(|_| "ok")),
    }
}

#[tokio::test]
async fn failure_detection_applies_to_post_only() {
    let server = MockServer::start().await;
    // Un GET générique peut légitimement décrire un état « failed » (passerelle, service…).
    Mock::given(method("GET"))
        .and(path("/api/routes/gateway/status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "failed", "items": []})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/firewall/filter/apply"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "failed"})))
        .mount(&server)
        .await;
    let c = client(&server);
    let v = c.get(&ApiPath::new("routes", "gateway", "status")).await.unwrap();
    assert_eq!(v["status"], "failed");
    assert!(matches!(c.post(&ApiPath::new("firewall", "filter", "apply"), None).await, Err(ApiError::Rejected { .. })));
}

#[tokio::test]
async fn get_is_retried_once_after_connection_failure() {
    // Port libre, encore fermé au premier essai ; le faux OPNsense l'ouvre avant le nouvel essai.
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let c = client_for(format!("http://127.0.0.1:{port}"));
    let call = tokio::spawn(async move { c.get(&ApiPath::new("core", "system", "status")).await });
    tokio::time::sleep(Duration::from_millis(150)).await;
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let server = MockServer::builder().listener(listener).start().await;
    Mock::given(path("/api/core/system/status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": 1})))
        .mount(&server)
        .await;
    let v = call.await.unwrap().unwrap();
    assert_eq!(v["ok"], 1);
}

#[tokio::test]
async fn post_is_never_retried() {
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let c = client_for(format!("http://127.0.0.1:{port}"));
    let err = c.post(&ApiPath::new("core", "service", "restart"), None).await.unwrap_err();
    assert!(matches!(err, ApiError::Connect(_)), "{err:?}");
    assert!(!err.is_indeterminate(), "rien n'est parti : échec certain");
}

fn client_with_timeout(server: &MockServer, timeout: Duration) -> HttpClient {
    HttpClient::new(HttpClientOptions {
        base_url: server.uri(),
        api_key: SecretString::new("key"),
        api_secret: SecretString::new("secret"),
        ca_cert: None,
        cert_sha256: None,
        insecure: false,
        timeout,
    })
    .unwrap()
}

/// Un POST dont la réponse n'arrive pas à temps a pu être exécuté : issue inconnue, jamais retenté.
#[tokio::test]
async fn post_timeout_is_indeterminate_and_not_retried() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/kea/dhcpv4/add_reservation"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"result": "saved"})).set_delay(Duration::from_secs(2)),
        )
        .expect(1)
        .mount(&server)
        .await;
    let c = client_with_timeout(&server, Duration::from_millis(300));
    let err = c.post(&ApiPath::new("kea", "dhcpv4", "add_reservation"), None).await.unwrap_err();
    assert!(matches!(err, ApiError::Interrupted(_)), "{err:?}");
    assert!(err.is_indeterminate());
}

/// 502/503/504 viennent d'un mandataire : ils ne disent rien de ce qu'a fait OPNsense.
#[tokio::test]
async fn gateway_errors_are_indeterminate_but_500_is_not() {
    let server = MockServer::start().await;
    for (cmd, status) in [("a", 502u16), ("b", 503), ("c", 504), ("d", 500)] {
        Mock::given(method("POST"))
            .and(path(format!("/api/core/x/{cmd}")))
            .respond_with(ResponseTemplate::new(status))
            .mount(&server)
            .await;
    }
    let c = client(&server);
    for (cmd, indeterminate) in [("a", true), ("b", true), ("c", true), ("d", false)] {
        let err = c.post(&ApiPath::new("core", "x", cmd), None).await.unwrap_err();
        assert_eq!(err.is_indeterminate(), indeterminate, "{cmd}: {err:?}");
    }
}

/// La sonde après rechargement du pare-feu ouvre une nouvelle connexion (`Connection: close`, pas de pool) : une
/// connexion keep-alive survivrait au rechargement pf et ferait croire l'API joignable.
#[tokio::test]
async fn probe_uses_a_fresh_connection() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/core/system/status"))
        .and(header("connection", "close"))
        .and(header("authorization", "Basic a2V5OnNlY3JldA=="))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "ok"})))
        .expect(2)
        .mount(&server)
        .await;
    let c = client(&server);
    let p = ApiPath::new("core", "system", "status");
    c.probe(&p).await.unwrap();
    c.probe(&p).await.unwrap();
}

/// Un corps d'erreur non JSON (trace PHP) n'est pas renvoyé ; un message JSON trop long est tronqué.
#[tokio::test]
async fn error_bodies_are_short_and_never_raw() {
    let server = MockServer::start().await;
    Mock::given(path("/api/core/a/b"))
        .respond_with(ResponseTemplate::new(500).set_body_string("Fatal error: password=hunter2 in Config.php"))
        .mount(&server)
        .await;
    Mock::given(path("/api/core/a/c"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({"errorMessage": "x".repeat(5000)})))
        .mount(&server)
        .await;
    let c = client(&server);
    let raw = c.get(&ApiPath::new("core", "a", "b")).await.unwrap_err().to_string();
    assert!(!raw.contains("hunter2"), "{raw}");
    let long = c.get(&ApiPath::new("core", "a", "c")).await.unwrap_err().to_string();
    assert!(long.chars().count() < 300, "{long}");
}
