//! Vérification TLS du client OPNsense contre un vrai serveur rustls local : épinglage par empreinte
//! (`OPNSENSE_CERT_SHA256`) et CA fourni (`OPNSENSE_CA_CERT`), en TLS 1.2 et 1.3.
//!
//! Certificats de test seulement (`tests/fixtures/tls`, P-256, valables 100 ans, SAN 127.0.0.1) : deux CA sans lien, un
//! certificat de serveur par CA. Les clés des CA n'ont pas été conservées.
#![allow(clippy::unwrap_used)]
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use opnsense_mcp::{
    config::SecretString,
    opnsense::{ApiError, ApiPath, HttpClient, HttpClientOptions, OpnsenseApi},
};
use rustls::{
    ServerConfig, ServerConnection, SupportedProtocolVersion,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    sign::{CertifiedKey, SingleCertAndKey},
    version::{TLS12, TLS13},
};
use sha2::{Digest, Sha256};

const SERVER_A: &[u8] = include_bytes!("fixtures/tls/server-a.pem");
const KEY_A: &[u8] = include_bytes!("fixtures/tls/server-a.key");
const SERVER_B: &[u8] = include_bytes!("fixtures/tls/server-b.pem");
const KEY_B: &[u8] = include_bytes!("fixtures/tls/server-b.key");
const VERSIONS: [&SupportedProtocolVersion; 2] = [&TLS12, &TLS13];

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tls").join(name)
}

fn fingerprint(pem: &[u8]) -> String {
    let cert = CertificateDer::from_pem_slice(pem).unwrap();
    Sha256::digest(cert.as_ref()).iter().map(|b| format!("{b:02x}")).collect()
}

/// Faux OPNsense en HTTPS.
struct Server {
    url: String,
    /// Requêtes HTTP reçues, déchiffrées : vide tant que le client refuse la poignée de main (identifiants compris).
    requests: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

/// Présente `cert` et signe la poignée de main avec `key`, même si elle ne correspond pas au certificat (rustls le
/// refuserait par `with_single_cert`) : ce que ferait un MITM qui rejoue le certificat public d'OPNsense.
fn serve(cert: &[u8], key: &[u8], version: &'static SupportedProtocolVersion) -> Server {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let signer = provider.key_provider.load_private_key(PrivateKeyDer::from_pem_slice(key).unwrap()).unwrap();
    let identity = CertifiedKey::new(vec![CertificateDer::from_pem_slice(cert).unwrap()], signer);
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(identity)));
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let requests = Arc::new(Mutex::new(vec![]));
    let seen = requests.clone();
    std::thread::spawn(move || {
        for tcp in listener.incoming().map_while(Result::ok) {
            // Poignée de main refusée par le client : erreur ignorée, connexion suivante.
            let _ = answer(tcp, config.clone(), &seen);
        }
    });
    Server { url, requests }
}

fn answer(mut tcp: TcpStream, config: Arc<ServerConfig>, seen: &Mutex<Vec<String>>) -> std::io::Result<()> {
    tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut conn = ServerConnection::new(config).map_err(std::io::Error::other)?;
    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
    let (mut head, mut buf) = (Vec::new(), [0u8; 1024]);
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tls.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        head.extend_from_slice(&buf[..n]);
    }
    seen.lock().unwrap().push(String::from_utf8_lossy(&head).into_owned());
    tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 8\r\nConnection: close\r\n\r\n{\"ok\":1}")?;
    tls.conn.send_close_notify();
    tls.flush()
}

async fn get(server: &Server, ca_cert: Option<PathBuf>, cert_sha256: Option<String>) -> Result<(), ApiError> {
    let client = HttpClient::new(HttpClientOptions {
        base_url: server.url.clone(),
        api_key: SecretString::new("key"),
        api_secret: SecretString::new("secret"),
        ca_cert,
        cert_sha256,
        insecure: false,
        timeout: Duration::from_secs(10),
    })?;
    client.get(&ApiPath::new("core", "system", "status")).await.map(|v| assert_eq!(v["ok"], 1))
}

/// Connexion acceptée : une requête authentifiée arrive.
async fn assert_accepted(server: &Server, ca: Option<PathBuf>, pin: Option<String>, case: &str) {
    get(server, ca, pin).await.unwrap_or_else(|e| panic!("{case} : {e:?}"));
    let requests = server.requests();
    assert!(
        requests.len() == 1 && requests[0].to_lowercase().contains("authorization: basic"),
        "{case} : {requests:?}"
    );
}

/// Connexion refusée pendant la poignée de main : ni requête ni identifiants envoyés.
async fn assert_refused(server: &Server, ca: Option<PathBuf>, pin: Option<String>, case: &str) {
    let result = get(server, ca, pin).await;
    assert!(matches!(result, Err(ApiError::Connect(_))), "{case} : {result:?}");
    assert_eq!(server.requests(), Vec::<String>::new(), "{case} : identifiants envoyés");
}

#[tokio::test]
async fn the_pinned_certificate_is_accepted() {
    for v in VERSIONS {
        let server = serve(SERVER_A, KEY_A, v);
        assert_accepted(&server, None, Some(fingerprint(SERVER_A)), &format!("{:?}", v.version)).await;
    }
}

#[tokio::test]
async fn another_certificate_than_the_pinned_one_is_refused() {
    for v in VERSIONS {
        let server = serve(SERVER_B, KEY_B, v);
        assert_refused(&server, None, Some(fingerprint(SERVER_A)), &format!("{:?}", v.version)).await;
    }
}

/// Le certificat épinglé est public : sans sa clé privée, le rejouer ne suffit pas (signature de la poignée de main).
#[tokio::test]
async fn the_pinned_certificate_replayed_without_its_key_is_refused() {
    for v in VERSIONS {
        let server = serve(SERVER_A, KEY_B, v);
        assert_refused(&server, None, Some(fingerprint(SERVER_A)), &format!("{:?}", v.version)).await;
    }
}

#[tokio::test]
async fn only_certificates_of_the_provided_ca_are_accepted() {
    for v in VERSIONS {
        let case = format!("{:?}", v.version);
        assert_accepted(&serve(SERVER_A, KEY_A, v), Some(fixture("ca-a.pem")), None, &case).await;
        assert_refused(&serve(SERVER_B, KEY_B, v), Some(fixture("ca-a.pem")), None, &case).await;
    }
}

/// Pas de repli sur les racines du système : un certificat que le système accepte est refusé quand un autre CA est
/// fourni. Sous Linux seulement : la CA B y devient racine du système par `SSL_CERT_FILE`, donné à un processus de test
/// relancé (ailleurs il faudrait modifier le magasin de certificats de la machine).
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_provided_ca_excludes_the_system_roots() {
    const CHILD: &str = "OPNSENSE_MCP_TEST_SYSTEM_ROOTS";
    if std::env::var_os(CHILD).is_some() {
        let case = "racines du système";
        assert_accepted(&serve(SERVER_B, KEY_B, &TLS13), None, None, case).await;
        assert_refused(&serve(SERVER_B, KEY_B, &TLS13), Some(fixture("ca-a.pem")), None, case).await;
        return;
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "the_provided_ca_excludes_the_system_roots", "--nocapture"])
        .env(CHILD, "1")
        .env("SSL_CERT_FILE", fixture("ca-b.pem"))
        .env_remove("SSL_CERT_DIR")
        .output()
        .unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && text.contains("1 passed"), "{text}");
}
