use std::{path::PathBuf, time::Duration};

use async_trait::async_trait;
use serde_json::Value;

use super::{ApiError, ApiPath, outcome};
use crate::config::SecretString;

/// Port d'accès à OPNsense ; implémenté en HTTP et par un faux en test.
#[async_trait]
pub trait OpnsenseApi: Send + Sync {
    /// GET JSON. Les réponses décrivant un échec sont converties en erreur.
    async fn get(&self, path: &ApiPath) -> Result<Value, ApiError>;
    /// GET JSON avec paramètres de requête (`?k=v`, encodés par le client ; jamais dans le chemin). Les clés et
    /// valeurs sont validées en amont (`Catalog::check_query`).
    async fn get_query(&self, path: &ApiPath, query: &[(String, String)]) -> Result<Value, ApiError> {
        if query.is_empty() {
            self.get(path).await
        } else {
            Err(ApiError::InvalidPath(format!("{path} : paramètres de requête non pris en charge par ce client")))
        }
    }
    /// POST JSON (corps optionnel). Les réponses décrivant un échec sont converties en erreur.
    async fn post(&self, path: &ApiPath, body: Option<&Value>) -> Result<Value, ApiError>;

    /// GET de sonde après un rechargement du pare-feu, sur une **nouvelle** connexion TCP/TLS (sans réutiliser une
    /// connexion gardée ouverte, que pf laisse vivre grâce à son état) : seule une connexion neuve prouve que les
    /// nouvelles règles laissent passer l'administration. Par défaut : `get`.
    async fn probe(&self, path: &ApiPath) -> Result<Value, ApiError> {
        self.get(path).await
    }
    /// GET brut (ex. sauvegarde XML de la configuration).
    async fn download(&self, path: &ApiPath) -> Result<Vec<u8>, ApiError>;
    /// Hôte et port joints par ce client (ceux de la WebGUI, qui sert l'API) : contrôle anti-lockout avant un
    /// rechargement du pare-feu. `None` si inconnu (le contrôle est alors sauté).
    fn endpoint(&self) -> Option<(String, u16)> {
        None
    }
}

#[derive(Debug, Clone)]
pub struct HttpClientOptions {
    pub base_url: String,
    pub api_key: SecretString,
    pub api_secret: SecretString,
    pub ca_cert: Option<PathBuf>,
    pub insecure: bool,
    pub timeout: Duration,
}

/// Délai maximal d'établissement de la connexion TCP/TLS (borné par `timeout`).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Taille maximale d'une réponse JSON : au-delà, la réponse est refusée.
pub const MAX_JSON_BYTES: usize = 4 * 1024 * 1024;
/// Taille maximale d'un téléchargement brut (sauvegarde `config.xml`).
pub const MAX_DOWNLOAD_BYTES: usize = 64 * 1024 * 1024;
/// Au-delà de cette taille, un corps interrompu ou un JSON tronqué relève du bug chunked d'OPNsense 26.7 (~64 Ko).
pub const CHUNKED_BUG_BYTES: usize = 60 * 1024;
/// Pause avant l'unique nouvel essai d'un GET en échec de connexion.
const RETRY_DELAY: Duration = Duration::from_millis(500);

/// Client HTTP réel (reqwest + rustls, authentification Basic).
#[derive(Clone)]
pub struct HttpClient {
    http: reqwest::Client,
    /// Client sans connexion persistante (sondes après rechargement du pare-feu).
    fresh: reqwest::Client,
    base: String,
    /// Hôte et port de `OPNSENSE_URL`.
    endpoint: Option<(String, u16)>,
    key: SecretString,
    secret: SecretString,
}

impl std::fmt::Debug for HttpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpClient").field("base", &self.base).finish_non_exhaustive()
    }
}

impl HttpClient {
    pub fn new(opts: HttpClientOptions) -> Result<Self, ApiError> {
        validate_base_url(&opts.base_url)?;
        if opts.insecure && opts.ca_cert.is_some() {
            return Err(ApiError::Transport(
                "OPNSENSE_INSECURE et OPNSENSE_CA_CERT sont incompatibles : retirer OPNSENSE_INSECURE pour valider \
                 le certificat avec le CA fourni"
                    .into(),
            ));
        }
        let builder = || -> Result<reqwest::ClientBuilder, ApiError> {
            let mut builder = reqwest::Client::builder()
                .timeout(opts.timeout)
                .connect_timeout(CONNECT_TIMEOUT.min(opts.timeout))
                // Pas de redirection : les identifiants Basic ne doivent jamais suivre vers un autre hôte.
                .redirect(reqwest::redirect::Policy::none())
                .user_agent(concat!("opnsense-mcp/", env!("CARGO_PKG_VERSION")));
            if let Some(path) = &opts.ca_cert {
                let pem = std::fs::read(path)
                    .map_err(|e| ApiError::Transport(format!("lecture du CA {}: {e}", path.display())))?;
                let certs = reqwest::Certificate::from_pem_bundle(&pem)
                    .map_err(|e| ApiError::Transport(format!("CA invalide: {e}")))?;
                if certs.is_empty() {
                    return Err(ApiError::Transport(format!(
                        "CA invalide: aucun certificat PEM dans {}",
                        path.display()
                    )));
                }
                // Seul le CA fourni est accepté : pas de repli sur les racines publiques ou du système.
                builder = builder.tls_certs_only(certs);
            } else if opts.insecure {
                tracing::warn!("OPNSENSE_INSECURE : vérification TLS désactivée, préférer OPNSENSE_CA_CERT");
                builder = builder.danger_accept_invalid_certs(true);
            }
            Ok(builder)
        };
        let http = builder()?.build().map_err(|e| ApiError::Transport(e.to_string()))?;
        let fresh = builder()?.pool_max_idle_per_host(0).build().map_err(|e| ApiError::Transport(e.to_string()))?;
        let endpoint = reqwest::Url::parse(&opts.base_url).ok().and_then(|u| {
            let host = u.host_str()?.trim_matches(|c| c == '[' || c == ']').to_owned();
            Some((host, u.port_or_known_default()?))
        });
        Ok(Self {
            http,
            fresh,
            base: format!("{}/api", opts.base_url.trim_end_matches('/')),
            endpoint,
            key: opts.api_key,
            secret: opts.api_secret,
        })
    }

    fn url(&self, path: &ApiPath) -> String {
        format!("{}/{}", self.base, path)
    }

    /// Envoie la requête construite par `build`. Un GET (`retry`) en échec de connexion est retenté une fois :
    /// rien n'a atteint OPNsense, le nouvel essai est donc sans effet de bord.
    async fn send(
        &self,
        build: impl Fn() -> reqwest::RequestBuilder,
        path: &ApiPath,
        retry: bool,
    ) -> Result<reqwest::Response, ApiError> {
        tracing::debug!(%path, "appel API OPNsense");
        let attempt = || build().basic_auth(self.key.expose(), Some(self.secret.expose())).send();
        let resp = match attempt().await {
            Err(e) if retry && e.is_connect() => {
                tracing::debug!(%path, "échec de connexion, nouvel essai");
                tokio::time::sleep(RETRY_DELAY).await;
                attempt().await
            }
            other => other,
        }
        .map_err(classify)?;
        let status = resp.status();
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            return Err(ApiError::Unauthorized(status.as_u16()));
        }
        if status.is_redirection() {
            return Err(ApiError::Http {
                status: status.as_u16(),
                message: "redirection refusée : vérifier OPNSENSE_URL (schéma, hôte et port exacts)".into(),
            });
        }
        if !status.is_success() {
            let body = read_limited(resp, 64 * 1024).await.unwrap_or_default();
            return Err(ApiError::Http {
                status: status.as_u16(),
                message: error_message(&String::from_utf8_lossy(&body)),
            });
        }
        Ok(resp)
    }

    /// Lit une réponse JSON. `check` : détecter les échecs « HTTP 200 » (POST uniquement ; un GET générique
    /// peut légitimement renvoyer `status: failed`, par exemple l'état d'une passerelle).
    async fn json(
        &self,
        build: impl Fn() -> reqwest::RequestBuilder,
        path: &ApiPath,
        retry: bool,
        check: bool,
    ) -> Result<Value, ApiError> {
        let resp = self.send(build, path, retry).await?;
        let bytes = read_limited(resp, MAX_JSON_BYTES).await?;
        let value: Value = if bytes.iter().all(u8::is_ascii_whitespace) {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).map_err(|e| decode_error(bytes.len(), e.to_string()))?
        };
        if check {
            outcome::check(&value)?;
        }
        Ok(value)
    }
}

/// Classe une erreur reqwest : connexion impossible (rien n'est parti), requête mal construite,
/// ou échange interrompu après envoi (issue inconnue pour une écriture).
fn classify(e: reqwest::Error) -> ApiError {
    let (connect, builder) = (e.is_connect(), e.is_builder());
    let text = e.without_url().to_string();
    if connect {
        ApiError::Connect(text)
    } else if builder {
        ApiError::Transport(text)
    } else {
        ApiError::Interrupted(text)
    }
}

/// JSON illisible : au-delà de ~60 Ko, c'est le corps tronqué du bug chunked d'OPNsense (erreur explicite).
fn decode_error(received: usize, detail: String) -> ApiError {
    if received >= CHUNKED_BUG_BYTES { ApiError::Oversized { received, detail } } else { ApiError::Decode(detail) }
}

/// Erreur en cours de lecture du corps : un décodage chunked en échec (`error decoding response body`) ou une coupure
/// au-delà de ~60 Ko est le bug d'OPNsense sur les grandes réponses ; un délai dépassé reste une interruption.
fn body_error(received: usize, timeout: bool, decode: bool, detail: String) -> ApiError {
    if !timeout && (decode || received >= CHUNKED_BUG_BYTES) {
        ApiError::Oversized { received, detail }
    } else {
        ApiError::Interrupted(detail)
    }
}

/// Lit le corps en refusant de dépasser `limit` octets (protège la mémoire et le contexte de l'agent).
async fn read_limited(mut resp: reqwest::Response, limit: usize) -> Result<Vec<u8>, ApiError> {
    let too_big = || ApiError::Decode(format!("réponse trop volumineuse (plus de {} Kio)", limit / 1024));
    if resp.content_length().is_some_and(|n| n > limit as u64) {
        return Err(too_big());
    }
    let mut buf = Vec::new();
    loop {
        let chunk = match resp.chunk().await {
            Ok(Some(chunk)) => chunk,
            Ok(None) => break,
            Err(e) => {
                let (timeout, decode) = (e.is_timeout(), e.is_decode());
                return Err(body_error(buf.len(), timeout, decode, e.without_url().to_string()));
            }
        };
        if buf.len() + chunk.len() > limit {
            return Err(too_big());
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// HTTPS obligatoire : la clé et le secret partent en Basic à chaque requête.
/// HTTP n'est toléré que vers la boucle locale (tests, tunnels SSH).
fn validate_base_url(raw: &str) -> Result<(), ApiError> {
    let url =
        reqwest::Url::parse(raw).map_err(|e| ApiError::Transport(format!("OPNSENSE_URL invalide ({raw}): {e}")))?;
    if !url.username().is_empty() || url.password().is_some() {
        // Ne pas recopier l'URL : elle contient des identifiants.
        return Err(ApiError::Transport(
            "OPNSENSE_URL ne doit pas contenir d'identifiants (user:pass@) : utiliser OPNSENSE_API_KEY/SECRET".into(),
        ));
    }
    let loopback = match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    match url.scheme() {
        "https" => Ok(()),
        "http" if loopback => Ok(()),
        other => Err(ApiError::Transport(format!(
            "OPNSENSE_URL doit utiliser https (reçu {other}://) : les identifiants partiraient en clair"
        ))),
    }
}

/// Extrait un message utile d'un corps d'erreur (`errorMessage` OPNsense) sans le renvoyer en entier.
fn error_message(body: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Value>(body)
        && let Some(msg) = v.get("errorMessage").or_else(|| v.get("message")).and_then(Value::as_str)
    {
        return msg.to_owned();
    }
    body.chars().take(300).collect()
}

#[async_trait]
impl OpnsenseApi for HttpClient {
    fn endpoint(&self) -> Option<(String, u16)> {
        self.endpoint.clone()
    }

    async fn get(&self, path: &ApiPath) -> Result<Value, ApiError> {
        let url = self.url(path);
        self.json(|| self.http.get(&url), path, true, false).await
    }

    async fn probe(&self, path: &ApiPath) -> Result<Value, ApiError> {
        let url = self.url(path);
        let build = || self.fresh.get(&url).header(reqwest::header::CONNECTION, "close");
        self.json(build, path, false, false).await
    }

    async fn get_query(&self, path: &ApiPath, query: &[(String, String)]) -> Result<Value, ApiError> {
        let mut url =
            reqwest::Url::parse(&self.url(path)).map_err(|e| ApiError::InvalidPath(format!("{path}: {e}")))?;
        if !query.is_empty() {
            // encodé par le constructeur d'URL (application/x-www-form-urlencoded), jamais concaténé au chemin
            url.query_pairs_mut().extend_pairs(query);
        }
        self.json(|| self.http.get(url.clone()), path, true, false).await
    }

    async fn post(&self, path: &ApiPath, body: Option<&Value>) -> Result<Value, ApiError> {
        // OPNsense attend un corps JSON (éventuellement vide) sur les POST. Jamais retenté (écriture possible).
        let empty = Value::Object(Default::default());
        let body = body.unwrap_or(&empty);
        let url = self.url(path);
        self.json(|| self.http.post(&url).json(body), path, false, true).await
    }

    async fn download(&self, path: &ApiPath) -> Result<Vec<u8>, ApiError> {
        let url = self.url(path);
        let resp = self.send(|| self.http.get(&url), path, true).await?;
        read_limited(resp, MAX_DOWNLOAD_BYTES).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serveur HTTP/1.1 minimal (connexions persistantes) qui compte les connexions acceptées.
    fn counting_server() -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = count.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut stream = stream;
                    loop {
                        let mut close = false;
                        let mut line = String::new();
                        loop {
                            line.clear();
                            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                return;
                            }
                            if line.to_ascii_lowercase().starts_with("connection: close") {
                                close = true;
                            }
                            if line == "\r\n" {
                                break;
                            }
                        }
                        let body = "{}";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        if stream.write_all(resp.as_bytes()).is_err() || close {
                            return;
                        }
                    }
                });
            }
        });
        (format!("http://{addr}"), count)
    }

    fn local_client(base_url: String) -> HttpClient {
        HttpClient::new(HttpClientOptions {
            base_url,
            api_key: SecretString::new("key"),
            api_secret: SecretString::new("secret"),
            ca_cert: None,
            insecure: false,
            timeout: Duration::from_secs(5),
        })
        .unwrap()
    }

    /// La sonde après rechargement du pare-feu ouvre une connexion neuve à chaque appel (pas de keep-alive) ;
    /// les appels ordinaires réutilisent leur connexion.
    #[tokio::test]
    async fn probe_opens_a_new_connection_each_time() {
        let path = ApiPath::new("core", "system", "status");
        let (url, count) = counting_server();
        let client = local_client(url);
        client.get(&path).await.unwrap();
        client.get(&path).await.unwrap();
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1, "keep-alive des appels ordinaires");
        client.probe(&path).await.unwrap();
        client.probe(&path).await.unwrap();
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 3, "une connexion neuve par sonde");
    }

    #[test]
    fn error_message_prefers_opnsense_field() {
        assert_eq!(error_message(r#"{"errorMessage":"Endpoint not found"}"#), "Endpoint not found");
        assert_eq!(error_message("plain"), "plain");
        assert_eq!(error_message(&"x".repeat(1000)).len(), 300);
    }

    #[test]
    fn large_corrupted_bodies_get_the_chunked_bug_error() {
        let detail = || "error decoding response body".to_owned();
        assert!(matches!(body_error(10, false, true, detail()), ApiError::Oversized { received: 10, .. }));
        assert!(matches!(body_error(70_000, false, false, detail()), ApiError::Oversized { .. }));
        assert!(matches!(body_error(70_000, true, false, detail()), ApiError::Interrupted(_)), "délai dépassé");
        assert!(matches!(body_error(100, false, false, detail()), ApiError::Interrupted(_)));
        assert!(matches!(decode_error(65_536, detail()), ApiError::Oversized { .. }));
        assert!(matches!(decode_error(100, detail()), ApiError::Decode(_)));
    }

    #[test]
    fn base_url_requires_https_except_loopback() {
        assert!(validate_base_url("https://192.168.1.1").is_ok());
        assert!(validate_base_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_base_url("http://localhost").is_ok());
        assert!(validate_base_url("http://192.168.1.1").is_err());
        assert!(validate_base_url("192.168.1.1").is_err());
        assert!(validate_base_url("ftp://fw").is_err());
    }

    #[test]
    fn base_url_rejects_userinfo_without_echoing_it() {
        for raw in ["https://admin:hunter2@fw", "https://admin@fw", "http://u:hunter2@127.0.0.1"] {
            let err = validate_base_url(raw).unwrap_err().to_string();
            assert!(err.contains("identifiants"), "{err}");
            assert!(!err.contains("hunter2"), "{err}");
        }
    }

    fn opts() -> HttpClientOptions {
        HttpClientOptions {
            base_url: "https://fw/".into(),
            api_key: SecretString::new("K"),
            api_secret: SecretString::new("S3cr3t"),
            ca_cert: None,
            insecure: false,
            timeout: Duration::from_secs(1),
        }
    }

    #[test]
    fn insecure_and_ca_cert_are_mutually_exclusive() {
        let err = HttpClient::new(HttpClientOptions {
            insecure: true,
            ca_cert: Some(PathBuf::from("does-not-matter.pem")),
            ..opts()
        })
        .unwrap_err();
        assert!(err.to_string().contains("incompatibles"), "{err}");
        assert!(HttpClient::new(HttpClientOptions { insecure: true, ..opts() }).is_ok());
    }

    #[test]
    fn ca_cert_without_certificate_is_rejected() {
        let dir = std::env::temp_dir().join(format!("opnsense-mcp-ca-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pem = dir.join("empty.pem");
        std::fs::write(&pem, "pas un certificat").unwrap();
        let err = HttpClient::new(HttpClientOptions { ca_cert: Some(pem), ..opts() }).unwrap_err();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(err.to_string().contains("CA invalide"), "{err}");
    }

    #[test]
    fn debug_does_not_leak_credentials() {
        let c = HttpClient::new(opts()).unwrap();
        let dbg = format!("{c:?}");
        assert!(!dbg.contains("S3cr3t"));
        assert_eq!(c.url(&ApiPath::new("core", "system", "status")), "https://fw/api/core/system/status");
    }
}
