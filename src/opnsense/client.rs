use std::{path::PathBuf, time::Duration};

use async_trait::async_trait;
use serde_json::Value;

use super::{ApiError, ApiPath, outcome};
use crate::{config::SecretString, domain::redact::Redactor};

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

    /// POST de **lecture** sans effet (recherche paginée `search_*`, journal) : comme [`Self::post`], mais le client
    /// réel peut le retenter une fois sur une connexion neuve si l'envoi échoue. Jamais pour une écriture.
    async fn post_read(&self, path: &ApiPath, body: Option<&Value>) -> Result<Value, ApiError> {
        self.post(path, body).await
    }

    /// GET brut (ex. sauvegarde XML de la configuration).
    async fn download(&self, path: &ApiPath) -> Result<Vec<u8>, ApiError>;
    /// Hôte et port joints par ce client (ceux de la WebGUI, qui sert l'API) : contrôle anti-lockout avant un
    /// rechargement du pare-feu. `None` si inconnu (le contrôle est alors sauté).
    fn endpoint(&self) -> Option<(String, u16)> {
        None
    }
    /// Adresse source locale que ce client utilise pour joindre l'API `ip`:`port` (choix de route du système, sans
    /// trafic) : contrôle anti-lockout restreint au chemin du MCP. `None` si inconnue (proxy, échec) : le contrôle
    /// évalue alors toutes les interfaces d'arrivée observées.
    fn source_address(&self, _ip: std::net::IpAddr, _port: u16) -> Option<std::net::IpAddr> {
        None
    }
    /// Sonde d'accessibilité de l'API après un rechargement du pare-feu, sur une **nouvelle** connexion TCP et TLS.
    ///
    /// Un rechargement pf ne purge pas les états : une connexion keep-alive déjà établie continue de passer alors
    /// que toute nouvelle connexion est bloquée. Réutiliser le pool ferait conclure à tort « API joignable ». Le
    /// client HTTP réel utilise un second client (même vérification TLS, épinglage `cert_sha256` compris) sans pool
    /// ni keep-alive (`Connection: close`). Par défaut : `get`.
    async fn probe(&self, path: &ApiPath) -> Result<Value, ApiError> {
        self.get(path).await
    }
}

#[derive(Debug, Clone)]
pub struct HttpClientOptions {
    pub base_url: String,
    pub api_key: SecretString,
    pub api_secret: SecretString,
    pub ca_cert: Option<PathBuf>,
    /// Empreinte SHA-256 épinglée du certificat d'OPNsense (alternative à `insecure` pour un certificat auto-signé).
    pub cert_sha256: Option<String>,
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
/// Pause avant l'unique nouvel essai d'une lecture en échec d'envoi.
const RETRY_DELAY: Duration = Duration::from_millis(500);
/// Durée maximale de garde d'une connexion inactive dans le pool. Inférieure au keep-alive du serveur (lighttpd de la
/// WebGUI : 5 s par défaut) : réutiliser une connexion qu'OPNsense vient de fermer donnait `error sending request`
/// (environ 2 écritures sur 15), d'issue inconnue pour un POST d'écriture. Ne sert plus qu'aux lectures : les écritures
/// partent toujours sur une connexion neuve (voir `HttpClient::send`).
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(3);

/// Client HTTP réel (reqwest + rustls, authentification Basic).
#[derive(Clone)]
pub struct HttpClient {
    /// Client à pool de connexions (keep-alive) : lectures (GET, recherches).
    http: reqwest::Client,
    /// Client sans pool de connexions (`Connection: close`) : POST d'écriture (apply et reconfigure compris), sondes
    /// après rechargement du pare-feu, nouvel essai d'une lecture.
    fresh: reqwest::Client,
    /// Délai maximal d'une requête (`OPNSENSE_TIMEOUT_SECS`), cité quand il est dépassé.
    timeout: Duration,
    base: String,
    /// Hôte et port de `OPNSENSE_URL`.
    endpoint: Option<(String, u16)>,
    /// Un proxy d'environnement est configuré : l'adresse source vue par OPNsense est celle du proxy.
    proxied: bool,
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
        Self::with_pool_idle_timeout(opts, POOL_IDLE_TIMEOUT)
    }

    /// Comme [`Self::new`], avec la durée de garde des connexions inactives du pool en paramètre (tests : délai
    /// court, pour reproduire une connexion keep-alive fermée par le serveur sans attendre).
    fn with_pool_idle_timeout(opts: HttpClientOptions, idle: Duration) -> Result<Self, ApiError> {
        validate_base_url(&opts.base_url)?;
        if opts.insecure && opts.ca_cert.is_some() {
            return Err(ApiError::Transport(
                "OPNSENSE_INSECURE et OPNSENSE_CA_CERT sont incompatibles : retirer OPNSENSE_INSECURE pour valider \
                 le certificat avec le CA fourni"
                    .into(),
            ));
        }
        if opts.cert_sha256.is_some() && (opts.insecure || opts.ca_cert.is_some()) {
            return Err(ApiError::Transport(
                "OPNSENSE_CERT_SHA256 est incompatible avec OPNSENSE_INSECURE et OPNSENSE_CA_CERT : choisir un seul \
                 mode de vérification"
                    .into(),
            ));
        }
        let pin = opts.cert_sha256.as_deref().map(super::pin::parse_fingerprint).transpose()?;
        let http = Self::builder(&opts, pin, Some(idle))?.build().map_err(|e| ApiError::Transport(e.to_string()))?;
        let fresh = Self::builder(&opts, pin, None)?.build().map_err(|e| ApiError::Transport(e.to_string()))?;
        let endpoint = reqwest::Url::parse(&opts.base_url).ok().and_then(|u| {
            let host = u.host_str()?.trim_matches(|c| c == '[' || c == ']').to_owned();
            Some((host, u.port_or_known_default()?))
        });
        Ok(Self {
            http,
            fresh,
            timeout: opts.timeout,
            base: format!("{}/api", opts.base_url.trim_end_matches('/')),
            endpoint,
            proxied: !is_plain_http(&opts.base_url) && proxy_configured(|k| std::env::var_os(k)),
            key: opts.api_key,
            secret: opts.api_secret,
        })
    }

    /// Constructeur reqwest commun ; `pool_idle` : durée de garde des connexions inactives du pool, `None` : aucune
    /// connexion réutilisée (client `fresh` des sondes et des nouveaux essais).
    fn builder(
        opts: &HttpClientOptions,
        pin: Option<[u8; 32]>,
        pool_idle: Option<Duration>,
    ) -> Result<reqwest::ClientBuilder, ApiError> {
        let fresh = pool_idle.is_none();
        let mut builder = reqwest::Client::builder()
            .timeout(opts.timeout)
            .connect_timeout(CONNECT_TIMEOUT.min(opts.timeout))
            // Pas de redirection : les identifiants Basic ne doivent jamais suivre vers un autre hôte.
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("opnsense-mcp/", env!("CARGO_PKG_VERSION")));
        if let Some(idle) = pool_idle {
            builder = builder.pool_idle_timeout(idle);
        } else {
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert(reqwest::header::CONNECTION, reqwest::header::HeaderValue::from_static("close"));
            builder = builder.pool_max_idle_per_host(0).default_headers(headers);
        }
        if is_plain_http(&opts.base_url) {
            // Vers la boucle locale seulement (`validate_base_url`) : un proxy d'environnement recevrait les
            // identifiants Basic en clair.
            builder = builder.no_proxy();
        }
        if let Some(fingerprint) = pin {
            builder = builder.tls_backend_preconfigured(super::pin::client_config(fingerprint));
        } else if let Some(path) = &opts.ca_cert {
            let pem = std::fs::read(path)
                .map_err(|e| ApiError::Transport(format!("lecture du CA {}: {e}", path.display())))?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem)
                .map_err(|e| ApiError::Transport(format!("CA invalide: {e}")))?;
            if certs.is_empty() {
                return Err(ApiError::Transport(format!("CA invalide: aucun certificat PEM dans {}", path.display())));
            }
            // Seul le CA fourni est accepté : pas de repli sur les racines publiques ou du système.
            builder = builder.tls_certs_only(certs);
        } else if opts.insecure {
            if !fresh {
                tracing::warn!(
                    "OPNSENSE_INSECURE : vérification TLS désactivée, préférer OPNSENSE_CERT_SHA256 ou OPNSENSE_CA_CERT"
                );
            }
            builder = builder.danger_accept_invalid_certs(true);
        }
        Ok(builder)
    }

    fn url(&self, path: &ApiPath) -> String {
        format!("{}/{}", self.base, path)
    }

    /// Envoie la requête construite par `build` avec le client donné. Une lecture (`retry` : GET, recherche) dont
    /// l'envoi échoue (connexion impossible, ou connexion keep-alive fermée par OPNsense pendant l'échange) est
    /// retentée une fois, sur une connexion neuve (client sans pool) : une lecture est sans effet de bord. Jamais
    /// une écriture (`retry` faux) : elle a pu être enregistrée, son issue est vérifiée par relecture. Une écriture
    /// part toujours sur une connexion neuve (`Connection: close`) : une connexion keep-alive réutilisée au moment où
    /// lighttpd la ferme ferait échouer son envoi (`error sending request`, issue inconnue), sans nouvel essai possible.
    async fn send(
        &self,
        build: impl Fn(&reqwest::Client) -> reqwest::RequestBuilder,
        path: &ApiPath,
        retry: bool,
    ) -> Result<reqwest::Response, ApiError> {
        tracing::debug!(%path, "appel API OPNsense");
        let attempt =
            |client: &reqwest::Client| build(client).basic_auth(self.key.expose(), Some(self.secret.expose())).send();
        let first = if retry { &self.http } else { &self.fresh };
        let resp = match attempt(first).await {
            Err(e) if retry && retryable_read(&e) => {
                tracing::debug!(%path, "échec d'envoi d'une lecture, nouvel essai sur une connexion neuve");
                tokio::time::sleep(RETRY_DELAY).await;
                attempt(&self.fresh).await
            }
            other => other,
        }
        .map_err(|e| classify(e, self.timeout))?;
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
            let body = read_limited(resp, 64 * 1024, self.timeout).await.unwrap_or_default();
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
        build: impl Fn(&reqwest::Client) -> reqwest::RequestBuilder,
        path: &ApiPath,
        retry: bool,
        check: bool,
    ) -> Result<Value, ApiError> {
        let resp = self.send(build, path, retry).await?;
        let bytes = read_limited(resp, MAX_JSON_BYTES, self.timeout).await?;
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

/// Échec d'envoi qu'une lecture peut retenter : connexion impossible, ou requête perdue avant toute réponse
/// (connexion réutilisée fermée par le serveur). Pas un délai dépassé : OPNsense est lent, pas injoignable.
fn retryable_read(e: &reqwest::Error) -> bool {
    e.is_connect() || (e.is_request() && !e.is_timeout())
}

/// Texte d'une erreur reqwest pour l'agent : sans l'URL, suivi de ses causes (`error sending request` seul ne dit
/// ni si la connexion a été fermée ni si le délai est dépassé) et, pour un délai dépassé, du délai configuré.
fn describe(e: reqwest::Error, timeout: Duration) -> String {
    let timed_out = e.is_timeout();
    let mut causes: Vec<String> = Vec::new();
    let mut source = std::error::Error::source(&e);
    while let Some(s) = source {
        let text = s.to_string();
        if !text.is_empty() && !causes.contains(&text) {
            causes.push(text);
        }
        source = s.source();
    }
    let mut text = e.without_url().to_string();
    for cause in causes {
        text.push_str(" : ");
        text.push_str(&cause);
    }
    let mut text = agent_message(&text);
    if timed_out {
        text.push_str(&format!(
            " (délai de {} s dépassé, OPNSENSE_TIMEOUT_SECS : à relever, 300 s au plus, si OPNsense est lent à répondre, \
             par exemple pour un reconfigure long)",
            timeout.as_secs()
        ));
    }
    text
}

/// Classe une erreur reqwest : connexion impossible (rien n'est parti), requête mal construite,
/// ou échange interrompu après envoi (issue inconnue pour une écriture).
fn classify(e: reqwest::Error, timeout: Duration) -> ApiError {
    let (connect, builder) = (e.is_connect(), e.is_builder());
    let text = describe(e, timeout);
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
async fn read_limited(mut resp: reqwest::Response, limit: usize, timeout: Duration) -> Result<Vec<u8>, ApiError> {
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
                let (timed_out, decode) = (e.is_timeout(), e.is_decode());
                return Err(body_error(buf.len(), timed_out, decode, describe(e, timeout)));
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
/// HTTP n'est toléré que vers une IP de boucle locale littérale (tests, tunnels SSH) : le nom `localhost` est refusé,
/// sa résolution dépend du système (fichier hosts, résolveur) et pourrait sortir de la machine.
fn validate_base_url(raw: &str) -> Result<(), ApiError> {
    // Ne jamais recopier l'URL : même invalide, elle peut contenir des identifiants.
    let url = reqwest::Url::parse(raw).map_err(|e| ApiError::Transport(format!("OPNSENSE_URL invalide : {e}")))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ApiError::Transport(
            "OPNSENSE_URL ne doit pas contenir d'identifiants (user:pass@) : utiliser OPNSENSE_API_KEY/SECRET".into(),
        ));
    }
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(_)) | None => false,
    };
    match url.scheme() {
        "https" => Ok(()),
        "http" if loopback => Ok(()),
        other => Err(ApiError::Transport(format!(
            "OPNSENSE_URL doit utiliser https (reçu {other}://) : les identifiants partiraient en clair ; http n'est \
             accepté que vers une IP de boucle locale littérale (127.0.0.1, [::1]), pas vers un nom (localhost compris)"
        ))),
    }
}

/// Longueur maximale (en caractères) d'un message d'erreur d'OPNsense renvoyé à l'agent.
pub const MAX_ERROR_CHARS: usize = 240;

/// Extrait le message d'un corps d'erreur (`errorMessage`/`message` OPNsense), masqué et tronqué ([`agent_message`]).
/// Un corps non JSON (page HTML, trace PHP…) n'est jamais renvoyé : il peut citer des valeurs de configuration.
fn error_message(body: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Value>(body)
        && let Some(msg) = v.get("errorMessage").or_else(|| v.get("message")).and_then(Value::as_str)
    {
        return agent_message(msg);
    }
    if body.trim().is_empty() {
        return "corps vide".into();
    }
    tracing::debug!(bytes = body.len(), "corps d'erreur non JSON d'OPNsense non renvoyé");
    format!("corps non JSON de {} octets, non renvoyé (voir le journal du pare-feu)", body.len())
}

/// Message d'OPNsense ou du client HTTP pour l'agent : secrets masqués **avant** la troncature à [`MAX_ERROR_CHARS`]
/// (une clé coupée n'a plus la forme que le masquage reconnaît).
pub fn agent_message(text: &str) -> String {
    truncate_chars(&Redactor::default().redact_text(text), MAX_ERROR_CHARS)
}

/// URL en `http` (boucle locale, voir [`validate_base_url`]).
fn is_plain_http(base_url: &str) -> bool {
    reqwest::Url::parse(base_url).is_ok_and(|u| u.scheme() == "http")
}

/// Tronque à `max` caractères, avec une ellipse quand le texte est coupé.
fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_owned()
    } else {
        let mut cut: String = text.chars().take(max.saturating_sub(1)).collect();
        cut.push('…');
        cut
    }
}

/// Variables de proxy lues par reqwest : l'une d'elles, non vide, fait passer les requêtes par un proxy (`NO_PROXY`
/// ignoré : prudence).
fn proxy_configured(var: impl Fn(&str) -> Option<std::ffi::OsString>) -> bool {
    ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]
        .iter()
        .any(|k| var(k).is_some_and(|v| !v.is_empty()))
}

/// Adresse locale choisie par le système pour joindre `ip`:`port` : socket UDP « connecté » (aucun paquet envoyé).
fn local_source(ip: std::net::IpAddr, port: u16) -> Option<std::net::IpAddr> {
    let any: std::net::IpAddr =
        if ip.is_ipv4() { std::net::Ipv4Addr::UNSPECIFIED.into() } else { std::net::Ipv6Addr::UNSPECIFIED.into() };
    let socket = std::net::UdpSocket::bind((any, 0)).ok()?;
    socket.connect((ip, port)).ok()?;
    let local = socket.local_addr().ok()?.ip();
    (!local.is_unspecified()).then_some(local)
}

#[async_trait]
impl OpnsenseApi for HttpClient {
    fn endpoint(&self) -> Option<(String, u16)> {
        self.endpoint.clone()
    }

    fn source_address(&self, ip: std::net::IpAddr, port: u16) -> Option<std::net::IpAddr> {
        if self.proxied { None } else { local_source(ip, port) }
    }

    async fn get(&self, path: &ApiPath) -> Result<Value, ApiError> {
        let url = self.url(path);
        self.json(|c| c.get(&url), path, true, false).await
    }

    async fn get_query(&self, path: &ApiPath, query: &[(String, String)]) -> Result<Value, ApiError> {
        let mut url =
            reqwest::Url::parse(&self.url(path)).map_err(|e| ApiError::InvalidPath(format!("{path}: {e}")))?;
        if !query.is_empty() {
            // encodé par le constructeur d'URL (application/x-www-form-urlencoded), jamais concaténé au chemin
            url.query_pairs_mut().extend_pairs(query);
        }
        self.json(|c| c.get(url.clone()), path, true, false).await
    }

    async fn post(&self, path: &ApiPath, body: Option<&Value>) -> Result<Value, ApiError> {
        // OPNsense attend un corps JSON (éventuellement vide) sur les POST. Jamais retenté (écriture possible), toujours
        // sur une connexion neuve (voir `send`).
        let empty = Value::Object(Default::default());
        let body = body.unwrap_or(&empty);
        let url = self.url(path);
        self.json(|c| c.post(&url).json(body), path, false, true).await
    }

    async fn post_read(&self, path: &ApiPath, body: Option<&Value>) -> Result<Value, ApiError> {
        // Recherche sans effet : nouvel essai possible sur une connexion neuve, comme un GET.
        let empty = Value::Object(Default::default());
        let body = body.unwrap_or(&empty);
        let url = self.url(path);
        self.json(|c| c.post(&url).json(body), path, true, true).await
    }

    async fn download(&self, path: &ApiPath) -> Result<Vec<u8>, ApiError> {
        let url = self.url(path);
        let resp = self.send(|c| c.get(&url), path, true).await?;
        read_limited(resp, MAX_DOWNLOAD_BYTES, self.timeout).await
    }

    async fn probe(&self, path: &ApiPath) -> Result<Value, ApiError> {
        let url = self.url(path);
        // Pas de nouvel essai : chaque sonde doit refléter l'état du filtre à cet instant.
        self.json(|_| self.fresh.get(&url), path, false, false).await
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
            cert_sha256: None,
            insecure: false,
            timeout: Duration::from_secs(5),
        })
        .unwrap()
    }

    #[test]
    fn invalid_url_is_not_quoted() {
        let err = validate_base_url("https://user:s3cr3t@hote:99999").unwrap_err().to_string();
        assert!(err.contains("OPNSENSE_URL invalide") && !err.contains("s3cr3t") && !err.contains("hote"), "{err}");
    }

    #[test]
    fn error_messages_are_masked_before_truncation() {
        let key = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
        let body = serde_json::json!({"errorMessage": format!("{} {key}", "x".repeat(210))}).to_string();
        let msg = error_message(&body);
        assert!(!msg.contains(&key[..10]) && msg.contains("<set>"), "{msg}");
    }

    /// `HTTP_PROXY` n'est jamais utilisé vers `http://127.0.0.1` : le proxy lirait la clé API en clair. reqwest lit
    /// l'environnement du processus : le test se relance lui-même avec les variables posées.
    #[tokio::test]
    async fn plain_http_ignores_the_environment_proxy() {
        const TARGET: &str = "OPNSENSE_MCP_TEST_PROXY_TARGET";
        if let Ok(url) = std::env::var(TARGET) {
            let client = local_client(url);
            assert!(!client.proxied);
            client.get(&ApiPath::new("core", "system", "status")).await.unwrap();
            return;
        }
        let (url, direct) = counting_server();
        let (proxy, proxied) = counting_server();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child.args(["--exact", "opnsense::client::tests::plain_http_ignores_the_environment_proxy"]).env(TARGET, url);
        for k in ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
            child.env(k, &proxy);
        }
        let out = child.env_remove("NO_PROXY").env_remove("no_proxy").output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
        let seen = |c: &std::sync::atomic::AtomicUsize| c.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!((seen(&direct), seen(&proxied)), (1, 0), "(direct, proxy)");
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

    /// Serveur qui ferme la première connexion sans répondre (connexion keep-alive fermée par OPNsense pendant
    /// l'échange), puis répond normalement ; compte les connexions acceptées.
    fn drops_first_connection() -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = count.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let n = seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut stream = stream;
                    let mut length = 0usize;
                    let mut line = String::new();
                    loop {
                        line.clear();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                            length = v.trim().parse().unwrap_or(0);
                        }
                        if line == "\r\n" {
                            break;
                        }
                    }
                    let mut body = vec![0u8; length];
                    let _ = reader.read_exact(&mut body);
                    if n == 0 {
                        return; // fermée sans réponse
                    }
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                    let _ = stream.write_all(resp.as_bytes());
                });
            }
        });
        (format!("http://{addr}"), count)
    }

    /// Lecture (GET, recherche) dont l'envoi échoue : un seul nouvel essai, sur une connexion neuve.
    #[tokio::test]
    async fn reads_are_retried_once_on_a_new_connection() {
        let path = ApiPath::new("core", "system", "status");
        let (url, count) = drops_first_connection();
        assert_eq!(local_client(url).get(&path).await.unwrap(), serde_json::json!({}));
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
        let (url, count) = drops_first_connection();
        let search = ApiPath::new("firewall", "alias", "search_item");
        assert!(local_client(url).post_read(&search, None).await.is_ok());
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// Requêtes reçues par [`closes_idle_connections`] : (numéro de connexion, en-tête `Connection: close` présent).
    type Seen = std::sync::Arc<std::sync::Mutex<Vec<(usize, bool)>>>;

    /// Serveur keep-alive à la lighttpd : une connexion restée inactive plus de `idle` est fermée par le serveur au
    /// moment où la requête suivante arrive, sans réponse (la course réelle : le client réutilise une connexion que le
    /// serveur ferme). Compte les connexions acceptées et note les requêtes servies.
    fn closes_idle_connections(idle: Duration) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>, Seen) {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let served: Seen = std::sync::Arc::default();
        let (accepted, log) = (count.clone(), served.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let n = accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let log = log.clone();
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut stream = stream;
                    let mut last = std::time::Instant::now();
                    loop {
                        let (mut length, mut close, mut line) = (0usize, false, String::new());
                        loop {
                            line.clear();
                            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                return;
                            }
                            let lower = line.to_ascii_lowercase();
                            if let Some(v) = lower.strip_prefix("content-length:") {
                                length = v.trim().parse().unwrap_or(0);
                            }
                            close |= lower.starts_with("connection: close");
                            if line == "\r\n" {
                                break;
                            }
                        }
                        let mut body = vec![0u8; length];
                        let _ = reader.read_exact(&mut body);
                        if last.elapsed() > idle {
                            return; // délai d'inactivité du serveur dépassé : fermée sans réponse
                        }
                        log.lock().unwrap().push((n, close));
                        let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
                        if stream.write_all(resp.as_bytes()).is_err() || close {
                            return;
                        }
                        last = std::time::Instant::now();
                    }
                });
            }
        });
        (format!("http://{addr}"), count, served)
    }

    fn client_with_idle(base_url: String, idle: Duration) -> HttpClient {
        let opts = HttpClientOptions { base_url, ..opts() };
        HttpClient::with_pool_idle_timeout(HttpClientOptions { timeout: Duration::from_secs(5), ..opts }, idle).unwrap()
    }

    /// Garde du pool inférieure au keep-alive de lighttpd (5 s) : sinon une écriture part sur une connexion que la
    /// WebGUI vient de fermer et revient `indeterminate` (bug homelab 4).
    #[test]
    fn pool_idle_timeout_is_below_the_webgui_keep_alive() {
        assert!(POOL_IDLE_TIMEOUT < Duration::from_secs(5), "{POOL_IDLE_TIMEOUT:?}");
    }

    /// Non-régression du keep-alive : une connexion inactive au-delà de la garde du pool n'est pas réutilisée, et
    /// l'écriture suivante (jamais retentée) part sur une connexion neuve, fermée après la réponse.
    #[tokio::test]
    async fn stale_pooled_connection_is_not_reused_for_a_write() {
        let (url, count, served) = closes_idle_connections(Duration::from_millis(400));
        let client = client_with_idle(url, Duration::from_millis(100));
        let path = ApiPath::new("core", "system", "status");
        client.get(&path).await.unwrap();
        client.get(&path).await.unwrap();
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1, "keep-alive tant que la connexion est active");
        tokio::time::sleep(Duration::from_millis(700)).await;
        client.post(&ApiPath::new("firewall", "alias", "add_item"), None).await.unwrap();
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2, "écriture sur une connexion neuve");
        assert_eq!(*served.lock().unwrap(), vec![(0, false), (0, false), (1, true)]);
    }

    /// Même sans garde courte du pool (connexion keep-alive périmée encore dans le pool, la course réelle quand
    /// lighttpd ferme une connexion juste avant sa réutilisation) : l'écriture part sur une connexion neuve
    /// (`Connection: close`) et aboutit, au lieu de revenir `indeterminate` (`error sending request`, session de
    /// tests v0.3.2 : apply de kea/service/reconfigure). La lecture, elle, est retentée une fois sur le client `fresh`.
    #[tokio::test]
    async fn writes_never_use_a_pooled_connection_and_reads_retry_on_the_fresh_client() {
        let (url, count, served) = closes_idle_connections(Duration::from_millis(400));
        let client = client_with_idle(url, Duration::from_secs(60));
        let path = ApiPath::new("core", "system", "status");
        client.get(&path).await.unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;
        let apply = ApiPath::new("kea", "service", "reconfigure");
        assert_eq!(client.post(&apply, None).await.unwrap(), serde_json::json!({}));
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2, "écriture sur une connexion neuve");
        assert_eq!(served.lock().unwrap().last(), Some(&(1, true)));
        // une connexion vivante dans le pool n'est pas utilisée non plus par une écriture
        client.post(&apply, None).await.unwrap();
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 3, "une connexion neuve par écriture");

        // la connexion de la première lecture est périmée : nouvel essai sur une connexion neuve
        client.get(&path).await.unwrap();
        assert_eq!(served.lock().unwrap().last(), Some(&(3, true)));
        client.get(&path).await.unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!(client.get(&path).await.unwrap(), serde_json::json!({}));
        let served = served.lock().unwrap().clone();
        assert_eq!(served.last(), Some(&(count.load(std::sync::atomic::Ordering::SeqCst) - 1, true)), "{served:?}");
    }

    /// Serveur qui répond après `delay` (reconfigure long d'OPNsense) ; ferme la connexion après la réponse.
    fn slow_server(delay: Duration) -> String {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut stream = stream;
                    let (mut length, mut line) = (0usize, String::new());
                    loop {
                        line.clear();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                            length = v.trim().parse().unwrap_or(0);
                        }
                        if line == "\r\n" {
                            break;
                        }
                    }
                    let mut body = vec![0u8; length];
                    let _ = reader.read_exact(&mut body);
                    std::thread::sleep(delay);
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"status\":\"ok\"}";
                    let _ = stream.write_all(resp.as_bytes());
                });
            }
        });
        format!("http://{addr}")
    }

    /// Un POST plus long que la garde du pool aboutit : la garde ne s'applique qu'aux connexions inactives.
    #[tokio::test]
    async fn slow_write_outlives_the_pool_idle_timeout() {
        let client = client_with_idle(slow_server(Duration::from_millis(600)), Duration::from_millis(100));
        let out = client.post(&ApiPath::new("kea", "service", "reconfigure"), None).await.unwrap();
        assert_eq!(out, serde_json::json!({"status": "ok"}));
    }

    /// Délai dépassé : issue inconnue, et le message le dit (délai configuré, variable à relever) au lieu du seul
    /// `error sending request` de reqwest.
    #[tokio::test]
    async fn timeout_is_spelled_out_in_the_error() {
        let base_url = slow_server(Duration::from_millis(2500));
        let client =
            HttpClient::new(HttpClientOptions { base_url, timeout: Duration::from_secs(1), ..opts() }).unwrap();
        let err = client.post(&ApiPath::new("unbound", "service", "reconfigure"), None).await.unwrap_err();
        assert!(err.is_indeterminate(), "{err:?}");
        let text = err.to_string();
        assert!(text.contains("délai de 1 s dépassé") && text.contains("OPNSENSE_TIMEOUT_SECS"), "{text}");
        assert!(!text.contains("127.0.0.1"), "sans l'URL : {text}");
    }

    /// Écriture dont l'envoi échoue : jamais retentée, issue inconnue (vérifiée par relecture plus haut).
    #[tokio::test]
    async fn writes_are_never_retried() {
        let (url, count) = drops_first_connection();
        let err = local_client(url).post(&ApiPath::new("firewall", "alias", "del_item"), None).await.unwrap_err();
        assert!(err.is_indeterminate(), "{err:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1, "un seul envoi");
    }

    #[test]
    fn error_message_prefers_opnsense_field() {
        assert_eq!(error_message(r#"{"errorMessage":"Endpoint not found"}"#), "Endpoint not found");
    }

    /// Messages renvoyés à l'agent : moins de 300 caractères, jamais un corps non JSON (trace PHP, page HTML).
    #[test]
    fn error_messages_are_short_and_never_raw_bodies() {
        let long = format!(r#"{{"errorMessage":"{}"}}"#, "é".repeat(1000));
        let msg = error_message(&long);
        assert!(msg.chars().count() < 300 && msg.ends_with('…'), "{msg}");
        let html = "<html>Fatal error: secret=hunter2 in /usr/local/opnsense/mvc/app/library</html>";
        let msg = error_message(html);
        assert!(!msg.contains("hunter2") && msg.contains("non JSON"), "{msg}");
        assert!(error_message(&"x".repeat(1000)).chars().count() < 300);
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
        assert!(validate_base_url("http://127.0.0.2/").is_ok(), "127.0.0.0/8");
        assert!(validate_base_url("http://[::1]:8443").is_ok());
        assert!(validate_base_url("https://localhost").is_ok());
        // Nom : résolution hors du contrôle du MCP (fichier hosts, résolveur), refusé en clair.
        for name in ["http://localhost", "http://LOCALHOST:8080", "http://localhost.", "http://fw.localhost"] {
            let err = validate_base_url(name).unwrap_err().to_string();
            assert!(err.contains("IP de boucle locale littérale"), "{name} : {err}");
        }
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
            cert_sha256: None,
            insecure: false,
            timeout: Duration::from_secs(1),
        }
    }

    #[test]
    fn pinning_excludes_other_tls_modes() {
        let pin = Some("ab".repeat(32));
        assert!(HttpClient::new(HttpClientOptions { cert_sha256: pin.clone(), ..opts() }).is_ok());
        for o in [
            HttpClientOptions { cert_sha256: pin.clone(), insecure: true, ..opts() },
            HttpClientOptions { cert_sha256: pin, ca_cert: Some(PathBuf::from("ca.pem")), ..opts() },
        ] {
            let err = HttpClient::new(o).unwrap_err().to_string();
            assert!(err.contains("OPNSENSE_CERT_SHA256"), "{err}");
        }
        let err = HttpClient::new(HttpClientOptions { cert_sha256: Some("zz".into()), ..opts() }).unwrap_err();
        assert!(err.to_string().contains("empreinte"), "{err}");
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

    #[test]
    fn source_address_is_the_local_route_unless_a_proxy_is_set() {
        let lo: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(local_source(lo, 443), Some(lo));
        let none = |_: &str| None;
        assert!(!proxy_configured(none));
        assert!(!proxy_configured(|_: &str| Some(std::ffi::OsString::new())), "variable vide");
        assert!(proxy_configured(|k: &str| (k == "https_proxy").then(|| "http://proxy:3128".into())));
    }
}
