//! Transport Streamable HTTP : boucle locale uniquement et jeton porteur obligatoire.
use std::net::SocketAddr;

use axum::{
    Router,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::Response,
};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use tokio_util::sync::CancellationToken;

use super::OpnsenseMcp;
use crate::config::SecretString;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HttpConfigError {
    #[error("le mode HTTP exige MCP_HTTP_TOKEN (au moins 32 caractères)")]
    MissingToken,
    #[error(
        "MCP_HTTP_TOKEN trop prévisible (au moins {MIN_DISTINCT_CHARS} caractères distincts) : générer un jeton aléatoire, ex. openssl rand -hex 32"
    )]
    WeakToken,
    #[error("origine autorisée invalide {0:?} : attendu schéma://hôte[:port], ex. http://localhost:6274")]
    InvalidOrigin(String),
    #[error("adresse {0} refusée : le serveur détient les identifiants OPNsense et n'écoute qu'en boucle locale")]
    NonLoopback(SocketAddr),
}

/// Longueur minimale du jeton porteur.
const MIN_TOKEN_LEN: usize = 32;
/// Nombre minimal de caractères distincts (rejette « aaaa… », « 1234… » répétés).
const MIN_DISTINCT_CHARS: usize = 10;

/// Vérifie les garde-fous avant d'ouvrir le port et renvoie le jeton validé.
pub fn validate(bind: SocketAddr, token: Option<&SecretString>) -> Result<&SecretString, HttpConfigError> {
    if !bind.ip().is_loopback() {
        return Err(HttpConfigError::NonLoopback(bind));
    }
    let t = token.filter(|t| t.expose().len() >= MIN_TOKEN_LEN).ok_or(HttpConfigError::MissingToken)?;
    let distinct: std::collections::BTreeSet<char> = t.expose().chars().collect();
    if distinct.len() < MIN_DISTINCT_CHARS {
        return Err(HttpConfigError::WeakToken);
    }
    Ok(t)
}

/// Vérifie la forme des origines navigateur autorisées (`schéma://hôte[:port]`, sans chemin).
pub fn validate_origins(origins: &[String]) -> Result<(), HttpConfigError> {
    for o in origins {
        let ok = url::Url::parse(o).is_ok_and(|u| {
            matches!(u.scheme(), "http" | "https")
                && u.host().is_some()
                && u.username().is_empty()
                && u.path() == "/"
                && u.query().is_none()
                && u.fragment().is_none()
        }) && !o.ends_with('/');
        if !ok {
            return Err(HttpConfigError::InvalidOrigin(o.clone()));
        }
    }
    Ok(())
}

/// Comparaison en temps constant (indépendante de la position du premier octet différent).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn require_token(State(token): State<SecretString>, req: Request, next: Next) -> Result<Response, StatusCode> {
    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default();
    if constant_time_eq(presented.as_bytes(), token.expose().as_bytes()) {
        Ok(next.run(req).await)
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

/// Routeur `/mcp` protégé par jeton. L'en-tête `Origin`, s'il est présent, doit figurer dans `allowed_origins`
/// (exigence MUST du transport Streamable HTTP) ; une liste vide refuse toute requête venant d'un navigateur.
pub fn router(server: OpnsenseMcp, token: SecretString, allowed_origins: &[String], ct: CancellationToken) -> Router {
    let config = StreamableHttpServerConfig::default()
        .with_allowed_origins(allowed_origins.iter().cloned())
        .enforce_origin_validation()
        .with_cancellation_token(ct);
    let service =
        StreamableHttpService::new(move || Ok(server.for_session()), LocalSessionManager::default().into(), config);
    Router::new().route_service("/mcp", service).layer(middleware::from_fn_with_state(token, require_token))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guards() {
        let token = SecretString::new("0123456789abcdef".repeat(2));
        assert!(validate("127.0.0.1:8765".parse().unwrap(), Some(&token)).is_ok());
        assert!(validate("[::1]:8765".parse().unwrap(), Some(&token)).is_ok());
        assert_eq!(
            validate("0.0.0.0:8765".parse().unwrap(), Some(&token)),
            Err(HttpConfigError::NonLoopback("0.0.0.0:8765".parse().unwrap()))
        );
        assert_eq!(validate("127.0.0.1:1".parse().unwrap(), None), Err(HttpConfigError::MissingToken));
        let short = SecretString::new("short");
        assert_eq!(validate("127.0.0.1:1".parse().unwrap(), Some(&short)), Err(HttpConfigError::MissingToken));
        let weak = SecretString::new("ab".repeat(20));
        assert_eq!(validate("127.0.0.1:1".parse().unwrap(), Some(&weak)), Err(HttpConfigError::WeakToken));
    }

    #[test]
    fn origins_must_be_bare_http_origins() {
        assert!(validate_origins(&["http://localhost:6274".into(), "https://app.example".into()]).is_ok());
        for bad in ["localhost:6274", "http://localhost:6274/", "http://h/path", "ftp://h", "*", "http://u@h"] {
            assert_eq!(validate_origins(&[bad.to_owned()]), Err(HttpConfigError::InvalidOrigin(bad.into())), "{bad}");
        }
    }

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }
}
