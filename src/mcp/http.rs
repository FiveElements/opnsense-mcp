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
    #[error("adresse {0} refusée : le serveur détient les identifiants OPNsense et n'écoute qu'en boucle locale")]
    NonLoopback(SocketAddr),
}

/// Vérifie les garde-fous avant d'ouvrir le port.
/// Vérifie les garde-fous et renvoie le jeton validé.
pub fn validate(bind: SocketAddr, token: Option<&SecretString>) -> Result<&SecretString, HttpConfigError> {
    if !bind.ip().is_loopback() {
        return Err(HttpConfigError::NonLoopback(bind));
    }
    match token {
        Some(t) if t.expose().len() >= 32 => Ok(t),
        _ => Err(HttpConfigError::MissingToken),
    }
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

/// Routeur `/mcp` protégé par jeton.
pub fn router(server: OpnsenseMcp, token: SecretString, ct: CancellationToken) -> Router {
    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        LocalSessionManager::default().into(),
        StreamableHttpServerConfig::default().with_cancellation_token(ct),
    );
    Router::new().route_service("/mcp", service).layer(middleware::from_fn_with_state(token, require_token))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guards() {
        let token = SecretString::new("x".repeat(32));
        assert!(validate("127.0.0.1:8765".parse().unwrap(), Some(&token)).is_ok());
        assert!(validate("[::1]:8765".parse().unwrap(), Some(&token)).is_ok());
        assert_eq!(
            validate("0.0.0.0:8765".parse().unwrap(), Some(&token)),
            Err(HttpConfigError::NonLoopback("0.0.0.0:8765".parse().unwrap()))
        );
        assert_eq!(validate("127.0.0.1:1".parse().unwrap(), None), Err(HttpConfigError::MissingToken));
        let short = SecretString::new("short");
        assert_eq!(validate("127.0.0.1:1".parse().unwrap(), Some(&short)), Err(HttpConfigError::MissingToken));
    }

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }
}
