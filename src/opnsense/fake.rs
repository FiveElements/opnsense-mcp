//! Faux OPNsense en mémoire pour les tests unitaires de la couche applicative.
use std::{collections::HashMap, sync::Mutex};

use async_trait::async_trait;
use serde_json::Value;

use super::{ApiError, ApiPath, OpnsenseApi, outcome};

#[derive(Debug, Clone, PartialEq)]
pub struct Call {
    pub method: &'static str,
    pub path: String,
    pub body: Option<Value>,
}

/// Réponses programmées par chemin exact ; enregistre tous les appels.
#[derive(Default)]
pub struct FakeApi {
    responses: Mutex<HashMap<String, Result<Value, String>>>,
    pub calls: Mutex<Vec<Call>>,
    endpoint: Option<(String, u16)>,
}

impl FakeApi {
    pub fn new() -> Self {
        Self::default()
    }
    /// Hôte et port de l'API vus par ce client (contrôle anti-lockout).
    pub fn at(mut self, host: &str, port: u16) -> Self {
        self.endpoint = Some((host.into(), port));
        self
    }
    pub fn on(self, path: &str, response: Value) -> Self {
        self.responses.lock().unwrap().insert(path.into(), Ok(response));
        self
    }
    /// Reprogramme une réponse sur un faux déjà partagé (simule un changement concurrent).
    pub fn set(&self, path: &str, response: Value) {
        self.responses.lock().unwrap().insert(path.into(), Ok(response));
    }
    pub fn on_error(self, path: &str, message: &str) -> Self {
        self.responses.lock().unwrap().insert(path.into(), Err(message.into()));
        self
    }
    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
    pub fn paths(&self) -> Vec<String> {
        self.calls().into_iter().map(|c| format!("{} {}", c.method, c.path)).collect()
    }
    fn respond(&self, method: &'static str, path: &ApiPath, body: Option<&Value>) -> Result<Value, ApiError> {
        let key = path.to_string();
        self.calls.lock().unwrap().push(Call { method, path: key.clone(), body: body.cloned() });
        match self.responses.lock().unwrap().get(&key) {
            Some(Ok(v)) => {
                outcome::check(v)?;
                Ok(v.clone())
            }
            Some(Err(m)) => Err(ApiError::Transport(m.clone())),
            None => Err(ApiError::Http { status: 404, message: format!("pas de réponse programmée pour {key}") }),
        }
    }
}

#[async_trait]
impl OpnsenseApi for FakeApi {
    async fn get(&self, path: &ApiPath) -> Result<Value, ApiError> {
        self.respond("GET", path, None)
    }
    async fn post(&self, path: &ApiPath, body: Option<&Value>) -> Result<Value, ApiError> {
        self.respond("POST", path, body)
    }
    async fn download(&self, path: &ApiPath) -> Result<Vec<u8>, ApiError> {
        self.respond("GET", path, None).map(|v| v.as_str().unwrap_or_default().as_bytes().to_vec())
    }
    fn endpoint(&self) -> Option<(String, u16)> {
        self.endpoint.clone()
    }
}
