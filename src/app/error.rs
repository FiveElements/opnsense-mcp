use serde_json::{Value, json};

use crate::{backup::BackupError, opnsense::ApiError};

#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error(transparent)]
    Api(#[from] ApiError),
    #[error("sauvegarde préalable impossible, écriture annulée: {0}")]
    Backup(#[from] BackupError),
    #[error("écritures désactivées : relancer le serveur avec OPNSENSE_ALLOW_WRITES=1")]
    WritesDisabled,
    #[error("le type {0} est en lecture seule")]
    ReadOnlyKind(&'static str),
    #[error("{kind} {uuid} introuvable")]
    NotFound { kind: &'static str, uuid: String },
    #[error("action annulée : l'utilisateur n'a pas confirmé")]
    Declined,
    #[error("confirmation utilisateur impossible ({0}) : action refusée par sécurité")]
    ConfirmationUnavailable(String),
    #[error("paramètre invalide: {0}")]
    InvalidInput(String),
    #[error("{0}")]
    Unexpected(String),
}

impl ServiceError {
    pub fn to_json(&self) -> Value {
        match self {
            ServiceError::Api(api) => api.to_json(),
            other => json!({ "error": other.to_string() }),
        }
    }
}
