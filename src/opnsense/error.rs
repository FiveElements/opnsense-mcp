use std::collections::BTreeMap;

use serde_json::Value;

/// Erreurs d'accès à l'API. Les messages sont destinés à l'agent : précis, sans secret.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("connexion à OPNsense impossible: {0}")]
    Transport(String),
    #[error("authentification refusée par OPNsense (HTTP {0}) : vérifier la clé API et ses privilèges")]
    Unauthorized(u16),
    #[error("OPNsense a répondu HTTP {status}: {message}")]
    Http { status: u16, message: String },
    #[error("réponse OPNsense illisible: {0}")]
    Decode(String),
    #[error("{}", rejected_message(result, validations))]
    Rejected {
        /// Valeur du champ `result` / `status` (ex. `failed`).
        result: String,
        /// Erreurs de validation par champ, transmises telles quelles (P3).
        validations: BTreeMap<String, String>,
    },
    #[error("{0}")]
    InvalidPath(String),
}

fn rejected_message(result: &str, validations: &BTreeMap<String, String>) -> String {
    if validations.is_empty() {
        format!("OPNsense a rejeté l'opération (result={result})")
    } else {
        let details: Vec<String> = validations.iter().map(|(k, v)| format!("{k}: {v}")).collect();
        format!("OPNsense a rejeté l'opération (result={result}) — {}", details.join("; "))
    }
}

impl ApiError {
    /// Applique `f` à chaque texte libre de l'erreur (messages, validations) ; sert au masquage des secrets.
    pub fn map_text(self, f: impl Fn(&str) -> String) -> ApiError {
        match self {
            ApiError::Transport(m) => ApiError::Transport(f(&m)),
            ApiError::Unauthorized(s) => ApiError::Unauthorized(s),
            ApiError::Http { status, message } => ApiError::Http { status, message: f(&message) },
            ApiError::Decode(m) => ApiError::Decode(f(&m)),
            ApiError::Rejected { result, validations } => ApiError::Rejected {
                result: f(&result),
                validations: validations.into_iter().map(|(k, v)| (f(&k), f(&v))).collect(),
            },
            ApiError::InvalidPath(m) => ApiError::InvalidPath(f(&m)),
        }
    }

    /// Représentation structurée pour le client MCP.
    pub fn to_json(&self) -> Value {
        match self {
            ApiError::Rejected { result, validations } => serde_json::json!({
                "error": self.to_string(),
                "result": result,
                "validations": validations,
            }),
            other => serde_json::json!({ "error": other.to_string() }),
        }
    }
}
