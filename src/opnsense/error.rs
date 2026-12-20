use std::collections::BTreeMap;

use serde_json::Value;

/// Erreurs d'accès à l'API. Les messages sont destinés à l'agent : précis, sans secret.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    /// Erreur de configuration ou de construction de la requête : rien n'est parti vers OPNsense.
    #[error("connexion à OPNsense impossible: {0}")]
    Transport(String),
    /// Connexion TCP/TLS impossible : la requête n'a pas atteint OPNsense (écriture certainement non faite).
    #[error("connexion à OPNsense impossible (requête non envoyée): {0}")]
    Connect(String),
    /// Requête envoyée mais réponse perdue (délai dépassé, corps interrompu) : une écriture a pu avoir lieu.
    #[error("échange avec OPNsense interrompu, issue inconnue: {0}")]
    Interrupted(String),
    #[error("authentification refusée par OPNsense (HTTP {0}) : vérifier la clé API et ses privilèges")]
    Unauthorized(u16),
    #[error("OPNsense a répondu HTTP {status}: {message}")]
    Http { status: u16, message: String },
    #[error("réponse OPNsense illisible: {0}")]
    Decode(String),
    /// Bug d'OPNsense 26.7 : au-delà d'environ 64 Ko, le corps chunked arrive corrompu (`error decoding response body`,
    /// JSON tronqué). `received` : octets reçus avant l'erreur.
    #[error(
        "réponse > 64 Ko corrompue par OPNsense, paginer ou utiliser api_search (rows d'api_search, pages servies en POST ; limit d'api_get pour un journal : rowCount/current d'api_get sont ignorés en GET par la plupart des recherches ; {received} octets reçus : {detail})"
    )]
    Oversized { received: usize, detail: String },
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
            ApiError::Connect(m) => ApiError::Connect(f(&m)),
            ApiError::Interrupted(m) => ApiError::Interrupted(f(&m)),
            ApiError::Unauthorized(s) => ApiError::Unauthorized(s),
            ApiError::Http { status, message } => ApiError::Http { status, message: f(&message) },
            ApiError::Decode(m) => ApiError::Decode(f(&m)),
            ApiError::Oversized { received, detail } => ApiError::Oversized { received, detail: f(&detail) },
            ApiError::Rejected { result, validations } => ApiError::Rejected {
                result: f(&result),
                validations: validations.into_iter().map(|(k, v)| (f(&k), f(&v))).collect(),
            },
            ApiError::InvalidPath(m) => ApiError::InvalidPath(f(&m)),
        }
    }

    /// Après un POST d'écriture : l'issue est inconnue (OPNsense a pu enregistrer la modification).
    ///
    /// Délai dépassé, corps de réponse interrompu, réponse trop volumineuse ou illisible, et 502/503/504
    /// (émis par un éventuel mandataire, sans rien dire de ce qu'a fait OPNsense derrière lui).
    /// Ne sont **pas** indéterminés : l'échec de connexion (rien n'est parti), la configuration invalide
    /// et tout refus explicite d'OPNsense (validations, 4xx, 500).
    pub fn is_indeterminate(&self) -> bool {
        match self {
            ApiError::Interrupted(_) | ApiError::Decode(_) | ApiError::Oversized { .. } => true,
            ApiError::Http { status, .. } => matches!(status, 502..=504),
            _ => false,
        }
    }

    /// Message pour une lecture : l'issue d'un GET n'est jamais « inconnue » (aucun effet), l'échec est simple.
    pub fn read_message(&self) -> String {
        match self {
            ApiError::Interrupted(m) => {
                format!("lecture interrompue (aucune modification, nouvel essai possible): {m}")
            }
            other => other.to_string(),
        }
    }

    /// Représentation structurée d'un échec de lecture : jamais `indeterminate` (drapeau réservé aux écritures).
    pub fn to_read_json(&self) -> Value {
        match self {
            ApiError::Rejected { .. } => {
                let mut v = self.to_json();
                v["error"] = Value::String(self.read_message());
                v
            }
            other => serde_json::json!({ "error": other.read_message() }),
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
            other if other.is_indeterminate() => {
                serde_json::json!({ "error": other.to_string(), "indeterminate": true })
            }
            other => serde_json::json!({ "error": other.to_string() }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indeterminate_classification() {
        assert!(ApiError::Interrupted("timeout".into()).is_indeterminate());
        assert!(ApiError::Decode("réponse trop volumineuse".into()).is_indeterminate());
        for status in [502, 503, 504] {
            assert!(ApiError::Http { status, message: String::new() }.is_indeterminate(), "{status}");
        }
        assert!(!ApiError::Http { status: 500, message: String::new() }.is_indeterminate());
        assert!(!ApiError::Http { status: 400, message: String::new() }.is_indeterminate());
        assert!(!ApiError::Connect("refused".into()).is_indeterminate(), "rien n'est parti");
        assert!(!ApiError::Transport("CA invalide".into()).is_indeterminate());
        assert!(!ApiError::Unauthorized(403).is_indeterminate());
        assert!(!ApiError::Rejected { result: "failed".into(), validations: BTreeMap::new() }.is_indeterminate());
        assert_eq!(ApiError::Interrupted("x".into()).to_json()["indeterminate"], true);
    }

    #[test]
    fn read_failures_are_never_indeterminate() {
        for e in [
            ApiError::Interrupted("timeout".into()),
            ApiError::Decode("eof".into()),
            ApiError::Oversized { received: 70_000, detail: "error decoding response body".into() },
            ApiError::Http { status: 504, message: String::new() },
        ] {
            let v = e.to_read_json();
            assert!(v.get("indeterminate").is_none(), "{v}");
            assert!(!v["error"].as_str().unwrap().contains("issue inconnue"), "{v}");
        }
    }

    #[test]
    fn oversized_message_is_actionable() {
        let e = ApiError::Oversized { received: 65_536, detail: "error decoding response body".into() };
        let msg = e.to_string();
        assert!(msg.starts_with("réponse > 64 Ko corrompue par OPNsense, paginer ou utiliser api_search"), "{msg}");
        assert!(e.is_indeterminate(), "après un POST, la réponse est perdue");
    }
}
