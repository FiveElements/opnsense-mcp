use serde_json::{Value, json};

use crate::{backup::BackupError, opnsense::ApiError};

#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error(transparent)]
    Api(#[from] ApiError),
    #[error("sauvegarde préalable impossible, écriture annulée: {0}")]
    Backup(#[from] BackupError),
    #[error("écritures désactivées : relancer le serveur avec OPNSENSE_ALLOW_WRITES=true (ou 1)")]
    WritesDisabled,
    #[error("le type {0} est en lecture seule")]
    ReadOnlyKind(&'static str),
    #[error("{kind} {uuid} introuvable")]
    NotFound { kind: &'static str, uuid: String },
    #[error("action annulée : l'utilisateur n'a pas confirmé")]
    Declined,
    #[error("confirmation utilisateur impossible ({0}) : action refusée par sécurité")]
    ConfirmationUnavailable(String),
    /// Confirmation transmise à l'humain hors de cet appel : rien n'a été modifié, l'appel sera rejoué avec sa réponse.
    #[error("confirmation demandée à l'utilisateur : aucune modification effectuée, relancer l'appel avec sa réponse")]
    ConfirmationPending,
    #[error("paramètre invalide: {0}")]
    InvalidInput(String),
    /// L'application des modifications en attente a échoué : la sauvegarde de référence (prise avant la
    /// première modification non appliquée) est citée pour un éventuel retour arrière.
    #[error("échec de l'application de {kind} : {message}{}", reference_hint(reference.as_deref()))]
    ApplyFailed {
        kind: &'static str,
        message: String,
        /// Erreur OPNsense d'origine (validations comprises), si elle existe.
        api: Option<Value>,
        reference: Option<String>,
    },
    /// Endpoint d'un plugin absent (HTTP 404) : le plugin n'est pas installé sur l'instance.
    #[error(
        "{kind} : le module « {module} » ne répond pas (HTTP 404) — plugin {package} non installé ? L'installer depuis System > Firmware > Plugins, ou ne pas utiliser ce type"
    )]
    ModuleMissing { kind: &'static str, module: &'static str, package: String },
    #[error("{0}")]
    Unexpected(String),
}

fn reference_hint(reference: Option<&str>) -> String {
    match reference {
        Some(file) => format!(
            " — sauvegarde de référence (état avant les modifications en attente) : {file}, à restaurer via la console ou la GUI si besoin"
        ),
        None => " — aucune sauvegarde de référence connue pour ces modifications (faites hors de ce processus ?) : utiliser l'historique System > Configuration > History d'OPNsense".into(),
    }
}

impl ServiceError {
    pub fn to_json(&self) -> Value {
        match self {
            ServiceError::Api(api) => api.to_json(),
            ServiceError::ApplyFailed { api, reference, .. } => {
                let mut v = json!({ "error": self.to_string(), "reference_backup": reference });
                if let (Some(Value::Object(src)), Some(o)) = (api, v.as_object_mut()) {
                    for (k, val) in src.iter().filter(|(k, _)| k.as_str() != "error") {
                        o.insert(k.clone(), val.clone());
                    }
                }
                v
            }
            other => json!({ "error": other.to_string() }),
        }
    }
}
