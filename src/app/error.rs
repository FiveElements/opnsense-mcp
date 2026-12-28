use serde_json::{Value, json};

use super::changeset::{ApplyReport, ChangesetState, RollbackStatus};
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
    /// Question posée sans réponse de l'humain dans le délai : distinct d'un client incapable de confirmer.
    #[error(
        "pas de réponse de l'utilisateur à la confirmation dans le délai ({secs} s) : rien n'a été modifié ; une acceptation tardive du dialogue est sans effet, relancer l'appel pour reposer la question"
    )]
    ConfirmationTimeout { secs: u64 },
    /// Confirmation transmise à l'humain hors de cet appel : rien n'a été modifié, l'appel sera rejoué avec sa réponse.
    #[error("confirmation demandée à l'utilisateur : aucune modification effectuée, relancer l'appel avec sa réponse")]
    ConfirmationPending,
    #[error("paramètre invalide: {0}")]
    InvalidInput(String),
    /// Collection lue partiellement (lignes ≠ total, ou total absent) : empreinte impossible.
    #[error(
        "lecture incomplète de {kind} ({detail}) : contrôle de dérive impossible, opération refusée sans rien écrire"
    )]
    IncompleteListing { kind: &'static str, detail: String },
    /// La configuration gouvernée a changé hors de ce processus depuis la première écriture non appliquée.
    #[error(
        "apply de {kind} refusé (refused_stale) : la configuration a changé hors de ce MCP depuis la première écriture non appliquée ; rien n'a été écrit ni chargé. Vérifier (search/get), puis relancer apply avec accept_drift=true pour charger aussi ces changements"
    )]
    Stale { kind: &'static str, report: Box<ApplyReport> },
    /// Réponse perdue après un POST d'écriture et relecture non concluante.
    #[error(
        "{kind} {action} : réponse d'OPNsense perdue ({message}) et relecture non concluante ({detail}) : l'écriture a peut-être eu lieu. Aucun nouvel essai automatique : vérifier avec get/search"
    )]
    Indeterminate { kind: &'static str, action: &'static str, message: String, detail: String },
    /// Réponse perdue après un POST d'écriture, mais la relecture montre que rien n'a été enregistré.
    #[error(
        "{kind} {action} non enregistré (vérifié par relecture après « {message} ») : aucune modification, un nouvel essai est possible"
    )]
    NotApplied { kind: &'static str, action: &'static str, message: String },
    /// L'application des modifications en attente (ou un lot) a échoué : état final, mutations, rollback et
    /// sauvegarde de référence (prise avant la première modification non appliquée) sont rapportés.
    #[error("échec de l'application de {kind} ({}) : {message}{}", state.as_str(), reference_hint(reference.as_deref()))]
    ApplyFailed {
        kind: &'static str,
        message: String,
        /// Erreur OPNsense d'origine (validations comprises), si elle existe.
        api: Option<Box<Value>>,
        reference: Option<String>,
        state: ChangesetState,
        report: Box<ApplyReport>,
    },
    /// Une opération d'un lot (outil `batch`) a échoué : les écritures du lot déjà faites sont défaites, rien n'est
    /// appliqué. Les écritures en attente d'avant le lot sont conservées.
    #[error(
        "lot interrompu à l'opération {index}/{total} : {message} — {}{}",
        batch_state(report),
        reference_hint(reference.as_deref())
    )]
    BatchFailed {
        index: usize,
        total: usize,
        message: String,
        /// Code de l'erreur d'origine.
        cause: &'static str,
        /// Erreur OPNsense d'origine (validations comprises), si elle existe.
        api: Option<Box<Value>>,
        reference: Option<String>,
        state: ChangesetState,
        report: Box<ApplyReport>,
    },
    /// Endpoint d'un plugin absent (HTTP 404) : le plugin n'est pas installé sur l'instance.
    #[error(
        "{kind} : le module « {module} » ne répond pas (HTTP 404) — plugin {package} non installé ? L'installer depuis System > Firmware > Plugins, ou ne pas utiliser ce type"
    )]
    ModuleMissing { kind: &'static str, module: &'static str, package: String },
    /// Échec d'un appel à l'API sur un chemin donné (lectures génériques, actions, services) ; erreur déjà masquée.
    #[error("{path} : {source}")]
    ApiAt { path: String, source: ApiError },
    /// Action qui recharge pf en échec, puis API injoignable à la sonde : l'action (et le rechargement) a pu avoir lieu.
    /// L'erreur d'origine garde son `indeterminate` ; la sauvegarde à restaurer est donnée à part.
    #[error("{path} : {source} ; {restore}")]
    ActionUnreachable { path: String, source: ApiError, restore: String },
    /// Panic pendant l'opération (bogue) : réponse générique, le détail n'est que journalisé.
    #[error(
        "opération interrompue par une erreur interne du serveur : état inconnu, une écriture a pu avoir lieu ; vérifier avec search/get (et pending_targets) avant toute reprise"
    )]
    Interrupted,
    /// Lecture coûteuse abandonnée après son délai (recherche bornée, ex. alertes IDS) : rien n'a été modifié.
    #[error("{path} : lecture abandonnée après {secs} s (OPNsense trop lent) ; {hint}")]
    ReadTimeout { path: String, secs: u64, hint: &'static str },
    /// Apply refusé avant toute écriture : il couperait certainement l'accès à l'API (contrôle anti-lockout).
    #[error("{0}")]
    LockoutRefused(String),
    /// L'objet a changé entre la question posée à l'humain et l'écriture : rien n'est écrit.
    #[error(
        "{kind} {uuid} a changé pendant la confirmation ({detail}) : rien n'a été modifié, relancer pour confirmer le nouvel état"
    )]
    ConcurrentModification { kind: &'static str, uuid: String, detail: String },
    /// Service dont l'arrêt ou le redémarrage peut couper l'administration ou la journalisation.
    #[error("{0}")]
    ProtectedService(String),
    /// Une autre écriture tient le verrou d'écriture (confirmation en attente…) au-delà du délai d'attente.
    #[error("une autre écriture est en cours (confirmation en attente ?) : rien n'a été modifié, relancer plus tard")]
    Busy,
    /// La requête MCP a été annulée avant tout effet.
    #[error("requête annulée par le client avant toute modification")]
    Cancelled,
    #[error("{0}")]
    Unexpected(String),
}

/// Écritures d'un lot interrompu enregistrées avant l'arrêt (réussies ou d'issue inconnue), et parmi elles celles que
/// le rollback a défaites.
fn batch_counts(report: &ApplyReport) -> (usize, usize) {
    let undone = report
        .mutations
        .iter()
        .filter(|m| m.rollback.as_ref().is_some_and(|r| r.status == RollbackStatus::RolledBack))
        .count();
    (report.mutations.len(), undone)
}

/// État exact d'un lot interrompu : écritures faites, défaites, laissées en place.
fn batch_state(report: &ApplyReport) -> String {
    let (written, undone) = batch_counts(report);
    if written == 0 {
        "aucune écriture du lot n'avait eu lieu : rien n'a été modifié, rien n'est appliqué".into()
    } else if undone >= written {
        format!(
            "les {written} écriture(s) du lot déjà faites ont été défaites (état d'avant le lot), rien n'est appliqué"
        )
    } else {
        format!(
            "ROLLBACK INCOMPLET du lot : {written} écriture(s) faite(s), {undone} défaite(s), {} NON défaite(s) : toujours dans config.xml et en attente (un apply les chargerait), voir mutations[].rollback ; rien n'est appliqué",
            written - undone
        )
    }
}

/// Sortie d'un lot dont le rollback est incomplet : défaire, jamais appliquer (l'apply chargerait les écritures
/// restantes).
fn batch_next_step(report: &ApplyReport, not_rolled_back: usize) -> Option<String> {
    if not_rolled_back == 0 {
        return None;
    }
    let kind = report
        .mutations
        .iter()
        .find(|m| m.rollback.as_ref().is_none_or(|r| r.status != RollbackStatus::RolledBack))?
        .kind;
    Some(format!(
        "NE PAS appeler apply : il chargerait les {not_rolled_back} écriture(s) non défaite(s). Les défaire avec apply(kind=\"{kind}\", rollback_pending=true) (confirmation de l'utilisateur ; défait aussi les écritures en attente d'avant le lot sur cette cible), puis vérifier avec search/get"
    ))
}

fn reference_hint(reference: Option<&str>) -> String {
    match reference {
        Some(file) => format!(
            " — sauvegarde de référence (état avant les modifications en attente) : {file}, à restaurer via la console ou la GUI si besoin"
        ),
        None => " — aucune sauvegarde de référence connue pour ces modifications (faites hors de ce processus ?) : utiliser l'historique System > Configuration > History d'OPNsense".into(),
    }
}

/// Ajoute les champs du compte rendu (mutations, dérive, diff…) à un objet d'erreur.
fn merge_report(v: &mut Value, report: &ApplyReport) {
    if let (Ok(Value::Object(src)), Some(o)) = (serde_json::to_value(report), v.as_object_mut()) {
        o.extend(src);
    }
}

impl ServiceError {
    /// Code stable de l'erreur (champ `code` des réponses d'erreur).
    pub fn code(&self) -> &'static str {
        match self {
            ServiceError::Api(_) | ServiceError::ApiAt { .. } => "api_error",
            ServiceError::ActionUnreachable { .. } => "api_unreachable",
            ServiceError::Interrupted => "interrupted",
            ServiceError::ReadTimeout { .. } => "read_timeout",
            ServiceError::Backup(_) => "backup_failed",
            ServiceError::WritesDisabled => "writes_disabled",
            ServiceError::ReadOnlyKind(_) => "read_only_kind",
            ServiceError::NotFound { .. } => "not_found",
            ServiceError::Declined => "declined",
            ServiceError::ConfirmationUnavailable(_) => "confirmation_unavailable",
            ServiceError::ConfirmationTimeout { .. } => "confirmation_timeout",
            ServiceError::ConfirmationPending => "confirmation_pending",
            ServiceError::InvalidInput(_) => "invalid_input",
            ServiceError::IncompleteListing { .. } => "incomplete_listing",
            ServiceError::Stale { .. } => "refused_stale",
            ServiceError::Indeterminate { .. } => "indeterminate",
            ServiceError::NotApplied { .. } => "not_applied",
            ServiceError::ApplyFailed { .. } => "apply_failed",
            ServiceError::BatchFailed { .. } => "batch_failed",
            ServiceError::ModuleMissing { .. } => "module_missing",
            ServiceError::LockoutRefused(_) => "lockout_refused",
            ServiceError::ConcurrentModification { .. } => "concurrent_modification",
            ServiceError::ProtectedService(_) => "protected_service",
            ServiceError::Busy => "busy",
            ServiceError::Cancelled => "cancelled",
            ServiceError::Unexpected(_) => "unexpected",
        }
    }

    /// Échec d'une lecture (search, get, api_get…) : jamais `indeterminate`, drapeau réservé aux écritures dont la
    /// réponse est perdue. Une lecture qui échoue est un échec simple, sans effet, qu'on peut relancer.
    pub fn to_read_json(&self) -> Value {
        self.with_code(self.read_json_body())
    }

    /// Représentation structurée pour le client MCP : toujours un champ `code` (voir [`Self::code`]), aussi pour
    /// `api_error`, `apply_failed`, `refused_stale` et `indeterminate`, pour que l'agent n'ait pas à lire le message.
    pub fn to_json(&self) -> Value {
        self.with_code(self.json_body())
    }

    /// Ajoute `code` s'il manque (un code déjà posé, ex. `batch_failed`, est conservé).
    fn with_code(&self, mut v: Value) -> Value {
        if let Some(o) = v.as_object_mut() {
            o.entry("code").or_insert_with(|| json!(self.code()));
        }
        v
    }

    fn read_json_body(&self) -> Value {
        match self {
            ServiceError::Api(api) => api.to_read_json(),
            ServiceError::ApiAt { path, source } => {
                let mut v = source.to_read_json();
                if let Some(o) = v.as_object_mut() {
                    o.insert("path".into(), json!(path));
                }
                v
            }
            ServiceError::Interrupted => json!({
                "error": "lecture interrompue par une erreur interne du serveur : aucune modification, nouvel essai possible"
            }),
            other => {
                let mut v = other.to_json();
                if let Some(o) = v.as_object_mut() {
                    o.remove("indeterminate");
                }
                v
            }
        }
    }

    fn json_body(&self) -> Value {
        match self {
            ServiceError::Api(api) => api.to_json(),
            ServiceError::ApiAt { path, source } => {
                let mut v = source.to_json();
                if let Some(o) = v.as_object_mut() {
                    o.insert("path".into(), json!(path));
                    o.insert("error".into(), json!(self.to_string()));
                }
                v
            }
            ServiceError::ApplyFailed { api, reference, state, report, .. } => {
                let mut v =
                    json!({ "error": self.to_string(), "status": state.as_str(), "reference_backup": reference });
                if let (Some(Value::Object(src)), Some(o)) = (api.as_deref(), v.as_object_mut()) {
                    for (k, val) in src.iter().filter(|(k, _)| k.as_str() != "error") {
                        o.insert(k.clone(), val.clone());
                    }
                }
                merge_report(&mut v, report);
                v
            }
            ServiceError::ActionUnreachable { path, source, restore } => {
                let mut v = source.to_json();
                if let Some(o) = v.as_object_mut() {
                    o.insert("error".into(), json!(self.to_string()));
                    o.insert("status".into(), json!("api_unreachable"));
                    o.insert("path".into(), json!(path));
                    o.insert("restore".into(), json!(restore));
                }
                v
            }
            ServiceError::Interrupted => json!({ "error": self.to_string(), "indeterminate": true }),
            ServiceError::BatchFailed { index, cause, api, reference, state, report, .. } => {
                let (written, undone) = batch_counts(report);
                let mut v = json!({
                    "error": self.to_string(),
                    "code": "batch_failed",
                    "status": state.as_str(),
                    "failed_index": index,
                    "cause": cause,
                    "written": written,
                    "rolled_back": undone,
                    "not_rolled_back": written.saturating_sub(undone),
                    "order": "opérations exécutées dans l'ordre donné ; mutations[] dans cet ordre (index = rang de l'opération) ; rollback en ordre inverse",
                    "reference_backup": reference,
                });
                if let (Some(Value::Object(src)), Some(o)) = (api.as_deref(), v.as_object_mut()) {
                    for (k, val) in src.iter().filter(|(k, _)| !matches!(k.as_str(), "error" | "code" | "status")) {
                        o.insert(k.clone(), val.clone());
                    }
                }
                merge_report(&mut v, report);
                if let Some(o) = v.as_object_mut() {
                    // Opération en échec d'issue inconnue : même drapeau de premier niveau que les écritures unitaires.
                    if *cause == "indeterminate" {
                        o.insert("indeterminate".into(), json!(true));
                    }
                    if let Some(step) = batch_next_step(report, written.saturating_sub(undone)) {
                        o.insert("next_step".into(), json!(step));
                    }
                }
                v
            }
            ServiceError::Stale { report, .. } => {
                let mut v = json!({ "error": self.to_string(), "status": ChangesetState::RefusedStale.as_str() });
                merge_report(&mut v, report);
                v
            }
            ServiceError::Indeterminate { .. } => {
                json!({ "error": self.to_string(), "status": ChangesetState::Indeterminate.as_str(), "indeterminate": true })
            }
            other => json!({ "error": other.to_string(), "code": other.code() }),
        }
    }
}
