use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub(crate) mod settings;

use serde::Serialize;
use serde_json::{Map, Value, json};
use tokio::sync::Mutex;

use super::{
    Confirmation, Confirmer, ServiceError,
    changeset::{
        self, ApplyReport, CascadeChild, Changeset, ChangesetState, DriftItem, FingerprintReport, Mutation,
        MutationReport, MutationStatus, PendingTarget, Preimage, RollbackStatus, Snapshot, Verified, WriteAction,
        fetch_raw,
        fingerprint::{self, Expectations, read_total},
        revisions, rollback_all, verify_create, verify_delete, verify_toggle, verify_update,
    },
    progress::{EventLevel, NoProgress, ProgressSink, Steps},
};
use crate::{
    backup::{BackupRecord, BackupStore},
    domain::{
        actions::{self, ActionPolicy, ActionRisk},
        catalog::Catalog,
        item::{self, FieldChange},
        kinds::{Apply, Crud, CrudVerb, Endpoint3, KeyGen, KindId, KindSpec, Risk, ToggleMode},
        redact::Redactor,
    },
    opnsense::{ApiError, ApiPath, OpnsenseApi},
};

#[derive(Debug, Clone, Copy)]
pub struct ServicePolicy {
    pub allow_writes: bool,
    pub redact_pubkeys: bool,
}

/// Options de recherche.
#[derive(Debug, Clone, Default)]
pub struct SearchOptions {
    pub phrase: Option<String>,
    pub page: Option<u64>,
    pub rows: Option<u64>,
    /// Garde les champs vides (sinon omis pour économiser des tokens).
    pub full: bool,
    /// firewall.rule : quelles règles renvoyer.
    pub scope: RuleScope,
}

/// Portée d'une recherche de règles de pare-feu.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum RuleScope {
    /// Règles créées par l'utilisateur (modifiables)
    #[default]
    User,
    /// Règles générées par OPNsense (anti-lockout, bogons, default deny…) — lecture seule, utiles au diagnostic
    Automatic,
    /// Toutes
    All,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SearchPage {
    pub kind: &'static str,
    pub rows: Vec<Value>,
    pub total: u64,
    pub page: u64,
    pub rows_per_page: u64,
    /// Lignes de cette page masquées par le filtre `scope` (firewall.rule).
    #[serde(skip_serializing_if = "is_zero")]
    pub hidden_rows: u64,
    /// firewall.rule filtré par `scope` : plus de lignes que la limite de chargement (500) existent.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct WriteOutcome {
    pub kind: &'static str,
    pub action: &'static str,
    pub uuid: Option<String>,
    pub dry_run: bool,
    pub changes: Vec<FieldChange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup: Option<BackupRecord>,
    /// Sauvegarde prise avant la première modification non appliquée de ce service : c'est elle qu'il faut
    /// restaurer en cas d'échec (les sauvegardes suivantes contiennent déjà des modifications en attente).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference_backup: Option<BackupRecord>,
    /// Champs du patch ignorés (valeur masquée « <set> »/« <empty> » recopiée d'une lecture).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ignored_fields: Vec<String>,
    #[serde(skip_serializing_if = "Value::is_null")]
    pub response: Value,
    /// Réponse perdue puis écriture vérifiée par relecture, révision récente d'un autre compte…
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub next_step: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ApplyOutcome {
    pub kind: &'static str,
    pub status: &'static str,
    /// Sauvegarde prise juste avant l'application (contient déjà les modifications en attente).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup: Option<BackupRecord>,
    /// Sauvegarde prise avant la première modification non appliquée (point de retour arrière).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference_backup: Option<BackupRecord>,
    pub detail: String,
    /// Mutations, empreintes, dérive acceptée, cibles encore en attente, diff de configuration masqué.
    #[serde(flatten)]
    pub report: ApplyReport,
}

/// Options d'apply.
#[derive(Debug, Clone, Copy, Default)]
pub struct ApplyOptions {
    /// Charger aussi les changements faits hors de ce MCP depuis la première écriture non appliquée
    /// (sinon refus `refused_stale`). La dérive est montrée à l'humain dans la confirmation.
    pub accept_drift: bool,
}

/// Opération d'un lot transactionnel ([`OpnsenseService::transaction`]).
#[derive(Debug, Clone)]
pub enum BatchOp {
    Create { kind: KindId, item: Map<String, Value> },
    Update { kind: KindId, uuid: String, patch: Map<String, Value> },
    Delete { kind: KindId, uuid: String },
    Toggle { kind: KindId, uuid: String, enabled: Option<bool> },
}

impl BatchOp {
    pub fn kind(&self) -> KindId {
        match self {
            BatchOp::Create { kind, .. }
            | BatchOp::Update { kind, .. }
            | BatchOp::Delete { kind, .. }
            | BatchOp::Toggle { kind, .. } => *kind,
        }
    }
}

/// Écriture prête à envoyer (validée, confirmée), avec ce qu'il faut pour la vérifier et la défaire.
struct WriteOp {
    spec: &'static KindSpec,
    action: WriteAction,
    uuid: Option<String>,
    path: ApiPath,
    body: Option<Value>,
    /// Champs envoyés (vérification après réponse perdue).
    sent: Map<String, Value>,
    /// toggle : état demandé.
    enabled: Option<bool>,
    /// Objet brut avant écriture (update, toggle, delete). Jamais journalisé.
    preimage: Option<Value>,
    cascade: Vec<CascadeChild>,
}

enum Executed {
    Done {
        uuid: Option<String>,
        response: Value,
        note: Option<String>,
    },
    /// Écriture certainement non faite (refus, connexion impossible, ou réponse perdue puis vérifiée absente).
    Failed(ServiceError),
    /// Issue inconnue : enregistrée comme incertaine (le rollback la traite).
    Unknown {
        uuid: Option<String>,
        error: ServiceError,
    },
}

struct Committed {
    uuid: Option<String>,
    response: Value,
    warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
}

impl ServiceAction {
    fn as_str(self) -> &'static str {
        match self {
            ServiceAction::Start => "start",
            ServiceAction::Stop => "stop",
            ServiceAction::Restart => "restart",
        }
    }
}

/// Page d'une recherche générique (`api_search`).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ApiSearchPage {
    pub path: String,
    pub rows: Vec<Value>,
    pub total: u64,
    pub page: u64,
    pub rows_per_page: u64,
}

/// Résultat de l'outil `action`.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ActionOutcome {
    pub path: String,
    pub risk: ActionRisk,
    pub reason: String,
    pub method: &'static str,
    pub dry_run: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup: Option<BackupRecord>,
    #[serde(skip_serializing_if = "Value::is_null")]
    pub response: Value,
    /// Cibles d'apply ayant des écritures non appliquées (changesets) : une action qui recharge un service ou
    /// modifie la configuration peut les charger, ou faire apparaître une dérive au prochain apply.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pending_targets: Vec<PendingTarget>,
    pub next_step: String,
}

mod lockout;

/// Filtres de recherche au plus.
const MAX_FILTERS: usize = 16;
/// Paramètres réservés à la pagination (fixés par le serveur).
const RESERVED_FILTERS: &[&str] = &["current", "rowCount", "searchPhrase", "sort"];

/// Corps de recherche (`current`, `rowCount`, `searchPhrase`, filtres) en paramètres de requête d'un GET : scalaires
/// tels quels, listes en `clé[]` répétée (forme lue par PHP), `sort` vide omis.
fn query_pairs(body: &Value) -> Vec<(String, String)> {
    let scalar = |v: &Value| match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "1" } else { "0" }.to_owned()),
        _ => None,
    };
    let mut out = Vec::new();
    for (k, v) in body.as_object().into_iter().flatten() {
        match v {
            Value::Array(items) => out.extend(items.iter().filter_map(scalar).map(|s| (format!("{k}[]"), s))),
            other => out.extend(scalar(other).map(|s| (k.clone(), s))),
        }
    }
    out
}

/// Filtres d'`api_search` : noms simples, valeurs scalaires ou listes de scalaires, sans écraser la pagination.
fn check_filters(filters: &Map<String, Value>) -> Result<(), ServiceError> {
    if filters.len() > MAX_FILTERS {
        return Err(ServiceError::InvalidInput(format!("{MAX_FILTERS} filtres au plus")));
    }
    for (k, v) in filters {
        let name_ok = !k.is_empty()
            && k.len() <= 64
            && k.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
        if !name_ok || RESERVED_FILTERS.contains(&k.as_str()) {
            return Err(ServiceError::InvalidInput(format!("filtre refusé : {}", sanitize(k))));
        }
        let scalar = |v: &Value| matches!(v, Value::String(_) | Value::Number(_) | Value::Bool(_));
        let ok = scalar(v) || v.as_array().is_some_and(|a| a.len() <= 32 && a.iter().all(scalar));
        if !ok {
            return Err(ServiceError::InvalidInput(format!(
                "filtre {} : valeur scalaire ou liste de scalaires attendue",
                sanitize(k)
            )));
        }
    }
    Ok(())
}

const MAX_ROWS: u64 = 500;
/// Âge maximal d'une révision de départ signalée si elle vient d'un autre compte que le MCP.
const RECENT_REVISION_SECS: f64 = 24.0 * 3600.0;
/// Lignes demandées par requête de recherche : OPNsense 26.7 sert un corps chunked corrompu au-delà
/// d'environ 64 Ko (constaté sur filter/search_rule avec rowCount=500), donc on pagine côté serveur par 50.
const FETCH_CHUNK: u64 = 50;
/// Colonnes de recherche sans intérêt pour un agent (tri, compteurs), retirées hors `full`.
const NOISE_PREFIXES: &[&str] = &["sort_", "in_block_", "in_pass_", "out_block_", "out_pass_"];
const NOISE_FIELDS: &[&str] = &["eval_match"];

/// Sondes de l'API après rechargement du pare-feu.
const PROBE_ATTEMPTS: u32 = 3;
#[cfg(not(test))]
const PROBE_DELAY: Duration = Duration::from_secs(2);
#[cfg(test)]
const PROBE_DELAY: Duration = Duration::ZERO;

/// Façade applicative : toutes les règles de sécurité (lecture seule, sauvegarde, confirmation, masquage) vivent ici.
pub struct OpnsenseService {
    api: Arc<dyn OpnsenseApi>,
    backups: Arc<dyn BackupStore>,
    redactor: Redactor,
    policy: ServicePolicy,
    /// Sérialise les écritures (plusieurs sessions HTTP possibles). Pris AVANT toute confirmation.
    write_lock: Mutex<()>,
    /// Écritures non appliquées par cible d'apply (clé : endpoint d'application) : sauvegarde de référence,
    /// empreintes des collections, pre-images. Fermé après un apply réussi ou un rollback complet.
    changesets: std::sync::Mutex<HashMap<String, Changeset>>,
    /// Compte OPNsense des écritures de ce processus, appris de la révision créée par sa première écriture.
    mcp_user: std::sync::Mutex<Option<String>>,
}

impl OpnsenseService {
    pub fn new(api: Arc<dyn OpnsenseApi>, backups: Arc<dyn BackupStore>, policy: ServicePolicy) -> Self {
        Self {
            api,
            backups,
            redactor: Redactor::new(policy.redact_pubkeys),
            policy,
            write_lock: Mutex::new(()),
            changesets: std::sync::Mutex::new(HashMap::new()),
            mcp_user: std::sync::Mutex::new(None),
        }
    }

    pub fn policy(&self) -> ServicePolicy {
        self.policy
    }

    // ---------- lecture ----------

    pub async fn search(&self, kind: KindId, opts: &SearchOptions) -> Result<SearchPage, ServiceError> {
        let spec = kind.spec();
        let search_path = spec
            .search_path()
            .ok_or_else(|| ServiceError::InvalidInput(format!("{} n'a pas d'action de recherche", spec.id)))?;
        let page = opts.page.unwrap_or(1).max(1);
        let rows_per_page = opts.rows.unwrap_or(50).clamp(1, MAX_ROWS);
        let scope = if spec.system_rows { opts.scope } else { RuleScope::All };
        // Filtrage par scope : on charge jusqu'à 500 lignes, on filtre, puis on pagine localement
        // (filtrer une page serveur fausserait total et pagination).
        let scoped = scope != RuleScope::All;
        let (offset, count) =
            if scoped { (0, MAX_ROWS) } else { ((page - 1).saturating_mul(rows_per_page), rows_per_page) };
        let (all, server_total) = self
            .fetch_rows(&search_path, opts.phrase.as_deref().unwrap_or_default(), &Map::new(), offset, count)
            .await
            .map_err(|e| module_missing(spec, e))?;
        let kept: Vec<&Value> = all
            .iter()
            .filter(|r| match scope {
                RuleScope::All => true,
                RuleScope::User => !is_system_rule(r),
                RuleScope::Automatic => is_system_rule(r),
            })
            .collect();
        let hidden = (all.len() - kept.len()) as u64;
        let (total, truncated, page_rows): (u64, bool, Vec<&Value>) = if scoped {
            let skip = usize::try_from((page - 1).saturating_mul(rows_per_page)).unwrap_or(usize::MAX);
            let take = usize::try_from(rows_per_page).unwrap_or(usize::MAX);
            (kept.len() as u64, server_total > all.len() as u64, kept.iter().copied().skip(skip).take(take).collect())
        } else {
            (server_total, false, kept)
        };
        let rows = page_rows
            .into_iter()
            .map(|r| {
                let mut r = self.redactor.redact_fields(r, &spec.secret_fields);
                if spec.system_rows
                    && is_system_rule(&r)
                    && let Some(o) = r.as_object_mut()
                {
                    o.insert("read_only".into(), Value::Bool(true));
                }
                if opts.full {
                    r
                } else {
                    if let Some(o) = r.as_object_mut() {
                        // « %champ » : libellé d'affichage dupliquant « champ » (souvent ~40 % de la ligne).
                        let shadowed: Vec<String> = o
                            .keys()
                            .filter(|k| k.strip_prefix('%').is_some_and(|base| o.contains_key(base)))
                            .cloned()
                            .collect();
                        o.retain(|k, _| {
                            !NOISE_FIELDS.contains(&k.as_str())
                                && !NOISE_PREFIXES.iter().any(|p| k.starts_with(p))
                                && !shadowed.contains(k)
                        });
                    }
                    item::compact(&r)
                }
            })
            .collect();
        Ok(SearchPage { kind: spec.id.as_str(), rows, total, page, rows_per_page, hidden_rows: hidden, truncated })
    }

    /// Lignes `[offset, offset + count)` d'une recherche, chargées par pages serveur de `FETCH_CHUNK`.
    /// Renvoie aussi le total annoncé par OPNsense.
    async fn fetch_rows(
        &self,
        path: &ApiPath,
        phrase: &str,
        filters: &Map<String, Value>,
        offset: u64,
        count: u64,
    ) -> Result<(Vec<Value>, u64), ServiceError> {
        self.fetch_rows_via(path, phrase, filters, offset, count, false).await
    }

    /// Comme [`Self::fetch_rows`] ; `get` : pagination en paramètres de requête d'un GET (recherche marquée GET
    /// seulement par le catalogue, quand OPNsense refuse le POST).
    async fn fetch_rows_via(
        &self,
        path: &ApiPath,
        phrase: &str,
        filters: &Map<String, Value>,
        offset: u64,
        count: u64,
        get: bool,
    ) -> Result<(Vec<Value>, u64), ServiceError> {
        let mut rows = Vec::new();
        let mut total = None;
        let first = offset / FETCH_CHUNK;
        let last = (offset + count.max(1) - 1) / FETCH_CHUNK;
        let mut fetched = first * FETCH_CHUNK;
        for server_page in first..=last {
            let mut body = json!({
                "current": server_page + 1,
                "rowCount": FETCH_CHUNK,
                "searchPhrase": phrase,
                "sort": {},
            });
            if let Some(o) = body.as_object_mut() {
                for (k, v) in filters {
                    o.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
            let resp = if get {
                self.api.get_query(path, &query_pairs(&body)).await?
            } else {
                self.api.post(path, Some(&body)).await?
            };
            let chunk: Vec<Value> = resp.get("rows").and_then(Value::as_array).cloned().unwrap_or_default();
            let n = chunk.len() as u64;
            fetched += n;
            total = total.or_else(|| read_total(&resp));
            rows.extend(chunk);
            if n < FETCH_CHUNK || total.is_some_and(|t| fetched >= t) {
                break;
            }
        }
        let skip = usize::try_from(offset % FETCH_CHUNK).unwrap_or(usize::MAX);
        let take = usize::try_from(count).unwrap_or(usize::MAX);
        let total = total.unwrap_or(fetched);
        Ok((rows.into_iter().skip(skip).take(take).collect(), total))
    }

    /// Objet par uuid, champs « select » aplatis (sauf `raw`) et secrets masqués.
    pub async fn get(&self, kind: KindId, uuid: &str, raw: bool) -> Result<Value, ServiceError> {
        let spec = kind.spec();
        if spec.singleton {
            return self.settings_get(spec, uuid, raw).await;
        }
        let current = self.fetch(spec, uuid).await?;
        // Masquage sur la forme brute : un select (liste d'options, valeurs fermées) n'est jamais un secret, même
        // sous un nom évocateur (`key` d'une zone nginx) ; l'aplatissement vient après.
        let redacted = self.redactor.redact_fields(&current, &spec.secret_fields);
        Ok(if raw { redacted } else { item::flatten_with(&redacted, &|f| spec.separator(f)) })
    }

    async fn fetch(&self, spec: &'static KindSpec, uuid: &str) -> Result<Value, ServiceError> {
        let crud = spec.crud.as_ref().ok_or(ServiceError::ReadOnlyKind(spec.id.as_str()))?;
        let path = crud_path(spec, CrudVerb::Get)?.arg(uuid)?;
        let resp = self.api.get(&path).await.map_err(|e| module_missing(spec, e.into()))?;
        match resp.get(crud.body_key.as_str()) {
            Some(v @ Value::Object(m)) if !m.is_empty() => Ok(v.clone()),
            _ => Err(ServiceError::NotFound { kind: spec.id.as_str(), uuid: uuid.into() }),
        }
    }

    /// Lecture GET générique ; `query` : paramètres de requête de la liste blanche (`Catalog::check_query` :
    /// `limit`, `offset`, pagination des recherches, filtres propres à l'endpoint), jamais dans le chemin.
    pub async fn api_get(&self, raw_path: &str, query: &Map<String, Value>) -> Result<Value, ServiceError> {
        if raw_path.contains('?') {
            return Err(ServiceError::InvalidInput(
                "pas de « ? » dans le chemin : passer les paramètres dans query (ex. {\"limit\": 50})".into(),
            ));
        }
        let path = ApiPath::parse(raw_path)?;
        Catalog::embedded()
            .is_safe_read(path.module(), path.controller(), path.command())
            .map_err(ServiceError::InvalidInput)?;
        let query = Catalog::check_query(path.module(), path.controller(), path.command(), query)
            .map_err(ServiceError::InvalidInput)?;
        let resp = self.api.get_query(&path, &query).await?;
        if Catalog::is_config_text(path.module(), path.controller(), path.command()) {
            return Ok(self.redactor.redact_config_diff(&resp));
        }
        Ok(self.redactor.redact(&resp))
    }

    /// Recherche générique en lecture (POST `search*`/`query*`, lecteur de journaux), paginée côté serveur par 50.
    /// `filters` : paramètres de recherche propres à l'endpoint (`severity`, `category`…), valeurs scalaires.
    pub async fn api_search(
        &self,
        raw_path: &str,
        opts: &SearchOptions,
        filters: &Map<String, Value>,
    ) -> Result<ApiSearchPage, ServiceError> {
        let path = ApiPath::parse(raw_path)?;
        let catalog = Catalog::embedded();
        catalog.is_safe_search(&path).map_err(ServiceError::InvalidInput)?;
        check_filters(filters)?;
        let page = opts.page.unwrap_or(1).max(1);
        let rows_per_page = opts.rows.unwrap_or(50).clamp(1, MAX_ROWS);
        let offset = (page - 1).saturating_mul(rows_per_page);
        let phrase = opts.phrase.as_deref().unwrap_or_default();
        let (rows, total) = match self.fetch_rows(&path, phrase, filters, offset, rows_per_page).await {
            // recherche marquée GET seulement : POST refusé (405, ou `result: failed`) → même pagination en GET
            Err(ServiceError::Api(ApiError::Http { status: 405, .. } | ApiError::Rejected { .. }))
                if catalog.search_get_fallback(&path) =>
            {
                self.fetch_rows_via(&path, phrase, filters, offset, rows_per_page, true).await?
            }
            other => other?,
        };
        let rows = rows
            .iter()
            .map(|r| {
                let r = self.redactor.redact(r);
                if opts.full { r } else { item::compact(&r) }
            })
            .collect();
        Ok(ApiSearchPage { path: path.to_string(), rows, total, page, rows_per_page })
    }

    /// Action non CRUD (redémarrage, vidage d'états, mise à jour…) classée par risque (`domain::actions`).
    /// Interdite : refus. Sans risque : exécutée. Sinon : confirmation de l'humain (renforcée si critique), puis
    /// sauvegarde de la configuration, puis appel.
    pub async fn action(
        &self,
        raw_path: &str,
        body: Option<Map<String, Value>>,
        dry_run: bool,
        confirmer: &dyn Confirmer,
    ) -> Result<ActionOutcome, ServiceError> {
        let path = ApiPath::parse(raw_path)?;
        let policy = actions::classify(&path).map_err(ServiceError::InvalidInput)?;
        if policy.risk == ActionRisk::Forbidden {
            return Err(ServiceError::InvalidInput(format!("{path} n'est jamais exposé : {}", policy.reason)));
        }
        if policy.method == "GET" && body.as_ref().is_some_and(|b| !b.is_empty()) {
            return Err(ServiceError::InvalidInput(format!("{path} n'accepte que GET : pas de corps")));
        }
        let ActionPolicy { risk, reason, method } = policy;
        let base = ActionOutcome {
            path: path.to_string(),
            risk,
            reason,
            method,
            dry_run,
            backup: None,
            response: Value::Null,
            pending_targets: self.pending_targets(""),
            next_step: String::new(),
        };
        if dry_run {
            let next_step = match risk {
                ActionRisk::None => "relancer avec dry_run=false pour exécuter".into(),
                _ => "relancer avec dry_run=false : l'utilisateur devra confirmer".into(),
            };
            return Ok(ActionOutcome { next_step, ..base });
        }
        if !self.policy.allow_writes {
            return Err(ServiceError::WritesDisabled);
        }
        actions::check_body(&path, body.as_ref()).map_err(ServiceError::InvalidInput)?;
        let _guard = self.write_lock.lock().await;
        if risk >= ActionRisk::Confirm {
            let level = if risk == ActionRisk::Critical { "ACTION CRITIQUE. " } else { "" };
            let keys = body.as_ref().map(|b| b.keys().cloned().collect::<Vec<_>>().join(", ")).unwrap_or_default();
            let shown_body =
                if keys.is_empty() { String::new() } else { format!(" Paramètres : {}.", sanitize(&keys)) };
            // Recalculé sous le verrou : aucune écriture ne peut s'intercaler entre la question et l'appel.
            let pending = self.pending_targets("");
            let pending_note = if pending.is_empty() {
                String::new()
            } else {
                let list: Vec<String> = pending
                    .iter()
                    .map(|p| format!("{} ({} écriture(s), référence {})", p.target, p.writes, p.reference_backup))
                    .collect();
                format!(
                    " ATTENTION : écritures non appliquées en attente sur {} ; cette action peut les charger ou modifier la configuration qu'elles supposent.",
                    list.join(", ")
                )
            };
            self.require_confirmation(
                confirmer,
                &format!("{level}Exécuter {} ({}) ?{shown_body}{pending_note}", sanitize(&base.path), base.reason),
            )
            .await?;
        }
        let backup = if risk >= ActionRisk::Confirm { Some(self.backup().await?) } else { None };
        let resp = match method {
            "GET" => self.api.get(&path).await?,
            _ => {
                let body = body.map(Value::Object);
                self.api.post(&path, body.as_ref()).await?
            }
        };
        Ok(ActionOutcome {
            backup,
            response: self.redactor.redact(&resp),
            next_step: "action exécutée ; une modification de configuration (set, import…) peut demander une reconfiguration du module".into(),
            ..base
        })
    }

    pub async fn system_status(&self) -> Result<Value, ServiceError> {
        self.read(ApiPath::new("core", "system", "status")).await
    }

    pub async fn services(&self) -> Result<Value, ServiceError> {
        let opts = SearchOptions { rows: Some(MAX_ROWS), full: true, ..Default::default() };
        let page = self.search(KindId::of("core.service"), &opts).await?;
        let rows: Vec<Value> = page
            .rows
            .iter()
            .map(|r| {
                let (name, instance) = split_service_id(r);
                json!({
                    "name": name,
                    "instance": instance,
                    "description": r.get("description"),
                    "running": matches!(r.get("running"), Some(v) if v == 1 || v == "1" || v == true),
                    "locked": r.get("locked"),
                })
            })
            .collect();
        Ok(json!({ "services": rows }))
    }

    /// État runtime WireGuard (handshakes), sans secrets. Un pair runtime sans nom n'existe plus dans la
    /// configuration : changement en attente d'apply.
    pub async fn wireguard_status(&self) -> Result<Value, ServiceError> {
        let resp = self.read(ApiPath::new("wireguard", "service", "show")).await?;
        let rows = resp.get("rows").and_then(Value::as_array).cloned().unwrap_or_default();
        let kind_is = |r: &Value, t: &str| r.get("type").and_then(Value::as_str) == Some(t);
        let mut pending = Vec::new();
        let peers: Vec<Value> = rows
            .iter()
            .filter(|r| kind_is(r, "peer"))
            .map(|r| {
                let orphan = r.get("name").and_then(Value::as_str).is_none_or(str::is_empty);
                let mut p = r.clone();
                if let Some(o) = p.as_object_mut() {
                    o.insert("pending".into(), Value::Bool(orphan));
                }
                if orphan {
                    pending.push(json!({
                        "public-key": r.get("public-key"),
                        "if": r.get("if"),
                        "reason": "pair actif mais absent de la configuration : appeler apply(kind=\"wireguard.client\")",
                    }));
                }
                p
            })
            .collect();
        let interfaces: Vec<&Value> = rows.iter().filter(|r| kind_is(r, "interface")).collect();
        Ok(json!({ "peers": peers, "interfaces": interfaces, "pending_changes": pending }))
    }

    async fn read(&self, path: ApiPath) -> Result<Value, ServiceError> {
        Ok(self.redactor.redact(&self.api.get(&path).await?))
    }

    // ---------- écriture ----------

    fn ensure_writable(&self, spec: &'static KindSpec) -> Result<&'static Crud, ServiceError> {
        let crud = spec.crud.as_ref().ok_or(ServiceError::ReadOnlyKind(spec.id.as_str()))?;
        if !self.policy.allow_writes {
            return Err(ServiceError::WritesDisabled);
        }
        Ok(crud)
    }

    async fn backup(&self) -> Result<BackupRecord, ServiceError> {
        // core/backup/download/this renvoie la dernière révision de /conf/backup (= configuration en vigueur).
        let xml = self.api.download(&ApiPath::new("core", "backup", "download").arg("this")?).await?;
        Ok(self.backups.store(&xml).await?)
    }

    /// Accès aux changesets (écritures non appliquées par cible d'apply). Toujours appelé sous `write_lock`.
    fn changesets<R>(&self, f: impl FnOnce(&mut HashMap<String, Changeset>) -> R) -> R {
        f(&mut self.changesets.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    /// Clé du changeset : les types partageant un même apply partagent les modifications en attente.
    fn target(spec: &KindSpec) -> String {
        spec.apply_label()
    }

    fn reference(&self, spec: &KindSpec) -> Option<BackupRecord> {
        self.changesets(|m| m.get(&Self::target(spec)).map(|c| c.reference.clone()))
    }

    /// Autres cibles d'apply ayant des écritures non appliquées (`except` exclue).
    fn pending_targets(&self, except: &str) -> Vec<PendingTarget> {
        let mut out: Vec<PendingTarget> = self.changesets(|m| {
            m.iter()
                .filter(|(t, c)| t.as_str() != except && !c.mutations.is_empty())
                .map(|(t, c)| PendingTarget {
                    target: t.clone(),
                    kinds: c.kinds(),
                    writes: c.mutations.len(),
                    reference_backup: c.reference.file.clone(),
                })
                .collect()
        });
        out.sort_by(|a, b| a.target.cmp(&b.target));
        out
    }

    /// Ferme un changeset : la sauvegarde de référence retourne dans la rotation.
    async fn close_changeset(&self, target: &str) {
        if let Some(c) = self.changesets(|m| m.remove(target))
            && let Err(e) = self.backups.unpin(&c.reference.file).await
        {
            tracing::warn!(error = %e, "protection de la sauvegarde de référence non levée");
        }
    }

    /// Ferme un changeset ouvert sans écriture réussie (première écriture en échec).
    async fn close_if_empty(&self, target: &str) {
        if self.changesets(|m| m.get(target).is_some_and(|c| c.mutations.is_empty())) {
            self.close_changeset(target).await;
        }
    }

    /// Avant la première écriture non appliquée d'une cible : sauvegarde de référence (avec sa révision
    /// OPNsense, protégée de la rotation). Avant la première écriture d'un type : empreinte de sa collection.
    /// Une lecture incomplète refuse l'écriture (rien n'est écrit).
    async fn open_changeset(
        &self,
        spec: &'static KindSpec,
        backup: &BackupRecord,
    ) -> Result<BackupRecord, ServiceError> {
        let target = Self::target(spec);
        if !self.changesets(|m| m.contains_key(&target)) {
            let revision = revisions::fetch_revisions(&*self.api).await.ok().and_then(|r| r.into_iter().next());
            let reference = BackupRecord { revision, ..backup.clone() };
            self.backups.pin(&reference.file).await?;
            self.changesets(|m| m.insert(target.clone(), Changeset::new(reference)));
        }
        if !self.changesets(|m| m.get(&target).is_some_and(|c| c.baselines.contains_key(spec.id.as_str()))) {
            match fingerprint::fetch_collection(&*self.api, spec).await {
                Ok(rows) => {
                    let snap = Snapshot::of(&rows);
                    self.changesets(|m| {
                        if let Some(c) = m.get_mut(&target) {
                            c.baselines.insert(spec.id.as_str(), (spec, snap));
                        }
                    });
                }
                Err(e) => {
                    self.close_if_empty(&target).await;
                    return Err(e);
                }
            }
        }
        self.changesets(|m| m.get(&target).map(|c| c.reference.clone()))
            .ok_or_else(|| ServiceError::Unexpected("changeset fermé pendant l'écriture".into()))
    }

    /// Sauvegarde avant écriture et ouverture du changeset ; renvoie (sauvegarde, référence).
    async fn pre_write(&self, spec: &'static KindSpec) -> Result<(BackupRecord, BackupRecord), ServiceError> {
        let backup = self.backup().await?;
        let reference = self.open_changeset(spec, &backup).await?;
        Ok((backup, reference))
    }

    /// uuid que la collection doit contenir selon nos écritures (création d'issue inconnue : comparaison).
    fn known_uuids(&self, target: &str, spec: &KindSpec) -> BTreeSet<String> {
        self.changesets(|m| {
            let Some(c) = m.get(target) else { return BTreeSet::new() };
            let mut known: BTreeSet<String> =
                c.baselines.get(spec.id.as_str()).map(|(_, s)| s.rows.keys().cloned().collect()).unwrap_or_default();
            for mu in c.mutations.iter().filter(|mu| mu.spec.id == spec.id) {
                if let Some(u) = &mu.uuid {
                    known.insert(u.clone());
                }
            }
            known
        })
    }

    /// Envoie une écriture. Une réponse perdue n'est jamais un échec : l'objet est relu pour savoir si
    /// l'écriture a eu lieu. Aucun POST n'est retenté.
    async fn execute(&self, target: &str, op: &WriteOp) -> Executed {
        let spec = op.spec;
        let action = op.action.as_str();
        match self.api.post(&op.path, op.body.as_ref()).await {
            Ok(resp) => {
                if op.action == WriteAction::Delete && resp.get("result").and_then(Value::as_str) == Some("not found") {
                    return Executed::Failed(ServiceError::NotFound {
                        kind: spec.id.as_str(),
                        uuid: op.uuid.clone().unwrap_or_default(),
                    });
                }
                let uuid = match op.action {
                    WriteAction::Create => match resp.get("uuid").and_then(Value::as_str) {
                        Some(u) => Some(u.to_owned()),
                        None => {
                            match verify_create(&*self.api, spec, &self.known_uuids(target, spec), &op.sent).await {
                                Verified::Applied(u) => u,
                                _ => None,
                            }
                        }
                    },
                    _ => op.uuid.clone(),
                };
                Executed::Done { uuid, response: resp, note: None }
            }
            Err(e) if e.is_indeterminate() => {
                let message = self.redactor.redact_error(e).to_string();
                let uuid = op.uuid.as_deref().unwrap_or_default();
                let pre = op.preimage.as_ref().unwrap_or(&Value::Null);
                let verified = match op.action {
                    WriteAction::Create => {
                        verify_create(&*self.api, spec, &self.known_uuids(target, spec), &op.sent).await
                    }
                    WriteAction::Update => verify_update(&*self.api, spec, uuid, &op.sent, pre).await,
                    WriteAction::Toggle => verify_toggle(&*self.api, spec, uuid, op.enabled, pre).await,
                    WriteAction::Delete => verify_delete(&*self.api, spec, uuid).await,
                };
                match verified {
                    Verified::Applied(u) => Executed::Done {
                        uuid: u.or_else(|| op.uuid.clone()),
                        response: Value::Null,
                        note: Some(format!(
                            "réponse d'OPNsense perdue ({message}) ; écriture confirmée par relecture, non renvoyée"
                        )),
                    },
                    Verified::NotApplied => {
                        Executed::Failed(ServiceError::NotApplied { kind: spec.id.as_str(), action, message })
                    }
                    Verified::Unknown(detail) => Executed::Unknown {
                        uuid: op.uuid.clone(),
                        error: ServiceError::Indeterminate { kind: spec.id.as_str(), action, message, detail },
                    },
                }
            }
            Err(e) => Executed::Failed(ServiceError::Api(self.redactor.redact_error(e))),
        }
    }

    fn record(&self, target: &str, op: WriteOp, uuid: Option<String>, certain: bool) {
        let mutation = Mutation {
            spec: op.spec,
            action: op.action,
            uuid,
            preimage: op.preimage.map(Preimage::new),
            cascade: op.cascade,
            certain,
        };
        self.changesets(|m| {
            if let Some(c) = m.get_mut(target) {
                c.mutations.push(mutation);
            }
        });
    }

    /// Après la première écriture d'un changeset : apprend le compte OPNsense du MCP (auteur de la révision
    /// qu'elle vient de créer) et signale une révision de départ récente faite par un autre compte.
    async fn after_first_write(&self, target: &str) -> Vec<String> {
        let Some((1, reference)) = self.changesets(|m| m.get(target).map(|c| (c.mutations.len(), c.reference.clone())))
        else {
            return vec![];
        };
        let Some(start) = reference.revision else { return vec![] };
        let known = self.mcp_user.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        let user = match known {
            Some(u) => u,
            None => match revisions::fetch_revisions(&*self.api).await.ok().and_then(|r| r.into_iter().next()) {
                Some(newest) if newest.id != start.id && !newest.username.is_empty() => {
                    *self.mcp_user.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
                        Some(newest.username.clone());
                    newest.username
                }
                _ => return vec![],
            },
        };
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        let recent = start.epoch().is_some_and(|t| now - t < RECENT_REVISION_SECS);
        if start.username == user || !recent {
            return vec![];
        }
        let when = if start.time_iso.is_empty() { start.time.clone() } else { start.time_iso.clone() };
        let warning = format!(
            "la configuration de départ contient une révision récente de « {} » ({when}, « {} ») : si elle n'a pas été appliquée, l'apply de {target} la chargera aussi",
            sanitize(&start.username),
            sanitize(&start.description)
        );
        self.changesets(|m| {
            if let Some(c) = m.get_mut(target) {
                c.warnings.push(warning.clone());
            }
        });
        vec![warning]
    }

    /// Envoie une écriture déjà sauvegardée (`pre_write`) et l'enregistre dans le changeset.
    async fn commit(&self, op: WriteOp) -> Result<Committed, ServiceError> {
        let target = Self::target(op.spec);
        match self.execute(&target, &op).await {
            Executed::Done { uuid, response, note } => {
                self.record(&target, op, uuid.clone(), true);
                let mut warnings: Vec<String> = note.into_iter().collect();
                warnings.extend(self.after_first_write(&target).await);
                Ok(Committed { uuid, response: self.redactor.redact(&response), warnings })
            }
            Executed::Failed(e) => {
                self.close_if_empty(&target).await;
                Err(e)
            }
            Executed::Unknown { uuid, error } => {
                self.record(&target, op, uuid, false);
                Err(error)
            }
        }
    }

    async fn require_confirmation(&self, confirmer: &dyn Confirmer, message: &str) -> Result<(), ServiceError> {
        match confirmer.confirm(message).await {
            Confirmation::Approved => Ok(()),
            Confirmation::Declined => Err(ServiceError::Declined),
            Confirmation::Unavailable(why) => Err(ServiceError::ConfirmationUnavailable(why)),
            Confirmation::Deferred => Err(ServiceError::ConfirmationPending),
        }
    }

    fn next_step(spec: &KindSpec) -> String {
        match spec.apply {
            Apply::None => "aucune application nécessaire".into(),
            Apply::Reconfigure(_) => {
                format!("modification enregistrée mais pas encore active : appeler apply(kind=\"{}\")", spec.id)
            }
            Apply::FirewallReload => format!(
                "modification enregistrée mais pas encore active : appeler apply(kind=\"{}\") (recharge tout le pare-feu : règles, NAT et autres modifications en attente)",
                spec.id
            ),
        }
    }

    /// Normalise le patch tel qu'il sera envoyé (et montré dans le diff), sans les valeurs masquées recopiées.
    fn prepare_patch(
        spec: &'static KindSpec,
        patch: &Map<String, Value>,
    ) -> Result<(Map<String, Value>, Vec<String>), ServiceError> {
        let mut patch = item::normalize_patch(patch, &|f| spec.separator(f)).map_err(ServiceError::InvalidInput)?;
        // Champs d'exécution de commandes interdits et caractères de contrôle refusés avant toute confirmation.
        spec.check_write(&patch).map_err(ServiceError::InvalidInput)?;
        let ignored = item::strip_masked(&mut patch);
        Ok((patch, ignored))
    }

    /// Objet à modifier : refuse explicitement les règles automatiques/legacy du pare-feu.
    async fn fetch_writable(&self, spec: &'static KindSpec, uuid: &str) -> Result<Value, ServiceError> {
        let is_rule = spec.system_rows;
        match self.fetch(spec, uuid).await {
            Ok(v) if is_rule && is_system_rule(&v) => Err(system_rule_error(uuid)),
            Err(ServiceError::NotFound { kind, uuid: u }) => {
                // Les règles automatiques/legacy n'ont pas d'objet MVC : get_rule renvoie un objet vide.
                if is_rule && self.is_listed_system_rule(spec, uuid).await {
                    Err(system_rule_error(uuid))
                } else {
                    Err(ServiceError::NotFound { kind, uuid: u })
                }
            }
            other => other,
        }
    }

    async fn is_listed_system_rule(&self, spec: &KindSpec, uuid: &str) -> bool {
        let Some(path) = spec.search_path() else { return false };
        // uuid recherché comme phrase : une page suffit, sans dépasser la limite de taille des réponses.
        let Ok((rows, _)) = self.fetch_rows(&path, uuid, &Map::new(), 0, FETCH_CHUNK).await else {
            return false;
        };
        rows.iter().any(|r| r.get("uuid").and_then(Value::as_str) == Some(uuid) && is_system_rule(r))
    }

    fn summary(&self, spec: &'static KindSpec, current: &Value) -> String {
        summarize(
            &self.redactor.redact_fields(&item::flatten_with(current, &|f| spec.separator(f)), &spec.secret_fields),
        )
    }

    fn diff(&self, spec: &'static KindSpec, current: &Value, patch: &Map<String, Value>) -> Vec<FieldChange> {
        item::diff_with_secrets(current, patch, &self.redactor, &|f| spec.separator(f), &spec.secret_fields)
    }

    /// Préfixe des confirmations d'écriture selon le risque du type.
    fn write_warning(spec: &KindSpec) -> &'static str {
        if spec.apply_risk == Risk::Critical {
            " OPÉRATION SENSIBLE : une fois appliquée, une erreur peut couper le réseau ou l'accès d'administration."
        } else {
            " Tout le service en dépend."
        }
    }

    // ----- préparation des écritures (sans effet de bord) -----

    fn prepare_create(
        spec: &'static KindSpec,
        item: &Map<String, Value>,
        redactor: &Redactor,
    ) -> Result<(WriteOp, Vec<FieldChange>, Vec<String>), ServiceError> {
        let crud = spec.crud.as_ref().ok_or(ServiceError::ReadOnlyKind(spec.id.as_str()))?;
        let (item, ignored) = Self::prepare_patch(spec, item)?;
        if item.is_empty() {
            return Err(ServiceError::InvalidInput("item vide".into()));
        }
        let changes = item::diff_with_secrets(
            &Value::Object(Map::new()),
            &item,
            redactor,
            &|f| spec.separator(f),
            &spec.secret_fields,
        );
        let op = WriteOp {
            spec,
            action: WriteAction::Create,
            uuid: None,
            path: crud_path(spec, CrudVerb::Add)?,
            body: Some(json!({ crud.body_key.as_str(): item })),
            sent: item,
            enabled: None,
            preimage: None,
            cascade: vec![],
        };
        Ok((op, changes, ignored))
    }

    /// Patch prêt à envoyer contre l'objet `current` (champs implicites réinjectés).
    fn prepare_update(
        kind: KindId,
        uuid: &str,
        patch: Map<String, Value>,
        current: &Value,
    ) -> Result<WriteOp, ServiceError> {
        let spec = kind.spec();
        let crud = spec.crud.as_ref().ok_or(ServiceError::ReadOnlyKind(spec.id.as_str()))?;
        let mut body_patch = patch;
        preserve_implicit_fields(spec, current, &mut body_patch);
        Ok(WriteOp {
            spec,
            action: WriteAction::Update,
            uuid: Some(uuid.into()),
            path: crud_path(spec, CrudVerb::Set)?.arg(uuid)?,
            body: Some(json!({ crud.body_key.as_str(): body_patch.clone() })),
            sent: body_patch,
            enabled: None,
            preimage: Some(current.clone()),
            cascade: vec![],
        })
    }

    fn toggle_path(spec: &'static KindSpec, uuid: &str, enabled: Option<bool>) -> Result<ApiPath, ServiceError> {
        let crud = spec.crud.as_ref().ok_or(ServiceError::ReadOnlyKind(spec.id.as_str()))?;
        let toggle = crud
            .toggle
            .as_ref()
            .ok_or_else(|| ServiceError::InvalidInput(format!("{} n'a pas d'action toggle", spec.id)))?;
        let path = crud_path(spec, CrudVerb::Toggle)?.arg(uuid)?;
        match (enabled, toggle.mode) {
            (Some(e), ToggleMode::Target) => Ok(path.arg(if e { "1" } else { "0" })?),
            // firewall/d_nat : le paramètre est « disabled » (1 = désactiver).
            (Some(e), ToggleMode::Inverted) => Ok(path.arg(if e { "0" } else { "1" })?),
            // bascule seule : l'état demandé est obtenu en lisant l'état courant (voir `flip_needed`)
            (Some(_), ToggleMode::Flip) | (None, _) => Ok(path),
        }
    }

    /// Toggle à bascule seule (`ToggleMode::Flip`, haproxy, acmeclient… : OPNsense inverse l'état sans lire de
    /// paramètre) avec un état demandé : faut-il basculer ? `false` si l'objet y est déjà ; refus si l'état courant
    /// est illisible (basculer à l'aveugle pourrait désactiver au lieu d'activer).
    fn flip_needed(spec: &'static KindSpec, current: &Value, enabled: Option<bool>) -> Result<bool, ServiceError> {
        let flip = spec.crud.as_ref().and_then(|c| c.toggle.as_ref()).is_some_and(|t| t.mode == ToggleMode::Flip);
        match (flip, enabled) {
            (true, Some(e)) => match spec.enabled_state(current) {
                Some(state) => Ok(state != e),
                None => Err(ServiceError::InvalidInput(format!(
                    "{} : toggle à bascule seule et état actuel illisible ; omettre 'enabled' pour basculer",
                    spec.id
                ))),
            },
            _ => Ok(true),
        }
    }

    /// Objets supprimés en cascade avec `uuid` (champ `cascade` du kind : ex. alias d'une surcharge d'hôte
    /// Unbound), pre-images comprises. `None` si la liste n'a pas pu être lue.
    async fn cascade_children(&self, kind: KindId, uuid: &str) -> Option<Vec<CascadeChild>> {
        let mut children = Vec::new();
        for cascade in &kind.spec().cascades {
            let child_spec = KindId::parse(cascade.kind)?.spec();
            let rows = fingerprint::fetch_collection(&*self.api, child_spec).await.ok()?;
            for r in rows.iter().filter(|r| r.get(cascade.field).and_then(Value::as_str) == Some(uuid)) {
                let Some(child) = r.get("uuid").and_then(Value::as_str) else { continue };
                if let Some(pre) = fetch_raw(&*self.api, child_spec, child).await.ok()? {
                    children.push(CascadeChild {
                        spec: child_spec,
                        uuid: child.to_owned(),
                        preimage: Preimage::new(pre),
                        parent_field: cascade.field,
                    });
                }
            }
        }
        Some(children)
    }

    // ----- écritures unitaires -----

    pub async fn create(
        &self,
        kind: KindId,
        item: Map<String, Value>,
        dry_run: bool,
        confirmer: &dyn Confirmer,
    ) -> Result<WriteOutcome, ServiceError> {
        let spec = kind.spec();
        let (mut op, mut changes, ignored_fields) = Self::prepare_create(spec, &item, &self.redactor)?;
        let keygen = keygen_request(spec, &op.sent)?;
        if dry_run {
            let next_step = match keygen {
                Some(kg) => format!(
                    "relancer avec dry_run=false pour créer ; la clé sera générée par {} après confirmation, sans être affichée",
                    kg.endpoint
                ),
                None => "relancer avec dry_run=false pour créer".into(),
            };
            return Ok(WriteOutcome {
                kind: spec.id.as_str(),
                action: "create",
                uuid: None,
                dry_run: true,
                changes,
                backup: None,
                reference_backup: None,
                ignored_fields,
                response: Value::Null,
                warnings: vec![],
                next_step,
            });
        }
        self.ensure_writable(spec)?;
        let _guard = self.write_lock.lock().await;
        if spec.critical_writes || keygen.is_some() {
            let fields: Vec<&str> = changes.iter().map(|c| c.field.as_str()).collect();
            self.require_confirmation(
                confirmer,
                (format!(
                    "Créer {} ({}) ? Champs : {}.{}{}",
                    spec.id,
                    summarize(&self.redactor.redact_fields(&Value::Object(op.sent.clone()), &spec.secret_fields)),
                    sanitize(&fields.join(", ")),
                    Self::write_warning(spec),
                    spec.exec_notice(&op.sent)
                ) + &keygen_warning(keygen))
                    .as_str(),
            )
            .await?;
        }
        if let Some(kg) = keygen {
            // Clé générée après l'accord : envoyée à OPNsense, jamais renvoyée ni journalisée (secret masqué dans
            // le diff ; une création n'a pas de pre-image).
            self.generate_keys(spec, kg, None, &mut op.sent).await?;
            let key = spec.crud.as_ref().map_or("item", |c| c.body_key.as_str());
            op.body = Some(json!({ key: op.sent.clone() }));
            changes = self.diff(spec, &Value::Object(Map::new()), &op.sent);
        }
        let (backup, reference) = self.pre_write(spec).await.map_err(|e| module_missing(spec, e))?;
        let done = self.commit(op).await.map_err(|e| module_missing(spec, e))?;
        Ok(WriteOutcome {
            kind: spec.id.as_str(),
            action: "create",
            uuid: done.uuid,
            dry_run: false,
            changes,
            backup: Some(backup),
            reference_backup: Some(reference),
            ignored_fields,
            response: done.response,
            warnings: done.warnings,
            next_step: Self::next_step(spec),
        })
    }

    pub async fn update(
        &self,
        kind: KindId,
        uuid: &str,
        patch: Map<String, Value>,
        dry_run: bool,
        confirmer: &dyn Confirmer,
    ) -> Result<WriteOutcome, ServiceError> {
        let spec = kind.spec();
        if spec.singleton {
            return self.settings_update(spec, uuid, patch, dry_run, confirmer).await;
        }
        spec.crud.as_ref().ok_or(ServiceError::ReadOnlyKind(spec.id.as_str()))?;
        let (patch, ignored_fields) = Self::prepare_patch(spec, &patch)?;
        if !dry_run {
            self.ensure_writable(spec)?;
        }
        // Verrou avant la lecture : l'état lu (diff, servers réinjectés, pre-image) est celui qui sera écrit.
        let _guard = if dry_run { None } else { Some(self.write_lock.lock().await) };
        let current = self.fetch_writable(spec, uuid).await?;
        item::check_containers(&current, &patch).map_err(ServiceError::InvalidInput)?;
        let keygen = keygen_request(spec, &patch)?;
        let changes = self.diff(spec, &current, &patch);
        let base = WriteOutcome {
            kind: spec.id.as_str(),
            action: "update",
            uuid: Some(uuid.into()),
            dry_run,
            changes,
            backup: None,
            reference_backup: None,
            ignored_fields,
            response: Value::Null,
            warnings: vec![],
            next_step: String::new(),
        };
        if base.changes.is_empty() {
            return Ok(WriteOutcome { next_step: "aucun changement".into(), ..base });
        }
        if dry_run {
            let next_step = match keygen {
                Some(kg) => format!(
                    "relancer avec dry_run=false pour enregistrer ; la clé sera générée par {} après confirmation, sans être affichée",
                    kg.endpoint
                ),
                None => "relancer avec dry_run=false pour enregistrer".into(),
            };
            return Ok(WriteOutcome { next_step, ..base });
        }
        if spec.critical_writes || keygen.is_some() {
            let fields: Vec<&str> = base.changes.iter().map(|c| c.field.as_str()).collect();
            self.require_confirmation(
                confirmer,
                &(format!(
                    "Modifier {} {uuid} ({}) ? Champs : {}.{}{}",
                    spec.id,
                    self.summary(spec, &current),
                    sanitize(&fields.join(", ")),
                    Self::write_warning(spec),
                    spec.exec_notice(&patch)
                ) + &keygen_warning(keygen)),
            )
            .await?;
        }
        let mut patch = patch;
        let mut base = base;
        if let Some(kg) = keygen {
            // La pre-image reste l'objet d'avant (ancienne clé) : la clé générée n'y figure jamais.
            self.generate_keys(spec, kg, Some(&current), &mut patch).await?;
            base.changes = self.diff(spec, &current, &patch);
        }
        let op = Self::prepare_update(kind, uuid, patch, &current)?;
        let (backup, reference) = self.pre_write(spec).await.map_err(|e| module_missing(spec, e))?;
        let done = self.commit(op).await.map_err(|e| module_missing(spec, e))?;
        Ok(WriteOutcome {
            backup: Some(backup),
            reference_backup: Some(reference),
            response: done.response,
            warnings: done.warnings,
            next_step: Self::next_step(spec),
            ..base
        })
    }

    pub async fn delete(
        &self,
        kind: KindId,
        uuid: &str,
        confirmer: &dyn Confirmer,
    ) -> Result<WriteOutcome, ServiceError> {
        self.delete_observed(kind, uuid, confirmer, &NoProgress).await
    }

    /// [`Self::delete`] avec suivi des étapes (confirmation, revérification, sauvegarde, suppression).
    pub async fn delete_observed(
        &self,
        kind: KindId,
        uuid: &str,
        confirmer: &dyn Confirmer,
        progress: &dyn ProgressSink,
    ) -> Result<WriteOutcome, ServiceError> {
        let spec = kind.spec();
        let mut steps = Steps::new(progress, 4);
        self.ensure_writable(spec)?;
        let path = crud_path(spec, CrudVerb::Del)?.arg(uuid)?;
        let _guard = self.write_lock.lock().await;
        // Les règles automatiques/legacy n'ont pas d'objet MVC : refus ici, avant toute sauvegarde.
        let current = self.fetch_writable(spec, uuid).await?;
        let mut message = format!("Supprimer {} {uuid} ? {}", spec.id, self.summary(spec, &current));
        for &cascade in &spec.cascades {
            message.push_str(&match self.count_cascade(cascade, uuid).await {
                Some(0) => format!(" (aucun objet {} rattaché)", cascade.kind),
                Some(n) => {
                    format!(" ATTENTION : {n} objet(s) {} rattaché(s) seront supprimés en cascade.", cascade.kind)
                }
                None => format!(" ATTENTION : les objets {} rattachés seront supprimés en cascade.", cascade.kind),
            });
        }
        if spec.critical_writes {
            message.push_str(Self::write_warning(spec));
        }
        self.require_confirmation(confirmer, &message).await?;
        steps.step("suppression confirmée par l'utilisateur").await;
        // L'objet a pu changer pendant que l'humain lisait la confirmation (GUI, autre session).
        let again = self.fetch(spec, uuid).await?;
        if again != current {
            return Err(ServiceError::Unexpected(format!(
                "{} {uuid} a été modifié pendant la confirmation : suppression annulée, relancer pour confirmer le nouvel état",
                spec.id
            )));
        }
        steps.step("objet inchangé depuis la confirmation").await;
        // Pre-images des objets supprimés en cascade (rejouées après le parent en cas de rollback).
        let cascade = self.cascade_children(kind, uuid).await.unwrap_or_default();
        let (backup, reference) = self.pre_write(spec).await?;
        steps.step("sauvegarde de configuration prise").await;
        steps
            .event(EventLevel::Info, &format!("sauvegarde {} prise avant suppression ({})", backup.file, spec.id))
            .await;
        let op = WriteOp {
            spec,
            action: WriteAction::Delete,
            uuid: Some(uuid.into()),
            path,
            body: None,
            sent: Map::new(),
            enabled: None,
            preimage: Some(again),
            cascade,
        };
        let done = self.commit(op).await?;
        steps.step("objet supprimé (actif après apply)").await;
        steps.event(EventLevel::Notice, &format!("{} {uuid} supprimé ; actif après apply", spec.id)).await;
        Ok(WriteOutcome {
            kind: spec.id.as_str(),
            action: "delete",
            uuid: Some(uuid.into()),
            dry_run: false,
            changes: vec![],
            backup: Some(backup),
            reference_backup: Some(reference),
            ignored_fields: vec![],
            response: done.response,
            warnings: done.warnings,
            next_step: Self::next_step(spec),
        })
    }

    /// Nombre d'objets rattachés (supprimés en cascade) : lignes du kind dépendant dont le champ vaut l'uuid.
    async fn count_cascade(&self, cascade: crate::domain::kinds::Cascade, uuid: &str) -> Option<usize> {
        let path = KindId::parse(cascade.kind)?.spec().search_path()?;
        let (rows, total) = self.fetch_rows(&path, "", &Map::new(), 0, MAX_ROWS).await.ok()?;
        if total > rows.len() as u64 {
            return None;
        }
        Some(rows.iter().filter(|r| r.get(cascade.field).and_then(Value::as_str) == Some(uuid)).count())
    }

    pub async fn toggle(
        &self,
        kind: KindId,
        uuid: &str,
        enabled: Option<bool>,
        confirmer: &dyn Confirmer,
    ) -> Result<WriteOutcome, ServiceError> {
        let spec = kind.spec();
        self.ensure_writable(spec)?;
        let path = Self::toggle_path(spec, uuid, enabled)?;
        let _guard = self.write_lock.lock().await;
        let current = self.fetch_writable(spec, uuid).await?;
        if !Self::flip_needed(spec, &current, enabled)? {
            return Ok(WriteOutcome {
                kind: spec.id.as_str(),
                action: "toggle",
                uuid: Some(uuid.into()),
                dry_run: false,
                changes: vec![],
                backup: None,
                reference_backup: None,
                ignored_fields: vec![],
                response: Value::Null,
                warnings: vec![],
                next_step: "aucun changement : déjà dans l'état demandé".into(),
            });
        }
        // Désactiver (ou basculer sans savoir dans quel sens) peut couper un service : confirmation.
        if spec.critical_writes || enabled != Some(true) {
            self.require_confirmation(
                confirmer,
                &format!("{} {} {uuid} ? {}", toggle_verb(enabled), spec.id, self.summary(spec, &current)),
            )
            .await?;
        }
        let (backup, reference) = self.pre_write(spec).await?;
        let op = WriteOp {
            spec,
            action: WriteAction::Toggle,
            uuid: Some(uuid.into()),
            path,
            body: None,
            sent: Map::new(),
            enabled,
            preimage: Some(current),
            cascade: vec![],
        };
        let done = self.commit(op).await?;
        Ok(WriteOutcome {
            kind: spec.id.as_str(),
            action: "toggle",
            uuid: Some(uuid.into()),
            dry_run: false,
            changes: vec![],
            backup: Some(backup),
            reference_backup: Some(reference),
            ignored_fields: vec![],
            response: done.response,
            warnings: done.warnings,
            next_step: Self::next_step(spec),
        })
    }

    // ----- application -----

    /// Applique les modifications en attente d'un type.
    pub async fn apply(&self, kind: KindId, confirmer: &dyn Confirmer) -> Result<ApplyOutcome, ServiceError> {
        self.apply_observed(kind, confirmer, &NoProgress).await
    }

    /// [`Self::apply`] avec suivi des étapes (confirmation, sauvegarde, rechargement, sondes du pare-feu).
    pub async fn apply_observed(
        &self,
        kind: KindId,
        confirmer: &dyn Confirmer,
        progress: &dyn ProgressSink,
    ) -> Result<ApplyOutcome, ServiceError> {
        self.apply_with(kind, ApplyOptions::default(), confirmer, progress).await
    }

    /// Apply avec options. Avant tout : contrôle de dérive des collections touchées depuis la première
    /// écriture non appliquée (refus `refused_stale` sans rien écrire, sauf `accept_drift` : la dérive est alors
    /// montrée à l'humain dans la confirmation). Échec : rollback des écritures (pre-images, ordre inverse).
    pub async fn apply_with(
        &self,
        kind: KindId,
        opts: ApplyOptions,
        confirmer: &dyn Confirmer,
        progress: &dyn ProgressSink,
    ) -> Result<ApplyOutcome, ServiceError> {
        let spec = kind.spec();
        self.ensure_writable(spec)?;
        if spec.apply == Apply::None {
            return Err(ServiceError::InvalidInput(format!(
                "{} n'a rien à appliquer (lecture seule ou écriture effective immédiatement)",
                spec.id
            )));
        }
        // Verrou avant l'élicitation : aucune écriture ne peut s'intercaler entre l'accord et l'apply.
        let _guard = self.write_lock.lock().await;
        let target = Self::target(spec);
        let mut report = ApplyReport { pending_targets: self.pending_targets(&target), ..Default::default() };
        let drift = self.check_drift(spec, &mut report).await?;
        if !drift.is_empty() && !opts.accept_drift {
            report.drift = drift;
            report.mutations = self.changesets(|m| m.get(&target).map(Changeset::report_mutations)).unwrap_or_default();
            return Err(ServiceError::Stale { kind: spec.id.as_str(), report: Box::new(report) });
        }
        report.drift = drift;
        match spec.apply {
            Apply::None => Err(ServiceError::ReadOnlyKind(spec.id.as_str())),
            Apply::Reconfigure(_) => self.reconfigure_locked(spec, Some(confirmer), report, progress).await,
            Apply::FirewallReload => self.firewall_locked(spec, Some(confirmer), report, progress).await,
        }
    }

    /// Relit chaque collection gouvernée par le changeset de la cible et la compare à l'état attendu
    /// (départ + nos mutations). Une lecture incomplète vaut refus (`refused_stale`).
    async fn check_drift(
        &self,
        spec: &'static KindSpec,
        report: &mut ApplyReport,
    ) -> Result<Vec<DriftItem>, ServiceError> {
        let target = Self::target(spec);
        let governed: Vec<(&'static str, &'static KindSpec, Snapshot, Expectations)> = self.changesets(|m| {
            m.get(&target)
                .map(|c| c.baselines.iter().map(|(k, (s, snap))| (*k, *s, snap.clone(), c.expectations(k))).collect())
                .unwrap_or_default()
        });
        let mut drift = Vec::new();
        report.fingerprints.clear();
        for (kind, kspec, baseline, exp) in governed {
            let rows = match fingerprint::fetch_collection(&*self.api, kspec).await {
                Ok(rows) => rows,
                Err(e @ ServiceError::IncompleteListing { .. }) => {
                    report.warnings.push(e.to_string());
                    return Err(ServiceError::Stale { kind: spec.id.as_str(), report: Box::new(report.clone()) });
                }
                Err(e) => return Err(e),
            };
            let now = Snapshot::of(&rows);
            report.fingerprints.push(FingerprintReport {
                kind,
                baseline: baseline.fingerprint.clone(),
                current: now.fingerprint.clone(),
            });
            drift.extend(fingerprint::drift(kind, &baseline, &now, &exp));
        }
        Ok(drift)
    }

    /// Après l'accord de l'humain : la dérive ne doit pas avoir changé depuis la question.
    async fn recheck_drift(&self, spec: &'static KindSpec, report: &mut ApplyReport) -> Result<(), ServiceError> {
        let accepted = report.drift.clone();
        let again = self.check_drift(spec, report).await?;
        if again.iter().any(|d| !accepted.contains(d)) {
            report.drift = again;
            report.mutations =
                self.changesets(|m| m.get(&Self::target(spec)).map(Changeset::report_mutations)).unwrap_or_default();
            return Err(ServiceError::Stale { kind: spec.id.as_str(), report: Box::new(report.clone()) });
        }
        Ok(())
    }

    /// Texte ajouté à la confirmation d'un apply : dérive acceptée, cibles non concernées, avertissements.
    fn apply_notes(&self, spec: &KindSpec, report: &ApplyReport) -> String {
        let mut notes = String::new();
        if let Some(r) = self.reference(spec) {
            notes.push_str(&reference_note(Some(&r)));
        }
        if !report.drift.is_empty() {
            let listed: Vec<String> = report
                .drift
                .iter()
                .take(5)
                .map(|d| format!("{} {} ({})", d.kind, sanitize(&d.uuid), d.change))
                .collect();
            notes.push_str(&format!(
                " ATTENTION : {} changement(s) faits hors de ce MCP seront aussi chargés : {}{}.",
                report.drift.len(),
                listed.join(", "),
                if report.drift.len() > 5 { ", …" } else { "" }
            ));
        }
        if !report.pending_targets.is_empty() {
            let others: Vec<String> =
                report.pending_targets.iter().map(|p| format!("{} ({} écriture(s))", p.target, p.writes)).collect();
            notes.push_str(&format!(" Restent en attente, non chargées par cet apply : {}.", others.join(", ")));
        }
        let warnings = self.changesets(|m| m.get(&Self::target(spec)).map(|c| c.warnings.clone())).unwrap_or_default();
        for w in warnings {
            notes.push_str(&format!(" ATTENTION : {w}."));
        }
        notes
    }

    /// Défait les écritures non appliquées de la cible (ordre inverse). Garde dans le changeset les seules
    /// mutations dont le rollback a échoué ; ferme le changeset si tout est défait.
    async fn rollback_target(&self, target: &str, report: &mut ApplyReport, ok: ChangesetState) -> ChangesetState {
        let mutations = self.changesets(|m| m.get(target).map(|c| c.mutations.clone())).unwrap_or_default();
        let steps = rollback_all(&*self.api, &self.redactor, &mutations).await;
        let mut reports = Vec::with_capacity(mutations.len());
        let mut remaining = Vec::new();
        for (m, step) in mutations.into_iter().zip(steps.iter()) {
            reports.push(MutationReport {
                kind: m.spec.id.as_str(),
                action: m.action,
                uuid: m.uuid.clone(),
                status: if m.certain { MutationStatus::Succeeded } else { MutationStatus::Indeterminate },
                error: None,
                rollback: Some(step.clone()),
            });
            if step.status == RollbackStatus::RollbackFailed {
                remaining.push(m);
            }
        }
        report.mutations = reports;
        let state = changeset::state_after_rollback(&steps, ok);
        if remaining.is_empty() {
            self.close_changeset(target).await;
        } else {
            self.changesets(|m| {
                if let Some(c) = m.get_mut(target) {
                    c.mutations = remaining;
                }
            });
        }
        state
    }

    /// Révisions d'autres comptes depuis la référence et diff masqué référence → configuration actuelle.
    async fn finish_report(&self, reference: Option<&BackupRecord>, report: &mut ApplyReport) {
        let Some(start) = reference.and_then(|r| r.revision.as_ref()) else { return };
        let revs = match revisions::fetch_revisions(&*self.api).await {
            Ok(r) => r,
            Err(e) => {
                report
                    .warnings
                    .push(format!("historique des révisions indisponible ({})", self.redactor.redact_error(e)));
                return;
            }
        };
        let user = self.mcp_user.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        let since = start.epoch().unwrap_or(f64::MAX);
        if let Some(user) = user {
            report.foreign_revisions =
                revs.iter().filter(|r| r.epoch().is_some_and(|t| t > since) && r.username != user).cloned().collect();
            if !report.foreign_revisions.is_empty() {
                report.warnings.push(format!(
                    "{} révision(s) enregistrée(s) par un autre compte que {} depuis la sauvegarde de référence : leurs changements sont dans la configuration",
                    report.foreign_revisions.len(),
                    sanitize(&user)
                ));
            }
        }
        if let Some(newest) = revs.first()
            && newest.id != start.id
        {
            match revisions::config_diff(&*self.api, &self.redactor, &start.id, &newest.id).await {
                Ok(d) => report.config_diff = Some(d),
                Err(e) => report
                    .warnings
                    .push(format!("diff de configuration indisponible ({})", self.redactor.redact_error(e))),
            }
        }
    }

    /// Succès : compte rendu, fermeture du changeset (la référence retourne dans la rotation).
    async fn applied(
        &self,
        spec: &'static KindSpec,
        backup: BackupRecord,
        detail: String,
        mut report: ApplyReport,
    ) -> ApplyOutcome {
        let target = Self::target(spec);
        let reference = self.reference(spec);
        report.mutations = self.changesets(|m| m.get(&target).map(Changeset::report_mutations)).unwrap_or_default();
        self.finish_report(reference.as_ref(), &mut report).await;
        self.close_changeset(&target).await;
        ApplyOutcome {
            kind: spec.id.as_str(),
            status: ChangesetState::Applied.as_str(),
            backup: Some(backup),
            reference_backup: reference,
            detail,
            report,
        }
    }

    /// Échec de l'apply : rien n'est défait si l'issue est inconnue, sinon rollback des écritures.
    async fn apply_failed(
        &self,
        spec: &'static KindSpec,
        message: String,
        api: Option<Value>,
        indeterminate: bool,
        mut report: ApplyReport,
    ) -> ServiceError {
        let target = Self::target(spec);
        let reference = self.reference(spec);
        let state = if indeterminate {
            report.mutations = self.changesets(|m| m.get(&target).map(Changeset::report_mutations)).unwrap_or_default();
            report.warnings.push(
                "réponse de l'apply perdue : il a peut-être eu lieu. Rien n'est défait ni relancé automatiquement : vérifier l'état du service, puis relancer apply (les écritures restent en attente)".into(),
            );
            ChangesetState::Indeterminate
        } else if self.changesets(|m| m.get(&target).is_some_and(|c| !c.mutations.is_empty())) {
            self.rollback_target(&target, &mut report, ChangesetState::NotLoaded).await
        } else {
            ChangesetState::NotLoaded
        };
        self.finish_report(reference.as_ref(), &mut report).await;
        ServiceError::ApplyFailed {
            kind: spec.id.as_str(),
            message,
            api,
            reference: reference.map(|r| r.file),
            state,
            report: Box::new(report),
        }
    }

    /// Reconfigure d'un service, verrou d'écriture tenu. `confirmer` : `None` si l'humain a déjà confirmé (lot).
    async fn reconfigure_locked(
        &self,
        spec: &'static KindSpec,
        confirmer: Option<&dyn Confirmer>,
        report: ApplyReport,
        progress: &dyn ProgressSink,
    ) -> Result<ApplyOutcome, ServiceError> {
        let Apply::Reconfigure(target) = &spec.apply else {
            return Err(ServiceError::ReadOnlyKind(spec.id.as_str()));
        };
        let (module, controller, command) =
            (target.module.as_str(), target.controller.as_str(), target.command.as_str());
        let mut report = report;
        let ask = confirmer.filter(|_| spec.apply_needs_confirmation);
        let mut steps = Steps::new(progress, if ask.is_some() { 3 } else { 2 });
        // alias/reconfigure et group/reconfigure rechargent aussi tout le filtre pf.
        let lockout = if module == "firewall" {
            self.lockout_checked(spec, confirmer.is_some(), &mut report).await?
        } else {
            String::new()
        };
        if let Some(confirmer) = ask {
            let warning = match module {
                "kea" => " Kea est arrêté puis redémarré : courte coupure DHCP.",
                "wireguard" => " Les tunnels WireGuard sont reconfigurés : coupure possible des pairs.",
                "unbound" => " Unbound est rechargé : courte coupure DNS.",
                "dnsmasq" => " dnsmasq est redémarré : courte coupure DNS et DHCP.",
                "firewall" => " Les tables pf sont rechargées : un alias vidé peut couper l'accès.",
                "interfaces" => " Les interfaces sont reconfigurées : coupure réseau, perte d'accès possible.",
                "routes" | "routing" => {
                    " Les routes et passerelles sont rechargées : perte d'accès ou d'Internet possible."
                }
                _ => "",
            };
            let level = if spec.apply_risk == Risk::Critical { "OPÉRATION CRITIQUE. " } else { "" };
            self.require_confirmation(
                confirmer,
                &format!(
                    "{level}Appliquer TOUTES les modifications en attente de {} ({module}/{controller}/{command}) ?{warning}{lockout}{}",
                    spec.id,
                    self.apply_notes(spec, &report)
                ),
            )
            .await?;
            steps.step("application confirmée par l'utilisateur").await;
            self.recheck_drift(spec, &mut report).await?;
        }
        let backup = self.backup().await?;
        steps.step("sauvegarde de configuration prise").await;
        steps.event(EventLevel::Info, &format!("sauvegarde {} prise avant apply de {}", backup.file, spec.id)).await;
        let resp = match self.api.post(&ApiPath::new(module, controller, command), None).await {
            Ok(resp) => resp,
            // Plugin absent : rien n'a été chargé ; les écritures (s'il y en a) restent en attente.
            Err(e @ ApiError::Http { status: 404, .. }) if spec.group == "plugins" => {
                return Err(module_missing(spec, ServiceError::Api(e)));
            }
            Err(e) => {
                steps
                    .event(EventLevel::Error, &format!("échec de {module}/{controller}/{command} pour {}", spec.id))
                    .await;
                let e = self.redactor.redact_error(e);
                let indeterminate = e.is_indeterminate();
                return Err(self.apply_failed(spec, e.to_string(), Some(e.to_json()), indeterminate, report).await);
            }
        };
        let detail =
            resp.get("status").or_else(|| resp.get("result")).and_then(Value::as_str).unwrap_or("ok").trim().to_owned();
        steps.finish(&format!("{module}/{controller}/{command} appliqué")).await;
        steps.event(EventLevel::Notice, &format!("modifications en attente de {} appliquées", spec.id)).await;
        Ok(self.applied(spec, backup, detail, report).await)
    }

    /// Génère la clé demandée par `<generate>` (après confirmation) et la place dans `target` ; la réponse de
    /// l'endpoint n'est jamais renvoyée ni journalisée.
    async fn generate_keys(
        &self,
        spec: &'static KindSpec,
        kg: KeyGen,
        current: Option<&Value>,
        target: &mut Map<String, Value>,
    ) -> Result<(), ServiceError> {
        let endpoint = Endpoint3::parse(kg.endpoint)
            .ok_or_else(|| ServiceError::Unexpected(format!("générateur invalide pour {}", spec.id)))?;
        let mut path = endpoint.path();
        if !kg.arg_field.is_empty() {
            let chosen = target
                .get(kg.arg_field)
                .map(item::as_text)
                .or_else(|| current.and_then(|c| item::flatten(c).get(kg.arg_field).map(item::as_text)))
                .filter(|s| !s.is_empty());
            let arg = match chosen {
                Some(v) => kg.arg_map.iter().find(|(k, _)| *k == v).map(|(_, a)| *a).ok_or_else(|| {
                    ServiceError::InvalidInput(format!(
                        "{} : pas de génération de clé pour {}={}",
                        spec.id,
                        kg.arg_field,
                        sanitize(&v)
                    ))
                })?,
                None => kg.arg_map.first().map(|(_, a)| *a).unwrap_or_default(),
            };
            path = path.arg(arg)?;
        }
        let resp = self.api.get(&path).await.map_err(|e| ServiceError::Api(self.redactor.redact_error(e)))?;
        for (from, to) in kg.fields {
            let value =
                resp.get(*from).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| {
                    ServiceError::Unexpected(format!(
                        "{} n'a pas renvoyé {from} : rien n'a été enregistré",
                        kg.endpoint
                    ))
                })?;
            target.insert((*to).to_owned(), Value::String(value.to_owned()));
        }
        Ok(())
    }

    /// Rechargement du pare-feu (OPNsense ≥ 26.x : plus de savepoint/rollback automatique côté API).
    /// Confirmation utilisateur **avant** application, sauvegarde, puis vérification que l'API répond toujours.
    async fn firewall_locked(
        &self,
        spec: &'static KindSpec,
        confirmer: Option<&dyn Confirmer>,
        report: ApplyReport,
        progress: &dyn ProgressSink,
    ) -> Result<ApplyOutcome, ServiceError> {
        let mut report = report;
        // Étapes : confirmation, sauvegarde, rechargement, puis une par sonde de l'API.
        let mut steps = Steps::new(progress, 3 + PROBE_ATTEMPTS);
        let reference = self.reference(spec);
        // Avant toute question : refus si une règle coupe certainement l'accès à l'API, avertissement si elle le peut.
        let lockout = self.lockout_checked(spec, confirmer.is_some(), &mut report).await?;
        if let Some(confirmer) = confirmer {
            self.require_confirmation(
                confirmer,
                &format!(
                    "OPÉRATION CRITIQUE. Recharger le pare-feu (règles, NAT : TOUTES les modifications en attente) ? OPNsense 26.x n'a plus de retour arrière automatique.{lockout}{}",
                    self.apply_notes(spec, &report)
                ),
            )
            .await?;
            self.recheck_drift(spec, &mut report).await?;
        }
        steps.step("rechargement du pare-feu confirmé par l'utilisateur").await;
        let backup = self.backup().await?;
        steps.step("sauvegarde de configuration prise").await;
        steps
            .event(EventLevel::Info, &format!("sauvegarde {} prise avant rechargement du pare-feu", backup.file))
            .await;
        // Le POST peut échouer alors que les règles sont déjà rechargées : on sonde l'API dans tous les cas.
        let post_problem = match self.api.post(&ApiPath::new("firewall", "filter", "apply"), None).await {
            Ok(resp) => {
                let status = resp.get("status").and_then(Value::as_str).unwrap_or_default().trim().to_owned();
                (status != "OK")
                    .then(|| (format!("firewall/filter/apply a renvoyé status=« {} »", sanitize(&status)), None, false))
            }
            Err(e) => {
                let e = self.redactor.redact_error(e);
                Some((format!("firewall/filter/apply a échoué ({e})"), Some(e.to_json()), e.is_indeterminate()))
            }
        };
        steps.step("firewall/filter/apply envoyé ; sondes de l'API").await;
        let probe = self.probe_api(&mut steps).await;
        let restore = match &reference {
            Some(r) => format!(
                "Restaurer si besoin la sauvegarde de référence {} (état avant les modifications en attente) via la console ou la GUI ; la sauvegarde {} contient déjà ces modifications.",
                r.file, backup.file
            ),
            None => format!(
                "Aucune sauvegarde de référence connue (modifications faites hors de ce processus ?) : la sauvegarde {} contient déjà les modifications en attente ; utiliser l'historique System > Configuration > History.",
                backup.file
            ),
        };
        match (post_problem, probe) {
            (None, Ok(())) => {
                steps.finish("règles rechargées ; API joignable").await;
                steps.event(EventLevel::Notice, "règles de pare-feu rechargées ; API toujours joignable").await;
                Ok(self
                    .applied(
                        spec,
                        backup,
                        "règles rechargées (OK) ; API toujours joignable. Les alias modifiés s'appliquent séparément : apply(kind=\"firewall.alias\").".into(),
                        report,
                    )
                    .await)
            }
            (problem, Err(e)) => {
                steps.finish("API injoignable après rechargement").await;
                steps
                    .event(
                        EventLevel::Warning,
                        "API OPNsense injoignable après rechargement du pare-feu : voir la sauvegarde de référence",
                    )
                    .await;
                // API injoignable : aucun rollback possible ; les écritures restent en attente.
                report.mutations = self
                    .changesets(|m| m.get(&Self::target(spec)).map(Changeset::report_mutations))
                    .unwrap_or_default();
                Ok(ApplyOutcome {
                    kind: spec.id.as_str(),
                    status: ChangesetState::ApiUnreachable.as_str(),
                    detail: format!(
                        "API injoignable après rechargement ({e}){}. {restore}",
                        problem.map(|(p, _, _)| format!(" ; {p}")).unwrap_or_default()
                    ),
                    backup: Some(backup),
                    reference_backup: reference,
                    report,
                })
            }
            (Some((message, api, indeterminate)), Ok(())) => {
                steps.finish("rechargement en échec ; API joignable").await;
                steps.event(EventLevel::Error, "firewall/filter/apply en échec (API toujours joignable)").await;
                Err(self.apply_failed(spec, message, api, indeterminate, report).await)
            }
        }
    }

    /// Défait les écritures non appliquées connues d'une cible (pre-images rejouées en ordre inverse), après
    /// confirmation de l'humain. Rien n'est appliqué : la configuration revient à la sauvegarde de référence.
    pub async fn rollback_pending(
        &self,
        kind: KindId,
        confirmer: &dyn Confirmer,
    ) -> Result<ApplyOutcome, ServiceError> {
        let spec = kind.spec();
        self.ensure_writable(spec)?;
        let _guard = self.write_lock.lock().await;
        let target = Self::target(spec);
        let Some((n, reference)) = self.changesets(|m| {
            m.get(&target).filter(|c| !c.mutations.is_empty()).map(|c| (c.mutations.len(), c.reference.clone()))
        }) else {
            return Err(ServiceError::InvalidInput(format!(
                "aucune écriture non appliquée connue de ce processus pour {target}"
            )));
        };
        self.require_confirmation(
            confirmer,
            &format!(
                "Défaire les {n} écriture(s) non appliquée(s) de {target} (rejeu des valeurs d'avant, en ordre inverse) ? Un objet supprimé est recréé avec un nouvel uuid. Sauvegarde de référence : {}.",
                reference.file
            ),
        )
        .await?;
        let mut report = ApplyReport::default();
        let state = self.rollback_target(&target, &mut report, ChangesetState::NotLoaded).await;
        self.finish_report(Some(&reference), &mut report).await;
        Ok(ApplyOutcome {
            kind: spec.id.as_str(),
            status: state.as_str(),
            backup: None,
            reference_backup: Some(reference),
            detail: if state == ChangesetState::NotLoaded {
                "écritures défaites ; rien n'a été appliqué".into()
            } else {
                "rollback incomplet : voir mutations[].rollback et la sauvegarde de référence".into()
            },
            report,
        })
    }

    // ----- lot transactionnel -----

    /// Lot d'écritures sur **une seule** cible d'apply, puis apply, avec une seule confirmation humaine.
    /// Refusé si des écritures non appliquées existent déjà (sur cette cible ou une autre). Si une écriture
    /// échoue, les précédentes sont défaites (état `partial`) ; si l'apply échoue, toutes le sont
    /// (`not_loaded`) ; un rollback en échec donne `partial_rollback_failed`.
    pub async fn transaction(
        &self,
        ops: Vec<BatchOp>,
        confirmer: &dyn Confirmer,
        progress: &dyn ProgressSink,
    ) -> Result<ApplyOutcome, ServiceError> {
        let Some(first) = ops.first() else { return Err(ServiceError::InvalidInput("lot vide".into())) };
        let spec = first.kind().spec();
        let target = Self::target(spec);
        for op in &ops {
            let s = op.kind().spec();
            self.ensure_writable(s)?;
            if s.singleton {
                return Err(ServiceError::InvalidInput(format!(
                    "{} : réglages globaux, modifiables par update unitaire seulement (hors lot)",
                    s.id
                )));
            }
            if Self::target(s) != target {
                return Err(ServiceError::InvalidInput(format!(
                    "un lot ne vise qu'une cible d'apply : {} ({}) et {} ({})",
                    spec.id,
                    target,
                    s.id,
                    Self::target(s)
                )));
            }
        }
        if spec.apply == Apply::None {
            return Err(ServiceError::ReadOnlyKind(spec.id.as_str()));
        }
        let _guard = self.write_lock.lock().await;
        let pending = self.pending_targets("");
        if !pending.is_empty() {
            let list: Vec<String> =
                pending.iter().map(|p| format!("{} ({} écriture(s))", p.target, p.writes)).collect();
            return Err(ServiceError::InvalidInput(format!(
                "lot transactionnel refusé : écritures non appliquées en attente sur {} ; les appliquer ou les défaire d'abord",
                list.join(", ")
            )));
        }
        // Préparation (lectures seulement).
        let mut prepared: Vec<WriteOp> = Vec::new();
        let mut lines: Vec<String> = Vec::new();
        for op in ops {
            let (w, line) = self.prepare_batch_op(op).await?;
            if let Some(w) = w {
                prepared.push(w);
            }
            lines.push(line);
        }
        if prepared.is_empty() {
            return Err(ServiceError::InvalidInput("aucun changement dans le lot".into()));
        }
        self.require_confirmation(
            confirmer,
            &format!(
                "Lot de {} écriture(s) sur {target}, puis application (TOUTES les modifications en attente de {}) : {}. En cas d'échec, les écritures déjà faites sont défaites.",
                prepared.len(),
                spec.id,
                lines.join(" ; ")
            ),
        )
        .await?;
        // Ouverture : sauvegarde de référence et empreintes de toutes les collections, avant toute écriture.
        let backup = self.backup().await?;
        let mut seen: Vec<&'static str> = Vec::new();
        for w in &prepared {
            if !seen.contains(&w.spec.id.as_str()) {
                seen.push(w.spec.id.as_str());
                self.open_changeset(w.spec, &backup).await?;
            }
        }
        let total = prepared.len();
        let mut report = ApplyReport::default();
        let mut outcome_rows: Vec<MutationReport> = Vec::new();
        let mut failure: Option<(usize, ServiceError)> = None;
        let mut iter = prepared.into_iter().enumerate();
        for (i, w) in iter.by_ref() {
            let (kind, action, uuid) = (w.spec.id.as_str(), w.action, w.uuid.clone());
            match self.execute(&target, &w).await {
                Executed::Done { uuid, .. } => {
                    self.record(&target, w, uuid, true);
                    if i == 0 {
                        report.warnings.extend(self.after_first_write(&target).await);
                    }
                }
                Executed::Failed(e) => {
                    outcome_rows.push(MutationReport {
                        kind,
                        action,
                        uuid,
                        status: MutationStatus::Failed,
                        error: Some(e.to_string()),
                        rollback: None,
                    });
                    failure = Some((i, e));
                    break;
                }
                Executed::Unknown { uuid: u, error } => {
                    self.record(&target, w, u, false);
                    failure = Some((i, error));
                    break;
                }
            }
        }
        let never: Vec<MutationReport> = iter
            .map(|(_, w)| MutationReport {
                kind: w.spec.id.as_str(),
                action: w.action,
                uuid: w.uuid,
                status: MutationStatus::NotAttempted,
                error: None,
                rollback: None,
            })
            .collect();
        if let Some((i, e)) = failure {
            // Rien n'a réussi avant l'échec : rien à défaire, rien n'a été chargé.
            let ok =
                if i == 0 && outcome_rows.len() == 1 { ChangesetState::NotLoaded } else { ChangesetState::Partial };
            let state = self.rollback_target(&target, &mut report, ok).await;
            if let Some(last) = report.mutations.last_mut()
                && last.status == MutationStatus::Indeterminate
            {
                last.error = Some(e.to_string());
            }
            report.mutations.extend(outcome_rows);
            report.mutations.extend(never);
            let reference = self.changesets(|m| m.get(&target).map(|c| c.reference.clone()));
            self.finish_report(reference.as_ref(), &mut report).await;
            return Err(ServiceError::ApplyFailed {
                kind: spec.id.as_str(),
                message: format!("lot interrompu à l'écriture {}/{total} : {e}", i + 1),
                api: match &e {
                    ServiceError::Api(api) => Some(api.to_json()),
                    _ => None,
                },
                reference: reference.map(|r| r.file),
                state,
                report: Box::new(report),
            });
        }
        // Toutes les écritures sont faites : contrôle de dérive, puis apply (déjà confirmé).
        let drift = self.check_drift(spec, &mut report).await;
        let drift = match drift {
            Ok(d) => d,
            Err(ServiceError::Stale { report: r, .. }) => {
                report = *r;
                vec![DriftItem { kind: spec.id.as_str(), uuid: String::new(), change: "unreadable" }]
            }
            Err(e) => return Err(e),
        };
        if !drift.is_empty() {
            report.drift = drift;
            let state = self.rollback_target(&target, &mut report, ChangesetState::RefusedStale).await;
            if state != ChangesetState::RefusedStale {
                report.warnings.push("rollback incomplet après refus pour dérive".into());
            }
            return Err(ServiceError::Stale { kind: spec.id.as_str(), report: Box::new(report) });
        }
        match spec.apply {
            Apply::Reconfigure(_) => self.reconfigure_locked(spec, None, report, progress).await,
            Apply::FirewallReload => self.firewall_locked(spec, None, report, progress).await,
            Apply::None => Err(ServiceError::ReadOnlyKind(spec.id.as_str())),
        }
    }

    /// Prépare une opération de lot (lectures seulement) ; `None` si elle ne change rien.
    async fn prepare_batch_op(&self, op: BatchOp) -> Result<(Option<WriteOp>, String), ServiceError> {
        match op {
            BatchOp::Create { kind, item } => {
                let spec = kind.spec();
                let (w, _, _) = Self::prepare_create(spec, &item, &self.redactor)?;
                refuse_keygen_in_batch(spec, &w.sent)?;
                let shown = summarize(&self.redactor.redact(&Value::Object(w.sent.clone())));
                Ok((Some(w), format!("créer {} ({shown})", spec.id)))
            }
            BatchOp::Update { kind, uuid, patch } => {
                let spec = kind.spec();
                let (patch, _) = Self::prepare_patch(spec, &patch)?;
                refuse_keygen_in_batch(spec, &patch)?;
                let current = self.fetch_writable(spec, &uuid).await?;
                item::check_containers(&current, &patch).map_err(ServiceError::InvalidInput)?;
                let changes = item::diff_with(&current, &patch, &self.redactor, &|f| spec.separator(f));
                let fields: Vec<&str> = changes.iter().map(|c| c.field.as_str()).collect();
                let line = format!(
                    "modifier {} {} ({}) : {}",
                    spec.id,
                    sanitize(&uuid),
                    self.summary(spec, &current),
                    sanitize(&fields.join(", "))
                );
                if changes.is_empty() {
                    return Ok((None, format!("{line} (aucun changement)")));
                }
                Ok((Some(Self::prepare_update(kind, &uuid, patch, &current)?), line))
            }
            BatchOp::Delete { kind, uuid } => {
                let spec = kind.spec();
                let path = crud_path(spec, CrudVerb::Del)?.arg(&uuid)?;
                let current = self.fetch_writable(spec, &uuid).await?;
                let cascade = self.cascade_children(kind, &uuid).await.unwrap_or_default();
                let mut line = format!("supprimer {} {} ({})", spec.id, sanitize(&uuid), self.summary(spec, &current));
                if !cascade.is_empty() {
                    line.push_str(&format!(" avec {} objet(s) rattaché(s) supprimés en cascade", cascade.len()));
                }
                let w = WriteOp {
                    spec,
                    action: WriteAction::Delete,
                    uuid: Some(uuid),
                    path,
                    body: None,
                    sent: Map::new(),
                    enabled: None,
                    preimage: Some(current),
                    cascade,
                };
                Ok((Some(w), line))
            }
            BatchOp::Toggle { kind, uuid, enabled } => {
                let spec = kind.spec();
                let path = Self::toggle_path(spec, &uuid, enabled)?;
                let current = self.fetch_writable(spec, &uuid).await?;
                if !Self::flip_needed(spec, &current, enabled)? {
                    return Ok((None, format!("{} {} : déjà dans l'état demandé", spec.id, sanitize(&uuid))));
                }
                let line = format!(
                    "{} {} {} ({})",
                    toggle_verb(enabled).to_lowercase(),
                    spec.id,
                    sanitize(&uuid),
                    self.summary(spec, &current)
                );
                let w = WriteOp {
                    spec,
                    action: WriteAction::Toggle,
                    uuid: Some(uuid),
                    path,
                    body: None,
                    sent: Map::new(),
                    enabled,
                    preimage: Some(current),
                    cascade: vec![],
                };
                Ok((Some(w), line))
            }
        }
    }

    /// Vérifie que l'API répond encore (plusieurs tentatives espacées).
    async fn probe_api(&self, steps: &mut Steps<'_>) -> Result<(), String> {
        let mut last = String::new();
        for attempt in 0..PROBE_ATTEMPTS {
            if attempt > 0 && !PROBE_DELAY.is_zero() {
                tokio::time::sleep(PROBE_DELAY).await;
            }
            if attempt > 0 {
                steps.step(&format!("sonde {attempt}/{PROBE_ATTEMPTS} en échec, nouvel essai")).await;
            }
            match self.api.get(&ApiPath::new("core", "system", "status")).await {
                Ok(_) => return Ok(()),
                Err(e) => last = e.to_string(),
            }
        }
        Err(format!("{PROBE_ATTEMPTS} sondes en échec : {last}"))
    }

    /// `name` : nom du service ; `instance` : identifiant d'instance (partie après « / » de l'id de core/service/search).
    pub async fn service_control(
        &self,
        name: &str,
        instance: Option<&str>,
        action: ServiceAction,
        confirmer: &dyn Confirmer,
    ) -> Result<Value, ServiceError> {
        if !self.policy.allow_writes {
            return Err(ServiceError::WritesDisabled);
        }
        // « openvpn/1 » est accepté comme nom complet.
        let (name, instance) = match (name.split_once('/'), instance) {
            (Some((n, i)), None) => (n, Some(i)),
            _ => (name, instance),
        };
        let mut path = ApiPath::new("core", "service", action.as_str()).arg(name)?;
        if let Some(id) = instance.filter(|s| !s.is_empty()) {
            path = path.arg(id)?;
        }
        if action != ServiceAction::Start && crate::domain::actions::is_protected_service(name) {
            return Err(ServiceError::InvalidInput(format!(
                "{} du service {} refusé : il peut couper l'accès d'administration ou la journalisation (utiliser la console)",
                action.as_str(),
                sanitize(name)
            )));
        }
        let _guard = self.write_lock.lock().await;
        if action != ServiceAction::Start {
            let warning = if crate::domain::actions::is_critical_service(name) {
                " ATTENTION : service réseau critique (DNS/DHCP/VPN/proxy/passerelles), coupure pour les clients."
            } else {
                ""
            };
            self.require_confirmation(
                confirmer,
                &format!("{} le service {} ?{warning}", action.as_str(), sanitize(&path.args().join("/"))),
            )
            .await?;
        }
        Ok(self.redactor.redact(&self.api.post(&path, None).await?))
    }
}

/// Champs que le contrôleur remet à vide quand ils manquent au patch (`preserve_fields` du kind ; ex. wireguard.client :
/// `setClientAction` repart de `servers=[]`, ce qui détacherait le pair de toutes ses instances). On réinjecte la
/// valeur courante, en chaîne « u1,u2 » (un tableau provoque un HTTP 500).
fn preserve_implicit_fields(spec: &KindSpec, current: &Value, patch: &mut Map<String, Value>) {
    for field in &spec.preserve_fields {
        if patch.contains_key(field) {
            continue;
        }
        let value =
            current.get(field).map(|v| item::as_text(&item::flatten(&json!({ field.as_str(): v }))[field.as_str()]));
        if let Some(s) = value {
            patch.insert(field.clone(), Value::String(s));
        }
    }
}

fn toggle_verb(enabled: Option<bool>) -> &'static str {
    match enabled {
        Some(true) => "Activer",
        Some(false) => "Désactiver",
        None => "Basculer (activer/désactiver)",
    }
}

/// Génération de clé demandée par le patch (valeur `<generate>`), refusée hors du champ prévu par le kind.
fn keygen_request(spec: &'static KindSpec, patch: &Map<String, Value>) -> Result<Option<KeyGen>, ServiceError> {
    let Some(field) = patch.iter().find(|(_, v)| v.as_str() == Some(KeyGen::TRIGGER)).map(|(k, _)| k) else {
        return Ok(None);
    };
    match spec.keygen {
        Some(kg) if kg.trigger_field() == field => Ok(Some(kg)),
        Some(kg) => Err(ServiceError::InvalidInput(format!(
            "{} : « {} » n'est accepté que pour le champ {}",
            spec.id,
            KeyGen::TRIGGER,
            kg.trigger_field()
        ))),
        None => Err(ServiceError::InvalidInput(format!(
            "{} : « {} » n'est pas pris en charge (aucune génération de clé par l'API pour ce type)",
            spec.id,
            KeyGen::TRIGGER
        ))),
    }
}

/// Lot transactionnel : pas de génération de clé (elle suit une confirmation propre, hors du lot).
fn refuse_keygen_in_batch(spec: &'static KindSpec, patch: &Map<String, Value>) -> Result<(), ServiceError> {
    match keygen_request(spec, patch)? {
        Some(kg) => Err(ServiceError::InvalidInput(format!(
            "{} : « {} » ({}) n'est pas accepté dans un lot ; faire create/update unitaire",
            spec.id,
            KeyGen::TRIGGER,
            kg.endpoint
        ))),
        None => Ok(()),
    }
}

fn keygen_warning(keygen: Option<KeyGen>) -> String {
    keygen.map_or_else(String::new, |kg| {
        format!(
            " Une nouvelle clé sera générée par OPNsense ({}) et enregistrée sans être affichée ; une clé existante est remplacée.",
            kg.endpoint
        )
    })
}

/// Erreur d'un endpoint absent (HTTP 404) d'un kind de plugin : le plugin n'est pas installé.
fn module_missing(spec: &'static KindSpec, err: ServiceError) -> ServiceError {
    match err {
        ServiceError::Api(ApiError::Http { status: 404, .. }) if spec.group == "plugins" => {
            ServiceError::ModuleMissing {
                kind: spec.id.as_str(),
                module: spec.module.as_str(),
                package: crate::domain::overrides::vpn_plugins::plugin_package(&spec.module),
            }
        }
        other => other,
    }
}

fn reference_note(reference: Option<&BackupRecord>) -> String {
    match reference {
        Some(r) => format!(" Sauvegarde de référence (avant ces modifications) : {}.", r.file),
        None => String::new(),
    }
}

fn system_rule_error(uuid: &str) -> ServiceError {
    ServiceError::InvalidInput(format!(
        "la règle {} est générée par OPNsense (automatique/legacy) : lecture seule",
        sanitize(uuid)
    ))
}

fn crud_path(spec: &'static KindSpec, verb: CrudVerb) -> Result<ApiPath, ServiceError> {
    match &spec.crud {
        None => Err(ServiceError::ReadOnlyKind(spec.id.as_str())),
        Some(_) => spec.crud_path(verb).ok_or_else(|| {
            ServiceError::InvalidInput(format!("{} n'a pas d'action {} dans OPNsense", spec.id, verb.as_str()))
        }),
    }
}

/// Règle générée par OPNsense (automatique ou legacy) : visible mais non modifiable via l'API MVC.
fn is_system_rule(row: &Value) -> bool {
    let truthy = |k: &str| matches!(row.get(k), Some(v) if v == true || v == 1 || v == "1" || v == "true");
    truthy("legacy") || truthy("is_automatic")
}

/// `id` de core/service/search : « name » ou « name/instance ».
fn split_service_id(row: &Value) -> (Value, Value) {
    let id = row.get("id").and_then(Value::as_str).unwrap_or_default();
    match id.split_once('/') {
        Some((n, i)) => (json!(n), json!(i)),
        None => (row.get("name").cloned().unwrap_or(json!(id)), Value::Null),
    }
}

/// Neutralise une valeur venant d'OPNsense ou de l'agent avant de la montrer à l'humain qui confirme.
/// Contrôles remplacés, caractères invisibles et bidirectionnels retirés, troncature annoncée (`domain::text`).
fn sanitize(s: &str) -> String {
    crate::domain::text::for_human(s, 80)
}

/// Résumé court d'un objet pour les messages de confirmation.
fn summarize(v: &Value) -> String {
    const KEYS: &[&str] =
        &["name", "description", "descr", "hostname", "hw_address", "ip_address", "domain", "server", "content"];
    let Some(o) = v.as_object() else { return String::new() };
    KEYS.iter()
        .filter_map(|k| o.get(*k).map(|val| (k, item::as_text(val))))
        .filter(|(_, t)| !t.is_empty())
        .map(|(k, t)| format!("{k}={}", sanitize(&t)))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn sanitize_strips_control_and_truncates() {
        assert_eq!(sanitize("a\nb\tc"), "a b c");
        assert_eq!(sanitize(&"x".repeat(100)), format!("{}… (100 caractères)", "x".repeat(80)));
        // contrôles bidirectionnels et espaces de largeur nulle retirés du texte montré à l'humain
        assert_eq!(sanitize("sans\u{200B} impact\u{202E}lmth.exe"), "sans impactlmth.exe");
    }

    #[test]
    fn system_rules_detected() {
        assert!(is_system_rule(&json!({"legacy": true})));
        assert!(is_system_rule(&json!({"is_automatic": "1"})));
        assert!(!is_system_rule(&json!({"legacy": false, "is_automatic": 0})));
    }

    #[test]
    fn protected_services() {
        use crate::domain::actions::is_protected_service;
        for n in ["webgui", "configd", "pf", "filter", "openssh", "login", "syslog-ng", "SYSLOG"] {
            assert!(is_protected_service(n), "{n}");
        }
        assert!(!is_protected_service("unbound"));
    }

    #[test]
    fn total_accepts_number_or_string() {
        assert_eq!(read_total(&json!({"total": 3})), Some(3));
        assert_eq!(read_total(&json!({"total": "12"})), Some(12));
        assert_eq!(read_total(&json!({})), None);
    }

    #[test]
    fn wireguard_servers_are_preserved_as_string() {
        let current = json!({"servers": {"u1": {"value": "wg0", "selected": 1}, "u2": {"value": "wg1", "selected": 1}, "u3": {"value": "wg2", "selected": 0}}});
        let mut patch = Map::new();
        let wg = KindId::of("wireguard.client").spec();
        preserve_implicit_fields(wg, &current, &mut patch);
        assert_eq!(patch["servers"], json!("u1,u2"));
        let mut explicit = json!({"servers": "u3"}).as_object().unwrap().clone();
        preserve_implicit_fields(wg, &current, &mut explicit);
        assert_eq!(explicit["servers"], json!("u3"));
        let mut other = Map::new();
        preserve_implicit_fields(KindId::of("kea.reservation").spec(), &current, &mut other);
        assert!(other.is_empty());
    }

    #[test]
    fn service_ids_split() {
        assert_eq!(split_service_id(&json!({"id": "openvpn/1", "name": "openvpn"})), (json!("openvpn"), json!("1")));
        assert_eq!(split_service_id(&json!({"id": "unbound", "name": "unbound"})), (json!("unbound"), Value::Null));
    }
}
