use std::{collections::HashMap, sync::Arc, time::Duration};

use serde::Serialize;
use serde_json::{Map, Value, json};
use tokio::sync::Mutex;

use super::{
    Confirmation, Confirmer, ServiceError,
    progress::{EventLevel, NoProgress, ProgressSink, Steps},
};
use crate::{
    backup::{BackupRecord, BackupStore},
    domain::{
        catalog::Catalog,
        item::{self, FieldChange},
        kinds::{Apply, Crud, CrudVerb, KindId, KindSpec},
        redact::Redactor,
    },
    opnsense::{ApiPath, OpnsenseApi},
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

const MAX_ROWS: u64 = 500;
/// Lignes demandées par requête de recherche : OPNsense 26.7 sert un corps chunked corrompu au-delà
/// d'environ 64 Ko (constaté sur filter/search_rule avec rowCount=500), donc on pagine côté serveur par 50.
const FETCH_CHUNK: u64 = 50;
/// Colonnes de recherche sans intérêt pour un agent (tri, compteurs), retirées hors `full`.
const NOISE_PREFIXES: &[&str] = &["sort_", "in_block_", "in_pass_", "out_block_", "out_pass_"];
const NOISE_FIELDS: &[&str] = &["eval_match"];

/// Services dont l'arrêt/redémarrage peut couper l'accès d'administration ou la journalisation.
const PROTECTED_SERVICES: &[&str] = &["webgui", "configd", "pf", "filter", "openssh", "sshd", "login"];
const PROTECTED_SERVICE_PREFIXES: &[&str] = &["syslog"];
/// Services réseau critiques : confirmation avec avertissement renforcé.
const CRITICAL_SERVICE_PREFIXES: &[&str] = &["unbound", "kea", "wireguard", "caddy", "dpinger"];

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
    /// Sauvegarde de référence par service à appliquer (clé : endpoint d'application) : prise avant la
    /// première écriture non appliquée, effacée après un apply réussi.
    references: std::sync::Mutex<HashMap<String, BackupRecord>>,
}

impl OpnsenseService {
    pub fn new(api: Arc<dyn OpnsenseApi>, backups: Arc<dyn BackupStore>, policy: ServicePolicy) -> Self {
        Self {
            api,
            backups,
            redactor: Redactor::new(policy.redact_pubkeys),
            policy,
            write_lock: Mutex::new(()),
            references: std::sync::Mutex::new(HashMap::new()),
        }
    }

    pub fn policy(&self) -> ServicePolicy {
        self.policy
    }

    // ---------- lecture ----------

    pub async fn search(&self, kind: KindId, opts: &SearchOptions) -> Result<SearchPage, ServiceError> {
        let spec = kind.spec();
        let page = opts.page.unwrap_or(1).max(1);
        let rows_per_page = opts.rows.unwrap_or(50).clamp(1, MAX_ROWS);
        let scope = if kind == KindId::FirewallRule { opts.scope } else { RuleScope::All };
        // Filtrage par scope : on charge jusqu'à 500 lignes, on filtre, puis on pagine localement
        // (filtrer une page serveur fausserait total et pagination).
        let scoped = scope != RuleScope::All;
        let (offset, count) =
            if scoped { (0, MAX_ROWS) } else { ((page - 1).saturating_mul(rows_per_page), rows_per_page) };
        let (all, server_total) =
            self.fetch_rows(&spec.search_path(), opts.phrase.as_deref().unwrap_or_default(), offset, count).await?;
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
                let mut r = self.redactor.redact(r);
                if kind == KindId::FirewallRule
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
        Ok(SearchPage { kind: spec.id, rows, total, page, rows_per_page, hidden_rows: hidden, truncated })
    }

    /// Lignes `[offset, offset + count)` d'une recherche, chargées par pages serveur de `FETCH_CHUNK`.
    /// Renvoie aussi le total annoncé par OPNsense.
    async fn fetch_rows(
        &self,
        path: &ApiPath,
        phrase: &str,
        offset: u64,
        count: u64,
    ) -> Result<(Vec<Value>, u64), ServiceError> {
        let mut rows = Vec::new();
        let mut total = None;
        let first = offset / FETCH_CHUNK;
        let last = (offset + count.max(1) - 1) / FETCH_CHUNK;
        let mut fetched = first * FETCH_CHUNK;
        for server_page in first..=last {
            let body = json!({
                "current": server_page + 1,
                "rowCount": FETCH_CHUNK,
                "searchPhrase": phrase,
                "sort": {},
            });
            let resp = self.api.post(path, Some(&body)).await?;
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
        let current = self.fetch(kind.spec(), uuid).await?;
        let shown = if raw { current } else { item::flatten_with(&current, &|f| kind.spec().separator(f)) };
        Ok(self.redactor.redact(&shown))
    }

    async fn fetch(&self, spec: &'static KindSpec, uuid: &str) -> Result<Value, ServiceError> {
        let crud = spec.crud.as_ref().ok_or(ServiceError::ReadOnlyKind(spec.id))?;
        let path = crud_path(spec, CrudVerb::Get)?.arg(uuid)?;
        let resp = self.api.get(&path).await?;
        match resp.get(crud.body_key) {
            Some(v @ Value::Object(m)) if !m.is_empty() => Ok(v.clone()),
            _ => Err(ServiceError::NotFound { kind: spec.id, uuid: uuid.into() }),
        }
    }

    pub async fn api_get(&self, raw_path: &str) -> Result<Value, ServiceError> {
        let path = ApiPath::parse(raw_path)?;
        Catalog::embedded()
            .is_safe_read(path.module(), path.controller(), path.command())
            .map_err(ServiceError::InvalidInput)?;
        Ok(self.redactor.redact(&self.api.get(&path).await?))
    }

    pub async fn system_status(&self) -> Result<Value, ServiceError> {
        self.read(ApiPath::new("core", "system", "status")).await
    }

    pub async fn services(&self) -> Result<Value, ServiceError> {
        let opts = SearchOptions { rows: Some(MAX_ROWS), full: true, ..Default::default() };
        let page = self.search(KindId::CoreService, &opts).await?;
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
        let crud = spec.crud.as_ref().ok_or(ServiceError::ReadOnlyKind(spec.id))?;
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

    /// Clé de la sauvegarde de référence : les types partageant un même apply partagent les modifications en attente.
    fn reference_key(spec: &KindSpec) -> String {
        spec.apply_label()
    }

    fn reference(&self, spec: &KindSpec) -> Option<BackupRecord> {
        self.references
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&Self::reference_key(spec))
            .cloned()
    }

    fn clear_reference(&self, spec: &KindSpec) -> Option<BackupRecord> {
        self.references.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&Self::reference_key(spec))
    }

    /// Sauvegarde avant écriture. La première écriture non appliquée d'un service fixe la sauvegarde de
    /// référence (OPNsense écrit config.xml dès add/set/del : les sauvegardes suivantes contiennent déjà le changement).
    async fn pre_write_backup(&self, spec: &KindSpec) -> Result<(BackupRecord, BackupRecord), ServiceError> {
        let backup = self.backup().await?;
        let reference = self
            .references
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(Self::reference_key(spec))
            .or_insert_with(|| backup.clone())
            .clone();
        Ok((backup, reference))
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
            Apply::Reconfigure { .. } | Apply::FirewallReload => {
                format!("modification enregistrée mais pas encore active : appeler apply(kind=\"{}\")", spec.id)
            }
        }
    }

    /// Normalise le patch tel qu'il sera envoyé (et montré dans le diff), sans les valeurs masquées recopiées.
    fn prepare_patch(
        spec: &'static KindSpec,
        patch: &Map<String, Value>,
    ) -> Result<(Map<String, Value>, Vec<String>), ServiceError> {
        let mut patch = item::normalize_patch(patch, &|f| spec.separator(f)).map_err(ServiceError::InvalidInput)?;
        let ignored = item::strip_masked(&mut patch);
        Ok((patch, ignored))
    }

    /// Objet à modifier : refuse explicitement les règles automatiques/legacy du pare-feu.
    async fn fetch_writable(&self, spec: &'static KindSpec, uuid: &str) -> Result<Value, ServiceError> {
        let is_rule = std::ptr::eq(spec, KindId::FirewallRule.spec());
        match self.fetch(spec, uuid).await {
            Ok(v) if is_rule && is_system_rule(&v) => Err(system_rule_error(uuid)),
            Err(ServiceError::NotFound { kind, uuid: u }) => {
                // Les règles automatiques/legacy n'ont pas d'objet MVC : get_rule renvoie un objet vide.
                if is_rule && self.is_listed_system_rule(uuid).await {
                    Err(system_rule_error(uuid))
                } else {
                    Err(ServiceError::NotFound { kind, uuid: u })
                }
            }
            other => other,
        }
    }

    async fn is_listed_system_rule(&self, uuid: &str) -> bool {
        let body = json!({"current": 1, "rowCount": MAX_ROWS, "searchPhrase": "", "sort": {}});
        let Ok(resp) = self.api.post(&KindId::FirewallRule.spec().search_path(), Some(&body)).await else {
            return false;
        };
        resp.get("rows").and_then(Value::as_array).is_some_and(|rows| {
            rows.iter().any(|r| r.get("uuid").and_then(Value::as_str) == Some(uuid) && is_system_rule(r))
        })
    }

    fn summary(&self, spec: &'static KindSpec, current: &Value) -> String {
        summarize(&self.redactor.redact(&item::flatten_with(current, &|f| spec.separator(f))))
    }

    pub async fn create(
        &self,
        kind: KindId,
        item: Map<String, Value>,
        dry_run: bool,
    ) -> Result<WriteOutcome, ServiceError> {
        let spec = kind.spec();
        let crud = spec.crud.as_ref().ok_or(ServiceError::ReadOnlyKind(spec.id))?;
        let (item, ignored_fields) = Self::prepare_patch(spec, &item)?;
        if item.is_empty() {
            return Err(ServiceError::InvalidInput("item vide".into()));
        }
        let changes = item::diff_with(&Value::Object(Map::new()), &item, &self.redactor, &|f| spec.separator(f));
        if dry_run {
            return Ok(WriteOutcome {
                kind: spec.id,
                action: "create",
                uuid: None,
                dry_run: true,
                changes,
                backup: None,
                reference_backup: None,
                ignored_fields,
                response: Value::Null,
                next_step: "relancer avec dry_run=false pour créer".into(),
            });
        }
        self.ensure_writable(spec)?;
        let _guard = self.write_lock.lock().await;
        let (backup, reference) = self.pre_write_backup(spec).await?;
        let body = json!({ crud.body_key: item });
        let resp = self.api.post(&crud_path(spec, CrudVerb::Add)?, Some(&body)).await?;
        let uuid = resp.get("uuid").and_then(Value::as_str).map(str::to_owned);
        Ok(WriteOutcome {
            kind: spec.id,
            action: "create",
            uuid,
            dry_run: false,
            changes,
            backup: Some(backup),
            reference_backup: Some(reference),
            ignored_fields,
            response: self.redactor.redact(&resp),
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
        let crud = spec.crud.as_ref().ok_or(ServiceError::ReadOnlyKind(spec.id))?;
        let (patch, ignored_fields) = Self::prepare_patch(spec, &patch)?;
        if !dry_run {
            self.ensure_writable(spec)?;
        }
        // Verrou avant la lecture : l'état lu (diff, servers réinjectés) est celui qui sera écrit.
        let _guard = if dry_run { None } else { Some(self.write_lock.lock().await) };
        let current = self.fetch_writable(spec, uuid).await?;
        let changes = item::diff_with(&current, &patch, &self.redactor, &|f| spec.separator(f));
        let base = WriteOutcome {
            kind: spec.id,
            action: "update",
            uuid: Some(uuid.into()),
            dry_run,
            changes,
            backup: None,
            reference_backup: None,
            ignored_fields,
            response: Value::Null,
            next_step: String::new(),
        };
        if base.changes.is_empty() {
            return Ok(WriteOutcome { next_step: "aucun changement".into(), ..base });
        }
        if dry_run {
            return Ok(WriteOutcome { next_step: "relancer avec dry_run=false pour enregistrer".into(), ..base });
        }
        if spec.critical_writes {
            let fields: Vec<&str> = base.changes.iter().map(|c| c.field.as_str()).collect();
            self.require_confirmation(
                confirmer,
                &format!(
                    "Modifier {} {uuid} ({}) ? Champs : {}. Tout le service en dépend.",
                    spec.id,
                    self.summary(spec, &current),
                    sanitize(&fields.join(", "))
                ),
            )
            .await?;
        }
        let mut body_patch = patch;
        preserve_implicit_fields(kind, &current, &mut body_patch);
        let (backup, reference) = self.pre_write_backup(spec).await?;
        let body = json!({ crud.body_key: body_patch });
        let path = crud_path(spec, CrudVerb::Set)?.arg(uuid)?;
        let resp = self.api.post(&path, Some(&body)).await?;
        Ok(WriteOutcome {
            backup: Some(backup),
            reference_backup: Some(reference),
            response: self.redactor.redact(&resp),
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
        if kind == KindId::UnboundHostOverride {
            message.push_str(&match self.count_host_aliases(uuid).await {
                Some(0) => " (aucun alias rattaché)".to_owned(),
                Some(n) => format!(" ATTENTION : ses {n} alias (unbound.host_alias) seront supprimés en cascade."),
                None => " ATTENTION : ses alias éventuels (unbound.host_alias) seront supprimés en cascade.".to_owned(),
            });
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
        let (backup, reference) = self.pre_write_backup(spec).await?;
        steps.step("sauvegarde de configuration prise").await;
        steps
            .event(EventLevel::Info, &format!("sauvegarde {} prise avant suppression ({})", backup.file, spec.id))
            .await;
        let resp = self.api.post(&path, None).await?;
        if resp.get("result").and_then(Value::as_str) == Some("not found") {
            return Err(ServiceError::NotFound { kind: spec.id, uuid: uuid.into() });
        }
        steps.step("objet supprimé (actif après apply)").await;
        steps.event(EventLevel::Notice, &format!("{} {uuid} supprimé ; actif après apply", spec.id)).await;
        Ok(WriteOutcome {
            kind: spec.id,
            action: "delete",
            uuid: Some(uuid.into()),
            dry_run: false,
            changes: vec![],
            backup: Some(backup),
            reference_backup: Some(reference),
            ignored_fields: vec![],
            response: self.redactor.redact(&resp),
            next_step: Self::next_step(spec),
        })
    }

    /// Nombre d'alias Unbound rattachés à une surcharge d'hôte (supprimés en cascade avec elle).
    async fn count_host_aliases(&self, host_uuid: &str) -> Option<usize> {
        let body = json!({"current": 1, "rowCount": MAX_ROWS, "searchPhrase": "", "sort": {}});
        let resp = self.api.post(&KindId::UnboundHostAlias.spec().search_path(), Some(&body)).await.ok()?;
        let rows = resp.get("rows")?.as_array()?;
        Some(rows.iter().filter(|r| r.get("host").and_then(Value::as_str) == Some(host_uuid)).count())
    }

    pub async fn toggle(
        &self,
        kind: KindId,
        uuid: &str,
        enabled: Option<bool>,
        confirmer: &dyn Confirmer,
    ) -> Result<WriteOutcome, ServiceError> {
        let spec = kind.spec();
        let crud = self.ensure_writable(spec)?;
        let takes_state =
            crud.toggle.ok_or_else(|| ServiceError::InvalidInput(format!("{} n'a pas d'action toggle", spec.id)))?;
        let mut path = crud_path(spec, CrudVerb::Toggle)?.arg(uuid)?;
        match (enabled, takes_state) {
            (Some(e), true) => path = path.arg(if e { "1" } else { "0" })?,
            (Some(_), false) => {
                return Err(ServiceError::InvalidInput(format!(
                    "{} ne permet qu'une bascule : omettre 'enabled'",
                    spec.id
                )));
            }
            (None, _) => {}
        }
        let _guard = self.write_lock.lock().await;
        let current = self.fetch_writable(spec, uuid).await?;
        // Désactiver (ou basculer sans savoir dans quel sens) peut couper un service : confirmation.
        if spec.critical_writes || enabled != Some(true) {
            let verb = match enabled {
                Some(true) => "Activer",
                Some(false) => "Désactiver",
                None => "Basculer (activer/désactiver)",
            };
            self.require_confirmation(
                confirmer,
                &format!("{verb} {} {uuid} ? {}", spec.id, self.summary(spec, &current)),
            )
            .await?;
        }
        let (backup, reference) = self.pre_write_backup(spec).await?;
        let resp = self.api.post(&path, None).await?;
        Ok(WriteOutcome {
            kind: spec.id,
            action: "toggle",
            uuid: Some(uuid.into()),
            dry_run: false,
            changes: vec![],
            backup: Some(backup),
            reference_backup: Some(reference),
            ignored_fields: vec![],
            response: self.redactor.redact(&resp),
            next_step: Self::next_step(spec),
        })
    }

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
        let spec = kind.spec();
        self.ensure_writable(spec)?;
        match spec.apply {
            Apply::None => Err(ServiceError::ReadOnlyKind(spec.id)),
            Apply::Reconfigure { module, controller, command } => {
                let mut steps = Steps::new(progress, if spec.apply_needs_confirmation { 3 } else { 2 });
                // Verrou avant l'élicitation : aucune écriture ne peut s'intercaler entre l'accord et l'apply.
                let _guard = self.write_lock.lock().await;
                let reference = self.reference(spec);
                if spec.apply_needs_confirmation {
                    let warning = match module {
                        "kea" => " Kea est arrêté puis redémarré : courte coupure DHCP.",
                        "wireguard" => " Les tunnels WireGuard sont reconfigurés : coupure possible des pairs.",
                        "unbound" => " Unbound est rechargé : courte coupure DNS.",
                        "firewall" => " Les tables pf sont rechargées : un alias vidé peut couper l'accès.",
                        _ => "",
                    };
                    self.require_confirmation(
                        confirmer,
                        &format!(
                            "Appliquer TOUTES les modifications en attente de {} ({module}/{controller}/{command}) ?{warning}{}",
                            spec.id,
                            reference_note(reference.as_ref())
                        ),
                    )
                    .await?;
                    steps.step("application confirmée par l'utilisateur").await;
                }
                let backup = self.backup().await?;
                steps.step("sauvegarde de configuration prise").await;
                steps
                    .event(EventLevel::Info, &format!("sauvegarde {} prise avant apply de {}", backup.file, spec.id))
                    .await;
                let resp = match self.api.post(&ApiPath::new(module, controller, command), None).await {
                    Ok(resp) => resp,
                    Err(e) => {
                        steps
                            .event(
                                EventLevel::Error,
                                &format!("échec de {module}/{controller}/{command} pour {}", spec.id),
                            )
                            .await;
                        return Err(ServiceError::ApplyFailed {
                            kind: spec.id,
                            message: e.to_string(),
                            api: Some(e.to_json()),
                            reference: reference.map(|r| r.file),
                        });
                    }
                };
                let detail = resp
                    .get("status")
                    .or_else(|| resp.get("result"))
                    .and_then(Value::as_str)
                    .unwrap_or("ok")
                    .trim()
                    .to_owned();
                let reference = self.clear_reference(spec);
                steps.finish(&format!("{module}/{controller}/{command} appliqué")).await;
                steps.event(EventLevel::Notice, &format!("modifications en attente de {} appliquées", spec.id)).await;
                Ok(ApplyOutcome {
                    kind: spec.id,
                    status: "applied",
                    backup: Some(backup),
                    reference_backup: reference,
                    detail,
                })
            }
            Apply::FirewallReload => self.firewall_apply(spec, confirmer, progress).await,
        }
    }

    /// Rechargement du pare-feu (OPNsense ≥ 26.x : plus de savepoint/rollback automatique côté API).
    /// Confirmation utilisateur **avant** application, sauvegarde, puis vérification que l'API répond toujours.
    async fn firewall_apply(
        &self,
        spec: &'static KindSpec,
        confirmer: &dyn Confirmer,
        progress: &dyn ProgressSink,
    ) -> Result<ApplyOutcome, ServiceError> {
        // Étapes : confirmation, sauvegarde, rechargement, puis une par sonde de l'API.
        let mut steps = Steps::new(progress, 3 + PROBE_ATTEMPTS);
        let _guard = self.write_lock.lock().await;
        let reference = self.reference(spec);
        self.require_confirmation(
            confirmer,
            &format!(
                "Recharger les règles de pare-feu (TOUTES les modifications en attente) ? OPNsense 26.x n'a plus de retour arrière automatique.{}",
                reference_note(reference.as_ref())
            ),
        )
        .await?;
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
                    .then(|| (format!("firewall/filter/apply a renvoyé status=« {} »", sanitize(&status)), None))
            }
            Err(e) => Some((format!("firewall/filter/apply a échoué ({e})"), Some(e.to_json()))),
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
                let reference = self.clear_reference(spec);
                Ok(ApplyOutcome {
                    kind: spec.id,
                    status: "applied",
                    backup: Some(backup),
                    reference_backup: reference,
                    detail: "règles rechargées (OK) ; API toujours joignable. Les alias modifiés s'appliquent séparément : apply(kind=\"firewall.alias\").".into(),
                })
            }
            (problem, Err(e)) => {
                steps.finish("API injoignable après rechargement").await;
                steps
                    .event(
                        EventLevel::Warning,
                        "API OPNsense injoignable après rechargement du pare-feu : voir la sauvegarde de référence",
                    )
                    .await;
                Ok(ApplyOutcome {
                    kind: spec.id,
                    status: "api_unreachable",
                    detail: format!(
                        "API injoignable après rechargement ({e}){}. {restore}",
                        problem.map(|(p, _)| format!(" ; {p}")).unwrap_or_default()
                    ),
                    backup: Some(backup),
                    reference_backup: reference,
                })
            }
            (Some((message, api)), Ok(())) => {
                steps.finish("rechargement en échec ; API joignable").await;
                steps.event(EventLevel::Error, "firewall/filter/apply en échec (API toujours joignable)").await;
                Err(ServiceError::ApplyFailed { kind: spec.id, message, api, reference: reference.map(|r| r.file) })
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
        if action != ServiceAction::Start && is_protected_service(name) {
            return Err(ServiceError::InvalidInput(format!(
                "{} du service {} refusé : il peut couper l'accès d'administration ou la journalisation (utiliser la console)",
                action.as_str(),
                sanitize(name)
            )));
        }
        let _guard = self.write_lock.lock().await;
        if action != ServiceAction::Start {
            let lower = name.to_ascii_lowercase();
            let warning = if CRITICAL_SERVICE_PREFIXES.iter().any(|p| lower.starts_with(p)) {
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

/// wireguard.client : `setClientAction` repart de `servers=[]` quand le champ est absent, ce qui détache le
/// pair de toutes les instances. On réinjecte la valeur courante, en chaîne « u1,u2 » (un tableau provoque un HTTP 500).
fn preserve_implicit_fields(kind: KindId, current: &Value, patch: &mut Map<String, Value>) {
    if kind == KindId::WireguardClient && !patch.contains_key("servers") {
        let servers = current.get("servers").map(|v| item::as_text(&item::flatten(&json!({"servers": v}))["servers"]));
        if let Some(s) = servers {
            patch.insert("servers".into(), Value::String(s));
        }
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

fn is_protected_service(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    PROTECTED_SERVICES.contains(&n.as_str()) || PROTECTED_SERVICE_PREFIXES.iter().any(|p| n.starts_with(p))
}

/// `total` d'une recherche, nombre ou chaîne selon les contrôleurs.
fn read_total(resp: &Value) -> Option<u64> {
    let t = resp.get("total")?;
    t.as_u64().or_else(|| t.as_str().and_then(|s| s.trim().parse().ok()))
}

fn crud_path(spec: &'static KindSpec, verb: CrudVerb) -> Result<ApiPath, ServiceError> {
    spec.crud_path(verb).ok_or(ServiceError::ReadOnlyKind(spec.id))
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
fn sanitize(s: &str) -> String {
    let clean: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let mut out: String = clean.chars().take(80).collect();
    if clean.chars().count() > 80 {
        out.push('…');
    }
    out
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
        assert_eq!(sanitize(&"x".repeat(100)).chars().count(), 81);
    }

    #[test]
    fn system_rules_detected() {
        assert!(is_system_rule(&json!({"legacy": true})));
        assert!(is_system_rule(&json!({"is_automatic": "1"})));
        assert!(!is_system_rule(&json!({"legacy": false, "is_automatic": 0})));
    }

    #[test]
    fn protected_services() {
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
        preserve_implicit_fields(KindId::WireguardClient, &current, &mut patch);
        assert_eq!(patch["servers"], json!("u1,u2"));
        let mut explicit = json!({"servers": "u3"}).as_object().unwrap().clone();
        preserve_implicit_fields(KindId::WireguardClient, &current, &mut explicit);
        assert_eq!(explicit["servers"], json!("u3"));
        let mut other = Map::new();
        preserve_implicit_fields(KindId::KeaReservation, &current, &mut other);
        assert!(other.is_empty());
    }

    #[test]
    fn service_ids_split() {
        assert_eq!(split_service_id(&json!({"id": "openvpn/1", "name": "openvpn"})), (json!("openvpn"), json!("1")));
        assert_eq!(split_service_id(&json!({"id": "unbound", "name": "unbound"})), (json!("unbound"), Value::Null));
    }
}
