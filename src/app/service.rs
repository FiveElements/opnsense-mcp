use std::sync::Arc;

use serde::Serialize;
use serde_json::{Map, Value, json};
use tokio::sync::Mutex;

use super::{Confirmation, Confirmer, ServiceError};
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
    #[serde(skip_serializing_if = "Value::is_null")]
    pub response: Value,
    pub next_step: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ApplyOutcome {
    pub kind: &'static str,
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup: Option<BackupRecord>,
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

/// Façade applicative : toutes les règles de sécurité (lecture seule, sauvegarde, confirmation, masquage) vivent ici.
pub struct OpnsenseService {
    api: Arc<dyn OpnsenseApi>,
    backups: Arc<dyn BackupStore>,
    redactor: Redactor,
    policy: ServicePolicy,
    /// Sérialise les écritures (plusieurs sessions HTTP possibles).
    write_lock: Mutex<()>,
}

impl OpnsenseService {
    pub fn new(api: Arc<dyn OpnsenseApi>, backups: Arc<dyn BackupStore>, policy: ServicePolicy) -> Self {
        Self { api, backups, redactor: Redactor::new(policy.redact_pubkeys), policy, write_lock: Mutex::new(()) }
    }

    pub fn policy(&self) -> ServicePolicy {
        self.policy
    }

    // ---------- lecture ----------

    pub async fn search(&self, kind: KindId, opts: &SearchOptions) -> Result<SearchPage, ServiceError> {
        let spec = kind.spec();
        let page = opts.page.unwrap_or(1).max(1);
        let rows_per_page = opts.rows.unwrap_or(50).clamp(1, MAX_ROWS);
        let body = json!({
            "current": page,
            "rowCount": rows_per_page,
            "searchPhrase": opts.phrase.as_deref().unwrap_or_default(),
            "sort": {},
        });
        let resp = self.api.post(&spec.search_path(), Some(&body)).await?;
        let all: Vec<Value> = resp.get("rows").and_then(Value::as_array).cloned().unwrap_or_default();
        let total = resp.get("total").and_then(Value::as_u64).unwrap_or(all.len() as u64);
        let scope = if kind == KindId::FirewallRule { opts.scope } else { RuleScope::All };
        let mut hidden = 0;
        let rows = all
            .iter()
            .filter(|r| {
                let system = is_system_rule(r);
                let keep = match scope {
                    RuleScope::All => true,
                    RuleScope::User => !system,
                    RuleScope::Automatic => system,
                };
                hidden += u64::from(!keep);
                keep
            })
            .map(|r| {
                let mut r = self.redactor.redact(r);
                if kind == KindId::FirewallRule
                    && is_system_rule(&r)
                    && let Some(o) = r.as_object_mut()
                {
                    o.insert("read_only".into(), Value::Bool(true));
                }
                if opts.full { r } else { item::compact(&r) }
            })
            .collect();
        Ok(SearchPage { kind: spec.id, rows, total, page, rows_per_page, hidden_rows: hidden })
    }

    /// Objet par uuid, champs « select » aplatis (sauf `raw`) et secrets masqués.
    pub async fn get(&self, kind: KindId, uuid: &str, raw: bool) -> Result<Value, ServiceError> {
        let current = self.fetch(kind.spec(), uuid).await?;
        let shown = if raw { current } else { item::flatten(&current) };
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

    async fn require_confirmation(&self, confirmer: &dyn Confirmer, message: &str) -> Result<(), ServiceError> {
        match confirmer.confirm(message).await {
            Confirmation::Approved => Ok(()),
            Confirmation::Declined => Err(ServiceError::Declined),
            Confirmation::Unavailable(why) => Err(ServiceError::ConfirmationUnavailable(why)),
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

    pub async fn create(
        &self,
        kind: KindId,
        item: Map<String, Value>,
        dry_run: bool,
    ) -> Result<WriteOutcome, ServiceError> {
        let spec = kind.spec();
        let crud = spec.crud.as_ref().ok_or(ServiceError::ReadOnlyKind(spec.id))?;
        if item.is_empty() {
            return Err(ServiceError::InvalidInput("item vide".into()));
        }
        let changes = item::diff(&Value::Object(Map::new()), &item, &self.redactor);
        if dry_run {
            return Ok(WriteOutcome {
                kind: spec.id,
                action: "create",
                uuid: None,
                dry_run: true,
                changes,
                backup: None,
                response: Value::Null,
                next_step: "relancer avec dry_run=false pour créer".into(),
            });
        }
        self.ensure_writable(spec)?;
        let _guard = self.write_lock.lock().await;
        let backup = self.backup().await?;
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
    ) -> Result<WriteOutcome, ServiceError> {
        let spec = kind.spec();
        let crud = spec.crud.as_ref().ok_or(ServiceError::ReadOnlyKind(spec.id))?;
        let current = self.fetch(spec, uuid).await?;
        let changes = item::diff(&current, &patch, &self.redactor);
        let base = WriteOutcome {
            kind: spec.id,
            action: "update",
            uuid: Some(uuid.into()),
            dry_run,
            changes,
            backup: None,
            response: Value::Null,
            next_step: String::new(),
        };
        if base.changes.is_empty() {
            return Ok(WriteOutcome { next_step: "aucun changement".into(), ..base });
        }
        if dry_run {
            return Ok(WriteOutcome { next_step: "relancer avec dry_run=false pour enregistrer".into(), ..base });
        }
        self.ensure_writable(spec)?;
        let _guard = self.write_lock.lock().await;
        let backup = self.backup().await?;
        let body = json!({ crud.body_key: patch });
        let path = crud_path(spec, CrudVerb::Set)?.arg(uuid)?;
        let resp = self.api.post(&path, Some(&body)).await?;
        Ok(WriteOutcome {
            backup: Some(backup),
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
        let spec = kind.spec();
        self.ensure_writable(spec)?;
        let path = crud_path(spec, CrudVerb::Del)?.arg(uuid)?;
        // Les règles automatiques/legacy n'ont pas d'objet MVC : NotFound ici, avant toute sauvegarde.
        let current = self.fetch(spec, uuid).await?;
        let summary = summarize(&self.redactor.redact(&item::flatten(&current)));
        self.require_confirmation(confirmer, &format!("Supprimer {} {uuid} ? {summary}", spec.id)).await?;
        let _guard = self.write_lock.lock().await;
        let backup = self.backup().await?;
        let resp = self.api.post(&path, None).await?;
        if resp.get("result").and_then(Value::as_str) == Some("not found") {
            return Err(ServiceError::NotFound { kind: spec.id, uuid: uuid.into() });
        }
        Ok(WriteOutcome {
            kind: spec.id,
            action: "delete",
            uuid: Some(uuid.into()),
            dry_run: false,
            changes: vec![],
            backup: Some(backup),
            response: self.redactor.redact(&resp),
            next_step: Self::next_step(spec),
        })
    }

    pub async fn toggle(&self, kind: KindId, uuid: &str, enabled: Option<bool>) -> Result<WriteOutcome, ServiceError> {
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
        self.fetch(spec, uuid).await?;
        let _guard = self.write_lock.lock().await;
        let backup = self.backup().await?;
        let resp = self.api.post(&path, None).await?;
        Ok(WriteOutcome {
            kind: spec.id,
            action: "toggle",
            uuid: Some(uuid.into()),
            dry_run: false,
            changes: vec![],
            backup: Some(backup),
            response: self.redactor.redact(&resp),
            next_step: Self::next_step(spec),
        })
    }

    /// Applique les modifications en attente d'un type.
    pub async fn apply(&self, kind: KindId, confirmer: &dyn Confirmer) -> Result<ApplyOutcome, ServiceError> {
        let spec = kind.spec();
        self.ensure_writable(spec)?;
        match spec.apply {
            Apply::None => Err(ServiceError::ReadOnlyKind(spec.id)),
            Apply::Reconfigure { module, controller, command } => {
                if spec.apply_needs_confirmation {
                    self.require_confirmation(
                        confirmer,
                        &format!("Appliquer les modifications {} ({module}/{controller}/{command}) ?", spec.id),
                    )
                    .await?;
                }
                let _guard = self.write_lock.lock().await;
                let backup = self.backup().await?;
                let resp = self.api.post(&ApiPath::new(module, controller, command), None).await?;
                let detail = resp
                    .get("status")
                    .or_else(|| resp.get("result"))
                    .and_then(Value::as_str)
                    .unwrap_or("ok")
                    .trim()
                    .to_owned();
                Ok(ApplyOutcome { kind: spec.id, status: "applied", backup: Some(backup), detail })
            }
            Apply::FirewallReload => self.firewall_apply(confirmer).await,
        }
    }

    /// Rechargement du pare-feu (OPNsense ≥ 26.x : plus de savepoint/rollback automatique côté API).
    /// Confirmation utilisateur **avant** application, sauvegarde, puis vérification que l'API répond toujours.
    async fn firewall_apply(&self, confirmer: &dyn Confirmer) -> Result<ApplyOutcome, ServiceError> {
        self.require_confirmation(
            confirmer,
            "Recharger les règles de pare-feu ? OPNsense 26.x n'a plus de retour arrière automatique : une sauvegarde de configuration sera prise juste avant.",
        )
        .await?;
        let _guard = self.write_lock.lock().await;
        let backup = self.backup().await?;
        let resp = self.api.post(&ApiPath::new("firewall", "filter", "apply"), None).await?;
        let status = resp.get("status").and_then(Value::as_str).unwrap_or_default().trim().to_owned();
        if status.eq_ignore_ascii_case("error") {
            return Err(ServiceError::Unexpected("firewall/filter/apply a renvoyé status=error".into()));
        }
        if let Err(e) = self.api.get(&ApiPath::new("core", "system", "status")).await {
            return Ok(ApplyOutcome {
                kind: "firewall.rule",
                status: "api_unreachable",
                detail: format!(
                    "API injoignable après rechargement ({e}). Restaurer si besoin la sauvegarde locale {} via la console ou la GUI.",
                    backup.file
                ),
                backup: Some(backup),
            });
        }
        Ok(ApplyOutcome {
            kind: "firewall.rule",
            status: "applied",
            backup: Some(backup),
            detail: format!("règles rechargées ({status}) ; API toujours joignable"),
        })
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
        if action != ServiceAction::Start {
            self.require_confirmation(
                confirmer,
                &format!("{} le service {} ?", action.as_str(), sanitize(&path.args().join("/"))),
            )
            .await?;
        }
        let _guard = self.write_lock.lock().await;
        Ok(self.redactor.redact(&self.api.post(&path, None).await?))
    }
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
    fn service_ids_split() {
        assert_eq!(split_service_id(&json!({"id": "openvpn/1", "name": "openvpn"})), (json!("openvpn"), json!("1")));
        assert_eq!(split_service_id(&json!({"id": "unbound", "name": "unbound"})), (json!("unbound"), Value::Null));
    }
}
