use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub(crate) mod batch;
pub(crate) mod settings;

use serde::Serialize;
use serde_json::{Map, Value, json};
use tokio::sync::Mutex;

use super::{
    Confirmation, Confirmer, ServiceError,
    changeset::{
        self, ApplyReport, CascadeChild, Changeset, ChangesetState, Check, DriftItem, FingerprintReport, Image,
        Mutation, MutationReport, MutationStatus, PendingTarget, Preimage, Snapshot, UndoContext, Verified,
        WriteAction, check_object, fetch_raw,
        fingerprint::{self, Expectations, read_total},
        image, not_as_sent, plan, revisions, settle, undo_group, verify_create, verify_delete, verify_toggle,
        verify_update,
    },
    progress::{EventLevel, NoProgress, ProgressSink, Steps},
};
use crate::{
    backup::{BackupRecord, BackupStore},
    domain::{
        actions::{self, ActionPolicy, ActionRisk},
        auth,
        catalog::{Catalog, PAGE_ROWS, SearchBound},
        item::{self, FieldChange},
        kinds::{
            self, Apply, CRITICAL_APPLY_MODULES, Crud, CrudVerb, Endpoint3, KeyGen, KindId, KindSpec, Risk, ToggleMode,
        },
        overrides,
        redact::Redactor,
    },
    opnsense::{
        ApiError, ApiPath, OpnsenseApi,
        outcome::{self, ApplyAnswer},
    },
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
    /// Défaire les écritures non appliquées de la cible au lieu d'appliquer ([`OpnsenseService::rollback_pending`]).
    pub rollback_pending: bool,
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
    /// Ligne montrée à l'humain (valeurs masquées) dans les confirmations, puis dans celle de l'apply.
    shown: String,
}

enum Executed {
    Done {
        uuid: Option<String>,
        response: Value,
        note: Option<String>,
    },
    /// Écriture certainement non faite (refus, connexion impossible).
    Failed(ServiceError),
    /// Issue inconnue : enregistrée comme incertaine (le rollback la traite). `known` : création, uuid présents juste
    /// avant l'envoi.
    Unknown {
        uuid: Option<String>,
        error: ServiceError,
        known: Option<BTreeSet<String>>,
    },
}

/// Ce que l'exécution d'une écriture ajoute à la mutation enregistrée.
#[derive(Default)]
struct Trace {
    certain: bool,
    image: Option<Image>,
    unverified: Option<String>,
    known: Option<BTreeSet<String>>,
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
    /// Phrase appliquée localement (contrôleur à secrets) : plus de lignes que la limite de chargement (500) existent.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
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
    /// Action inverse (`alias_util` add ↔ delete), quand elle existe : l'effet est immédiat, sans apply ni rollback.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub undo: Option<String>,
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

/// Recherche lue en GET qui ignore la pagination (`searchRecordsetBase` lit `current`/`rowCount` dans le POST
/// seulement, jeu complet en GET) : plus de lignes que `rowCount` dans la réponse. La page demandée est découpée ici et
/// signalée (`paging`) ; `api_search` (POST) pagine côté serveur. Réponse inchangée sinon.
fn page_locally(mut resp: Value, query: &[(String, String)]) -> Value {
    let param = |k: &str| query.iter().find(|(key, _)| key == k).and_then(|(_, v)| v.parse::<u64>().ok());
    let (Some(current), Some(count)) = (param("current"), param("rowCount")) else { return resp };
    let total = read_total(&resp);
    // `searchRecordsetBase` en GET renvoie toujours la page 1 (`current` = 1) : page au-delà de la fin = vide.
    let echoed = resp.get("current").and_then(Value::as_u64);
    let Some(o) = resp.as_object_mut() else { return resp };
    let Some(Value::Array(rows)) = o.get_mut("rows") else { return resp };
    let n = rows.len() as u64;
    if n <= count && echoed.is_none_or(|c| c == current) {
        return resp;
    }
    let skip = usize::try_from(current.saturating_sub(1).saturating_mul(count)).unwrap_or(usize::MAX);
    *rows = rows.iter().skip(skip).take(usize::try_from(count).unwrap_or(usize::MAX)).cloned().collect();
    o.insert("total".into(), json!(total.unwrap_or(n).max(n)));
    o.insert("current".into(), json!(current));
    o.insert("rowCount".into(), json!(count));
    o.insert(
        "paging".into(),
        json!(
            "pagination ignorée par OPNsense en GET (searchRecordsetBase) : page découpée localement ; api_search pagine côté serveur"
        ),
    );
    resp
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
/// Écriture laissée en attente qu'un rechargement de pf chargera : OPNsense recharge aussi pf de lui-même, de façon
/// asynchrone (vérifié dans le source d'OPNsense 26.7.11 : `dhclient-script`/`ppp-linkup.sh` → `rc.newwanip`,
/// alarme `dpinger` → `rc.routing_configure`, `pf.inc` : cron toutes les 15 min dès qu'une règle a une
/// planification, nettoyage d'une signature ACME).
const PENDING_FILTER_NOTE: &str = " ATTENTION : tant qu'elle est en attente, OPNsense peut la charger à tout moment sans contrôle anti-lockout (renouvellement DHCP/PPPoE du WAN ou alarme de passerelle, cron des règles planifiées toutes les 15 min, fin d'une signature ACME) : appliquer sans tarder, ou la défaire (apply avec rollback_pending=true).";
/// Signature ACME (`[sign-cert]`/`[sign-all-certs]` = `/usr/sbin/daemon -f … lecert.php`) : l'API répond tout de suite,
/// le `filter reload` de fin de validation vient plus tard, hors de la sonde.
const DEFERRED_RELOAD_NOTE: &str = " ATTENTION : la signature ACME tourne en arrière-plan (démon) : la sonde de l'API suit l'appel, pas le rechargement de pf de fin de validation (HTTP/TLS-ALPN), qui chargera ce qui sera alors enregistré ; ne laisser aucune écriture pare-feu en attente avant la fin de la signature (quelques secondes à quelques minutes), puis vérifier l'accès (system_status).";

/// Action dont le rechargement de pf est différé (démon) : la sonde immédiate ne le couvre pas.
fn is_deferred_reload(path: &ApiPath) -> bool {
    path.module() == "acmeclient"
}

/// Âge maximal d'une révision de départ signalée si elle vient d'un autre compte que le MCP.
const RECENT_REVISION_SECS: f64 = 24.0 * 3600.0;
/// Colonnes de recherche sans intérêt pour un agent (tri, compteurs), retirées hors `full`.
const NOISE_PREFIXES: &[&str] = &["sort_", "in_block_", "in_pass_", "out_block_", "out_pass_"];
/// `eval_*`, `current_items`, `last_updated` : statistiques et état d'exécution des alias (volatils, voir
/// `fingerprint::is_volatile`).
const NOISE_FIELDS: &[&str] = &["eval_match", "eval_nomatch", "current_items", "last_updated"];

/// Ligne de recherche hors `full` : sans colonnes de tri, compteurs, champs volatils, libellés `%champ` dupliqués
/// ni champs vides.
fn without_noise(mut r: Value) -> Value {
    if let Some(o) = r.as_object_mut() {
        // « %champ » : libellé d'affichage dupliquant « champ » (souvent ~40 % de la ligne).
        let shadowed: Vec<String> =
            o.keys().filter(|k| k.strip_prefix('%').is_some_and(|base| o.contains_key(base))).cloned().collect();
        o.retain(|k, _| {
            !NOISE_FIELDS.contains(&k.as_str())
                && !NOISE_PREFIXES.iter().any(|p| k.starts_with(p))
                && !shadowed.contains(k)
        });
    }
    item::compact(&r)
}

/// Filtre local d'une phrase de recherche, à la manière de `UIModelGrid::fetch` d'OPNsense : chaque mot (découpage sur
/// les espaces) doit figurer, sans tenir compte de la casse, dans au moins une valeur de la ligne. Appliqué à des lignes
/// **déjà masquées** : un secret n'y vaut que `<set>`/`<empty>` et ne peut plus servir d'oracle.
fn phrase_matches(row: &Value, phrase: &str) -> bool {
    fn leaves(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => m.values().for_each(|c| leaves(c, out)),
            Value::Array(a) => a.iter().for_each(|c| leaves(c, out)),
            Value::String(s) => out.push(s.to_lowercase()),
            Value::Number(n) => out.push(n.to_string()),
            Value::Bool(b) => out.push(b.to_string()),
            Value::Null => {}
        }
    }
    let mut values = Vec::new();
    leaves(row, &mut values);
    phrase.split_whitespace().map(str::to_lowercase).all(|t| values.iter().any(|v| v.contains(&t)))
}

/// Recherche bornée (`Catalog::search_bound`, alertes IDS) : lignes par page plafonnées, page au-delà de la dernière
/// accessible refusée avant tout appel. Renvoie les lignes par page retenues et les bornes.
fn bounded(path: &ApiPath, page: u64, rows: u64) -> Result<(u64, Option<&'static SearchBound>), ServiceError> {
    let Some(b) = Catalog::search_bound(path.module(), path.controller(), path.command()) else {
        return Ok((rows, None));
    };
    if page > b.max_page {
        return Err(ServiceError::InvalidInput(format!(
            "{path} : page {page} refusée (au plus {} pages de {} lignes) ; {}",
            b.max_page, b.max_rows, b.hint
        )));
    }
    Ok((rows.min(b.max_rows), Some(b)))
}

/// Lecture soumise au délai d'une recherche bornée ; l'appel en cours est abandonné au-delà.
async fn within<T>(
    path: &ApiPath,
    bound: Option<&'static SearchBound>,
    read: impl std::future::Future<Output = Result<T, ServiceError>>,
) -> Result<T, ServiceError> {
    let Some(b) = bound else { return read.await };
    tokio::time::timeout(Duration::from_secs(b.timeout_secs), read).await.unwrap_or_else(|_| {
        Err(ServiceError::ReadTimeout { path: path.to_string(), secs: b.timeout_secs, hint: b.hint })
    })
}

/// Taille maximale (octets JSON) d'une réponse du firmware renvoyée à l'agent : marge sous les ~64 Ko qu'OPNsense
/// sert sans corruption et que le client sait lire (journal d'une mise à jour, liste de paquets, changelog).
const MAX_RESPONSE_BYTES: usize = 60 * 1024;

/// Lecture ou action du firmware (`core/firmware/*`) : réponse bornée par [`cap_response`].
fn is_firmware(path: &ApiPath) -> bool {
    (path.module(), path.controller()) == ("core", "firmware")
}

/// Pointeur JSON (RFC 6901) et taille de la plus grande chaîne ou liste de `v`.
fn largest(v: &Value, at: String, best: &mut Option<(String, usize, bool)>) {
    let size = |v: &Value| serde_json::to_string(v).map_or(0, |s| s.len());
    match v {
        Value::String(s) => {
            if best.as_ref().is_none_or(|(_, n, _)| s.len() > *n) {
                let log = at_is_log(&at);
                *best = Some((at, s.len(), log));
            }
        }
        Value::Array(items) => {
            let n = size(v);
            if items.len() > 1 && best.as_ref().is_none_or(|(_, m, _)| n > *m) {
                *best = Some((at.clone(), n, false));
            }
            for (i, item) in items.iter().enumerate() {
                largest(item, format!("{at}/{i}"), best);
            }
        }
        Value::Object(o) => {
            for (k, item) in o {
                largest(item, format!("{at}/{}", k.replace('~', "~0").replace('/', "~1")), best);
            }
        }
        _ => {}
    }
}

/// Le dernier segment du pointeur désigne un journal : la fin (la plus récente) est gardée.
fn at_is_log(at: &str) -> bool {
    at.rsplit('/').next().is_some_and(|k| k.to_ascii_lowercase().contains("log"))
}

/// Réponse ramenée sous `max` octets JSON : la plus grande chaîne est raccourcie (fin gardée pour un journal,
/// début sinon) ou la plus grande liste perd ses derniers éléments, jusqu'à passer sous la borne ; `truncated: true`
/// est alors ajouté. Rien ne change sous la borne.
fn cap_response(mut v: Value, max: usize) -> Value {
    const MARK: &str = "…[tronqué]…";
    let size = |v: &Value| serde_json::to_string(v).map_or(0, |s| s.len());
    let mut truncated = false;
    for _ in 0..256 {
        let total = size(&v);
        if total <= max {
            break;
        }
        let mut best = None;
        largest(&v, String::new(), &mut best);
        let Some((at, n, log)) = best else { break };
        let Some(target) = v.pointer_mut(&at) else { break };
        let excess = total - max + MARK.len() + 64;
        match target {
            Value::String(s) => {
                let keep = n.saturating_sub(excess).min(n / 2 + 1);
                let chars: Vec<char> = s.chars().collect();
                let keep = keep.min(chars.len());
                let kept: String =
                    if log { chars[chars.len() - keep..].iter().collect() } else { chars[..keep].iter().collect() };
                *s = if log { format!("{MARK}{kept}") } else { format!("{kept}{MARK}") };
            }
            Value::Array(items) => {
                let keep = (items.len() / 2).max(1);
                items.truncate(keep);
            }
            _ => break,
        }
        truncated = true;
    }
    if size(&v) > max {
        return json!({"truncated": true, "note": format!("réponse de plus de {} Ko non renvoyée", max / 1024)});
    }
    if truncated {
        match &mut v {
            Value::Object(o) => {
                o.insert("truncated".into(), Value::Bool(true));
            }
            other => {
                let inner = other.take();
                v = json!({"value": inner, "truncated": true});
            }
        }
    }
    v
}

/// Corps d'action montré à l'humain au plus (caractères) : au-delà, l'action est refusée.
const MAX_SHOWN_BODY: usize = 1500;

/// Taille maximale (caractères) de la question d'un apply : au-delà, l'apply est refusé (voir
/// [`OpnsenseService::apply_message`]) plutôt que d'omettre une écriture que l'humain n'aurait jamais vue.
const MAX_APPLY_MESSAGE: usize = batch::MAX_BATCH_MESSAGE;

/// Valeur de liste (alias…) montrée par ses seuls ajouts et retraits au-delà de cette longueur (caractères).
const LONG_LIST: usize = 400;

/// Âge au-delà duquel une protection `.keep` sans changeset (processus arrêté) est levée.
const ORPHAN_PIN_SECS: u64 = crate::backup::STALE_PIN_AGE.as_secs();

/// Attente maximale du verrou d'écriture (une autre écriture attend peut-être une confirmation humaine) : au-delà du
/// délai de réponse d'une confirmation ([`CONFIRMATION_TTL`](crate::app::confirm::CONFIRMATION_TTL)), marge comprise
/// pour les relectures qui suivent l'accord. Plus courte, une écriture échouait en `busy` pendant qu'une question
/// légitime tenait encore le verrou.
const LOCK_WAIT_MAX: Duration = Duration::from_secs(crate::app::confirm::CONFIRMATION_TTL.as_secs() + 30);
const _: () = assert!(LOCK_WAIT_MAX.as_secs() > crate::app::confirm::CONFIRMATION_TTL.as_secs());
#[cfg(not(test))]
const LOCK_WAIT: Duration = LOCK_WAIT_MAX;
#[cfg(test)]
const LOCK_WAIT: Duration = Duration::from_secs(2);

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
    /// Rang de la prochaine écriture enregistrée ([`Mutation::seq`]).
    seq: std::sync::atomic::AtomicU64,
    /// Compte OPNsense des écritures de ce processus, appris de la révision créée par sa première écriture.
    mcp_user: std::sync::Mutex<Option<String>>,
    /// Plus récente révision de `config.xml` (époque OPNsense) connue chargée par pf : lue par le contrôle
    /// anti-lockout avant le dernier rechargement de pf réussi du MCP ; les révisions d'un autre compte plus récentes
    /// peuvent contenir des règles enregistrées sans être appliquées.
    filter_loaded: std::sync::Mutex<Option<f64>>,
    /// Plus récente révision lue par le dernier contrôle anti-lockout (devient `filter_loaded` si le rechargement
    /// qu'il précède réussit).
    reload_seen: std::sync::Mutex<Option<f64>>,
    /// Avertissement des protections `.keep` orphelines (processus précédent arrêté avec des écritures non appliquées) ;
    /// `None` : pas encore cherchées.
    orphans: std::sync::Mutex<Option<Vec<String>>>,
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
            seq: std::sync::atomic::AtomicU64::new(0),
            mcp_user: std::sync::Mutex::new(None),
            filter_loaded: std::sync::Mutex::new(None),
            reload_seen: std::sync::Mutex::new(None),
            orphans: std::sync::Mutex::new(None),
        }
    }

    /// Verrou d'écriture, attendu au plus [`LOCK_WAIT`] : une autre écriture peut attendre une réponse humaine.
    /// L'annulation de la requête interrompt l'attente.
    async fn lock_writes(&self, confirmer: &dyn Confirmer) -> Result<tokio::sync::MutexGuard<'_, ()>, ServiceError> {
        let guard = tokio::select! {
            biased;
            () = confirmer.cancelled() => return Err(ServiceError::Cancelled),
            guard = tokio::time::timeout(LOCK_WAIT, self.write_lock.lock()) => guard.map_err(|_| ServiceError::Busy)?,
        };
        Self::ensure_not_cancelled(confirmer)?;
        Ok(guard)
    }

    /// Juste avant le premier effet d'une opération (sauvegarde, écriture, rechargement) : une requête annulée ne fait
    /// rien. Jamais appelé ensuite : une opération commencée va à son terme.
    fn ensure_not_cancelled(confirmer: &dyn Confirmer) -> Result<(), ServiceError> {
        if confirmer.is_cancelled() { Err(ServiceError::Cancelled) } else { Ok(()) }
    }

    /// Avertissement des protections orphelines pour un apply : rendu à chaque apply jusqu'au premier qui réussit
    /// ([`Self::applied`]). Il fait partie de la question ; le taire au second tour MRTR invaliderait l'accord et
    /// reposerait la question sans lui.
    async fn orphan_warning(&self) -> Vec<String> {
        self.orphan_pins().await;
        self.orphans.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone().unwrap_or_default()
    }

    /// Première écriture du processus : les sauvegardes encore protégées (`.keep`) viennent d'un processus arrêté
    /// avec des écritures non appliquées (changesets perdus). Au-delà de 7 jours la protection est levée ; plus
    /// récentes, elles sont signalées (un autre processus vivant peut les utiliser). Vide si déjà cherchées.
    /// Toujours appelé sous `write_lock`.
    async fn orphan_pins(&self) -> Vec<String> {
        let slot = || self.orphans.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot().is_some() {
            return vec![];
        }
        let found = self.find_orphan_pins().await;
        *slot() = Some(found.clone());
        found
    }

    async fn find_orphan_pins(&self) -> Vec<String> {
        let pins = match self.backups.pinned().await {
            Ok(p) => p,
            Err(e) => return vec![format!("sauvegardes protégées illisibles ({e})")],
        };
        let ours: BTreeSet<String> = self.changesets(|m| m.values().map(|c| c.reference.file.clone()).collect());
        let mut recent = Vec::new();
        for (file, age) in pins.into_iter().filter(|(f, _)| !ours.contains(f)) {
            if age > ORPHAN_PIN_SECS {
                if let Err(e) = self.backups.unpin(&file).await {
                    tracing::warn!(error = %e, file, "protection orpheline non levée");
                }
            } else {
                recent.push(file);
            }
        }
        if recent.is_empty() {
            return vec![];
        }
        vec![format!(
            "écritures non appliquées d'un processus précédent (arrêté ?) ou d'une autre instance : sauvegarde(s) de référence {} ; ce processus ne connaît pas ces écritures : un apply les chargera sans pouvoir les défaire",
            recent.join(", ")
        )]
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
        let (rows_per_page, bound) = bounded(&search_path, page, opts.rows.unwrap_or(50).clamp(1, MAX_ROWS))?;
        let scope = if spec.system_rows { opts.scope } else { RuleScope::All };
        let phrase = opts.phrase.as_deref().unwrap_or_default();
        // Phrase sur un kind ou un contrôleur à secrets : jamais transmise à OPNsense (`searchBase` la chercherait
        // aussi dans les secrets, voir `kinds::controller_has_secrets`), appliquée ici sur les lignes masquées.
        let local_phrase = !phrase.trim().is_empty()
            && (!spec.secret_fields.is_empty()
                || kinds::controller_has_secrets(search_path.module(), search_path.controller()));
        // Filtrage local (scope, phrase) : on charge jusqu'à 500 lignes, on filtre, puis on pagine localement
        // (filtrer une page serveur fausserait total et pagination).
        let scoped = scope != RuleScope::All;
        let local = scoped || local_phrase;
        let (offset, count) =
            if local { (0, MAX_ROWS) } else { ((page - 1).saturating_mul(rows_per_page), rows_per_page) };
        let no_filters = Map::new();
        let sent = if local_phrase { "" } else { phrase };
        let fetch = self.fetch_rows(&search_path, sent, &no_filters, offset, count);
        let (all, server_total) =
            within(&search_path, bound, async { fetch.await.map_err(|e| module_missing(spec, e)) }).await?;
        let redacted: Vec<Value> = all.iter().map(|r| self.redactor.redact_fields(r, &spec.secret_fields)).collect();
        let in_scope: Vec<&Value> = redacted
            .iter()
            .filter(|r| match scope {
                RuleScope::All => true,
                RuleScope::User => !is_system_rule(r),
                RuleScope::Automatic => is_system_rule(r),
            })
            .collect();
        let hidden = (redacted.len() - in_scope.len()) as u64;
        let kept: Vec<&Value> = in_scope.into_iter().filter(|r| !local_phrase || phrase_matches(r, phrase)).collect();
        let (total, truncated, page_rows): (u64, bool, Vec<&Value>) = if local {
            let skip = usize::try_from((page - 1).saturating_mul(rows_per_page)).unwrap_or(usize::MAX);
            let take = usize::try_from(rows_per_page).unwrap_or(usize::MAX);
            (kept.len() as u64, server_total > all.len() as u64, kept.iter().copied().skip(skip).take(take).collect())
        } else {
            (server_total, false, kept)
        };
        let rows = page_rows
            .into_iter()
            .map(|r| {
                let mut r = r.clone();
                if spec.system_rows
                    && is_system_rule(&r)
                    && let Some(o) = r.as_object_mut()
                {
                    o.insert("read_only".into(), Value::Bool(true));
                }
                if opts.full { r } else { without_noise(r) }
            })
            .collect();
        Ok(SearchPage { kind: spec.id.as_str(), rows, total, page, rows_per_page, hidden_rows: hidden, truncated })
    }

    /// Lignes `[offset, offset + count)` d'une recherche, chargées par pages serveur de `count` lignes (50 au plus),
    /// réduites à 10 puis à 1 sur une page de plus de ~64 Ko (OPNsense 26.7 la sert corrompue :
    /// [`fingerprint::fetch_range`]). Renvoie aussi le total annoncé par OPNsense.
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
    /// seulement par le catalogue, quand OPNsense refuse le POST). Un endpoint qui ignore la pagination en GET
    /// (`searchRecordsetBase` ne lit que le POST) renvoie tout le jeu : il est découpé localement.
    async fn fetch_rows_via(
        &self,
        path: &ApiPath,
        phrase: &str,
        filters: &Map<String, Value>,
        offset: u64,
        count: u64,
        get: bool,
    ) -> Result<(Vec<Value>, u64), ServiceError> {
        let mut base = Map::from_iter([("searchPhrase".to_owned(), json!(phrase)), ("sort".to_owned(), json!({}))]);
        for (k, v) in filters {
            base.entry(k.clone()).or_insert_with(|| v.clone());
        }
        let send = |body: Value| async move {
            if get {
                self.api.get_query(path, &query_pairs(&body)).await
            } else {
                self.api.post_read(path, Some(&body)).await
            }
        };
        let fetched = fingerprint::fetch_range(send, &base, offset, count).await.map_err(|e| match e {
            fingerprint::RangeError::Api(e) => ServiceError::Api(e),
            fingerprint::RangeError::RowTooLarge { position, received, paged } => ServiceError::Unexpected(format!(
                "{path} : {}",
                fingerprint::RangeError::row_too_large(position, received, paged)
            )),
        })?;
        let total = fetched.totals.iter().flatten().next().copied();
        let total = total.unwrap_or(offset.saturating_add(fetched.rows.len() as u64));
        Ok((fetched.rows, total))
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
        if (path.module(), path.controller(), path.command()) == ("core", "firmware", "info") {
            return self.firmware_info(&query).await;
        }
        let resp = self.api.get_query(&path, &query).await?;
        let resp = page_locally(resp, &query);
        if Catalog::is_config_text(path.module(), path.controller(), path.command()) {
            return Ok(self.redactor.redact_config_diff(&resp, kinds::all_secret_fields()));
        }
        if Catalog::is_pem_text(path.module(), path.controller(), path.command()) {
            return Ok(self.redactor.redact_pem_text(&resp));
        }
        let resp = self.redact_read(&path, &resp)?;
        Ok(if is_firmware(&path) { cap_response(resp, MAX_RESPONSE_BYTES) } else { resp })
    }

    /// Masquage d'une lecture : module `auth` d'abord (`domain::auth::sanitize`, contrôle de sortie des clés
    /// d'API), puis masquage général complété des champs secrets déclarés par les modèles des kinds du module
    /// (`kinds::module_secret_fields` : un nom comme `dns_namecheap_api` n'est reconnu que par le modèle).
    fn redact_read(&self, path: &ApiPath, resp: &Value) -> Result<Value, ServiceError> {
        if auth::is_auth(path) {
            let clean = auth::sanitize(path, resp).map_err(ServiceError::Unexpected)?;
            return Ok(self.redactor.redact(&clean));
        }
        let extra = kinds::module_secret_fields(path.module());
        if Catalog::is_process_list(path.module(), path.controller(), path.command()) {
            return Ok(self.redactor.redact_fields(&self.redactor.redact_command_lines(resp), extra));
        }
        Ok(self.redactor.redact_fields(resp, extra))
    }

    /// Vue réduite de `core/firmware/info`, jamais appelé : OPNsense 26.7.11 y renvoie d'un bloc les paquets locaux
    /// **et distants** (plus d'un millier), les plugins et les journaux de versions, bien au-delà des ~64 Ko qu'il sert
    /// sans corruption, sans pagination ni filtre (`FirmwareController::infoAction`), et aucun autre endpoint ne liste les
    /// paquets. Vue composée de lectures courtes : produit et versions (`diagnostics/system/system_information`),
    /// opération en cours (`core/firmware/running`), réglages du dépôt et plugins configurés (`core/firmware/get`),
    /// paginés par `limit`/`offset` (50 par défaut). Détail d'un paquet : `action core/firmware/details/<paquet>`.
    async fn firmware_info(&self, query: &[(String, String)]) -> Result<Value, ServiceError> {
        let param = |k: &str| query.iter().find(|(key, _)| key == k).and_then(|(_, v)| v.parse::<usize>().ok());
        let limit = param("limit").unwrap_or(PAGE_ROWS as usize);
        let offset = param("offset").unwrap_or(0);
        let read = |path: ApiPath| async move {
            self.api
                .get(&path)
                .await
                .map_err(|e| ServiceError::ApiAt { path: path.to_string(), source: self.redactor.redact_error(e) })
        };
        let product = read(ApiPath::new("diagnostics", "system", "system_information")).await?;
        let running = read(ApiPath::new("core", "firmware", "running")).await?;
        let settings = read(ApiPath::new("core", "firmware", "get")).await?;
        let mut repository = settings.get("firmware").cloned().unwrap_or_else(|| json!({}));
        let plugins: Vec<String> = match repository.as_object_mut().and_then(|o| o.remove("plugins")) {
            Some(Value::String(s)) => {
                let mut p: Vec<String> =
                    s.split(',').map(str::trim).filter(|p| !p.is_empty()).map(str::to_owned).collect();
                p.sort();
                p.dedup();
                p
            }
            _ => Vec::new(),
        };
        let total = plugins.len();
        let page: Vec<String> = plugins.into_iter().skip(offset).take(limit).collect();
        Ok(self.redactor.redact(&json!({
            "view": "reduced",
            "note": "core/firmware/info n'est pas lu : OPNsense y renvoie d'un bloc tous les paquets locaux et distants (> 64 Ko, servi corrompu, sans pagination ni filtre dans 26.7.11) et aucune API ne pagine les paquets. Vue réduite : produit, opération en cours, dépôt et plugins configurés (limit/offset). Détail d'un paquet : action core/firmware/details/<paquet> ; mises à jour : action core/firmware/check puis core/firmware/status.",
            "product": product,
            "running": running.get("status").cloned().unwrap_or(Value::Null),
            "repository": item::compact(&repository),
            "plugins": {
                "configured": page,
                "total": total,
                "offset": offset,
                "limit": limit,
            },
        })))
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
        if (opts.phrase.as_deref().is_some_and(|p| !p.is_empty()) || !filters.is_empty())
            && let Some(refusal) = auth::phrase_refusal(path.module(), path.controller())
        {
            return Err(ServiceError::InvalidInput(refusal));
        }
        let page = opts.page.unwrap_or(1).max(1);
        let (rows_per_page, bound) = bounded(&path, page, opts.rows.unwrap_or(50).clamp(1, MAX_ROWS))?;
        let offset = (page - 1).saturating_mul(rows_per_page);
        let phrase = opts.phrase.as_deref().unwrap_or_default();
        // Contrôleur à secrets : la phrase n'est pas transmise (`searchBase` la chercherait aussi dans les secrets,
        // voir `kinds::controller_has_secrets`) ; 500 lignes au plus sont lues, masquées, puis filtrées ici.
        let local_phrase = !phrase.trim().is_empty() && kinds::controller_has_secrets(path.module(), path.controller());
        let sent = if local_phrase { "" } else { phrase };
        let (from, count) = if local_phrase { (0, MAX_ROWS) } else { (offset, rows_per_page) };
        let (rows, total, local_phrase) = within(&path, bound, async {
            match self.fetch_rows(&path, sent, filters, from, count).await {
                // recherche marquée GET seulement : POST refusé (405, ou `result: failed`) → repli GET. `searchRecordsetBase`
                // n'y lit ni la phrase ni les filtres (POST seulement) : filtres refusés, phrase appliquée ici après
                // masquage sur 500 lignes au plus, comme pour un contrôleur à secrets.
                Err(ServiceError::Api(ApiError::Http { status: 405, .. } | ApiError::Rejected { .. }))
                    if catalog.search_get_fallback(&path) =>
                {
                    if !filters.is_empty() {
                        return Err(ServiceError::InvalidInput(format!(
                            "{path} : OPNsense refuse le POST et ignore les filtres en GET (searchRecordsetBase) : rien n'est filtré ; relancer sans filters (phrase acceptée, appliquée localement)"
                        )));
                    }
                    let local = local_phrase || !phrase.trim().is_empty();
                    let (from, count) = if local { (0, MAX_ROWS) } else { (from, count) };
                    let (rows, total) = self.fetch_rows_via(&path, "", filters, from, count, true).await?;
                    Ok((rows, total, local))
                }
                other => other.map(|(rows, total)| (rows, total, local_phrase)),
            }
        })
        .await?;
        let rows: Vec<Value> = rows.iter().map(|r| self.redact_read(&path, r)).collect::<Result<_, ServiceError>>()?;
        let (rows, total, truncated) = if local_phrase {
            let truncated = total > rows.len() as u64;
            let kept: Vec<Value> = rows.into_iter().filter(|r| phrase_matches(r, phrase)).collect();
            let skip = usize::try_from(offset).unwrap_or(usize::MAX);
            let take = usize::try_from(rows_per_page).unwrap_or(usize::MAX);
            let total = kept.len() as u64;
            (kept.into_iter().skip(skip).take(take).collect(), total, truncated)
        } else {
            (rows, total, false)
        };
        let rows = rows.into_iter().map(|r| if opts.full { r } else { without_noise(r) }).collect();
        Ok(ApiSearchPage { path: path.to_string(), rows, total, page, rows_per_page, truncated })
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
        // Paramètres contrôlés par le domaine avant tout (dry_run compris) : tables internes d'OPNsense (sshlockout,
        // virusprot, bogons, __*) refusées pour alias_util, champs d'exécution de commandes refusés dans le corps.
        actions::check_body(&path, body.as_ref()).map_err(ServiceError::InvalidInput)?;
        let ActionPolicy { mut risk, reason, method } = policy;
        // Action qui recharge aussi pf (Tor, FTP proxy, signature ACME…) : critique (classify), contrôlée comme un apply.
        let reloads_filter = actions::reloads_filter(&path);
        // Configuration générée renvoyée en texte (running-config FRR…) : secrets masqués ligne par ligne.
        let config_dump = actions::is_config_dump(&path);
        // alias_util add/delete/flush : effet immédiat sur une table pf ; alias cité par les règles du trafic
        // d'administration : critique (voir plus bas).
        let alias_util = matches!(
            (path.module(), path.controller(), path.command()),
            ("firewall", "alias_util", "add" | "delete" | "flush")
        );
        let alias = if alias_util { path.args().first().cloned() } else { None };
        let undo = match (path.command(), &alias, body.as_ref().and_then(|b| b.get("address")).and_then(Value::as_str))
        {
            ("add", Some(a), Some(addr)) => {
                Some(format!("action firewall/alias_util/delete/{a} body {{\"address\": \"{}\"}}", sanitize(addr)))
            }
            ("delete", Some(a), Some(addr)) => {
                Some(format!("action firewall/alias_util/add/{a} body {{\"address\": \"{}\"}}", sanitize(addr)))
            }
            _ => None,
        };
        let base = ActionOutcome {
            path: path.to_string(),
            risk,
            reason: reason.clone(),
            method,
            dry_run,
            backup: None,
            response: Value::Null,
            pending_targets: self.pending_targets(""),
            undo,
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
        let _guard = self.lock_writes(confirmer).await?;
        // Écritures en attente relues sous le verrou (`changesets`) : celles lues plus haut pouvaient être périmées.
        let base = ActionOutcome { pending_targets: self.pending_targets(""), ..base };
        let mut lockout = lockout::LockoutVerdict::default();
        if reloads_filter {
            lockout = self.filter_reload_guard(&path).await?;
        }
        if let Some(a) = &alias {
            let (verdict, admin) = self.alias_lockout(a).await;
            if admin {
                risk = ActionRisk::Critical;
            }
            lockout = verdict;
        }
        let deferred_note = if reloads_filter && is_deferred_reload(&path) { DEFERRED_RELOAD_NOTE } else { "" };
        if risk >= ActionRisk::Confirm {
            let level = if risk == ActionRisk::Critical { "ACTION CRITIQUE. " } else { "" };
            // Corps exact (masqué) : l'humain voit ce qui sera envoyé ; trop long pour être lu, l'action est refusée.
            let shown_body = match &body {
                Some(b) if !b.is_empty() => {
                    let redacted = self.redactor.redact(&Value::Object(b.clone()));
                    let text: String = canonical_text(&redacted);
                    if text.chars().count() > MAX_SHOWN_BODY {
                        return Err(ServiceError::InvalidInput(format!(
                            "corps de l'action trop long pour être montré à l'utilisateur ({} caractères, {MAX_SHOWN_BODY} au plus) : rien n'a été exécuté",
                            text.chars().count()
                        )));
                    }
                    format!(" Corps : {}.", crate::domain::text::for_human(&text, usize::MAX))
                }
                _ => String::new(),
            };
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
                &format!(
                    "{level}Exécuter {} ({}) ?{shown_body}{}{deferred_note}{pending_note}{}{}",
                    sanitize(&base.path),
                    reason,
                    lockout.warning,
                    if config_dump {
                        " La réponse contient la configuration générée du service (voisins, adresses, politiques) : les mots de passe et clés y sont masqués (lignes password, secret, key…), le reste est transmis à l'agent."
                    } else {
                        ""
                    },
                    if base.undo.is_some() {
                        " Effet immédiat (sans apply) ; l'inverse est proposé dans undo."
                    } else {
                        ""
                    }
                ),
            )
            .await?;
            // Règles enregistrées par un tiers pendant la question : contrôle rejoué, refus s'il est plus grave.
            let what = format!("action {path}");
            if reloads_filter {
                let now = self.filter_reload_guard(&path).await?;
                lockout.ensure_not_worse(&what, &now)?;
            }
            if let Some(a) = &alias {
                let (now, _) = self.alias_lockout(a).await;
                lockout.ensure_not_worse(&what, &now)?;
            }
        }
        Self::ensure_not_cancelled(confirmer)?;
        let backup = if risk >= ActionRisk::Confirm { Some(self.backup().await?) } else { None };
        let at = |e: ApiError| ServiceError::ApiAt { path: path.to_string(), source: self.redactor.redact_error(e) };
        let sent = match method {
            "GET" => self.api.get(&path).await.map_err(at),
            _ => {
                let body = body.map(Value::Object);
                self.api.post(&path, body.as_ref()).await.map_err(at)
            }
        };
        // pf a pu être rechargé même si l'appel a échoué : sonde de l'API dans tous les cas.
        let unreachable = if reloads_filter {
            let mut steps = Steps::new(&NoProgress, PROBE_ATTEMPTS);
            self.probe_api(&mut steps).await.err()
        } else {
            None
        };
        let restore = |e: &str| {
            format!(
                "API injoignable après {path}, qui recharge pf ({e}) : restaurer si besoin la sauvegarde {} via la console ou la GUI",
                backup.as_ref().map_or("(aucune)", |b| b.file.as_str())
            )
        };
        let resp = match (sent, &unreachable) {
            // L'action a pu avoir lieu (et pf être rechargé) : l'erreur d'origine garde son `indeterminate`.
            (Err(ServiceError::ApiAt { path, source }), Some(u)) => {
                return Err(ServiceError::ActionUnreachable { path, source, restore: restore(u) });
            }
            (Err(e), Some(u)) => return Err(ServiceError::Unexpected(format!("{e} ; {}", restore(u)))),
            (Err(e), None) => return Err(e),
            (Ok(r), _) => r,
        };
        // Export de certificat : contrôle de sortie (jamais de clé privée), certificat public renvoyé tel quel.
        let response = if overrides::system::is_certificate_export(&path) {
            overrides::system::public_certificate(&resp, &self.redactor)
                .map_err(|e| ServiceError::Unexpected(format!("{path} : {e}")))?
        } else {
            // Comme une lecture : champs secrets déclarés par les modèles du module, puis secrets reconnaissables dans
            // le texte libre (PEM, clés, URL) ; lignes de configuration en plus pour une configuration générée.
            self.redactor.redact_action_response(&resp, kinds::module_secret_fields(path.module()), config_dump)
        };
        let response = if is_firmware(&path) { cap_response(response, MAX_RESPONSE_BYTES) } else { response };
        if reloads_filter && unreachable.is_none() {
            self.mark_filter_loaded();
        }
        let next_step = match &unreachable {
            Some(u) => format!("ATTENTION : {}", restore(u)),
            None if reloads_filter && is_deferred_reload(&path) => format!(
                "action lancée en arrière-plan par OPNsense ; API joignable juste après l'appel, mais le rechargement de pf viendra plus tard.{DEFERRED_RELOAD_NOTE}"
            ),
            None if reloads_filter => "action exécutée ; filtre pf rechargé, API toujours joignable".into(),
            None => "action exécutée ; une modification de configuration (set, import…) peut demander une reconfiguration du module".into(),
        };
        Ok(ActionOutcome { risk, reason, backup, response, next_step, ..base })
    }

    /// Avant une action qui recharge pf : refus tant que des écritures en attente seraient chargées par ce rechargement
    /// (cible du pare-feu, ou cible dont l'apply recharge pf : alias, groupes, affectations…), car l'action les
    /// chargerait sans contrôle de dérive, sans analyse de leurs règles ni rollback ; puis contrôle anti-lockout de la
    /// configuration courante (avertissement ajouté à la confirmation, refus si l'accès serait certainement coupé).
    async fn filter_reload_guard(&self, path: &ApiPath) -> Result<lockout::LockoutVerdict, ServiceError> {
        let loaded: Vec<String> = self.changesets(|m| {
            let mut t: Vec<String> = m
                .iter()
                .filter(|(t, c)| {
                    !c.mutations.is_empty()
                        && (t.as_str() == FILTER_TARGET || c.mutations.iter().any(|mu| mu.spec.reloads_filter()))
                })
                .map(|(t, c)| format!("{t} ({} écriture(s))", c.mutations.len()))
                .collect();
            t.sort();
            t
        });
        if !loaded.is_empty() {
            return Err(ServiceError::LockoutRefused(format!(
                "{path} recharge le filtre pf : il chargerait sans contrôle (ni dérive, ni anti-lockout, ni rollback) les écritures non appliquées de {}. Rien n'a été exécuté : les appliquer d'abord avec apply (contrôle anti-lockout et sonde), ou les défaire (apply avec rollback_pending=true), puis relancer l'action.",
                loaded.join(", ")
            )));
        }
        self.lockout_guard(&format!("action {path}"), &ApplyReport::default(), lockout::Reload::Action).await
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
                    let snap = Snapshot::of(spec, &rows);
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

    /// Écriture unitaire : [`Self::pre_write`], sauf pour un type sans apply (écriture effective immédiatement) : rien
    /// ne restera en attente, donc ni référence épinglée, ni révisions, ni empreinte de collection (une collection
    /// illisible ne refuse plus une écriture qui n'en a pas besoin) ; seule la sauvegarde ponctuelle est prise. Renvoie
    /// (sauvegarde, référence), sans référence dans ce cas.
    async fn pre_write_unit(
        &self,
        spec: &'static KindSpec,
    ) -> Result<(BackupRecord, Option<BackupRecord>), ServiceError> {
        if spec.apply == Apply::None {
            return Ok((self.backup().await?, None));
        }
        let (backup, reference) = self.pre_write(spec).await?;
        Ok((backup, Some(reference)))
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
        // Création : uuid présents juste avant le POST (relecture fraîche) ; un objet apparu ensuite et qui n'a pas nos
        // valeurs n'est jamais pris pour le nôtre.
        let known = if op.action == WriteAction::Create {
            match fingerprint::fetch_collection(&*self.api, spec).await {
                Ok(rows) => {
                    rows.iter().filter_map(|r| r.get("uuid").and_then(Value::as_str)).map(str::to_owned).collect()
                }
                Err(_) => self.known_uuids(target, spec),
            }
        } else {
            BTreeSet::new()
        };
        let action = op.action.as_str();
        match self.api.post(&op.path, op.body.as_ref()).await {
            Ok(resp) => {
                if op.action == WriteAction::Delete
                    && matches!(resp.get("result").and_then(Value::as_str), Some("not found" | "not_found"))
                {
                    return Executed::Failed(ServiceError::NotFound {
                        kind: spec.id.as_str(),
                        uuid: op.uuid.clone().unwrap_or_default(),
                    });
                }
                let uuid = match op.action {
                    WriteAction::Create => match resp.get("uuid").and_then(Value::as_str) {
                        Some(u) => Some(u.to_owned()),
                        None => match verify_create(&*self.api, spec, &known, &op.sent).await {
                            Verified::Applied(u) => u,
                            _ => None,
                        },
                    },
                    _ => op.uuid.clone(),
                };
                Executed::Done { uuid, response: resp, note: None }
            }
            Err(e) if e.is_indeterminate() => {
                let message = self.redactor.redact_error(e).to_string();
                let uuid = op.uuid.as_deref().unwrap_or_default();
                let pre = op.preimage.as_ref().unwrap_or(&Value::Null);
                let known = &known;
                let verified = settle(|| async move {
                    match op.action {
                        WriteAction::Create => verify_create(&*self.api, spec, known, &op.sent).await,
                        WriteAction::Update => verify_update(&*self.api, spec, uuid, &op.sent, pre).await,
                        WriteAction::Toggle => verify_toggle(&*self.api, spec, uuid, op.enabled, pre).await,
                        WriteAction::Delete => verify_delete(&*self.api, spec, uuid).await,
                    }
                })
                .await;
                match verified {
                    Verified::Applied(u) => Executed::Done {
                        uuid: u.or_else(|| op.uuid.clone()),
                        response: Value::Null,
                        note: Some(format!(
                            "réponse d'OPNsense perdue ({message}) ; écriture confirmée par relecture, non renvoyée"
                        )),
                    },
                    other => Executed::Unknown {
                        uuid: op.uuid.clone(),
                        error: ServiceError::Indeterminate {
                            kind: spec.id.as_str(),
                            action,
                            message,
                            detail: match other {
                                Verified::Unknown(detail) => detail,
                                _ => "aucun effet visible".into(),
                            },
                        },
                        known: (op.action == WriteAction::Create).then(|| known.clone()),
                    },
                }
            }
            Err(e) => Executed::Failed(ServiceError::Api(self.redactor.redact_error(e))),
        }
    }

    /// Relit l'objet juste après une écriture certaine : image de ses valeurs enregistrées, comparée à l'apply et avant
    /// d'être défait. Entre l'envoi et cette relecture, un tiers a pu écrire aussi : une valeur inattendue est signalée
    /// sans conclure (OPNsense normalise ou recalcule certains champs). Une relecture impossible ne fait pas échouer une
    /// écriture réussie : seuls les champs envoyés seront alors contrôlés.
    async fn read_back(&self, op: &WriteOp, uuid: Option<&str>) -> Trace {
        let certain = Trace { certain: true, ..Default::default() };
        let spec = op.spec;
        let (Some(uuid), false) = (uuid, spec.apply == Apply::None || op.action == WriteAction::Delete) else {
            return certain;
        };
        let raw = match fetch_raw(&*self.api, spec, uuid).await {
            Ok(Some(raw)) => raw,
            other => {
                let why = other
                    .err()
                    .map_or_else(|| "objet introuvable".to_owned(), |e| self.redactor.redact_error(e).to_string());
                return Trace {
                    unverified: Some(format!(
                        "{} {} non relu après l'écriture ({why}) : une modification faite ensuite par un tiers peut passer inaperçue (seuls les champs envoyés par une modification restent contrôlés)",
                        spec.id,
                        sanitize(uuid)
                    )),
                    ..certain
                };
            }
        };
        let image = Image::of(spec, &raw);
        let mut odd = not_as_sent(spec, &raw, &op.sent);
        if let (Some(pre), false) = (&op.preimage, spec.singleton) {
            let mut sent = Vec::new();
            item::leaves(&op.sent, "", &mut sent);
            let mut ours: Vec<&str> = sent.iter().map(|(k, _)| k.as_str()).collect();
            if op.action == WriteAction::Toggle {
                ours.extend(["enabled", "disabled"]);
            }
            odd.extend(Image::of(spec, pre).differing(&image, &ours));
        }
        let unverified = (!odd.is_empty()).then(|| {
            format!(
                "{} {} relu après l'écriture : valeur inattendue de {} (normalisée ou recalculée par OPNsense, ou écrite au même moment par un tiers) : vérifier avec get avant d'appliquer",
                spec.id,
                sanitize(uuid),
                odd.iter().map(|f| sanitize(f)).collect::<Vec<_>>().join(", ")
            )
        });
        let image = if spec.singleton { image.restrict(&op.sent) } else { image };
        Trace { image: Some(image), unverified, ..certain }
    }

    fn record(&self, target: &str, op: WriteOp, uuid: Option<String>, trace: Trace) {
        let mut mutation = Mutation::new(op.spec, op.action, uuid, trace.certain);
        mutation.preimage = op.preimage.map(Preimage::new);
        mutation.sent = (!op.sent.is_empty()).then(|| Preimage::new(Value::Object(op.sent)));
        mutation.enabled = op.enabled;
        mutation.cascade = op.cascade;
        mutation.shown = op.shown;
        mutation.image = trace.image;
        mutation.unverified = trace.unverified;
        mutation.known = trace.known;
        mutation.seq = self.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.changesets(|m| {
            let Some(c) = m.get_mut(target) else { return };
            if let (Some(uuid), Some(pre)) = (&mutation.uuid, &mutation.preimage) {
                let same = |mu: &&Mutation| mu.spec.id == mutation.spec.id && mu.uuid.as_ref() == Some(uuid);
                let before: Vec<&Mutation> = c.mutations.iter().filter(same).collect();
                let skip = image::linked_by_us(mutation.spec, &c.wrote);
                mutation.foreign = image::changed_between(&before, pre.value(), &skip);
            }
            c.wrote.insert(mutation.spec.id.as_str());
            c.wrote.extend(mutation.cascade.iter().map(|x| x.spec.id.as_str()));
            c.mutations.push(mutation);
        });
    }

    /// Après la première écriture d'un changeset (`path`) : apprend le compte OPNsense du MCP (auteur de la révision
    /// qu'elle vient de créer, [`revisions::author_of`] ; relu à chaque changeset, le compte portant l'adresse du
    /// client) et signale une révision de départ récente faite par un autre compte.
    async fn after_first_write(&self, target: &str, path: &str) -> Vec<String> {
        let Some((1, reference)) = self.changesets(|m| m.get(target).map(|c| (c.mutations.len(), c.reference.clone())))
        else {
            return vec![];
        };
        let Some(start) = reference.revision else { return vec![] };
        let revs = revisions::fetch_revisions(&*self.api).await.unwrap_or_default();
        let user = {
            let mut known = self.mcp_user.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(author) = revisions::author_of(&revs, &start, path) {
                *known = Some(author.to_owned());
            }
            known.clone()
        };
        let Some(user) = user else { return vec![] };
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
        let path = op.path.to_string();
        match self.execute(&target, &op).await {
            Executed::Done { uuid, response, note } => {
                let trace = self.read_back(&op, uuid.as_deref()).await;
                let mut warnings: Vec<String> = note.into_iter().chain(trace.unverified.clone()).collect();
                self.record(&target, op, uuid.clone(), trace);
                warnings.extend(self.after_first_write(&target, &path).await);
                warnings.extend(self.orphan_pins().await);
                Ok(Committed { uuid, response: self.redactor.redact(&response), warnings })
            }
            Executed::Failed(e) => {
                self.close_if_empty(&target).await;
                Err(e)
            }
            Executed::Unknown { uuid, error, known } => {
                self.record(&target, op, uuid, Trace { known, ..Default::default() });
                Err(error)
            }
        }
    }

    /// Écriture unitaire ([`Self::commit`]) : un type sans apply (écriture effective immédiatement : trust.cert,
    /// firewall.category…) ne laisse rien en attente.
    async fn commit_unit(&self, op: WriteOp) -> Result<Committed, ServiceError> {
        let spec = op.spec;
        let target = Self::target(spec);
        let before = self.changesets(|m| m.get(&target).map_or(0, |c| c.mutations.len()));
        let done = self.commit(op).await;
        self.settle_immediate(spec, before).await;
        match done {
            // Rien n'est gardé en attente pour un type sans apply, pre-image comprise : le dire plutôt que laisser
            // croire qu'un rollback_pending pourra défaire cette écriture.
            Err(ServiceError::Indeterminate { kind, action, message, detail }) if spec.apply == Apply::None => {
                Err(ServiceError::Indeterminate {
                    kind,
                    action,
                    message,
                    detail: format!(
                        "{detail} ; type sans apply : si elle a eu lieu, l'écriture est déjà active et n'est pas gardée en attente (pre-image non conservée, rollback_pending ne la défera pas) : corriger à la main au besoin, depuis la sauvegarde prise avant l'écriture"
                    ),
                })
            }
            other => other,
        }
    }

    /// Type sans apply : ses écritures sont déjà actives, aucun apply ne les chargera ni ne fermera leur changeset.
    /// Celles faites depuis la `keep`-ième sont oubliées (pre-images comprises) et le changeset fermé s'il ne reste
    /// rien (sauvegarde de référence rendue à la rotation) ; seuls des résidus d'un rollback inachevé sont gardés,
    /// pour être défaits plus tard (`rollback_pending`).
    async fn settle_immediate(&self, spec: &KindSpec, keep: usize) {
        if spec.apply != Apply::None {
            return;
        }
        let target = Self::target(spec);
        self.changesets(|m| {
            if let Some(c) = m.get_mut(&target) {
                c.mutations.truncate(keep);
            }
        });
        self.close_if_empty(&target).await;
    }

    /// Après la confirmation : l'objet doit être celui lu avant la question (diff montré, champs réinjectés,
    /// pre-image), sinon rien n'est écrit (`concurrent_modification`, nouvel essai possible). Suppression : `cascade`
    /// porte les objets rattachés lus avant la question ([`cascade_value`]), relus et comparés de même.
    ///
    /// Seule revérification des écritures unitaires et du lot (create exclu) : valeurs **enregistrées**
    /// ([`batch::stored`]), jamais l'objet brut, dont les options de select changent quand un tiers ajoute un objet
    /// ailleurs (faux `concurrent_modification`). `skip` : champs liés qu'une écriture précédente du même lot a pu
    /// changer (`LINKED_FIELDS`).
    async fn recheck_confirmed(
        &self,
        spec: &'static KindSpec,
        uuid: &str,
        current: &Value,
        cascade: Option<&Value>,
        skip: &[&str],
    ) -> Result<Value, ServiceError> {
        let changed = |detail: &str| ServiceError::ConcurrentModification {
            kind: spec.id.as_str(),
            uuid: sanitize(uuid),
            detail: detail.into(),
        };
        let again = self.fetch(spec, uuid).await?;
        let values = |v: &Value| {
            let mut v = batch::stored(spec, v);
            if let Some(o) = v.as_object_mut() {
                o.retain(|k, _| !skip.contains(&k.as_str()));
            }
            v
        };
        if values(&again) != values(current) {
            return Err(changed("objet modifié pendant la confirmation"));
        }
        if let Some(before) = cascade {
            let kind = KindId::parse(spec.id.as_str()).ok_or_else(|| changed("type inconnu"))?;
            let now = self.cascade_children(kind, uuid).await.map(|c| batch::stored_cascade(&cascade_value(&c)));
            if now != Some(batch::stored_cascade(before)) {
                return Err(changed("objets rattachés modifiés ou illisibles"));
            }
        }
        Ok(again)
    }

    async fn require_confirmation(&self, confirmer: &dyn Confirmer, message: &str) -> Result<(), ServiceError> {
        match confirmer.confirm(message).await {
            // Annulée pendant la question (attente interrompue, voir `Confirmer::is_cancelled`) : rien n'est fait,
            // même avec un accord.
            Confirmation::Approved | Confirmation::Declined if confirmer.is_cancelled() => Err(ServiceError::Cancelled),
            Confirmation::Approved => Ok(()),
            Confirmation::Declined => Err(ServiceError::Declined),
            Confirmation::Unavailable(why) => Err(ServiceError::ConfirmationUnavailable(why)),
            Confirmation::TimedOut { secs } => Err(ServiceError::ConfirmationTimeout { secs }),
            Confirmation::Deferred => Err(ServiceError::ConfirmationPending),
        }
    }

    /// Après create/update : comme [`Self::next_step`], sauf ZeroTier, dont `add`/`set` n'enregistrent que la
    /// configuration (seuls `toggle` et `del` d'OPNsense lancent `zerotier join|leave`).
    pub(super) fn saved_next_step(spec: &KindSpec) -> String {
        if spec.id.as_str() == "zerotier.network.network" {
            return "aucune application nécessaire (pas d'apply), mais configuration enregistrée seulement : ZeroTier ne rejoint ou ne quitte un réseau que par toggle ou delete : un réseau créé avec enabled=1, ou dont le networkId a changé alors qu'il était actif, n'est pas (re)joint ; le désactiver puis le réactiver par toggle (confirmation de l'utilisateur)".into();
        }
        Self::next_step(spec)
    }

    fn next_step(spec: &KindSpec) -> String {
        match spec.apply {
            Apply::None => "aucune application nécessaire".into(),
            Apply::Reconfigure(_) if spec.reloads_filter() => format!(
                "modification enregistrée mais pas encore active : appeler apply(kind=\"{}\") (recharge aussi le filtre pf).{PENDING_FILTER_NOTE}",
                spec.id
            ),
            Apply::Reconfigure(_) => {
                format!("modification enregistrée mais pas encore active : appeler apply(kind=\"{}\")", spec.id)
            }
            Apply::FirewallReload => format!(
                "modification enregistrée mais pas encore active : appeler apply(kind=\"{}\") (recharge tout le pare-feu : règles, NAT et autres modifications en attente).{PENDING_FILTER_NOTE}",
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
        let Ok((rows, _)) = self.fetch_rows(&path, uuid, &Map::new(), 0, fingerprint::PAGE_SIZES[0]).await else {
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
            shown: format!("créer {} : {}", spec.id, loaded_changes(&changes)),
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
            shown: format!("modifier {} {}", spec.id, sanitize(uuid)),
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
                        attempted: None,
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
        let _guard = self.lock_writes(confirmer).await?;
        // Création d'un objet d'un module critique (règle de filtrage, NAT, interface, route, VPN…) : confirmée,
        // valeurs comprises (masquées).
        if keygen.is_some() || create_confirmed(spec) {
            self.require_confirmation(
                confirmer,
                (format!(
                    "Créer {} ? Valeurs : {}.{}{}",
                    spec.id,
                    changes_line(&changes),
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
            op.shown = format!("créer {} : {}", spec.id, loaded_changes(&changes));
        }
        Self::ensure_not_cancelled(confirmer)?;
        let (backup, reference) = self.pre_write_unit(spec).await.map_err(|e| module_missing(spec, e))?;
        let done = self.commit_unit(op).await.map_err(|e| module_missing(spec, e))?;
        Ok(WriteOutcome {
            kind: spec.id.as_str(),
            action: "create",
            uuid: done.uuid,
            dry_run: false,
            changes,
            backup: Some(backup),
            reference_backup: reference,
            ignored_fields,
            response: done.response,
            warnings: done.warnings,
            next_step: Self::saved_next_step(spec),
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
        let _guard = if dry_run { None } else { Some(self.lock_writes(confirmer).await?) };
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
        // Un update qui change `enabled`/`disabled` suit les règles de `toggle`.
        if keygen.is_some() || update_confirmed(spec, &base.changes) {
            let state = state_change(&base.changes)
                .map(|after| {
                    format!(" État : {} → {}.", state_label(enabled_state(spec, &current)), state_label(after))
                })
                .unwrap_or_default();
            // L'empreinte lie l'accord à l'objet exact, dont la question ne montre qu'un résumé (en MRTR, rien ne le
            // protège entre les deux tours).
            self.require_confirmation(
                confirmer,
                &(format!(
                    "Modifier {} {} ({}) ? Changements : {}.{state}{}{}",
                    spec.id,
                    sanitize(uuid),
                    self.summary(spec, &current),
                    changes_line(&base.changes),
                    Self::write_warning(spec),
                    spec.exec_notice(&patch)
                ) + &keygen_warning(keygen)
                    + &object_digest(spec, &current)),
            )
            .await?;
            self.recheck_confirmed(spec, uuid, &current, None, &[]).await?;
        }
        let mut patch = patch;
        let mut base = base;
        if let Some(kg) = keygen {
            // La pre-image reste l'objet d'avant (ancienne clé) : la clé générée n'y figure jamais.
            self.generate_keys(spec, kg, Some(&current), &mut patch).await?;
            base.changes = self.diff(spec, &current, &patch);
        }
        let mut op = Self::prepare_update(kind, uuid, patch, &current)?;
        op.shown = format!("modifier {} {} : {}", spec.id, sanitize(uuid), loaded_changes(&base.changes));
        Self::ensure_not_cancelled(confirmer)?;
        let (backup, reference) = self.pre_write_unit(spec).await.map_err(|e| module_missing(spec, e))?;
        let done = self.commit_unit(op).await.map_err(|e| module_missing(spec, e))?;
        Ok(WriteOutcome {
            backup: Some(backup),
            reference_backup: reference,
            response: done.response,
            warnings: done.warnings,
            next_step: Self::saved_next_step(spec),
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
        let _guard = self.lock_writes(confirmer).await?;
        // Les règles automatiques/legacy n'ont pas d'objet MVC : refus ici, avant toute sauvegarde.
        let current = self.fetch_writable(spec, uuid).await.map_err(|e| module_missing(spec, e))?;
        // Objets supprimés en cascade, lus AVANT la question (pre-images pour le rollback) : une liste illisible
        // refuse la suppression, rien n'étant alors restaurable.
        let cascade = self.cascade_children(kind, uuid).await.ok_or_else(|| {
            ServiceError::InvalidInput(format!(
                "{} {} : objets rattachés (suppression en cascade) illisibles : suppression refusée, rien n'a été modifié",
                spec.id,
                sanitize(uuid)
            ))
        })?;
        let mut message = format!("Supprimer {} {} ? {}", spec.id, sanitize(uuid), self.summary(spec, &current));
        // Plusieurs cascades possibles (IPsec : local, remote, child) : un décompte par type rattaché.
        for c in &spec.cascades {
            let child = KindId::parse(c.kind).map(KindId::spec);
            let mine: Vec<&CascadeChild> = cascade
                .iter()
                .filter(|ch| child.is_some_and(|s| std::ptr::eq(s, ch.spec)) && ch.parent_field == c.field)
                .collect();
            message.push_str(&match mine.len() {
                0 => format!(" (aucun objet {} rattaché)", c.kind),
                n => format!(
                    " ATTENTION : {n} objet(s) {} rattaché(s) seront supprimés en cascade : {}.",
                    c.kind,
                    mine.iter()
                        .take(5)
                        .map(|ch| format!("{} ({})", sanitize(&ch.uuid), self.summary(ch.spec, ch.preimage.value())))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            });
        }
        if spec.critical_writes || critical_module(spec) {
            message.push_str(Self::write_warning(spec));
        }
        message.push_str(&write_only_note(spec));
        // Empreinte de l'objet exact (et de ses rattachés) : l'accord ne vaut que pour ce contenu.
        message.push_str(&format!(" Empreinte : {}.", content_digest(&[&current, &cascade_value(&cascade)])));
        self.require_confirmation(confirmer, &message).await?;
        steps.step("suppression confirmée par l'utilisateur").await;
        // L'objet et ses rattachés ont pu changer pendant que l'humain lisait la confirmation (GUI, autre session).
        let again = self.recheck_confirmed(spec, uuid, &current, Some(&cascade_value(&cascade)), &[]).await?;
        steps.step("objet inchangé depuis la confirmation").await;
        Self::ensure_not_cancelled(confirmer)?;
        let (backup, reference) = self.pre_write_unit(spec).await?;
        steps.step("sauvegarde de configuration prise").await;
        steps
            .event(EventLevel::Info, &format!("sauvegarde {} prise avant suppression ({})", backup.file, spec.id))
            .await;
        let shown = format!(
            "supprimer {} {} ({}){}",
            spec.id,
            sanitize(uuid),
            self.summary(spec, &again),
            if cascade.is_empty() { String::new() } else { format!(" et {} objet(s) rattaché(s)", cascade.len()) }
        );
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
            shown,
        };
        let done = self.commit_unit(op).await?;
        steps.step("objet supprimé (actif après apply)").await;
        steps.event(EventLevel::Notice, &format!("{} {uuid} supprimé ; actif après apply", spec.id)).await;
        Ok(WriteOutcome {
            kind: spec.id.as_str(),
            action: "delete",
            uuid: Some(uuid.into()),
            dry_run: false,
            changes: vec![],
            backup: Some(backup),
            reference_backup: reference,
            ignored_fields: vec![],
            response: done.response,
            warnings: done.warnings,
            next_step: Self::next_step(spec),
        })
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
        // Type sans toggle : refus avant toute lecture.
        Self::toggle_path(spec, uuid, None)?;
        let _guard = self.lock_writes(confirmer).await?;
        let current = self.fetch_writable(spec, uuid).await.map_err(|e| module_missing(spec, e))?;
        let before = enabled_state(spec, &current);
        // Bascule seule (Flip) avec un état demandé : refus si l'état courant est illisible (basculer à l'aveugle
        // pourrait désactiver au lieu d'activer) ; rien à écrire s'il est déjà celui demandé.
        let needed = Self::flip_needed(spec, &current, enabled)?;
        if !needed || matches!((enabled, before), (Some(want), Some(now)) if want == now) {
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
                next_step: match before.or(enabled) {
                    Some(now) => format!("aucun changement : déjà {}", if now { "activé" } else { "désactivé" }),
                    None => "aucun changement : déjà dans l'état demandé".into(),
                },
            });
        }
        // Bascule seule (Flip) : le chemin ne porte pas l'état ; la bascule n'est faite que si elle est nécessaire.
        let path = Self::toggle_path(spec, uuid, enabled)?;
        let after = enabled.or(before.map(|b| !b));
        let change = format!("{} → {}", state_label(before), state_label(after));
        // Désactiver (ou basculer sans savoir dans quel sens) peut couper un service ; activer une règle de filtrage,
        // un NAT, une interface ou un VPN peut couper l'accès : confirmation.
        if toggle_confirmed(spec, after) {
            self.require_confirmation(
                confirmer,
                &format!(
                    "{} {} {} ? {} ({change}).{}{}",
                    toggle_verb(enabled),
                    spec.id,
                    sanitize(uuid),
                    self.summary(spec, &current),
                    if critical_module(spec) { Self::write_warning(spec) } else { "" },
                    object_digest(spec, &current)
                ),
            )
            .await?;
            self.recheck_confirmed(spec, uuid, &current, None, &[]).await?;
        }
        Self::ensure_not_cancelled(confirmer)?;
        let (backup, reference) = self.pre_write_unit(spec).await?;
        let shown = format!(
            "{} {} {} ({}) : {change}",
            toggle_verb(enabled).to_lowercase(),
            spec.id,
            sanitize(uuid),
            self.summary(spec, &current)
        );
        let op = WriteOp {
            spec,
            action: WriteAction::Toggle,
            uuid: Some(uuid.into()),
            path,
            body: None,
            sent: Map::new(),
            enabled: after,
            preimage: Some(current),
            cascade: vec![],
            shown,
        };
        let done = self.commit_unit(op).await?;
        Ok(WriteOutcome {
            kind: spec.id.as_str(),
            action: "toggle",
            uuid: Some(uuid.into()),
            dry_run: false,
            changes: vec![],
            backup: Some(backup),
            reference_backup: reference,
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
    /// montrée à l'humain dans la confirmation). Échec : rollback des écritures (objet par objet, dernier touché
    /// d'abord), puis relance du service avec la configuration restaurée.
    pub async fn apply_with(
        &self,
        kind: KindId,
        opts: ApplyOptions,
        confirmer: &dyn Confirmer,
        progress: &dyn ProgressSink,
    ) -> Result<ApplyOutcome, ServiceError> {
        if opts.rollback_pending {
            return self.rollback_pending(kind, confirmer).await;
        }
        let spec = kind.spec();
        self.ensure_writable(spec)?;
        if spec.apply == Apply::None {
            return Err(ServiceError::InvalidInput(format!(
                "{} n'a rien à appliquer (lecture seule ou écriture effective immédiatement)",
                spec.id
            )));
        }
        // Verrou avant l'élicitation : aucune écriture ne peut s'intercaler entre l'accord et l'apply.
        let _guard = self.lock_writes(confirmer).await?;
        let target = Self::target(spec);
        let loaded = self.loaded_targets(spec);
        let mut report = ApplyReport { pending_targets: self.pending_targets(&target), ..Default::default() };
        let (loaded_now, others): (Vec<PendingTarget>, Vec<PendingTarget>) =
            std::mem::take(&mut report.pending_targets).into_iter().partition(|p| loaded.contains(&p.target));
        report.pending_targets = others;
        report.loaded_targets = loaded_now;
        report.warnings.extend(self.orphan_warning().await);
        let drift = self.check_drift(spec, &loaded, &mut report).await?;
        if !drift.is_empty() && !opts.accept_drift {
            report.drift = drift;
            report.mutations = self.report_mutations(&target, &loaded);
            return Err(ServiceError::Stale { kind: spec.id.as_str(), report: Box::new(report) });
        }
        report.drift = drift;
        self.apply_locked(spec, confirmer, &loaded, report, opts.accept_drift, progress).await
    }

    /// Autres cibles dont les écritures en attente sont chargées par l'apply de `spec` : celle du pare-feu (règles,
    /// NAT) quand l'apply recharge pf (`filter reload`), quel que soit le module qui le déclenche.
    fn loaded_targets(&self, spec: &KindSpec) -> Vec<String> {
        let target = Self::target(spec);
        if !spec.reloads_filter() || target == FILTER_TARGET {
            return vec![];
        }
        if self.changesets(|m| m.get(FILTER_TARGET).is_some_and(|c| !c.mutations.is_empty())) {
            vec![FILTER_TARGET.to_owned()]
        } else {
            vec![]
        }
    }

    /// Mutations (compte rendu) de la cible puis des cibles chargées avec elle.
    fn report_mutations(&self, target: &str, loaded: &[String]) -> Vec<MutationReport> {
        self.changesets(|m| {
            std::iter::once(target)
                .chain(loaded.iter().map(String::as_str))
                .filter_map(|t| m.get(t))
                .flat_map(Changeset::report_mutations)
                .collect()
        })
    }

    /// Relit chaque collection gouvernée par les changesets chargés (cible et cibles chargées) et la compare à l'état
    /// attendu (départ + nos mutations). Un objet que nous avons modifié et qui n'a plus nos valeurs est aussi une
    /// dérive (`own_write_overwritten`) : l'apply chargerait la valeur d'un tiers. Une lecture incomplète vaut refus.
    async fn check_drift(
        &self,
        spec: &'static KindSpec,
        loaded: &[String],
        report: &mut ApplyReport,
    ) -> Result<Vec<DriftItem>, ServiceError> {
        let targets: Vec<String> = std::iter::once(Self::target(spec)).chain(loaded.iter().cloned()).collect();
        let governed: Vec<(&'static str, &'static KindSpec, Snapshot, Expectations)> = self.changesets(|m| {
            targets
                .iter()
                .filter_map(|t| m.get(t))
                .flat_map(|c| c.baselines.iter().map(|(k, (s, snap))| (*k, *s, snap.clone(), c.expectations(k))))
                .collect()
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
            let now = Snapshot::of(kspec, &rows);
            report.fingerprints.push(FingerprintReport {
                kind,
                baseline: baseline.fingerprint.clone(),
                current: now.fingerprint.clone(),
            });
            drift.extend(fingerprint::drift(kind, &baseline, &now, &exp));
        }
        // Chaque objet que nous avons créé ou modifié est-il encore tel que nous l'avons laissé ? La collection de départ
        // n'en dit rien. Objet disparu : signalé plus haut ; illisible : dit à l'humain, pas une preuve de dérive.
        for (group, skip) in self.own_objects(&targets) {
            let Some((spec, uuid)) = group.first().and_then(|m| Some((m.spec, m.uuid.clone()?))) else { continue };
            let members: Vec<&Mutation> = group.iter().collect();
            match check_object(&*self.api, &uuid, &members, &skip, true, None).await {
                Check::Same | Check::Missing => {}
                Check::Changed(fields) => {
                    drift.push(DriftItem { kind: spec.id.as_str(), uuid, change: "own_write_overwritten", fields });
                }
                Check::Unreadable(why) => {
                    let warning = format!(
                        "{} {} : {}, une modification faite par un tiers depuis notre écriture n'est pas exclue",
                        spec.id,
                        sanitize(&uuid),
                        self.redactor.redact_text(&why)
                    );
                    if !report.warnings.contains(&warning) {
                        report.warnings.push(warning);
                    }
                }
            }
        }
        Ok(drift)
    }

    /// Écritures en attente des cibles, groupées par objet encore en place, et champs liés à ne pas comparer.
    fn own_objects(&self, targets: &[String]) -> Vec<(Vec<Mutation>, Vec<&'static str>)> {
        self.changesets(|m| {
            let mut out = Vec::new();
            for c in targets.iter().filter_map(|t| m.get(t)) {
                for group in plan(&c.mutations) {
                    let members: Vec<Mutation> = group.iter().map(|&i| c.mutations[i].clone()).collect();
                    let Some(last) = members.last() else { continue };
                    if last.uuid.is_some() && last.action != WriteAction::Delete {
                        let skip = image::linked_by_us(last.spec, &c.wrote);
                        out.push((members, skip));
                    }
                }
            }
            out
        })
    }

    /// Après l'accord de l'humain : la dérive ne doit pas avoir changé depuis la question.
    async fn recheck_drift(
        &self,
        spec: &'static KindSpec,
        loaded: &[String],
        report: &mut ApplyReport,
    ) -> Result<(), ServiceError> {
        let accepted = report.drift.clone();
        let seen = report.fingerprints.clone();
        let again = self.check_drift(spec, loaded, report).await?;
        // Dérive acceptée : elle ne vaut que pour les collections montrées (même objet modifié une seconde fois).
        let moved = !again.is_empty() && report.fingerprints != seen;
        if moved || again.iter().any(|d| !accepted.contains(d)) {
            report.drift = again;
            report.mutations = self.report_mutations(&Self::target(spec), loaded);
            return Err(ServiceError::Stale { kind: spec.id.as_str(), report: Box::new(report.clone()) });
        }
        Ok(())
    }

    /// Liste de **toutes** les mutations en attente des cibles (lignes montrées à l'humain) et empreinte de leur contenu exact
    /// (valeurs envoyées et pre-images comprises, secrets inclus mais jamais affichés) : l'accord de l'humain, lié au
    /// message (MRTR), ne vaut que pour ce contenu.
    fn pending_listing(&self, targets: &[String]) -> PendingListing {
        self.changesets(|m| {
            let mut lines = Vec::new();
            let mut brief = Vec::new();
            let mut digest = Vec::new();
            for t in targets {
                let Some(c) = m.get(t) else { continue };
                for mu in &c.mutations {
                    let short = format!(
                        "{} {} {}",
                        mu.action.as_str(),
                        mu.spec.id,
                        mu.uuid.as_deref().map(sanitize).unwrap_or_default()
                    );
                    let shown = if mu.shown.is_empty() { &short } else { &mu.shown };
                    let uncertain = if mu.certain { "" } else { " (issue incertaine)" };
                    let n = lines.len() + 1;
                    lines.push(format!("\n{n}. [{t}] {shown}{uncertain}"));
                    brief.push(format!("\n{n}. {short}{uncertain}"));
                    digest.push(json!({
                        "target": t,
                        "kind": mu.spec.id.as_str(),
                        "action": mu.action.as_str(),
                        "uuid": mu.uuid,
                        "certain": mu.certain,
                        "enabled": mu.enabled,
                        "sent": mu.sent.as_ref().map(|p| p.value().clone()),
                        "preimage": mu.preimage.as_ref().map(|p| p.value().clone()),
                        "cascade": mu.cascade.iter().map(|c| c.preimage.value().clone()).collect::<Vec<_>>(),
                    }));
                }
            }
            PendingListing { lines, brief, digest: content_digest(&[&Value::Array(digest)]) }
        })
    }

    /// Message de confirmation d'un apply : risque, contrôle anti-lockout, liste exacte des mutations chargées
    /// (cible et autres cibles rechargées avec elle), dérive acceptée, cibles non concernées, avertissements. Aucune
    /// écriture n'est omise (un update ordinaire n'a encore été montré à personne) : au-delà de [`MAX_APPLY_MESSAGE`],
    /// l'apply est refusé avec la marche à suivre.
    fn apply_message(
        &self,
        spec: &'static KindSpec,
        loaded: &[String],
        report: &ApplyReport,
        lockout: &str,
    ) -> Result<String, ServiceError> {
        let label = spec.apply_label();
        let warning = match spec.module.as_str() {
            "kea" => " Kea est arrêté puis redémarré : courte coupure DHCP.",
            "wireguard" => " Les tunnels WireGuard sont reconfigurés : coupure possible des pairs.",
            "unbound" => " Unbound est rechargé : courte coupure DNS.",
            "dnsmasq" => " dnsmasq est redémarré : courte coupure DNS et DHCP.",
            "interfaces" => " Les interfaces sont reconfigurées : coupure réseau, perte d'accès possible.",
            "routes" | "routing" => {
                " Les routes et passerelles sont rechargées : perte d'accès ou d'Internet possible."
            }
            _ => "",
        };
        let filter = if spec.reloads_filter() {
            " Le pare-feu (filtre pf) est rechargé, règles, NAT et leurs modifications en attente compris ; OPNsense 26.x n'a plus de retour arrière automatique."
        } else {
            ""
        };
        let level = if spec.apply_risk == Risk::Critical { "OPÉRATION CRITIQUE. " } else { "" };
        let targets: Vec<String> = std::iter::once(Self::target(spec)).chain(loaded.iter().cloned()).collect();
        let PendingListing { lines, digest, .. } = self.pending_listing(&targets);
        let n = lines.len();
        let mut msg = format!(
            "{level}Appliquer TOUTES les modifications en attente de {} ({label}) ?{warning}{filter}{lockout}",
            spec.id
        );
        if n == 0 {
            msg.push_str(
                " Aucune écriture en attente connue de ce processus : l'apply charge la configuration enregistrée telle quelle (modifications faites ailleurs comprises).",
            );
        } else {
            msg.push_str(&format!(" {n} écriture(s) chargée(s) :{}\n", lines.concat()));
        }
        if let Some(r) = self.reference(spec) {
            msg.push_str(&reference_note(Some(&r)));
        }
        if !report.drift.is_empty() {
            let listed: Vec<String> = report
                .drift
                .iter()
                .take(5)
                .map(|d| {
                    let fields: Vec<String> = d.fields.iter().map(|f| sanitize(f)).collect();
                    let fields = if fields.is_empty() { String::new() } else { format!(" : {}", fields.join(", ")) };
                    format!("{} {} ({}{fields})", d.kind, sanitize(&d.uuid), d.change)
                })
                .collect();
            msg.push_str(&format!(
                " ATTENTION : {} changement(s) faits hors de ce MCP seront aussi chargés : {}{}.",
                report.drift.len(),
                listed.join(", "),
                if report.drift.len() > 5 { ", …" } else { "" }
            ));
        }
        if !report.pending_targets.is_empty() {
            let others: Vec<String> =
                report.pending_targets.iter().map(|p| format!("{} ({} écriture(s))", p.target, p.writes)).collect();
            msg.push_str(&format!(" Restent en attente, non chargées par cet apply : {}.", others.join(", ")));
        }
        let warnings = self.changesets(|m| {
            targets
                .iter()
                .filter_map(|t| m.get(t))
                .flat_map(|c| {
                    c.warnings.iter().cloned().chain(c.mutations.iter().filter_map(|mu| mu.unverified.clone()))
                })
                .collect::<Vec<_>>()
        });
        for w in warnings.iter().chain(report.warnings.iter()) {
            msg.push_str(&format!(" ATTENTION : {w}."));
        }
        msg.push_str(&format!(" Empreinte du contenu chargé : {digest}."));
        let size = msg.chars().count();
        if size > MAX_APPLY_MESSAGE {
            let undo: Vec<String> = self.changesets(|m| {
                targets
                    .iter()
                    .filter_map(|t| m.get(t).and_then(|c| c.mutations.first()))
                    .map(|mu| format!("apply(kind=\"{}\", rollback_pending=true)", mu.spec.id))
                    .collect()
            });
            return Err(ServiceError::InvalidInput(format!(
                "apply de {} refusé : les {n} écriture(s) en attente sont trop longues pour être montrées en entier à l'utilisateur ({size} caractères, {MAX_APPLY_MESSAGE} au plus). Rien n'a été appliqué, elles restent en attente. Pour en sortir : les défaire avec {} (la question du rollback, abrégée, passe toujours), puis les refaire en lots plus petits, chacun suivi de son apply (une longue liste : par ajouts successifs) ; ou les vérifier et les appliquer dans la GUI.",
                spec.id,
                if undo.is_empty() { "rollback_pending=true".to_owned() } else { undo.join(" et ") }
            )));
        }
        Ok(msg)
    }

    /// Défait les écritures non appliquées des cibles (nom, rang de la première à défaire : 0 pour toutes ; un lot en
    /// échec ne défait que les siennes, les écritures antérieures restent en attente), objet par objet, dans l'ordre
    /// inverse de leur écriture toutes cibles confondues ; un objet revient à son état d'avant notre première écriture.
    /// Un refus d'OPNsense (objet encore référencé…) est retenté tant que défaire d'autres objets avance. Le changeset
    /// est mis à jour après chaque objet : il ne garde que ce qui reste à défaire (une interruption ne laisse jamais une
    /// écriture défaite marquée en attente). Fermé si tout est défait.
    async fn rollback_targets(
        &self,
        targets: &[(String, usize)],
        report: &mut ApplyReport,
        ok: ChangesetState,
    ) -> ChangesetState {
        let mut kept: Vec<(&str, Mutation)> = Vec::new();
        let mut todo: Vec<(&str, Mutation)> = Vec::new();
        let mut wrote = BTreeSet::new();
        self.changesets(|m| {
            for (t, from) in targets {
                let Some(c) = m.get(t) else { continue };
                kept.extend(c.mutations.iter().take(*from).map(|mu| (t.as_str(), mu.clone())));
                todo.extend(c.mutations.iter().skip(*from).map(|mu| (t.as_str(), mu.clone())));
                wrote.extend(c.wrote.iter().copied());
            }
        });
        todo.sort_by_key(|(_, mu)| mu.seq);
        let (owners, mut mutations): (Vec<&str>, Vec<Mutation>) = todo.into_iter().unzip();
        report.mutations = mutations
            .iter()
            .map(|m| MutationReport {
                index: None,
                kind: m.spec.id.as_str(),
                action: m.action,
                uuid: m.uuid.clone(),
                status: if m.certain { MutationStatus::Succeeded } else { MutationStatus::Indeterminate },
                error: None,
                rollback: None,
            })
            .collect();
        let mut done = BTreeSet::new();
        // Ce qui reste à défaire d'un groupe tenté, par rang de sa première écriture.
        let mut residuals: BTreeMap<usize, Vec<Mutation>> = BTreeMap::new();
        // Objets restaurés (uuid inchangé) ou recréés (ancien → nouvel uuid) : l'empreinte de départ les suivra.
        let mut refresh: Vec<(&'static KindSpec, Option<String>, String)> = Vec::new();
        let mut queue = plan(&mutations);
        loop {
            let mut refused: Vec<Vec<usize>> = Vec::new();
            let mut progress = false;
            for group in std::mem::take(&mut queue) {
                let members: Vec<&Mutation> = group.iter().map(|&i| &mutations[i]).collect();
                let ours: BTreeSet<String> = kept
                    .iter()
                    .map(|(_, mu)| mu)
                    .chain(&mutations)
                    .filter_map(|mu| mu.uuid.clone())
                    .chain(refresh.iter().map(|(_, _, new)| new.clone()))
                    .collect();
                let ctx = UndoContext { api: &*self.api, redactor: &self.redactor, wrote: &wrote, ours: &ours };
                let undo = undo_group(&ctx, &members).await;
                let undone = undo.step.status == changeset::RollbackStatus::RolledBack;
                if let (Some(first), Some(last)) = (members.first(), members.last())
                    && undone
                    && matches!(first.action, WriteAction::Update | WriteAction::Toggle)
                    && last.action != WriteAction::Delete
                    && !first.spec.singleton
                    && let Some(u) = &first.uuid
                {
                    refresh.push((first.spec, None, u.clone()));
                }
                refresh.extend(undo.renamed.iter().map(|r| (r.spec, Some(r.old.clone()), r.new.clone())));
                for &i in &group {
                    report.mutations[i].rollback = Some(undo.step.clone());
                    done.insert(i);
                }
                residuals.insert(group[0], undo.residual);
                // Objets recréés sous un nouvel uuid : tout ce qui reste à défaire suit, dans toutes les cibles.
                let follow = |mu: &mut Mutation| mu.follow(&undo.renamed);
                if !undo.renamed.is_empty() {
                    kept.iter_mut().for_each(|(_, mu)| follow(mu));
                    mutations.iter_mut().for_each(follow);
                    residuals.values_mut().flatten().for_each(follow);
                }
                self.changesets(|m| {
                    for (t, c) in m.iter_mut() {
                        if !targets.iter().any(|(x, _)| x == t) {
                            if !undo.renamed.is_empty() {
                                c.mutations.iter_mut().for_each(follow);
                            }
                            continue;
                        }
                        let waiting =
                            mutations.iter().enumerate().filter(|(i, _)| !done.contains(i) && owners[*i] == t);
                        let left = residuals.iter().filter(|(i, _)| owners[**i] == t).flat_map(|(_, r)| r);
                        c.mutations = kept.iter().filter(|(x, _)| x == t).map(|(_, mu)| mu.clone()).collect();
                        c.mutations.extend(waiting.map(|(_, mu)| mu).chain(left).cloned());
                        c.mutations.sort_by_key(|mu| mu.seq);
                    }
                });
                if undo.retry && !undone {
                    refused.push(group);
                } else if undone && !refused.is_empty() {
                    progress = true;
                }
            }
            if refused.is_empty() || !progress {
                break;
            }
            queue = refused;
        }
        // Objet créé dont OPNsense refuse la suppression : des écritures en attente d'une autre cible le citent peut-être.
        let stuck: Vec<&Mutation> = residuals.values().flatten().collect();
        report.warnings.extend(self.citing_note(targets, &stuck));
        let steps: Vec<changeset::RollbackStep> = report.mutations.iter().filter_map(|m| m.rollback.clone()).collect();
        let state = changeset::state_after_rollback(&steps, ok);
        for (target, _) in targets {
            if self.changesets(|m| m.get(target).is_some_and(|c| c.mutations.is_empty())) {
                self.close_changeset(target).await;
            } else if !refresh.is_empty() {
                self.refresh_baselines(target, &refresh, report).await;
            }
        }
        state
    }

    /// Objets créés par nous (parmi `created`) que citent des écritures en attente d'une **autre** cible (règle qui
    /// utilise un alias) : OPNsense refuse de les supprimer tant qu'elles sont là. Ordre à suivre pour défaire.
    fn citing_note(&self, targets: &[(String, usize)], created: &[&Mutation]) -> Option<String> {
        let mut names: Vec<String> = Vec::new();
        for m in created.iter().filter(|m| m.action == WriteAction::Create) {
            names.extend(m.uuid.clone());
            let name = |f: &str| m.sent.as_ref().and_then(|s| item::field(s.value(), f)).map(item::as_text);
            names.extend(["name", "ifname"].iter().filter_map(|f| name(f)).filter(|n| !n.is_empty()));
        }
        let cites = |mu: &Mutation| {
            let Some(Value::Object(sent)) = mu.sent.as_ref().map(Preimage::value) else { return false };
            let mut leaves = Vec::new();
            item::leaves(sent, "", &mut leaves);
            mu.action != WriteAction::Delete
                && leaves
                    .iter()
                    .any(|(_, v)| item::as_text(v).split([',', '\n']).any(|p| names.iter().any(|n| n == p.trim())))
        };
        let mut first: Vec<(String, String)> = self.changesets(|m| {
            m.iter()
                .filter(|(t, _)| !targets.iter().any(|(x, _)| x == *t))
                .filter_map(|(t, c)| c.mutations.iter().find(|mu| cites(mu)).map(|mu| (t.clone(), mu.spec.id.clone())))
                .collect()
        });
        first.sort();
        let kind = created.first().map(|m| m.spec.id.as_str())?;
        (!first.is_empty()).then(|| {
            format!(
                "des écritures en attente de {} citent un objet créé ici : OPNsense refuse de le supprimer tant qu'elles existent. Ordre à suivre : {}, puis apply(kind=\"{kind}\", rollback_pending=true)",
                first.iter().map(|(t, _)| t.as_str()).collect::<Vec<_>>().join(", "),
                first
                    .iter()
                    .map(|(_, k)| format!("apply(kind=\"{k}\", rollback_pending=true)"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })
    }

    /// Changeset resté ouvert après un rollback (lot en échec avec des écritures antérieures en attente, rollback
    /// incomplet) : l'empreinte de départ suit les objets restaurés et ceux recréés sous un nouvel uuid, sinon
    /// l'apply suivant y verrait une dérive (removed/added) causée par le MCP lui-même. Collection illisible ou objet
    /// introuvable : empreinte inchangée (la dérive sera signalée, côté refus).
    async fn refresh_baselines(
        &self,
        target: &str,
        refresh: &[(&'static KindSpec, Option<String>, String)],
        report: &mut ApplyReport,
    ) {
        let mut specs: Vec<&'static KindSpec> = Vec::new();
        for (s, _, _) in refresh {
            if !specs.iter().any(|x| x.id == s.id) {
                specs.push(s);
            }
        }
        for spec in specs {
            if !self.changesets(|m| m.get(target).is_some_and(|c| c.baselines.contains_key(spec.id.as_str()))) {
                continue;
            }
            let Ok(rows) = fingerprint::fetch_collection(&*self.api, spec).await else {
                report.warnings.push(format!(
                    "{} illisible après le rollback : empreinte de départ non mise à jour, l'apply signalera les objets restaurés ou recréés comme une dérive (accept_drift après vérification)",
                    spec.id
                ));
                continue;
            };
            let now = Snapshot::of(spec, &rows);
            self.changesets(|m| {
                let Some((_, base)) = m.get_mut(target).and_then(|c| c.baselines.get_mut(spec.id.as_str())) else {
                    return;
                };
                for (_, old, new) in refresh.iter().filter(|(s, _, _)| s.id == spec.id) {
                    let known = base.rows.contains_key(old.as_deref().unwrap_or(new));
                    if known && now.rows.contains_key(new) {
                        base.replace_row(old.as_deref(), new, &now);
                    }
                }
            });
        }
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
            match revisions::config_diff(&*self.api, &self.redactor, kinds::all_secret_fields(), &start.id, &newest.id)
                .await
            {
                Ok(d) => report.config_diff = Some(d),
                Err(e) => report
                    .warnings
                    .push(format!("diff de configuration indisponible ({})", self.redactor.redact_error(e))),
            }
        }
    }

    /// Succès : compte rendu, fermeture des changesets chargés (les références retournent dans la rotation).
    async fn applied(
        &self,
        spec: &'static KindSpec,
        loaded: &[String],
        backup: BackupRecord,
        detail: String,
        mut report: ApplyReport,
    ) -> ApplyOutcome {
        let target = Self::target(spec);
        let reference = self.reference(spec);
        report.mutations = self.report_mutations(&target, loaded);
        *self.orphans.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(vec![]);
        self.finish_report(reference.as_ref(), &mut report).await;
        self.close_changeset(&target).await;
        for t in loaded {
            self.close_changeset(t).await;
        }
        ApplyOutcome {
            kind: spec.id.as_str(),
            status: ChangesetState::Applied.as_str(),
            backup: Some(backup),
            reference_backup: reference,
            detail,
            report,
        }
    }

    /// Échec de l'apply : rien n'est défait si l'issue est inconnue ; sinon rollback des écritures de la cible puis,
    /// pour un reconfigure (qui a pu arrêter le service avant d'échouer), relance avec la configuration restaurée.
    async fn apply_failed(
        &self,
        spec: &'static KindSpec,
        loaded: &[String],
        message: String,
        api: Option<Value>,
        indeterminate: bool,
        mut report: ApplyReport,
    ) -> ServiceError {
        let target = Self::target(spec);
        let reference = self.reference(spec);
        let reconfigure = matches!(spec.apply, Apply::Reconfigure(_));
        let state = if indeterminate {
            report.mutations = self.report_mutations(&target, loaded);
            report.warnings.push(
                "réponse de l'apply perdue : il a peut-être eu lieu. Rien n'est défait ni relancé automatiquement : vérifier l'état du service, puis relancer apply (les écritures restent en attente)".into(),
            );
            ChangesetState::Indeterminate
        } else if self.changesets(|m| m.get(&target).is_some_and(|c| !c.mutations.is_empty())) {
            let state = self.rollback_targets(&[(target.clone(), 0)], &mut report, ChangesetState::NotLoaded).await;
            if !reconfigure {
                state
            } else if state != ChangesetState::NotLoaded {
                report.warnings.push(format!(
                    "rollback incomplet : {} n'est pas relancé et le service a pu rester arrêté (voir services)",
                    spec.apply_label()
                ));
                state
            } else if !loaded.is_empty() {
                report.warnings.push(format!(
                    "{} n'est pas relancé : il rechargerait aussi les écritures en attente de {} ; le service a pu rester arrêté (voir services)",
                    spec.apply_label(),
                    loaded.join(", ")
                ));
                ChangesetState::ServiceMaybeStopped
            } else {
                self.relaunch(spec, &mut report).await
            }
        } else {
            if reconfigure {
                report.warnings.push(
                    "aucune écriture de ce processus à défaire ; le service a pu rester arrêté par le reconfigure en échec (voir services)".into(),
                );
            }
            ChangesetState::NotLoaded
        };
        if !loaded.is_empty() && !indeterminate {
            report.warnings.push(format!(
                "les écritures en attente de {} ont peut-être été chargées par le rechargement de pf avant l'échec : elles restent en attente",
                loaded.join(", ")
            ));
        }
        self.finish_report(reference.as_ref(), &mut report).await;
        ServiceError::ApplyFailed {
            kind: spec.id.as_str(),
            message,
            api: api.map(Box::new),
            reference: reference.map(|r| r.file),
            state,
            report: Box::new(report),
        }
    }

    /// Relance le reconfigure après un rollback complet : le service, peut-être arrêté par l'apply refusé, repart
    /// avec la configuration restaurée. Une réponse 200 qui n'annonce pas un succès compte comme un échec.
    async fn relaunch(&self, spec: &'static KindSpec, report: &mut ApplyReport) -> ChangesetState {
        let Apply::Reconfigure(e) = &spec.apply else { return ChangesetState::NotLoaded };
        let path = ApiPath::new(e.module.as_str(), e.controller.as_str(), e.command.as_str());
        let failure = match self.api.post(&path, None).await.map(|resp| outcome::apply_answer(&resp)) {
            Ok(ApplyAnswer::Done(_)) => None,
            Ok(ApplyAnswer::Failed(s) | ApplyAnswer::Unknown(s)) => Some(format!("réponse « {} »", sanitize(&s))),
            Err(err) => Some(self.redactor.redact_error(err).to_string()),
        };
        match failure {
            None => {
                report.warnings.push(format!("{} relancé avec la configuration restaurée", spec.apply_label()));
                ChangesetState::NotLoaded
            }
            Some(why) => {
                report.warnings.push(format!(
                    "relance de {} avec la configuration restaurée en échec ({why}) : le service a pu rester arrêté (voir services)",
                    spec.apply_label()
                ));
                ChangesetState::ServiceMaybeStopped
            }
        }
    }

    /// Apply, verrou d'écriture tenu : contrôle anti-lockout (si pf est rechargé) avant toute question, confirmation
    /// avec la liste exacte de ce qui est chargé, sauvegarde, application, puis sondes de l'API sur une connexion neuve
    /// (rechargement de pf ou apply critique).
    async fn apply_locked(
        &self,
        spec: &'static KindSpec,
        confirmer: &dyn Confirmer,
        loaded: &[String],
        mut report: ApplyReport,
        accept_drift: bool,
        progress: &dyn ProgressSink,
    ) -> Result<ApplyOutcome, ServiceError> {
        let label = spec.apply_label();
        let path = match &spec.apply {
            Apply::None => return Err(ServiceError::ReadOnlyKind(spec.id.as_str())),
            Apply::Reconfigure(e) => ApiPath::new(e.module.as_str(), e.controller.as_str(), e.command.as_str()),
            Apply::FirewallReload => ApiPath::new("firewall", "filter", "apply"),
        };
        let filter = spec.reloads_filter();
        let probe = filter || spec.apply_risk == Risk::Critical;
        let mut steps = Steps::new(progress, 3 + if probe { PROBE_ATTEMPTS } else { 0 });
        let reference = self.reference(spec);
        // Avant toute question : refus si pf couperait certainement l'accès à l'API, avertissement s'il le peut.
        let what = format!("apply de {}", spec.id);
        let reload = lockout::Reload::Apply { accept_foreign: accept_drift };
        let lockout =
            if filter { self.lockout_guard(&what, &report, reload).await? } else { lockout::LockoutVerdict::default() };
        if spec.apply_needs_confirmation {
            let message = self.apply_message(spec, loaded, &report, &lockout.warning)?;
            self.require_confirmation(confirmer, &message).await?;
            steps.step("application confirmée par l'utilisateur").await;
            self.recheck_drift(spec, loaded, &mut report).await?;
            if filter {
                self.lockout_recheck(&what, &report, reload, &lockout).await?;
            }
        }
        Self::ensure_not_cancelled(confirmer)?;
        let backup = self.backup().await?;
        steps.step("sauvegarde de configuration prise").await;
        steps.event(EventLevel::Info, &format!("sauvegarde {} prise avant apply de {}", backup.file, spec.id)).await;
        // Le POST peut échouer alors que pf est déjà rechargé : les sondes ont lieu dans tous les cas.
        let (problem, detail) = match self.api.post(&path, None).await {
            // OPNsense rend aussi ses échecs en HTTP 200 (« error (1) », « error reloading routes (…) »).
            Ok(resp) => match outcome::apply_answer(&resp) {
                ApplyAnswer::Done(status) => (None, status),
                ApplyAnswer::Failed(status) => {
                    (Some((format!("{label} a renvoyé status=« {} »", sanitize(&status)), None, false)), status)
                }
                ApplyAnswer::Unknown(status) => (
                    Some((
                        format!(
                            "{label} n'a pas dit son issue (status=« {} » : configd muet, délai de 120 s dépassé ou démon injoignable)",
                            sanitize(&status)
                        ),
                        None,
                        true,
                    )),
                    status,
                ),
            },
            // Plugin absent : rien n'a été chargé ; les écritures (s'il y en a) restent en attente.
            Err(e @ ApiError::Http { status: 404, .. }) if spec.group == "plugins" => {
                return Err(module_missing(spec, ServiceError::Api(e)));
            }
            Err(e) => {
                steps.event(EventLevel::Error, &format!("échec de {label} pour {}", spec.id)).await;
                let e = self.redactor.redact_error(e);
                (Some((format!("{label} a échoué ({e})"), Some(e.to_json()), e.is_indeterminate())), String::new())
            }
        };
        if probe {
            steps.step(&format!("{label} envoyé ; sondes de l'API")).await;
            if let Err(e) = self.probe_api(&mut steps).await {
                steps.finish("API injoignable après l'apply").await;
                steps
                    .event(
                        EventLevel::Warning,
                        "API OPNsense injoignable après l'apply : voir la sauvegarde de référence",
                    )
                    .await;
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
                // API injoignable : aucun rollback possible ; les écritures restent en attente.
                report.mutations = self.report_mutations(&Self::target(spec), loaded);
                return Ok(ApplyOutcome {
                    kind: spec.id.as_str(),
                    status: ChangesetState::ApiUnreachable.as_str(),
                    detail: format!(
                        "API injoignable après {label} ({e}){}. {restore}",
                        problem.map(|(p, _, _)| format!(" ; {p}")).unwrap_or_default()
                    ),
                    backup: Some(backup),
                    reference_backup: reference,
                    report,
                });
            }
        }
        match problem {
            None => {
                if filter {
                    self.mark_filter_loaded();
                }
                steps.finish(&format!("{label} appliqué")).await;
                steps.event(EventLevel::Notice, &format!("modifications en attente de {} appliquées", spec.id)).await;
                let detail = if spec.apply == Apply::FirewallReload {
                    "règles rechargées (OK) ; API toujours joignable. Les alias modifiés s'appliquent séparément : apply(kind=\"firewall.alias\").".into()
                } else if filter {
                    // alias/reconfigure, group/reconfigure, invokeFirewallReload… = `filter reload` (source 26.7.11) :
                    // tout le filtre est rechargé depuis la configuration enregistrée, règles et NAT compris.
                    format!(
                        "{detail} ; filtre pf entier rechargé : règles et NAT enregistrés chargés aussi (écritures en attente du pare-feu comprises : loaded_targets), aucun apply(firewall.rule) à faire ensuite ; API toujours joignable"
                    )
                } else if probe {
                    format!("{detail} ; API toujours joignable")
                } else {
                    detail
                };
                Ok(self.applied(spec, loaded, backup, detail, report).await)
            }
            Some((message, api, indeterminate)) => {
                steps.finish(&format!("{label} en échec")).await;
                Err(self.apply_failed(spec, loaded, message, api, indeterminate, report).await)
            }
        }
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

    /// Défait les écritures non appliquées connues d'une cible (objet par objet, état d'avant notre première
    /// écriture), après confirmation de l'humain. Rien n'est appliqué : la configuration revient à la sauvegarde de
    /// référence (outil `apply` avec `rollback_pending=true`).
    pub async fn rollback_pending(
        &self,
        kind: KindId,
        confirmer: &dyn Confirmer,
    ) -> Result<ApplyOutcome, ServiceError> {
        let spec = kind.spec();
        self.ensure_writable(spec)?;
        let _guard = self.lock_writes(confirmer).await?;
        let target = Self::target(spec);
        let Some(reference) =
            self.changesets(|m| m.get(&target).filter(|c| !c.mutations.is_empty()).map(|c| c.reference.clone()))
        else {
            return Err(ServiceError::InvalidInput(format!(
                "aucune écriture non appliquée connue de ce processus pour {target}"
            )));
        };
        let listing = self.pending_listing(std::slice::from_ref(&target));
        let (n, lines, digest) = (listing.lines.len(), listing.for_rollback(), &listing.digest);
        let targets = [(target.clone(), 0)];
        let pending = self.changesets(|m| m.get(&target).map(|c| c.mutations.clone())).unwrap_or_default();
        let warnings: String = pending
            .iter()
            .filter_map(|mu| mu.unverified.clone())
            .chain(self.citing_note(&targets, &pending.iter().collect::<Vec<_>>()))
            .map(|w| format!(" ATTENTION : {w}."))
            .collect();
        self.require_confirmation(
            confirmer,
            &format!(
                "Défaire les {n} écriture(s) non appliquée(s) de {target} (retour de chaque objet à son état d'avant) ?{lines}\nUn objet supprimé est recréé avec un nouvel uuid. Un objet qu'un tiers a modifié depuis est laissé tel quel.{warnings} Sauvegarde de référence : {}. Empreinte : {digest}.",
                reference.file
            ),
        )
        .await?;
        Self::ensure_not_cancelled(confirmer)?;
        let mut report = ApplyReport::default();
        let state = self.rollback_targets(&targets, &mut report, ChangesetState::NotLoaded).await;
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

    /// Vérifie que l'API répond encore, sur une connexion neuve à chaque essai (plusieurs tentatives espacées).
    async fn probe_api(&self, steps: &mut Steps<'_>) -> Result<(), String> {
        let mut last = String::new();
        for attempt in 0..PROBE_ATTEMPTS {
            if attempt > 0 && !PROBE_DELAY.is_zero() {
                tokio::time::sleep(PROBE_DELAY).await;
            }
            if attempt > 0 {
                steps.step(&format!("sonde {attempt}/{PROBE_ATTEMPTS} en échec, nouvel essai")).await;
            }
            match self.api.probe(&ApiPath::new("core", "system", "status")).await {
                Ok(_) => return Ok(()),
                Err(e) => last = self.redactor.redact_error(e).to_string(),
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
            return Err(ServiceError::ProtectedService(format!(
                "{} du service {} refusé : il peut couper l'accès d'administration ou la journalisation (utiliser la console)",
                action.as_str(),
                sanitize(name)
            )));
        }
        let _guard = self.lock_writes(confirmer).await?;
        // WireGuard, Tayga, OpenVPN (start/restart) rechargent aussi pf : contrôlés comme l'action équivalente
        // (refus si des écritures pare-feu sont en attente, anti-lockout, confirmation critique même pour start,
        // sauvegarde, sonde de l'API).
        let reloads = crate::domain::actions::service_reloads_filter(name, action != ServiceAction::Stop);
        let lockout = if reloads { self.filter_reload_guard(&path).await? } else { lockout::LockoutVerdict::default() };
        if action != ServiceAction::Start || reloads {
            let warning = if crate::domain::actions::is_critical_service(name) {
                " ATTENTION : service réseau critique (DNS/DHCP/VPN/proxy/passerelles), coupure pour les clients."
            } else {
                ""
            };
            let (level, reload) = if reloads {
                (
                    "ACTION CRITIQUE. ",
                    " Recharge aussi le filtre pf (règles, NAT et alias enregistrés chargés, perte d'accès possible).",
                )
            } else {
                ("", "")
            };
            self.require_confirmation(
                confirmer,
                &format!(
                    "{level}{} le service {} ?{warning}{reload}{}",
                    action.as_str(),
                    sanitize(&path.args().join("/")),
                    lockout.warning
                ),
            )
            .await?;
            if reloads {
                let now = self.filter_reload_guard(&path).await?;
                lockout.ensure_not_worse(&format!("action {path}"), &now)?;
            }
        }
        Self::ensure_not_cancelled(confirmer)?;
        let backup = if reloads { Some(self.backup().await?) } else { None };
        let sent = self
            .api
            .post(&path, None)
            .await
            .map_err(|e| ServiceError::ApiAt { path: path.to_string(), source: self.redactor.redact_error(e) });
        if !reloads {
            return Ok(self.redactor.redact(&sent?));
        }
        // pf a pu être rechargé même si l'appel a échoué : sonde de l'API dans tous les cas.
        let mut steps = Steps::new(&NoProgress, PROBE_ATTEMPTS);
        if let Err(u) = self.probe_api(&mut steps).await {
            let restore = format!(
                "API injoignable après {path}, qui recharge pf ({u}) : restaurer si besoin la sauvegarde {} via la console ou la GUI",
                backup.as_ref().map_or("(aucune)", |b| b.file.as_str())
            );
            return Err(ServiceError::Unexpected(match sent {
                Ok(_) => format!("service {} exécuté ; {restore}", action.as_str()),
                Err(e) => format!("{e} ; {restore}"),
            }));
        }
        let resp = sent?;
        self.mark_filter_loaded();
        Ok(self.redactor.redact(&resp))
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

/// Valeur citée pour l'humain, entre guillemets français (une valeur ne peut pas se faire passer pour du texte
/// du message).
fn quoted(s: &str) -> String {
    format!("«{}»", sanitize(s))
}

/// Changements montrés à l'humain : `champ : «avant» → «après»` (valeurs déjà masquées).
fn changes_line(changes: &[FieldChange]) -> String {
    const MAX_FIELDS: usize = 20;
    let mut parts: Vec<String> = changes
        .iter()
        .take(MAX_FIELDS)
        .map(|c| match &c.before {
            Some(b) => format!("{} : {} → {}", sanitize(&c.field), quoted(b), quoted(&c.after)),
            None => format!("{}={}", sanitize(&c.field), quoted(&c.after)),
        })
        .collect();
    if changes.len() > MAX_FIELDS {
        parts.push(format!("… et {} autre(s) champ(s)", changes.len() - MAX_FIELDS));
    }
    parts.join(", ")
}

/// Changements gardés avec une écriture en attente et montrés à l'apply, qui est souvent la seule question qui les
/// montre : tous les champs, valeurs en entier (masquées). Une longue liste (contenu d'alias) est résumée sans perte par
/// ses ajouts et retraits.
fn loaded_changes(changes: &[FieldChange]) -> String {
    let list = |c: &FieldChange| {
        let before = c.before.as_deref()?;
        if before.chars().count().max(c.after.chars().count()) <= LONG_LIST {
            return None;
        }
        let entries = |s: &str| -> Vec<String> {
            s.split([',', '\n']).map(str::trim).filter(|e| !e.is_empty()).map(str::to_owned).collect()
        };
        let (old, new) = (entries(before), entries(&c.after));
        if old.len() < 2 || new.len() < 2 {
            return None;
        }
        let missing = |from: &[String], of: &[String]| -> String {
            let known: BTreeSet<&String> = of.iter().collect();
            let out: Vec<&str> = from.iter().filter(|e| !known.contains(e)).map(String::as_str).collect();
            if out.is_empty() {
                "aucune".into()
            } else {
                format!("«{}»", crate::domain::text::for_human(&out.join(", "), usize::MAX))
            }
        };
        Some(format!(
            "{} : liste de {} → {} entrées, ajoutées : {}, retirées : {}",
            sanitize(&c.field),
            old.len(),
            new.len(),
            missing(&new, &old),
            missing(&old, &new)
        ))
    };
    changes
        .iter()
        .map(|c| list(c).unwrap_or_else(|| batch::full_changes(std::slice::from_ref(c))))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Écritures en attente à montrer ([`OpnsenseService::pending_listing`]).
struct PendingListing {
    /// Une ligne numérotée par écriture, valeurs en entier (masquées).
    lines: Vec<String>,
    /// Mêmes écritures sans leurs valeurs (action, type, uuid).
    brief: Vec<String>,
    digest: String,
}

impl PendingListing {
    /// Liste d'un rollback, qui ne charge rien et doit rester possible quel que soit le nombre d'écritures : abrégée si
    /// la liste entière est trop longue, puis coupée (en le disant).
    fn for_rollback(&self) -> String {
        const MAX: usize = MAX_APPLY_MESSAGE / 2;
        if self.lines.iter().map(|l| l.chars().count()).sum::<usize>() <= MAX {
            return self.lines.concat();
        }
        let mut size = 0;
        let fit = self
            .brief
            .iter()
            .take_while(|l| {
                size += l.chars().count();
                size <= MAX
            })
            .count();
        let rest = self.brief.len() - fit;
        let more = if rest > 0 { format!("\n… et {rest} autre(s)") } else { String::new() };
        format!(" Valeurs non montrées (liste trop longue).{}{more}", self.brief[..fit].concat())
    }
}

/// Création confirmée hors génération de clé.
fn create_confirmed(spec: &KindSpec) -> bool {
    spec.critical_writes || critical_module(spec)
}

/// Passage à l'état `after` (`None` : inconnu) confirmé, par toggle ou par un update de `enabled`/`disabled` :
/// désactivation et bascule à l'aveugle toujours, activation pour un type ou un module critique.
fn toggle_confirmed(spec: &KindSpec, after: Option<bool>) -> bool {
    spec.critical_writes || critical_module(spec) || after != Some(true)
}

/// État visé par un update qui change `enabled` ou `disabled` (`Some(None)` : illisible) ; `None` : il n'y touche pas.
fn state_change(changes: &[FieldChange]) -> Option<Option<bool>> {
    let states: Vec<Option<bool>> = changes
        .iter()
        .filter_map(|c| {
            let inverted = match c.field.as_str() {
                "enabled" => false,
                "disabled" => true,
                _ => return None,
            };
            Some(match c.after.as_str() {
                "1" | "true" => Some(!inverted),
                "0" | "false" | "" => Some(inverted),
                _ => None,
            })
        })
        .collect();
    let first = *states.first()?;
    Some(if states.iter().all(|s| *s == first) { first } else { None })
}

/// Update confirmé hors génération de clé.
fn update_confirmed(spec: &KindSpec, changes: &[FieldChange]) -> bool {
    spec.critical_writes || state_change(changes).is_some_and(|after| toggle_confirmed(spec, after))
}

/// Confirmation demandée par chaque écriture d'un type, telle que le service l'applique (`list_kinds`). Une clé
/// `<generate>` est toujours confirmée en plus.
pub fn confirmation_needs(spec: &KindSpec) -> Value {
    let mut needs = Map::new();
    let mut add = |verb: CrudVerb, need: &str| {
        if spec.crud_command(verb).is_some() {
            // noms des outils, pas ceux des endpoints (add, del)
            let tool = match verb {
                CrudVerb::Add => "create",
                CrudVerb::Del => "delete",
                v => v.as_str(),
            };
            needs.insert(tool.into(), json!(need));
        }
    };
    add(CrudVerb::Add, if create_confirmed(spec) { "always" } else { "no" });
    add(CrudVerb::Del, "always");
    add(CrudVerb::Toggle, if toggle_confirmed(spec, Some(true)) { "always" } else { "when_disabling" });
    if spec.crud_command(CrudVerb::Set).is_some() {
        let need = if spec.critical_writes || spec.singleton {
            "always"
        } else if toggle_confirmed(spec, Some(true)) {
            "when_enabled_changes"
        } else {
            "when_disabling"
        };
        needs.insert("update".into(), json!(need));
    }
    if spec.apply != Apply::None {
        needs.insert("apply".into(), json!(if spec.apply_needs_confirmation { "always" } else { "no" }));
    }
    Value::Object(needs)
}

fn state_label(s: Option<bool>) -> &'static str {
    match s {
        Some(true) => "activé",
        Some(false) => "désactivé",
        None => "inconnu",
    }
}

/// Module dont l'application est critique (pare-feu, NAT, interfaces, routes, VPN), ou apply qui recharge pf.
fn critical_module(spec: &KindSpec) -> bool {
    CRITICAL_APPLY_MODULES.contains(&spec.module.as_str()) || spec.reloads_filter()
}

/// État activé/désactivé d'un objet (`enabled`, ou `disabled` inversé) ; `None` si inconnu.
fn enabled_state(spec: &'static KindSpec, current: &Value) -> Option<bool> {
    let flat = item::flatten_with(current, &|f| spec.separator(f));
    let bit = |v: &Value| match item::as_text(v).as_str() {
        "1" | "true" => Some(true),
        "0" | "false" | "" => Some(false),
        _ => None,
    };
    let inverted = spec.crud.as_ref().and_then(|c| c.toggle.as_ref()).is_some_and(|t| t.mode == ToggleMode::Inverted);
    match (inverted, flat.get("enabled"), flat.get("disabled")) {
        (false, Some(e), _) => bit(e),
        (_, _, Some(d)) => bit(d).map(|d| !d),
        _ => None,
    }
}

/// JSON canonique (clés triées) d'une valeur, pour l'affichage d'un corps.
fn canonical_text(v: &Value) -> String {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|k| format!("{}: {}", Value::String(k.clone()), canonical_text(&map[k])))
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
        Value::Array(items) => format!("[{}]", items.iter().map(canonical_text).collect::<Vec<_>>().join(", ")),
        other => other.to_string(),
    }
}

/// Sel aléatoire du processus : une empreinte montrée à l'humain ne permet pas de deviner un secret.
fn digest_salt() -> &'static str {
    static SALT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SALT.get_or_init(|| {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).expect("source d'aléa du système indisponible");
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    })
}

/// Empreinte courte (salée) d'un contenu exact, secrets compris : liée au message de confirmation, elle change dès
/// que le contenu change, ce qui invalide un accord MRTR donné pour l'ancien.
fn content_digest(values: &[&Value]) -> String {
    let mut data = digest_salt().to_owned();
    for v in values {
        data.push_str(&canonical_text(v));
        data.push('\u{1f}');
    }
    fingerprint::sha256_hex(data.as_bytes()).chars().take(12).collect()
}

/// Empreinte des valeurs enregistrées d'un objet ([`batch::stored`]), à la fin d'une question qui n'en montre qu'un résumé.
fn object_digest(spec: &KindSpec, current: &Value) -> String {
    format!(" Empreinte : {}.", content_digest(&[&batch::stored(spec, current)]))
}

/// Suppression d'un type à secret en écriture seule : la question dit qu'un rollback ne pourra pas le restaurer.
pub(super) fn write_only_note(spec: &KindSpec) -> String {
    let fields: Vec<&str> = spec.write_only_fields().map(|w| w.field).collect();
    if fields.is_empty() {
        return String::new();
    }
    let required = spec.write_only_fields().any(|w| w.required);
    format!(
        " Secret(s) en écriture seule ({}) : illisibles par l'API, un rollback ne pourra pas les restaurer{} (à ressaisir).",
        fields.join(", "),
        if required { " ni recréer l'objet" } else { "" }
    )
}

/// Pre-images des objets rattachés, comparables.
fn cascade_value(cascade: &[CascadeChild]) -> Value {
    Value::Array(
        cascade
            .iter()
            .map(|c| json!({"uuid": c.uuid, "kind": c.spec.id.as_str(), "pre": c.preimage.value()}))
            .collect(),
    )
}

/// Cible d'apply du pare-feu (règles de filtrage et NAT) : rechargée par tout `filter reload`.
const FILTER_TARGET: &str = "firewall/filter/apply";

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
    fn sanitize_strips_invisible_characters_and_shows_real_length() {
        // invisibles et bidirectionnels retirés, séparateurs de ligne remplacés (text::for_human)
        assert_eq!(sanitize("a\u{202E}b\u{200B}c\u{2028}d"), "abc d");
        let long = "x".repeat(100);
        assert!(sanitize(&long).ends_with("… (100 caractères)"));
        assert_eq!(quoted("v\u{2066}"), "«v»");
    }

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

    /// `serde_json` garde l'ordre reçu (`preserve_order`) : l'empreinte liée à l'accord n'en dépend pas.
    #[test]
    fn content_digest_ignores_key_order_at_any_depth() {
        let a: Value = serde_json::from_str(r#"{"b": 1, "a": {"y": [{"d": 1, "c": 2}], "x": 2}}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"a": {"x": 2, "y": [{"c": 2, "d": 1}]}, "b": 1}"#).unwrap();
        assert_ne!(a.to_string(), b.to_string(), "l'ordre reçu est gardé");
        assert_eq!(content_digest(&[&a]), content_digest(&[&b]));
    }

    #[test]
    fn service_ids_split() {
        assert_eq!(split_service_id(&json!({"id": "openvpn/1", "name": "openvpn"})), (json!("openvpn"), json!("1")));
        assert_eq!(split_service_id(&json!({"id": "unbound", "name": "unbound"})), (json!("unbound"), Value::Null));
    }
}
