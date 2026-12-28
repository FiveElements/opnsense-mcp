//! Faux OPNsense en mémoire pour les tests unitaires de la couche applicative.
//!
//! - [`FakeApi`] : réponses programmées par chemin exact ;
//! - [`ModelApi`] : OPNsense « à état » (collections CRUD, révisions de `config.xml`, pannes programmées
//!   avant ou après l'effet), pour les tests de dérive, de rollback et d'écritures indéterminées.
use std::{
    collections::{BTreeMap, HashMap},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use serde_json::{Map, Value, json};

use super::{ApiError, ApiPath, OpnsenseApi, outcome};
use crate::domain::kinds::{CrudVerb, KindId, KindSpec, ToggleMode};

#[derive(Debug, Clone, PartialEq)]
pub struct Call {
    pub method: &'static str,
    pub path: String,
    pub body: Option<Value>,
}

/// Panne simulée.
#[derive(Debug, Clone)]
pub enum Fault {
    /// Réponse perdue (délai dépassé, corps interrompu) : issue inconnue.
    Interrupted,
    /// Connexion impossible : rien n'est parti.
    Connect,
    /// Erreur HTTP (502/503/504 : mandataire ; 500 : refus).
    Http(u16),
    /// Refus explicite d'OPNsense (`result: failed`).
    Rejected(&'static str),
    /// Réponse de plus de ~64 Ko corrompue par OPNsense (bug chunked de 26.7).
    Oversized,
}

impl Fault {
    fn error(&self) -> ApiError {
        match self {
            Fault::Interrupted => ApiError::Interrupted("operation timed out".into()),
            Fault::Connect => ApiError::Connect("connection refused".into()),
            Fault::Http(status) => ApiError::Http { status: *status, message: "Bad Gateway".into() },
            Fault::Oversized => ApiError::Oversized { received: 65_536, detail: "error decoding response body".into() },
            Fault::Rejected(m) => ApiError::Rejected {
                result: "failed".into(),
                validations: BTreeMap::from([("_message".to_owned(), (*m).to_owned())]),
            },
        }
    }
}

/// Adresse source de test : une coquille (`"192.0.2.10/24"`) fait échouer le test au lieu de simuler en silence une
/// source inconnue (chemin de repli de l'anti-lockout).
fn test_source(source: &str) -> std::net::IpAddr {
    source.parse().expect("adresse source de test invalide")
}

/// Méthode enregistrée pour un [`OpnsenseApi::post_read`] : distincte de `"POST"`, pour qu'un test puisse vérifier
/// qu'une écriture ne passe jamais par la voie des lectures (que le client réel peut retenter).
pub const POST_READ: &str = "POST_READ";

/// `post_read` réservé aux lectures : recherche d'un kind, recherche ou journal admis par `Catalog::is_safe_search`.
/// Une écriture envoyée par cette voie pourrait être rejouée par le nouvel essai du client réel : le faux la refuse
/// en paniquant, ce qui fait échouer le test.
fn assert_read_only(path: &ApiPath) {
    let log = (path.module(), path.controller()) == ("diagnostics", "log");
    let search = ["search", "query"].iter().any(|p| path.command().starts_with(p));
    let kind_search = || {
        let base = ApiPath::new(path.module(), path.controller(), path.command());
        KindId::all().filter_map(|k| k.spec().search_path()).any(|p| p == base)
    };
    assert!(log || search || kind_search(), "post_read réservé aux lectures (recherches, journaux) : {path}");
}

/// GET avec paramètres de requête : (chemin, paramètres).
pub type QueryCall = (String, Vec<(String, String)>);

/// Réponses programmées par chemin exact ; enregistre tous les appels.
#[derive(Default)]
pub struct FakeApi {
    responses: Mutex<HashMap<String, Result<Value, Fault>>>,
    pub calls: Mutex<Vec<Call>>,
    /// Paramètres de requête des GET (`get_query`), par appel : (chemin, paramètres).
    pub queries: Mutex<Vec<QueryCall>>,
    endpoint: Option<(String, u16)>,
    /// Adresse source du MCP vers l'API (contrôle anti-lockout) ; `None` = inconnue.
    source: Option<std::net::IpAddr>,
    /// Délai de réponse par chemin (OPNsense lent : lecture d'un gros journal).
    delays: Mutex<HashMap<String, std::time::Duration>>,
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
    /// Adresse source locale du MCP vers l'API (contrôle anti-lockout restreint au chemin du MCP).
    pub fn from_source(mut self, source: &str) -> Self {
        self.source = Some(test_source(source));
        self
    }
    pub fn on(self, path: &str, response: Value) -> Self {
        self.responses.lock().unwrap().insert(path.into(), Ok(response));
        self
    }
    /// Programme une réponse seulement si le chemin n'en a pas encore (valeurs par défaut des tests).
    pub fn or_on(self, path: &str, response: Value) -> Self {
        self.responses.lock().unwrap().entry(path.into()).or_insert(Ok(response));
        self
    }
    /// Réponses par défaut d'un OPNsense vide, sans écraser celles déjà programmées : collection vide pour la
    /// recherche de chaque kind (empreintes de départ des changesets), historique de révisions vide et sauvegarde
    /// XML. Point de départ commun des tests de tous les domaines.
    pub fn with_defaults(mut self) -> Self {
        for path in KindId::all().filter_map(|k| k.spec().search_path()) {
            self = self.or_on(&path.to_string(), json!({"rows": [], "total": 0}));
        }
        self.or_on("core/backup/backups/this", json!({"items": []}))
            .or_on("core/backup/download/this", json!(MODEL_XML))
    }
    /// Répond après `delay` sur ce chemin (GET et POST).
    pub fn slow(self, path: &str, delay: std::time::Duration) -> Self {
        self.delays.lock().unwrap().insert(path.into(), delay);
        self
    }
    async fn wait(&self, path: &ApiPath) {
        let delay = self.delays.lock().unwrap().get(&path.to_string()).copied();
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
    }
    /// Reprogramme une réponse sur un faux déjà partagé (simule un changement concurrent).
    pub fn set(&self, path: &str, response: Value) {
        self.responses.lock().unwrap().insert(path.into(), Ok(response));
    }
    /// Réponse perdue (issue inconnue).
    pub fn on_error(self, path: &str, _message: &str) -> Self {
        self.on_fault(path, Fault::Interrupted)
    }
    pub fn on_fault(self, path: &str, fault: Fault) -> Self {
        self.responses.lock().unwrap().insert(path.into(), Err(fault));
        self
    }
    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
    pub fn paths(&self) -> Vec<String> {
        self.calls().into_iter().map(|c| format!("{} {}", c.method, c.path)).collect()
    }
    /// Dernière écriture envoyée (une relecture de l'objet la suit).
    pub fn last_write(&self) -> Call {
        self.calls().into_iter().rfind(|c| c.method == "POST").expect("aucune écriture envoyée")
    }
    fn respond(&self, method: &'static str, path: &ApiPath, body: Option<&Value>) -> Result<Value, ApiError> {
        let key = path.to_string();
        self.calls.lock().unwrap().push(Call { method, path: key.clone(), body: body.cloned() });
        match self.responses.lock().unwrap().get(&key) {
            Some(Ok(v)) => {
                outcome::check(v)?;
                Ok(query_states(&key, v.clone(), body))
            }
            Some(Err(f)) => Err(f.error()),
            None => Err(ApiError::Http { status: 404, message: format!("pas de réponse programmée pour {key}") }),
        }
    }
}

#[async_trait]
impl OpnsenseApi for FakeApi {
    async fn get(&self, path: &ApiPath) -> Result<Value, ApiError> {
        self.respond("GET", path, None)
    }
    async fn get_query(&self, path: &ApiPath, query: &[(String, String)]) -> Result<Value, ApiError> {
        self.queries.lock().unwrap().push((path.to_string(), query.to_vec()));
        self.wait(path).await;
        self.respond("GET", path, None)
    }
    async fn post(&self, path: &ApiPath, body: Option<&Value>) -> Result<Value, ApiError> {
        self.wait(path).await;
        self.respond("POST", path, body)
    }
    async fn post_read(&self, path: &ApiPath, body: Option<&Value>) -> Result<Value, ApiError> {
        assert_read_only(path);
        self.wait(path).await;
        self.respond(POST_READ, path, body)
    }
    /// Sonde après un apply critique : l'API répond (`status: ok`) tant qu'aucune réponse (ou panne) n'est programmée.
    async fn probe(&self, path: &ApiPath) -> Result<Value, ApiError> {
        if !self.responses.lock().unwrap().contains_key(&path.to_string()) {
            self.calls.lock().unwrap().push(Call { method: "GET", path: path.to_string(), body: None });
            return Ok(serde_json::json!({"status": "ok"}));
        }
        self.respond("GET", path, None)
    }
    async fn download(&self, path: &ApiPath) -> Result<Vec<u8>, ApiError> {
        self.respond("GET", path, None).map(|v| v.as_str().unwrap_or_default().as_bytes().to_vec())
    }
    fn endpoint(&self) -> Option<(String, u16)> {
        self.endpoint.clone()
    }
    fn source_address(&self, _ip: std::net::IpAddr, _port: u16) -> Option<std::net::IpAddr> {
        self.source
    }
}

// ---------- faux à état ----------

pub const MODEL_XML: &str = "<?xml version=\"1.0\"?><opnsense></opnsense>";
pub const MCP_USER: &str = "mcp@10.0.0.2";

struct Collection {
    /// id du kind (`module.controller.noun`).
    id: String,
    /// `module/controller`
    prefix: String,
    body_key: String,
    search: String,
    /// (verbe, commande) : `get`, `add`, `set`, `del`, `toggle`.
    commands: Vec<(&'static str, String)>,
    /// Sens du paramètre de `toggle_*` (`Inverted` : 1 = désactivé, état porté par le champ `disabled`).
    toggle_mode: Option<ToggleMode>,
    rows: BTreeMap<String, Map<String, Value>>,
}

/// Forme d'un champ dans la réponse de `get_*`.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Shape {
    /// Select dont les clés sont 0..n : `json_encode` en fait une liste `[{value, selected}, …]`. Une valeur hors
    /// liste est refusée à l'écriture.
    IndexedSelect(usize),
    /// `AsList` / `<Sorted>` : `{valeur: {value, selected: 1}, …}` dans l'ordre enregistré.
    StoredOrder,
}

/// id du kind d'une collection.
type CollectionKey = String;

struct Scheduled {
    path: String,
    fault: Fault,
    /// La panne survient après l'effet (écriture faite, réponse perdue).
    after_effect: bool,
    /// L'effet a lieu après ce nombre d'autres appels (requête en file chez OPNsense).
    late: Option<usize>,
    remaining: usize,
}

struct Meanwhile {
    path: String,
    collection: CollectionKey,
    /// `None` : l'objet créé par l'appel.
    uuid: Option<String>,
    field: String,
    value: String,
}

#[derive(Default)]
struct Model {
    collections: Vec<Collection>,
    statics: HashMap<String, Value>,
    faults: Vec<Scheduled>,
    revisions: Vec<Value>,
    /// Suppressions en cascade : (parent, enfant, champ de l'enfant portant l'uuid du parent).
    cascades: Vec<(CollectionKey, CollectionKey, String)>,
    /// Champs select renvoyés par `get` avec toutes leurs options possibles : (collection, champ).
    options: Vec<(CollectionKey, String)>,
    /// Champs renvoyés par `get` autrement que comme une chaîne : (collection, champ, forme).
    shapes: Vec<(CollectionKey, String, Shape)>,
    /// Colonnes de `search_*` recalculées à chaque lecture (latence d'une passerelle…) : (collection, colonne).
    live: Vec<(CollectionKey, String)>,
    /// Références d'une collection à une autre : (enfant, champ, parent, par nom).
    references: Vec<(CollectionKey, String, CollectionKey, bool)>,
    /// Champs complétés à l'enregistrement : (collection, champ, suffixe).
    suffixes: Vec<(CollectionKey, String, &'static str)>,
    /// Écritures d'un tiers faites juste après l'effet du prochain appel d'un chemin.
    meanwhile: Vec<Meanwhile>,
    /// Requêtes à réponse perdue traitées plus tard : (appels restants avant l'effet, chemin, corps).
    late: Vec<(usize, ApiPath, Option<Value>)>,
    /// Fichiers `/tmp/delete_*.todo` écrits : retraits faits au prochain apply.
    todos: Vec<String>,
    /// Nombre de lectures `search_*` (valeur des colonnes `live`).
    ticks: u64,
    diff: Option<Value>,
    next: u64,
    base_time: u64,
}

/// OPNsense en mémoire : `search_*` paginé, `get/add/set/del/toggle_*`, une révision de configuration par
/// écriture (`core/backup/backups/this`, 5 plus récentes), pannes programmées par chemin.
pub struct ModelApi {
    model: Mutex<Model>,
    pub calls: Mutex<Vec<Call>>,
    endpoint: Option<(String, u16)>,
    /// Adresse source du MCP vers l'API (contrôle anti-lockout) ; `None` = inconnue.
    source: Option<std::net::IpAddr>,
}

impl Default for ModelApi {
    fn default() -> Self {
        Self::new()
    }
}

impl ModelApi {
    pub fn new() -> Self {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let mut model = Model { base_time: now.saturating_sub(7200), ..Default::default() };
        model.statics.insert("core/backup/download/this".into(), json!(MODEL_XML));
        Self { model: Mutex::new(model), calls: Mutex::new(vec![]), endpoint: None, source: None }
    }

    /// Hôte et port de l'API vus par ce client (contrôle anti-lockout).
    pub fn at(mut self, host: &str, port: u16) -> Self {
        self.endpoint = Some((host.into(), port));
        self
    }
    /// Adresse source locale du MCP vers l'API (contrôle anti-lockout restreint au chemin du MCP).
    pub fn from_source(mut self, source: &str) -> Self {
        self.source = Some(test_source(source));
        self
    }

    /// Déclare la collection d'un type CRUD.
    pub fn collection(self, spec: &KindSpec) -> Self {
        let crud = spec.crud.as_ref().expect("type CRUD");
        let commands = [CrudVerb::Get, CrudVerb::Add, CrudVerb::Set, CrudVerb::Del, CrudVerb::Toggle]
            .into_iter()
            .filter_map(|v| spec.crud_command(v).map(|c| (v.as_str(), c.to_owned())))
            .collect();
        self.model.lock().unwrap().collections.push(Collection {
            id: spec.id.clone(),
            prefix: format!("{}/{}", spec.module, spec.controller),
            body_key: crud.body_key.clone(),
            search: spec.search_command.clone().unwrap_or_default(),
            commands,
            toggle_mode: crud.toggle.as_ref().map(|t| t.mode),
            rows: BTreeMap::new(),
        });
        self
    }

    /// Ajoute un objet existant (sans révision).
    pub fn row(self, spec: &KindSpec, uuid: &str, fields: Value) -> Self {
        let mut m = self.model.lock().unwrap();
        let c = find(&mut m.collections, spec);
        c.rows.insert(uuid.into(), fields.as_object().cloned().unwrap_or_default());
        drop(m);
        self
    }

    pub fn on(self, path: &str, response: Value) -> Self {
        self.model.lock().unwrap().statics.insert(path.into(), response);
        self
    }

    /// `del` d'un parent supprime aussi les enfants dont `field` vaut son uuid (alias d'une surcharge Unbound).
    pub fn cascade(self, parent: &KindSpec, child: &KindSpec, field: &str) -> Self {
        self.model.lock().unwrap().cascades.push((parent.id.clone(), child.id.clone(), field.to_owned()));
        self
    }

    /// `get` renvoie `field` comme OPNsense un select : chaque `name` de la collection (et chaque valeur choisie) en
    /// option, `selected` pour les valeurs enregistrées (`content` d'un alias : tous les autres alias proposés).
    /// Supprimer un objet change donc la lecture brute des autres, sans changer leurs valeurs.
    pub fn select_of_names(self, spec: &KindSpec, field: &str) -> Self {
        self.model.lock().unwrap().options.push((spec.id.clone(), field.to_owned()));
        self
    }

    /// `get` renvoie `field` comme un `OptionField` obligatoire dont les clés sont 0..`n` : une **liste** JSON de
    /// `{value, selected}` (version IPsec, verbosité OpenVPN) ; toute autre valeur est refusée (« Option not in list »).
    pub fn indexed_select(self, spec: &KindSpec, field: &str, n: usize) -> Self {
        self.model.lock().unwrap().shapes.push((spec.id.clone(), field.to_owned(), Shape::IndexedSelect(n)));
        self
    }

    /// `get` renvoie `field` comme un champ `AsList` ou `<Sorted>` : les valeurs choisies, dans l'ordre enregistré.
    pub fn stored_order(self, spec: &KindSpec, field: &str) -> Self {
        self.model.lock().unwrap().shapes.push((spec.id.clone(), field.to_owned(), Shape::StoredOrder));
        self
    }

    /// Colonne d'état ajoutée par `search_*`, différente à chaque lecture (latence, dernière mise à jour).
    pub fn live_column(self, spec: &KindSpec, column: &str) -> Self {
        self.model.lock().unwrap().live.push((spec.id.clone(), column.to_owned()));
        self
    }

    /// `field` de `child` porte des uuid de `parent` (`ModelRelationField`) : `add`/`set` refusés s'ils n'existent pas,
    /// `del` du parent refusé tant qu'il est référencé (SafeDelete).
    pub fn reference(self, child: &KindSpec, field: &str, parent: &KindSpec) -> Self {
        let r = (child.id.clone(), field.to_owned(), parent.id.clone(), false);
        self.model.lock().unwrap().references.push(r);
        self
    }

    /// `field` de `child` cite `parent` par son nom (alias dans une règle) : `del` du parent refusé (« Alias in use »).
    pub fn cited_by_name(self, child: &KindSpec, field: &str, parent: &KindSpec) -> Self {
        let r = (child.id.clone(), field.to_owned(), parent.id.clone(), true);
        self.model.lock().unwrap().references.push(r);
        self
    }

    /// OPNsense complète `field` en l'enregistrant (adresse sans préfixe…).
    pub fn normalized(self, spec: &KindSpec, field: &str, suffix: &'static str) -> Self {
        self.model.lock().unwrap().suffixes.push((spec.id.clone(), field.to_owned(), suffix));
        self
    }

    /// Un tiers écrit `field` juste après l'effet du prochain appel de `path`, avant toute relecture (`uuid` : `None`
    /// pour l'objet que l'appel crée).
    pub fn external_after(&self, path: &str, spec: &KindSpec, uuid: Option<&str>, field: &str, value: &str) {
        self.model.lock().unwrap().meanwhile.push(Meanwhile {
            path: path.into(),
            collection: spec.id.clone(),
            uuid: uuid.map(str::to_owned),
            field: field.into(),
            value: value.into(),
        });
    }

    /// Réponse perdue au prochain appel du chemin ; OPNsense ne traite la requête qu'après `calls` autres appels.
    pub fn fail_late(&self, path: &str, fault: Fault, calls: usize) {
        let scheduled = Scheduled { path: path.into(), fault, after_effect: false, late: Some(calls), remaining: 1 };
        self.model.lock().unwrap().faults.push(scheduled);
    }

    /// Retraits planifiés pour le prochain apply (`/tmp/delete_vip_*.todo`).
    pub fn todos(&self) -> Vec<String> {
        self.model.lock().unwrap().todos.clone()
    }

    /// Fin tardive d'une suppression envoyée (traitée par OPNsense après notre relecture) : objet retiré, révision
    /// au nom du MCP.
    pub fn late_delete(&self, spec: &KindSpec, uuid: &str) {
        let mut m = self.model.lock().unwrap();
        find(&mut m.collections, spec).rows.remove(uuid);
        push_revision(&mut m, MCP_USER, "suppression traitée en retard");
    }

    /// Lignes renvoyées par `core/backup/diff/this/{a}/{b}`.
    pub fn diff(self, lines: &[&str]) -> Self {
        self.model.lock().unwrap().diff = Some(json!({ "items": lines }));
        self
    }

    /// Panne au prochain appel du chemin, avant tout effet.
    pub fn fail(&self, path: &str, fault: Fault) {
        self.schedule(path, fault, false, 1);
    }

    /// Effet appliqué puis réponse perdue au prochain appel du chemin.
    pub fn fail_after_effect(&self, path: &str, fault: Fault) {
        self.schedule(path, fault, true, 1);
    }

    /// Panne permanente sur un chemin.
    pub fn fail_always(&self, path: &str, fault: Fault) {
        self.schedule(path, fault, false, usize::MAX);
    }

    fn schedule(&self, path: &str, fault: Fault, after_effect: bool, remaining: usize) {
        self.model.lock().unwrap().faults.push(Scheduled {
            path: path.into(),
            fault,
            after_effect,
            late: None,
            remaining,
        });
    }

    /// Modification faite par un tiers (GUI) : enregistrée avec une révision à son nom.
    pub fn external_set(&self, spec: &KindSpec, uuid: &str, field: &str, value: &str, user: &str) {
        let mut m = self.model.lock().unwrap();
        find(&mut m.collections, spec).rows.entry(uuid.into()).or_default().insert(field.into(), json!(value));
        push_revision(&mut m, user, "modification GUI");
    }

    /// Révision enregistrée par un tiers sans toucher aux collections.
    pub fn external_revision(&self, user: &str, description: &str) {
        push_revision(&mut self.model.lock().unwrap(), user, description);
    }

    pub fn rows(&self, spec: &KindSpec) -> BTreeMap<String, Map<String, Value>> {
        find(&mut self.model.lock().unwrap().collections, spec).rows.clone()
    }

    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    /// Chemins de tous les POST, écritures (`post`) et lectures (`post_read`) confondues.
    pub fn posts(&self) -> Vec<String> {
        self.calls().into_iter().filter(|c| c.method == "POST" || c.method == POST_READ).map(|c| c.path).collect()
    }

    fn respond(&self, method: &'static str, path: &ApiPath, body: Option<&Value>) -> Result<Value, ApiError> {
        let key = path.to_string();
        self.calls.lock().unwrap().push(Call { method, path: key.clone(), body: body.cloned() });
        let mut m = self.model.lock().unwrap();
        for (left, ..) in &mut m.late {
            *left = left.saturating_sub(1);
        }
        while let Some(i) = m.late.iter().position(|(left, ..)| *left == 0) {
            let (_, path, body) = m.late.remove(i);
            let _ = route(&mut m, &path, body.as_ref());
        }
        let mut after = None;
        if let Some(s) = m.faults.iter_mut().find(|s| s.path == key && s.remaining > 0) {
            s.remaining = s.remaining.saturating_sub(1);
            if let Some(calls) = s.late {
                let error = s.fault.error();
                m.late.push((calls + 1, path.clone(), body.cloned()));
                return Err(error);
            }
            if !s.after_effect {
                return Err(s.fault.error());
            }
            after = Some(s.fault.clone());
        }
        let value = route(&mut m, path, body)?;
        if let Some(i) = m.meanwhile.iter().position(|w| w.path == key) {
            let w = m.meanwhile.remove(i);
            let uuid = w.uuid.or_else(|| value.get("uuid").and_then(Value::as_str).map(str::to_owned));
            let c = m.collections.iter_mut().find(|c| c.id == w.collection).expect("collection déclarée");
            let row = c.rows.get_mut(&uuid.unwrap_or_default()).expect("objet existant");
            row.insert(w.field, json!(w.value));
        }
        drop(m);
        if let Some(f) = after {
            return Err(f.error());
        }
        outcome::check(&value)?;
        Ok(query_states(&key, value, body))
    }
}

/// `diagnostics/firewall/query_states` : états programmés filtrés par `searchPhrase` comme le fait OPNsense 26.7.11
/// (`scripts/filter/lib/states.py`). `split_filter_clauses` : chaque mot `[a]:port`, `a:port` ou `a` dont
/// l'adresse se lit comme un réseau (`ip_network`, le crochet ouvrant de `[a]` est **gardé**) devient une clause
/// réseau, sinon une clause texte. `query_states` : chaque clause réseau doit correspondre à l'une des adresses
/// `src_addr`, `dst_addr`, `nat_addr`, `gateway` (et à son port s'il est donné), chaque clause texte doit figurer
/// dans les valeurs de l'état mises bout à bout. Les autres chemins sont rendus tels quels.
fn query_states(key: &str, response: Value, body: Option<&Value>) -> Value {
    let phrase = body.and_then(|b| b.get("searchPhrase")).and_then(Value::as_str).unwrap_or_default();
    if key != "diagnostics/firewall/query_states" || phrase.trim().is_empty() {
        return response;
    }
    let (nets, texts) = split_filter_clauses(phrase);
    let field = |s: &Value, f: &str| s.get(f).and_then(Value::as_str).unwrap_or_default().to_owned();
    let keep = |s: &Value| {
        let net_ok = nets.iter().all(|(net, port)| {
            [("src_addr", "src_port"), ("dst_addr", "dst_port"), ("nat_addr", "nat_port"), ("gateway", "")].iter().any(
                |(a, p)| {
                    field(s, a).parse::<std::net::IpAddr>().is_ok_and(|ip| ip == *net)
                        && port.as_ref().is_none_or(|port| !p.is_empty() && field(s, p) == *port)
                },
            )
        });
        let line: Vec<String> = s
            .as_object()
            .map(|o| {
                o.values()
                    .filter_map(|v| match v {
                        Value::String(t) if !t.is_empty() => Some(t.clone()),
                        Value::Number(n) => Some(n.to_string()),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let line = line.join(" ");
        net_ok && texts.iter().all(|t| line.contains(t.as_str()))
    };
    let rows: Vec<Value> = response
        .get("rows")
        .and_then(Value::as_array)
        .map(|r| r.iter().filter(|s| keep(s)).cloned().collect())
        .unwrap_or_default();
    let mut out = response;
    out["total"] = json!(rows.len());
    out["rows"] = Value::Array(rows);
    out
}

#[test]
fn split_filter_clauses_reads_like_states_py() {
    // résultats de states.py (OPNsense 26.7.11) sous Python : « [v6]:port » garde « [ » et devient un filtre texte
    let (nets, texts) = split_filter_clauses("[2001:db8::1]:8443");
    assert!(nets.is_empty() && texts == ["[2001:db8::1]:8443"]);
    let (nets, texts) = split_filter_clauses("192.0.2.1:443 2001:db8::1");
    assert!(texts.is_empty());
    assert_eq!(nets[0], ("192.0.2.1".parse().unwrap(), Some("443".to_owned())));
    assert_eq!(nets[1], ("2001:db8::1".parse().unwrap(), None));
    let states = json!({"rows": [
        {"src_addr": "192.0.2.9", "src_port": "5000", "dst_addr": "192.0.2.1", "dst_port": "443"},
        {"src_addr": "192.0.2.9", "src_port": "5001", "dst_addr": "192.0.2.1", "dst_port": "53"}
    ], "total": 2});
    let path = "diagnostics/firewall/query_states";
    let kept = query_states(path, states.clone(), Some(&json!({"searchPhrase": "192.0.2.1:443"})));
    assert_eq!(kept["total"], 1);
    let none = query_states(path, states.clone(), Some(&json!({"searchPhrase": "[2001:db8::1]:443"})));
    assert_eq!(none["total"], 0);
    assert_eq!(query_states("autre", states.clone(), Some(&json!({"searchPhrase": "x"}))), states);
}

/// `states.py::split_filter_clauses` (adresses hôtes seulement : les tests n'utilisent pas de réseau CIDR).
fn split_filter_clauses(phrase: &str) -> (Vec<(std::net::IpAddr, Option<String>)>, Vec<String>) {
    let mut nets = Vec::new();
    let mut texts = Vec::new();
    for clause in phrase.split_whitespace() {
        let (addr, port) = if clause.starts_with('[') && clause.matches(']').count() == 1 {
            let (a, rest) = clause.split_once(']').unwrap_or_default();
            let port = (rest.matches(':').count() == 1).then(|| rest.split(':').nth(1).unwrap_or_default().to_owned());
            (a, port)
        } else if clause.matches(':').count() == 1 {
            let (a, p) = clause.split_once(':').unwrap_or_default();
            (a, Some(p.to_owned()))
        } else {
            (clause, None)
        };
        match addr.parse::<std::net::IpAddr>() {
            Ok(ip) => nets.push((ip, port)),
            Err(_) => texts.push(clause.to_owned()),
        }
    }
    (nets, texts)
}

fn find<'a>(collections: &'a mut [Collection], spec: &KindSpec) -> &'a mut Collection {
    collections.iter_mut().find(|c| c.id == spec.id).expect("collection déclarée")
}

fn push_revision(m: &mut Model, user: &str, description: &str) {
    m.next += 1;
    let n = m.next;
    m.revisions.push(json!({
        "time": format!("{}.{:02}", m.base_time + n * 60, n % 100),
        "time_iso": "",
        "description": description,
        "username": user,
        "filesize": 1000,
        "id": format!("config-{}.xml", m.base_time + n * 60),
    }));
}

const HOST_OVERRIDE: &str = "unbound.settings.host_override";
const HOST_ALIAS: &str = "unbound.settings.host_alias";
const WG_CLIENT: &str = "wireguard.client.client";
const WG_SERVER: &str = "wireguard.server.server";
const RULE: &str = "firewall.filter.rule";
const ALIAS: &str = "firewall.alias.item";
const VIP: &str = "interfaces.vip_settings.item";
const VLAN: &str = "interfaces.vlan_settings.item";

fn text(row: &Map<String, Value>, field: &str) -> String {
    row.get(field).and_then(Value::as_str).unwrap_or_default().to_owned()
}

fn list(row: &Map<String, Value>, field: &str) -> Vec<String> {
    text(row, field).split(',').filter(|s| !s.is_empty()).map(str::to_owned).collect()
}

fn rows_of<'a>(m: &'a Model, id: &str) -> Option<&'a BTreeMap<String, Map<String, Value>>> {
    m.collections.iter().find(|c| c.id == id).map(|c| &c.rows)
}

fn select(options: impl IntoIterator<Item = (String, bool)>) -> Value {
    Value::Object(
        options.into_iter().map(|(k, on)| (k.clone(), json!({"value": k, "selected": u8::from(on)}))).collect(),
    )
}

/// Nom complet d'un alias d'hôte Unbound (`AliasReflector`) : le domaine vide est celui du parent.
fn alias_name(alias: &Map<String, Value>, parent: &Map<String, Value>) -> String {
    let domain = Some(text(alias, "domain")).filter(|d| !d.is_empty()).unwrap_or_else(|| text(parent, "domain"));
    format!("{}.{domain}", text(alias, "hostname"))
}

/// Champs déduits d'une autre collection déclarée, comme le font les contrôleurs d'OPNsense 26.7.11 :
/// `aliases` (et `_children` en recherche) d'un override Unbound, `servers` d'un pair WireGuard.
fn reflect(m: &Model, id: &str, uuid: &str, row: &mut Map<String, Value>, search: bool) {
    if let (HOST_OVERRIDE, Some(aliases)) = (id, rows_of(m, HOST_ALIAS)) {
        let mine: Vec<_> = aliases.iter().filter(|(_, a)| text(a, "host") == uuid).collect();
        let names: Vec<String> = mine.iter().map(|(_, a)| alias_name(a, row)).collect();
        if search {
            row.insert("isAlias".into(), json!(false));
            if !mine.is_empty() {
                let children: Vec<Value> = mine
                    .iter()
                    .map(|(u, a)| json!({"uuid": u, "isAlias": true, "hostname": a.get("hostname")}))
                    .collect();
                row.insert("_children".into(), json!(children));
            }
            row.insert("aliases".into(), json!(names.join(",")));
        } else {
            // explode(',', '') = [''] : une option vide choisie
            let names = if names.is_empty() { vec![String::new()] } else { names };
            row.insert("aliases".into(), select(names.into_iter().map(|n| (n, true))));
        }
    }
    // FilterController::searchRuleAction : décoration pour l'affichage, reprise de la description des alias cités.
    if let (RULE, true, Some(aliases)) = (id, search, rows_of(m, ALIAS)) {
        for field in ["source_net", "destination_net"] {
            let cited = text(row, field);
            let meta = |a: &Map<String, Value>| json!([{"value": cited, "description": a.get("description")}]);
            if let Some(a) = aliases.values().find(|a| text(a, "name") == cited) {
                row.insert(format!("alias_meta_{field}"), meta(a));
            }
        }
    }
    if let (WG_CLIENT, Some(servers)) = (id, rows_of(m, WG_SERVER)) {
        let attached = |s: &Map<String, Value>| list(s, "peers").iter().any(|p| p == uuid);
        let value = if search {
            json!(servers.iter().filter(|(_, s)| attached(s)).map(|(u, _)| u.clone()).collect::<Vec<_>>().join(","))
        } else {
            select(servers.iter().map(|(u, s)| (u.clone(), attached(s))))
        };
        row.insert("servers".into(), value);
    }
}

/// Champs reflétés d'un corps `add`/`set` : retirés de l'objet enregistré, écrits dans l'autre collection par
/// [`write_reflected`].
fn take_reflected(m: &Model, id: &str, fields: &mut Map<String, Value>) -> Option<Vec<String>> {
    let (field, other) = match id {
        HOST_OVERRIDE => ("aliases", HOST_ALIAS),
        WG_CLIENT => ("servers", WG_SERVER),
        _ => return None,
    };
    rows_of(m, other)?;
    let given = fields.contains_key(field);
    let values = list(fields, field);
    fields.remove(field);
    // setClientAction repart de servers=[] quand le champ manque ; un reflet Unbound absent ne change rien.
    (given || id == WG_CLIENT).then_some(values)
}

fn write_reflected(m: &mut Model, id: &str, uuid: &str, values: &[String]) {
    if id == WG_CLIENT {
        let Some(servers) = m.collections.iter_mut().find(|c| c.id == WG_SERVER) else { return };
        for (u, s) in &mut servers.rows {
            let mut peers = list(s, "peers");
            match (peers.iter().position(|p| p == uuid), values.contains(u)) {
                (Some(i), false) => drop(peers.remove(i)),
                (None, true) => peers.push(uuid.to_owned()),
                _ => continue,
            }
            s.insert("peers".into(), json!(peers.join(",")));
        }
        return;
    }
    // AliasReflector::setValue : crée et supprime réellement les objets alias.
    let parent = rows_of(m, HOST_OVERRIDE).and_then(|r| r.get(uuid)).cloned().unwrap_or_default();
    let mut next = m.next;
    let Some(aliases) = m.collections.iter_mut().find(|c| c.id == HOST_ALIAS) else { return };
    aliases.rows.retain(|_, a| text(a, "host") != uuid || values.contains(&alias_name(a, &parent)));
    let kept: Vec<String> =
        aliases.rows.values().filter(|a| text(a, "host") == uuid).map(|a| alias_name(a, &parent)).collect();
    for name in values.iter().filter(|n| !kept.contains(n)) {
        let (hostname, domain) = name.split_once('.').unwrap_or((name, ""));
        let domain = if domain == text(&parent, "domain") { "" } else { domain };
        next += 1;
        aliases.rows.insert(
            format!("alias-{next:04}"),
            json!({"enabled": "1", "host": uuid, "hostname": hostname, "domain": domain, "description": ""})
                .as_object()
                .cloned()
                .unwrap_or_default(),
        );
    }
    m.next = next;
}

/// Refus d'intégrité référentielle : objet encore cité (`del`), référence à un objet absent (`add`, `set`).
fn broken_reference(m: &Model, id: &str, verb: &str, uuid: &str, sent: &Map<String, Value>) -> Option<Value> {
    if verb == "del" {
        let name = rows_of(m, id).and_then(|r| r.get(uuid)).map(|r| text(r, "name")).unwrap_or_default();
        let cited = m.references.iter().filter(|(_, _, parent, _)| parent == id).any(|(child, field, _, by_name)| {
            let wanted = if *by_name { name.as_str() } else { uuid };
            rows_of(m, child).into_iter().flatten().any(|(_, r)| list(r, field).iter().any(|v| v == wanted))
        });
        return cited.then(|| json!({"result": "failed", "status_msg": "Item in use by other object"}));
    }
    let (_, field, ..) = m.references.iter().filter(|(child, _, _, by_name)| child == id && !by_name).find(
        |(_, field, parent, _)| {
            list(sent, field).iter().any(|v| !rows_of(m, parent).is_some_and(|rows| rows.contains_key(v)))
        },
    )?;
    Some(json!({"result": "failed", "validations": { field.clone(): "Related item not found" }}))
}

/// Traitements propres à un contrôleur avant `addBase`/`setBase` : refus éventuel, champs recalculés depuis le corps.
fn controller_quirks(m: &mut Model, id: &str, uuid: &str, fields: &mut Map<String, Value>) -> Option<Value> {
    let refused = |field: String, msg: &str| Some(json!({"result": "failed", "validations": { field: msg }}));
    let current = rows_of(m, id).and_then(|r| r.get(uuid)).cloned();
    for (_, field, shape) in m.shapes.iter().filter(|(k, _, _)| k == id) {
        if let (Shape::IndexedSelect(n), Some(v)) = (shape, fields.get(field))
            && v.as_str().and_then(|s| s.parse::<usize>().ok()).is_none_or(|i| i >= *n)
        {
            return refused(field.clone(), "Option not in list.");
        }
    }
    if id == VIP {
        // getVipOverlay : sans `network`, subnet et subnet_bits sont vidés ; setItemAction planifie le retrait de
        // l'adresse quand le réseau ou l'interface postés diffèrent de ceux enregistrés.
        if text(fields, "network").is_empty() {
            return refused("vip.network".into(), "A valid network address is required.");
        }
        if let Some(cur) = current
            && ["network", "interface"].iter().any(|f| text(fields, f) != text(&cur, f))
        {
            m.todos.push(format!("delete_vip_{uuid}"));
        }
    } else if let (VLAN, Some(cur)) = (id, current) {
        // generateVlanIfName : nom repris du corps, sinon gardé s'il suit la convention, sinon renuméroté.
        let (old, parent) = (text(&cur, "vlanif"), text(fields, "if"));
        let prefix = if parent.contains("vlan") { "qinq" } else { "vlan" };
        let kept = old == format!("{parent}_vlan{}", text(fields, "tag"))
            || (!old.contains("_vlan") && old.starts_with(prefix));
        if text(fields, "vlanif").is_empty() {
            fields.insert("vlanif".into(), json!(if kept { old } else { format!("{prefix}01") }));
        }
    }
    None
}

fn route(m: &mut Model, path: &ApiPath, body: Option<&Value>) -> Result<Value, ApiError> {
    let key = path.to_string();
    if let Some(v) = m.statics.get(&key) {
        return Ok(v.clone());
    }
    if key == "core/backup/backups/this" {
        let items: Vec<Value> = m.revisions.iter().rev().take(5).cloned().collect();
        return Ok(json!({ "items": items }));
    }
    if key.starts_with("core/backup/diff/this/") {
        return m.diff.clone().ok_or_else(|| ApiError::Http { status: 404, message: "pas de diff".into() });
    }
    let prefix = format!("{}/{}", path.module(), path.controller());
    let cmd = path.command().to_owned();
    let args = path.args().to_vec();
    let Some(idx) = m
        .collections
        .iter()
        .position(|c| c.prefix == prefix && (c.search == cmd || c.commands.iter().any(|(_, command)| *command == cmd)))
    else {
        return Err(ApiError::Http { status: 404, message: format!("pas de réponse programmée pour {key}") });
    };
    let mut revision = false;
    let c = &m.collections[idx];
    let id = c.id.clone();
    let is_search = c.search == cmd;
    let verb = c.commands.iter().find(|(_, command)| *command == cmd).map(|(v, _)| (*v).to_owned());
    let mut uuid = args.first().cloned().unwrap_or_default();
    let mut sent =
        body.and_then(|b| b.get(c.body_key.as_str())).and_then(Value::as_object).cloned().unwrap_or_default();
    let writes = !is_search && matches!(verb.as_deref(), Some("add" | "set"));
    // OPNsense : un tableau à la place d'une valeur simple fait échouer `BaseField::setNodes` (HTTP 500).
    if writes && sent.values().any(Value::is_array) {
        return Err(ApiError::Http { status: 500, message: "Internal Server Error".into() });
    }
    if let Some(v @ ("add" | "set" | "del")) = verb.as_deref().filter(|_| !is_search)
        && let Some(refusal) = broken_reference(m, &id, v, &uuid, &sent)
    {
        return Ok(refusal);
    }
    let mut reflected = None;
    if writes {
        for (_, field, suffix) in m.suffixes.iter().filter(|(k, ..)| *k == id) {
            if let Some(Value::String(v)) = sent.get_mut(field)
                && !v.is_empty()
                && !v.ends_with(suffix)
            {
                v.push_str(suffix);
            }
        }
        if let Some(refusal) = controller_quirks(m, &id, &uuid, &mut sent) {
            return Ok(refusal);
        }
        reflected = take_reflected(m, &id, &mut sent);
    }
    if is_search {
        m.ticks += 1;
    }
    let c = &mut m.collections[idx];
    let fields = || sent.clone();
    let mut resp = if is_search {
        let current = body.and_then(|b| b.get("current")).and_then(Value::as_u64).unwrap_or(1).max(1);
        let count = body.and_then(|b| b.get("rowCount")).and_then(Value::as_u64).unwrap_or(10);
        let all: Vec<Value> = c
            .rows
            .iter()
            .map(|(u, f)| {
                let mut row = f.clone();
                row.insert("uuid".into(), json!(u));
                Value::Object(row)
            })
            .collect();
        let skip = usize::try_from((current - 1) * count).unwrap_or(usize::MAX);
        let page: Vec<Value> = all.iter().skip(skip).take(usize::try_from(count).unwrap_or(0)).cloned().collect();
        json!({ "rows": page, "total": all.len(), "rowCount": count, "current": current })
    } else {
        match verb.as_deref() {
            Some("get") => match c.rows.get(&uuid) {
                Some(f) => {
                    let mut f = f.clone();
                    let names: Vec<String> = c
                        .rows
                        .values()
                        .filter_map(|r| r.get("name").and_then(Value::as_str))
                        .map(str::to_owned)
                        .collect();
                    for (_, field) in m.options.iter().filter(|(id, _)| *id == c.id) {
                        let chosen: Vec<String> = f
                            .get(field)
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .split(['\n', ','])
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect();
                        let select: Map<String, Value> = names
                            .iter()
                            .chain(&chosen)
                            .map(|n| (n.clone(), json!({"value": n, "selected": u8::from(chosen.contains(n))})))
                            .collect();
                        f.insert(field.clone(), Value::Object(select));
                    }
                    json!({ c.body_key.clone(): f })
                }
                None => json!([]),
            },
            Some("add") => {
                let f = fields();
                if let Some((k, _)) = f.iter().find(|(_, v)| *v == "INVALID") {
                    json!({"result": "failed", "validations": { format!("{}.{k}", c.body_key): "valeur invalide" }})
                } else {
                    m.next += 1;
                    let c = &mut m.collections[idx];
                    let new = format!("{}-{:04}", c.body_key, m.next);
                    c.rows.insert(new.clone(), f);
                    uuid.clone_from(&new);
                    revision = true;
                    json!({"result": "saved", "uuid": new})
                }
            }
            Some("set") => match c.rows.get_mut(&uuid) {
                Some(row) => {
                    let f = fields();
                    if f.values().any(|v| v == "INVALID") {
                        json!({"result": "failed", "validations": { format!("{}.x", c.body_key): "valeur invalide" }})
                    } else {
                        row.extend(f);
                        revision = true;
                        json!({"result": "saved"})
                    }
                }
                None => json!({"result": "failed"}),
            },
            Some("del") => {
                if c.rows.remove(&uuid).is_some() {
                    let me = c.id.clone();
                    let rules: Vec<_> = m.cascades.iter().filter(|r| r.0 == me).cloned().collect();
                    for (_, child, field) in rules {
                        if let Some(cc) = m.collections.iter_mut().find(|x| x.id == child) {
                            cc.rows.retain(|_, r| r.get(&field).and_then(Value::as_str) != Some(uuid.as_str()));
                        }
                    }
                    revision = true;
                    json!({"result": "deleted"})
                } else {
                    json!({"result": "not found"})
                }
            }
            Some("toggle") => match c.rows.get_mut(&uuid) {
                Some(row) => {
                    // Toggle inversé (firewall/d_nat) : paramètre et champ « disabled », 1 = désactivé.
                    let inverted = c.toggle_mode == Some(ToggleMode::Inverted);
                    let field = if inverted { "disabled" } else { "enabled" };
                    let now = (row.get(field).and_then(Value::as_str) == Some("1")) != inverted;
                    let target = match (c.toggle_mode, args.get(1).map(String::as_str)) {
                        (Some(ToggleMode::Flip), _) | (_, None) => !now,
                        (_, Some(bit)) => (bit == "1") != inverted,
                    };
                    row.insert(field.into(), json!(if target != inverted { "1" } else { "0" }));
                    revision = true;
                    json!({"result": if target { "Enabled" } else { "Disabled" }, "changed": true})
                }
                None => json!({"result": "failed"}),
            },
            _ => return Err(ApiError::Http { status: 404, message: format!("commande inconnue {key}") }),
        }
    };
    if is_search {
        for row in resp["rows"].as_array_mut().into_iter().flatten().filter_map(Value::as_object_mut) {
            let u = text(row, "uuid");
            reflect(m, &id, &u, row, true);
            for (_, column) in m.live.iter().filter(|(k, _)| *k == id) {
                row.insert(column.clone(), json!(format!("{}.0 ms", m.ticks)));
            }
        }
    } else if verb.as_deref() == Some("get") {
        for row in resp.as_object_mut().into_iter().flat_map(Map::values_mut).filter_map(Value::as_object_mut) {
            reflect(m, &id, &uuid, row, false);
            for (_, field, shape) in m.shapes.iter().filter(|(k, _, _)| *k == id) {
                let value = match shape {
                    Shape::IndexedSelect(n) => {
                        let chosen = text(row, field);
                        let option =
                            |i| json!({"value": format!("option {i}"), "selected": u8::from(chosen == format!("{i}"))});
                        Value::Array((0..*n).map(option).collect())
                    }
                    Shape::StoredOrder => select(list(row, field).into_iter().map(|v| (v, true))),
                };
                row.insert(field.clone(), value);
            }
        }
    }
    if revision {
        // delClientAction détache le pair de ses instances.
        if id == WG_CLIENT && verb.as_deref() == Some("del") {
            write_reflected(m, &id, &uuid, &[]);
        }
        if let Some(values) = reflected {
            write_reflected(m, &id, &uuid, &values);
        }
        push_revision(m, MCP_USER, &format!("/api/{key} made changes"));
    }
    Ok(resp)
}

#[async_trait]
impl OpnsenseApi for ModelApi {
    async fn get(&self, path: &ApiPath) -> Result<Value, ApiError> {
        self.respond("GET", path, None)
    }
    async fn post(&self, path: &ApiPath, body: Option<&Value>) -> Result<Value, ApiError> {
        self.respond("POST", path, body)
    }
    async fn post_read(&self, path: &ApiPath, body: Option<&Value>) -> Result<Value, ApiError> {
        assert_read_only(path);
        self.respond(POST_READ, path, body)
    }
    async fn download(&self, path: &ApiPath) -> Result<Vec<u8>, ApiError> {
        self.respond("GET", path, None).map(|v| v.as_str().unwrap_or_default().as_bytes().to_vec())
    }
    fn endpoint(&self) -> Option<(String, u16)> {
        self.endpoint.clone()
    }
    fn source_address(&self, _ip: std::net::IpAddr, _port: u16) -> Option<std::net::IpAddr> {
        self.source
    }
}

#[cfg(test)]
mod fake_guards {
    use super::*;

    /// Une écriture envoyée par la voie des lectures (retentée par le client réel) fait échouer le test.
    #[tokio::test]
    #[should_panic(expected = "post_read réservé aux lectures")]
    async fn post_read_refuses_a_write() {
        let _ = ModelApi::new().post_read(&ApiPath::new("firewall", "alias", "add_item"), None).await;
    }

    /// Les lectures passent et sont enregistrées à part des POST d'écriture.
    #[tokio::test]
    async fn post_read_is_recorded_apart_from_writes() {
        let api = FakeApi::new().on("firewall/alias/search_item", json!({"rows": [], "total": 0}));
        api.post_read(&ApiPath::new("firewall", "alias", "search_item"), None).await.unwrap();
        assert_eq!(api.paths(), vec!["POST_READ firewall/alias/search_item"]);
    }

    /// Une coquille dans l'adresse source d'un test échoue au lieu de simuler une source inconnue.
    #[test]
    #[should_panic(expected = "adresse source de test invalide")]
    fn from_source_rejects_an_invalid_address() {
        let _ = FakeApi::new().from_source("192.0.2.10/24");
    }
}
