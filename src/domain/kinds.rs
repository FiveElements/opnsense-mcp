//! Registre des types d'objets (kinds) : les contrôleurs CRUD d'OPNsense deviennent des données.
//!
//! Trois sources, dans cet ordre :
//! 1. `data/opnsense_models.json`, généré depuis les sources d'OPNsense (`examples/gen_models.rs`) : un kind par
//!    collection d'un contrôleur ApiMutableModelControllerBase, id `module.controller.noun` ;
//! 2. les surcharges écrites à la main (`super::overrides`) : alias d'ids historiques, confirmations,
//!    séparateurs, lignes système en lecture seule, cascade, toggle inversé… ;
//! 3. les kinds sans contrôleur CRUD (baux, services, `*_dot` routés par `__call`), dans `super::overrides::MANUAL`.
//!
//! Le niveau de confirmation est dérivé du risque (voir [`Risk`]) puis ajustable par surcharge.
use std::{borrow::Cow, collections::BTreeMap, collections::BTreeSet, collections::HashMap, fmt, sync::OnceLock};

use serde_json::{Map, Value};

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::overrides::{self, ManualKind, Override, SettingsKind};
use crate::opnsense::ApiPath;

static MODELS: &str = include_str!("../../data/opnsense_models.json");

/// Modules dont l'application peut couper l'accès d'administration ou le réseau : pare-feu et NAT, interfaces,
/// routes et passerelles, VPN, routage dynamique, et les services qui filtrent ou retiennent le trafic (IPS en
/// mode inline, files du traffic shaper à 0, zone de portail captif sur l'interface d'administration).
pub const CRITICAL_APPLY_MODULES: &[&str] = &[
    "firewall",
    "trafficshaper",
    "ids",
    "captiveportal",
    "interfaces",
    "routes",
    "routing",
    "ipsec",
    "openvpn",
    "wireguard",
    "quagga",
    "tinc",
    "tailscale",
    "netbird",
    "zerotier",
    "openconnect",
];

/// Modules dont chaque modification (update, toggle, create) demande une confirmation : un objet y porte
/// l'accès réseau (VLAN, VIP, route, passerelle) ou du matériel cryptographique (autorités, certificats).
pub const CRITICAL_WRITE_MODULES: &[&str] = &["interfaces", "routes", "routing", "trust"];

// ---------- forme générée ----------

#[derive(Debug, Clone, Deserialize)]
pub struct GeneratedKind {
    pub id: String,
    pub group: String,
    pub module: String,
    pub controller: String,
    #[serde(default)]
    pub noun: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub model_path: Option<String>,
    pub body_key: String,
    #[serde(default)]
    pub search: Option<String>,
    pub get: String,
    #[serde(default)]
    pub add: Option<String>,
    #[serde(default)]
    pub set: Option<String>,
    #[serde(default)]
    pub del: Option<String>,
    #[serde(default)]
    pub toggle: Option<String>,
    #[serde(default)]
    pub toggle_mode: Option<String>,
    #[serde(default)]
    pub apply: Option<String>,
    #[serde(default)]
    pub apply_kind: Option<String>,
    #[serde(default)]
    pub secret_fields: Vec<String>,
    #[serde(default)]
    pub list_separators: BTreeMap<String, String>,
    #[serde(default)]
    pub ordered_fields: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct GeneratedFile {
    core: String,
    plugins: String,
    kinds: Vec<GeneratedKind>,
}

// ---------- spécification ----------

/// Niveau de risque d'une opération, d'où découle la confirmation demandée à l'humain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    /// Aucun effet à appliquer.
    Low,
    /// Confirmation simple.
    Normal,
    /// Confirmation renforcée : coupure réseau ou perte de l'accès d'administration possible.
    Critical,
}

/// Sens du paramètre d'état de l'action toggle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ToggleMode {
    /// `toggle_x/<uuid>` : bascule seulement.
    Flip,
    /// `toggle_x/<uuid>/<0|1>` : 1 = activé.
    Target,
    /// `toggle_x/<uuid>/<0|1>` : 1 = **désactivé** (firewall/d_nat, paramètre `$disabled`).
    Inverted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toggle {
    pub command: String,
    pub mode: ToggleMode,
}

/// Opérations CRUD d'un type : commandes du contrôleur, corps enveloppé dans `body_key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crud {
    pub body_key: String,
    pub get: String,
    pub add: Option<String>,
    pub set: Option<String>,
    pub del: Option<String>,
    pub toggle: Option<Toggle>,
}

/// Endpoint `module/controller/command`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint3 {
    pub module: String,
    pub controller: String,
    pub command: String,
}

impl Endpoint3 {
    pub fn parse(raw: &str) -> Option<Self> {
        let mut it = raw.split('/');
        let (m, c, cmd) = (it.next()?, it.next()?, it.next()?);
        (it.next().is_none() && !m.is_empty() && !c.is_empty() && !cmd.is_empty()).then(|| Self {
            module: m.into(),
            controller: c.into(),
            command: cmd.into(),
        })
    }
    pub fn path(&self) -> ApiPath {
        ApiPath::new(&self.module, &self.controller, &self.command)
    }
}

impl fmt::Display for Endpoint3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}/{}", self.module, self.controller, self.command)
    }
}

/// Comment appliquer les modifications en attente.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Apply {
    /// Rien à appliquer (lecture seule, ou écriture effective immédiatement).
    None,
    /// POST sur l'endpoint de reconfiguration du service.
    Reconfigure(Endpoint3),
    /// Rechargement pf (`apply` de FilterBaseController : règles et NAT ; pas de rollback automatique depuis 26.x).
    FirewallReload,
}

/// uuid fictif de l'objet unique d'un kind « settings » dans un changeset (empreinte, mutation, rollback) ;
/// jamais envoyé à OPNsense : les chemins get/set d'un singleton n'ont pas d'argument.
pub const SETTINGS_ROW: &str = "settings";

/// Génération de matériel secret par l'API OPNsense (`wireguard/server/key_pair`, `openvpn/instances/gen_key`…) :
/// déclenchée par la valeur [`KeyGen::TRIGGER`] dans le premier champ cible d'un create/update, toujours confirmée
/// par l'humain ; la clé générée part directement dans l'objet et n'est jamais renvoyée (seuls les champs non secrets,
/// comme la clé publique, apparaissent dans le diff).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyGen {
    /// `module/controller/command` (GET, sans effet de bord persistant).
    pub endpoint: &'static str,
    /// Champ de l'objet qui choisit l'argument de l'endpoint (vide = sans argument).
    pub arg_field: &'static str,
    /// Valeur du champ → argument ; la première entrée vaut pour un champ absent (défaut du modèle).
    pub arg_map: &'static [(&'static str, &'static str)],
    /// (champ de la réponse, champ de l'objet) ; le premier champ de l'objet porte le déclencheur.
    pub fields: &'static [(&'static str, &'static str)],
}

impl KeyGen {
    /// Valeur à donner au champ cible pour demander une génération côté OPNsense.
    pub const TRIGGER: &'static str = "<generate>";

    /// Champ de l'objet qui porte le déclencheur.
    pub fn trigger_field(&self) -> &'static str {
        self.fields.first().map_or("", |(_, to)| to)
    }
}

/// Suppression en cascade : les objets du kind `kind` dont le champ `field` vaut l'uuid supprimé disparaissent aussi.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cascade {
    pub kind: &'static str,
    pub field: &'static str,
}

/// Politique d'un champ qui fait exécuter une commande (ou du code) par le pare-feu, ou qui envoie ses certificats
/// vers un hôte choisi : voir [`ExecField`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exec {
    /// Écriture refusée avant toute confirmation : commande, script ou code arbitraire (exécuté en root par Monit,
    /// par l'agent NRPE ou Zabbix, par HAProxy en Lua…). À saisir dans la GUI par l'administrateur.
    Forbidden,
    /// Seules ces valeurs sont refusées (ex. `action=exec` d'un test Monit) ; les autres passent.
    ForbiddenValues(&'static [&'static str]),
    /// Écriture permise mais toujours confirmée en critique, la valeur affichée en entier à l'humain (action configd
    /// choisie dans une liste fermée, options brutes injectées dans une configuration générée, hôte de destination).
    Critical,
}

/// Champ d'exécution de commande d'un kind (P0) : refusé ou confirmé en critique, jamais écrit en silence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecField {
    /// Nom du champ (dernier segment d'un nom pointé).
    pub field: &'static str,
    pub exec: Exec,
    /// Ce que fait OPNsense de la valeur (vérifié dans le source 26.7.11).
    pub why: &'static str,
}

impl ExecField {
    pub const fn forbidden(field: &'static str, why: &'static str) -> Self {
        Self { field, exec: Exec::Forbidden, why }
    }
    pub const fn values(field: &'static str, values: &'static [&'static str], why: &'static str) -> Self {
        Self { field, exec: Exec::ForbiddenValues(values), why }
    }
    pub const fn critical(field: &'static str, why: &'static str) -> Self {
        Self { field, exec: Exec::Critical, why }
    }

    fn matches(&self, name: &str) -> bool {
        name == self.field || name.rsplit('.').next() == Some(self.field)
    }

    /// Refus éventuel de la valeur `v` donnée à ce champ.
    fn refusal(&self, kind: &str, name: &str, v: &Value) -> Option<String> {
        let refused = match self.exec {
            Exec::Forbidden => true,
            Exec::ForbiddenValues(values) => {
                let text = super::item::as_text(v);
                text.split(',').map(str::trim).any(|t| values.iter().any(|x| x.eq_ignore_ascii_case(t)))
            }
            Exec::Critical => false,
        };
        refused.then(|| {
            format!(
                "{kind} : écriture du champ {name} refusée ({}) ; exécution de commandes interdite par ce serveur, à configurer dans la GUI d'OPNsense",
                self.why
            )
        })
    }
}
#[derive(Debug, Clone)]
pub struct KindSpec {
    /// `module.controller.noun` (ou id historique pour les kinds écrits à la main).
    pub id: String,
    /// Autres noms acceptés (ids historiques : `kea.reservation`, `firewall.alias`…).
    pub aliases: Vec<String>,
    pub description: String,
    /// `core`, `plugins` ou `manual`.
    pub group: String,
    pub module: String,
    pub controller: String,
    /// Chemin de la collection dans le modèle du contrôleur (`hosts.host`, `aliases.alias`) ; `None` hors kinds
    /// générés. Un `set` global du module qui l'écrit est refusé (`actions::check_body`).
    pub model_path: Option<String>,
    pub search_command: Option<String>,
    pub crud: Option<Crud>,
    pub apply: Apply,
    /// Risque de l'application (`apply`).
    pub apply_risk: Risk,
    /// L'application doit être confirmée par l'utilisateur (élicitation ou MRTR).
    pub apply_needs_confirmation: bool,
    /// create/update/toggle demandent aussi une confirmation (objet dont dépend tout un service ou l'accès réseau).
    pub critical_writes: bool,
    /// Séparateur de liste par champ quand ce n'est pas la virgule (ex. `content` d'un alias : retour ligne).
    pub list_separators: Vec<(String, String)>,
    /// Listes (noms pointés) dont l'ordre a un sens : relations `<Sorted>` du modèle et [`overrides::ORDERED_FIELDS`].
    pub ordered_fields: Vec<String>,
    /// Champs secrets connus du modèle (PasswordField…), masqués en plus des règles par nom du `Redactor`.
    pub secret_fields: Vec<String>,
    /// La recherche mêle des lignes générées par OPNsense (`is_automatic`, `legacy`) : lecture seule, filtrées par `scope`.
    pub system_rows: bool,
    /// Suppressions en cascade faites par OPNsense (pre-images prises avant, rejouées par un rollback).
    pub cascades: Vec<Cascade>,
    /// Champs qui font exécuter une commande (voir [`ExecField`]) : refusés ou confirmés en critique.
    pub exec_fields: Vec<ExecField>,
    /// Champs réinjectés depuis l'objet courant quand le patch ne les donne pas (le contrôleur les remettrait à vide).
    pub preserve_fields: Vec<String>,
    /// Remarques montrées à l'agent (SafeDelete, sémantique particulière…).
    pub notes: Vec<String>,
    /// Kind « settings » : modèle unique du contrôleur (`get`/`set` sans uuid, set partiel par champs pointés).
    pub singleton: bool,
    /// Génération de clé par l'API (voir [`KeyGen`]).
    pub keygen: Option<KeyGen>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrudVerb {
    Get,
    Add,
    Set,
    Del,
    Toggle,
}

impl CrudVerb {
    pub fn as_str(self) -> &'static str {
        match self {
            CrudVerb::Get => "get",
            CrudVerb::Add => "add",
            CrudVerb::Set => "set",
            CrudVerb::Del => "del",
            CrudVerb::Toggle => "toggle",
        }
    }
}

impl KindSpec {
    pub fn search_path(&self) -> Option<ApiPath> {
        self.search_command.as_deref().map(|c| ApiPath::new(&self.module, &self.controller, c))
    }

    /// Commande d'un verbe CRUD ; `None` si le type est en lecture seule ou n'a pas cette action.
    pub fn crud_command(&self, verb: CrudVerb) -> Option<&str> {
        let crud = self.crud.as_ref()?;
        match verb {
            CrudVerb::Get => Some(crud.get.as_str()),
            CrudVerb::Add => crud.add.as_deref(),
            CrudVerb::Set => crud.set.as_deref(),
            CrudVerb::Del => crud.del.as_deref(),
            CrudVerb::Toggle => crud.toggle.as_ref().map(|t| t.command.as_str()),
        }
    }

    /// Chemin de l'action CRUD (get/add/set/del/toggle).
    pub fn crud_path(&self, verb: CrudVerb) -> Option<ApiPath> {
        self.crud_command(verb).map(|c| ApiPath::new(&self.module, &self.controller, c))
    }

    /// Description lisible de l'application (« kea/service/reconfigure »).
    pub fn apply_label(&self) -> String {
        match &self.apply {
            Apply::None => "aucune".into(),
            Apply::Reconfigure(e) => e.to_string(),
            Apply::FirewallReload => "firewall/filter/apply".into(),
        }
    }

    /// L'application recharge tout le filtre pf (`filter reload`) : règles et NAT en attente compris, avec le
    /// risque de coupure du pare-feu. Vrai pour `firewall/*/apply` et pour les reconfigure listés dans
    /// [`overrides::RELOADS_FILTER_APPLY`] (vérifiés dans le source d'OPNsense 26.7.11).
    pub fn reloads_filter(&self) -> bool {
        match &self.apply {
            Apply::FirewallReload => true,
            Apply::Reconfigure(e) => overrides::RELOADS_FILTER_APPLY.contains(&e.to_string().as_str()),
            Apply::None => false,
        }
    }

    /// Champs en écriture seule du type ([`overrides::WRITE_ONLY_FIELDS`]) : jamais relisibles, donc jamais restaurés
    /// par un rollback.
    pub fn write_only_fields(&self) -> impl Iterator<Item = &'static overrides::WriteOnlyField> + '_ {
        overrides::WRITE_ONLY_FIELDS.iter().filter(move |w| w.kind == self.id)
    }

    /// `field` (nom pointé) est-il en écriture seule ?
    pub fn is_write_only(&self, field: &str) -> bool {
        self.write_only_fields().any(|w| w.field == field)
    }

    /// Séparateur de liste du champ `field` (virgule par défaut).
    pub fn separator(&self, field: &str) -> &str {
        self.list_separators.iter().find(|(f, _)| f == field).map_or(",", |(_, s)| s.as_str())
    }

    /// L'ordre des éléments de `field` (nom pointé) a-t-il un sens ?
    pub fn is_ordered(&self, field: &str) -> bool {
        self.ordered_fields.iter().any(|f| f == field)
    }

    /// Valeurs enregistrées d'un objet lu (`get_*`), comparables d'une lecture à l'autre
    /// ([`super::item::flatten_stable`]).
    pub fn stable_values(&self, raw: &Value) -> Value {
        super::item::flatten_stable(raw, &|f| self.separator(f), &|f| self.is_ordered(f))
    }

    /// Champ déduit d'autres objets ([`overrides::DERIVED_FIELDS`]) : lu, jamais écrit par ce type.
    pub fn derived_field(&self, field: &str) -> Option<&'static overrides::DerivedField> {
        overrides::DERIVED_FIELDS.iter().find(|d| d.kind == self.id && d.field == field)
    }

    /// Colonne d'état de la recherche de ce type ([`overrides::VOLATILE_FIELDS`]).
    pub fn is_live_column(&self, column: &str) -> bool {
        overrides::VOLATILE_FIELDS.iter().any(|(k, columns)| *k == self.id && columns.contains(&column))
    }

    /// Champs de ce type que change l'écriture d'un autre ([`overrides::LINKED_FIELDS`]).
    pub fn linked_fields(&self) -> impl Iterator<Item = &'static overrides::LinkedField> + '_ {
        overrides::LINKED_FIELDS.iter().filter(move |l| l.kind == self.id)
    }

    pub fn is_read_only(&self) -> bool {
        self.crud.is_none()
    }

    /// Refuse un patch (normalisé, noms pointés dans les conteneurs) qui écrit un champ d'exécution de commande
    /// interdit (voir [`ExecField`]) ou un champ déduit d'autres objets : appelé avant toute confirmation, pour create,
    /// update et les réglages.
    pub fn check_write(&self, patch: &Map<String, Value>) -> Result<(), String> {
        super::item::check_values(patch, &|f| self.separator(f) == "\n")?;
        let mut leaves = Vec::new();
        super::item::leaves(patch, "", &mut leaves);
        for (name, v) in &leaves {
            if let Some(d) = self.derived_field(name) {
                return Err(format!(
                    "{} : {name} est déduit par OPNsense, non modifiable ici ; {}",
                    self.id, d.instead
                ));
            }
            for e in self.exec_fields.iter().filter(|e| e.matches(name)) {
                if let Some(why) = e.refusal(&self.id, &super::text::for_human(name, 80), v) {
                    return Err(why);
                }
            }
        }
        Ok(())
    }

    /// Avertissement à ajouter à la confirmation d'une écriture qui touche un champ d'exécution (`Exec::Critical`) :
    /// chaque valeur envoyée est montrée **en entier** (secrets masqués, caractères invisibles retirés), pour que
    /// l'humain voie la commande, l'action configd ou l'hôte de destination qu'il approuve. Vide sinon.
    pub fn exec_notice(&self, patch: &Map<String, Value>) -> String {
        let mut leaves = Vec::new();
        super::item::leaves(patch, "", &mut leaves);
        if !leaves.iter().any(|(n, _)| self.exec_fields.iter().any(|e| e.exec == Exec::Critical && e.matches(n))) {
            return String::new();
        }
        let redactor = super::redact::Redactor::default();
        let shown: Vec<String> = leaves
            .iter()
            .map(|(n, v)| {
                let value = if redactor.is_secret_field_in(n, &self.secret_fields) {
                    super::redact::mask(v).to_owned()
                } else {
                    super::text::for_human(&super::item::as_text(v), usize::MAX)
                };
                format!("{} = « {value} »", super::text::for_human(n, 80))
            })
            .collect();
        format!(
            " OPÉRATION CRITIQUE : ce type fait exécuter des commandes ou envoie des données vers un hôte ; valeurs complètes : {}.",
            shown.join(" ; ")
        )
    }

    /// État activé d'un objet brut (`get_*`) : champ `enabled`, sinon `disabled` inversé (passerelles) ;
    /// `None` si l'objet ne porte ni l'un ni l'autre (lecture nécessaire avant une bascule seule).
    pub fn enabled_state(&self, current: &Value) -> Option<bool> {
        let truthy = |v: &Value| match v {
            Value::Bool(b) => Some(*b),
            Value::Number(n) => n.as_i64().map(|n| n != 0),
            Value::String(s) if s == "1" => Some(true),
            Value::String(s) if s == "0" || s.is_empty() => Some(false),
            _ => None,
        };
        // objet interne, ou réponse brute {<body_key>: {…}}
        let wrapped = self.crud.as_ref().and_then(|c| current.get(c.body_key.as_str())).filter(|v| v.is_object());
        let obj = match wrapped {
            Some(inner) if current.as_object().is_some_and(|o| o.len() == 1) => inner,
            _ => current,
        };
        match (obj.get("enabled"), obj.get("disabled")) {
            (Some(e), _) => truthy(e),
            (None, Some(d)) => truthy(d).map(|d| !d),
            (None, None) => None,
        }
    }

    fn from_generated(g: GeneratedKind) -> Self {
        let apply = match (g.apply.as_deref().and_then(Endpoint3::parse), g.apply_kind.as_deref()) {
            (Some(_), Some("filter")) => Apply::FirewallReload,
            (Some(e), _) => Apply::Reconfigure(e),
            (None, _) => Apply::None,
        };
        let toggle = g.toggle.map(|command| Toggle {
            command,
            mode: match g.toggle_mode.as_deref() {
                Some("inverted") => ToggleMode::Inverted,
                Some("flip") => ToggleMode::Flip,
                _ => ToggleMode::Target,
            },
        });
        let label = if g.noun.is_empty() { g.body_key.clone() } else { g.noun.clone() };
        let description = if g.description.is_empty() {
            format!("{}/{} : {label}", g.module, g.controller)
        } else {
            format!("{} : {label}", g.description)
        };
        let mut spec = Self {
            id: g.id,
            aliases: vec![],
            description,
            group: g.group,
            module: g.module,
            controller: g.controller,
            model_path: g.model_path.filter(|p| !p.is_empty()),
            search_command: g.search,
            crud: Some(Crud { body_key: g.body_key, get: g.get, add: g.add, set: g.set, del: g.del, toggle }),
            apply,
            apply_risk: Risk::Low,
            apply_needs_confirmation: false,
            critical_writes: false,
            list_separators: g.list_separators.into_iter().collect(),
            ordered_fields: g.ordered_fields,
            secret_fields: g.secret_fields,
            system_rows: false,
            cascades: vec![],
            exec_fields: vec![],
            preserve_fields: vec![],
            notes: vec![],
            singleton: false,
            keygen: None,
        };
        spec.derive_risk();
        spec
    }

    fn from_manual(m: &ManualKind) -> Self {
        let apply = match Endpoint3::parse(m.apply) {
            Some(_) if m.apply_is_filter => Apply::FirewallReload,
            Some(e) => Apply::Reconfigure(e),
            None => Apply::None,
        };
        let opt = |s: &str| (!s.is_empty()).then(|| s.to_owned());
        let crud = m.crud.as_ref().map(|c| Crud {
            body_key: c.body_key.into(),
            get: c.get.into(),
            add: opt(c.add),
            set: opt(c.set),
            del: opt(c.del),
            toggle: opt(c.toggle).map(|command| Toggle { command, mode: c.toggle_mode }),
        });
        let mut spec = Self {
            id: m.id.into(),
            aliases: m.aliases.iter().map(|s| (*s).to_owned()).collect(),
            description: m.description.into(),
            group: "manual".into(),
            module: m.module.into(),
            controller: m.controller.into(),
            model_path: None,
            search_command: opt(m.search),
            crud,
            apply,
            apply_risk: Risk::Low,
            apply_needs_confirmation: false,
            critical_writes: false,
            list_separators: m.separators.iter().map(|(f, s)| ((*f).to_owned(), (*s).to_owned())).collect(),
            ordered_fields: vec![],
            secret_fields: m.secret_fields.iter().map(|s| (*s).to_owned()).collect(),
            system_rows: false,
            cascades: vec![],
            exec_fields: vec![],
            preserve_fields: vec![],
            notes: vec![],
            singleton: false,
            keygen: None,
        };
        spec.derive_risk();
        spec
    }

    /// Kind « settings » (modèle unique) : get/set sans uuid ; chaque set est confirmé par l'humain.
    fn from_settings(s: &SettingsKind) -> Self {
        let apply = Endpoint3::parse(s.apply).map_or(Apply::None, Apply::Reconfigure);
        let mut spec = Self {
            id: s.id.into(),
            aliases: s.aliases.iter().map(|a| (*a).to_owned()).collect(),
            description: s.description.into(),
            group: "settings".into(),
            module: s.module.into(),
            controller: s.controller.into(),
            model_path: None,
            search_command: None,
            crud: Some(Crud {
                body_key: s.body_key.into(),
                get: "get".into(),
                add: None,
                set: Some("set".into()),
                del: None,
                toggle: None,
            }),
            apply,
            apply_risk: Risk::Low,
            apply_needs_confirmation: false,
            critical_writes: false,
            list_separators: vec![],
            ordered_fields: vec![],
            secret_fields: s.secret_fields.iter().map(|f| (*f).to_owned()).collect(),
            system_rows: false,
            cascades: vec![],
            exec_fields: vec![],
            preserve_fields: vec![],
            notes: s.notes.iter().map(|n| (*n).to_owned()).collect(),
            singleton: true,
            keygen: None,
        };
        spec.derive_risk();
        // Réglages globaux : tout le module en dépend, chaque modification est confirmée.
        spec.critical_writes = true;
        // Un kind de domaine ne descend pas sous le risque dérivé du module (non-assouplissement).
        if let Some(r) = s.apply_risk {
            spec.apply_risk = spec.apply_risk.max(r);
        }
        spec
    }

    /// Risque par défaut : toute application se confirme ; pare-feu, NAT, interfaces, routes, passerelles et VPN
    /// sont critiques. Certains modules rendent aussi chaque écriture critique.
    fn derive_risk(&mut self) {
        self.apply_risk = match &self.apply {
            Apply::None => Risk::Low,
            Apply::FirewallReload => Risk::Critical,
            Apply::Reconfigure(_) if CRITICAL_APPLY_MODULES.contains(&self.module.as_str()) => Risk::Critical,
            // dnsmasq, portail captif, Tor… : leur reconfigure recharge aussi pf.
            Apply::Reconfigure(_) if self.reloads_filter() => Risk::Critical,
            Apply::Reconfigure(_) => Risk::Normal,
        };
        self.apply_needs_confirmation = self.apply != Apply::None;
        self.critical_writes = CRITICAL_WRITE_MODULES.contains(&self.module.as_str());
    }

    /// Applique une surcharge (voir `overrides.rs`).
    /// Une surcharge de domaine ne peut pas assouplir le kind (risque d'apply, confirmation des écritures,
    /// suppression de l'apply confirmé) sans exception explicite (`relax`).
    fn check_not_relaxed(&self, o: &Override) -> Result<(), String> {
        // Jamais assouplissable, même avec relax : un kind en lecture seule ne se rouvre pas, une bascule seule ne
        // devient pas un toggle à état (l'activation passerait sans lire l'état), un kind qui exécute des commandes
        // garde la confirmation de chaque écriture.
        let toggle_is_flip =
            self.crud.as_ref().and_then(|c| c.toggle.as_ref()).is_some_and(|t| t.mode == ToggleMode::Flip);
        let hard = if self.crud.is_none() && (o.apply.is_some() || o.keygen.is_some() || o.toggle_mode.is_some()) {
            Some("kind en lecture seule rouvert (apply, keygen ou toggle)")
        } else if toggle_is_flip && o.toggle_mode.is_some_and(|m| m != ToggleMode::Flip) {
            Some("bascule seule déclarée toggle à état")
        } else if o.critical_writes == Some(false) && !(self.exec_fields.is_empty() && o.exec_fields.is_empty()) {
            Some("confirmation retirée sur un kind qui exécute des commandes")
        } else {
            None
        };
        if let Some(what) = hard {
            return Err(format!("surcharge de domaine pour {} : {what} (interdit, même avec relax)", o.id));
        }
        if o.relax.is_some() {
            return Ok(());
        }
        let relaxed = if o.apply_risk.is_some_and(|r| r < self.apply_risk) {
            Some("risque d'apply abaissé")
        } else if o.critical_writes == Some(false) && self.critical_writes {
            Some("confirmation des écritures retirée")
        } else if o.apply_none && self.apply_needs_confirmation {
            Some("apply confirmé retiré (apply_none)")
        } else {
            None
        };
        match relaxed {
            Some(what) => Err(format!("surcharge de domaine pour {} : {what} sans exception relax", o.id)),
            None => Ok(()),
        }
    }

    fn apply_override(&mut self, o: &Override) {
        self.aliases.extend(o.aliases.iter().map(|s| (*s).to_owned()));
        if let Some(d) = o.description {
            self.description = d.into();
        }
        if let Some(r) = o.apply_risk {
            self.apply_risk = r;
        }
        if let Some(c) = o.critical_writes {
            self.critical_writes = c;
        }
        for (f, s) in o.separators {
            self.list_separators.retain(|(k, _)| k != f);
            self.list_separators.push(((*f).to_owned(), (*s).to_owned()));
        }
        self.secret_fields.extend(o.secret_fields.iter().map(|s| (*s).to_owned()));
        self.system_rows |= o.system_rows;
        for c in o.cascades {
            if !self.cascades.contains(c) {
                self.cascades.push(*c);
            }
        }
        self.exec_fields.extend_from_slice(o.exec_fields);
        if !self.exec_fields.is_empty() {
            // Toute écriture d'un kind qui exécute des commandes est confirmée, l'apply est critique.
            self.critical_writes = true;
            if self.apply != Apply::None {
                self.apply_risk = Risk::Critical;
            }
        }
        self.preserve_fields.extend(o.preserve_fields.iter().map(|s| (*s).to_owned()));
        self.notes.extend(o.notes.iter().map(|s| (*s).to_owned()));
        if o.keygen.is_some() {
            self.keygen = o.keygen;
        }
        if let (Some(mode), Some(crud)) = (o.toggle_mode, self.crud.as_mut())
            && let Some(t) = crud.toggle.as_mut()
        {
            t.mode = mode;
        }
        if let Some(e) = o.apply.and_then(Endpoint3::parse) {
            self.apply = Apply::Reconfigure(e);
            self.apply_needs_confirmation = true;
            self.apply_risk = self.apply_risk.max(Risk::Normal);
        }
        if o.read_only {
            self.crud = None;
            self.apply = Apply::None;
            self.apply_needs_confirmation = false;
            self.apply_risk = Risk::Low;
        }
        if o.apply_none {
            self.apply = Apply::None;
            self.apply_needs_confirmation = false;
            self.apply_risk = Risk::Low;
        }
    }
}

// ---------- registre ----------

pub struct Registry {
    kinds: Vec<KindSpec>,
    by_name: HashMap<String, usize>,
    /// Tags OPNsense des sources du registre généré.
    pub source_core: String,
    pub source_plugins: String,
}

impl Registry {
    pub fn embedded() -> &'static Registry {
        static REGISTRY: OnceLock<Registry> = OnceLock::new();
        REGISTRY.get_or_init(|| Registry::build(MODELS).expect("registre des kinds embarqué valide"))
    }

    /// Construit le registre : kinds générés (hors modules refusés), surcharges, puis kinds manuels.
    pub fn build(raw: &str) -> Result<Registry, String> {
        let file: GeneratedFile = serde_json::from_str(raw).map_err(|e| format!("opnsense_models.json: {e}"))?;
        let mut kinds: Vec<KindSpec> = file
            .kinds
            .into_iter()
            .filter(|g| !overrides::DENIED_MODULES.contains(&g.module.as_str()))
            .filter(|g| !overrides::DENIED_KINDS.contains(&g.id.as_str()))
            .map(KindSpec::from_generated)
            .collect();
        kinds.extend(overrides::all_manual().map(KindSpec::from_manual));
        kinds.extend(overrides::all_settings().map(KindSpec::from_settings));
        // Secrets et lecture seule d'avant les surcharges : aucune surcharge ne peut les retirer (contrôlé plus bas).
        let before: Vec<(String, Vec<String>, bool)> =
            kinds.iter().map(|k| (k.id.clone(), k.secret_fields.clone(), k.crud.is_none())).collect();
        for (o, from_domain) in overrides::all_overrides() {
            let spec = kinds
                .iter_mut()
                .find(|k| k.id == o.id)
                .ok_or_else(|| format!("surcharge pour un kind inconnu : {}", o.id))?;
            if from_domain {
                spec.check_not_relaxed(o)?;
            }
            spec.apply_override(o);
        }
        for (id, fields) in overrides::ORDERED_FIELDS {
            let spec =
                kinds.iter_mut().find(|k| k.id == *id).ok_or_else(|| format!("ordre pour un kind inconnu : {id}"))?;
            spec.ordered_fields.extend(fields.iter().map(|f| (*f).to_owned()));
        }
        for (id, secrets, read_only) in before {
            let k = kinds.iter().find(|k| k.id == id).ok_or_else(|| format!("kind disparu : {id}"))?;
            if let Some(s) = secrets.iter().find(|s| !k.secret_fields.contains(s)) {
                return Err(format!("{id} : champ secret {s} retiré par une surcharge"));
            }
            if read_only && k.crud.is_some() {
                return Err(format!("{id} : kind en lecture seule rouvert par une surcharge"));
            }
        }
        kinds.sort_by(|a, b| a.id.cmp(&b.id));
        let mut by_name = HashMap::new();
        for (i, k) in kinds.iter().enumerate() {
            for name in std::iter::once(&k.id).chain(&k.aliases) {
                if by_name.insert(name.clone(), i).is_some() {
                    return Err(format!("nom de kind en double : {name}"));
                }
            }
        }
        Ok(Registry { kinds, by_name, source_core: file.core, source_plugins: file.plugins })
    }

    pub fn get(&'static self, name: &str) -> Option<KindId> {
        self.by_name.get(name).map(|&i| KindId(&self.kinds[i]))
    }

    pub fn all(&'static self) -> impl Iterator<Item = KindId> {
        self.kinds.iter().map(KindId)
    }

    pub fn len(&self) -> usize {
        self.kinds.len()
    }

    pub fn is_empty(&self) -> bool {
        self.kinds.is_empty()
    }

    /// Les `n` kinds dont l'id ou un alias ressemble le plus à `name` (kind inconnu : suggestions pour l'agent).
    /// Score : distance d'édition sur le nom complet, ou sur chaque segment (préfixes acceptés) ; une sous-chaîne
    /// commune est favorisée.
    pub fn suggest(&'static self, name: &str, n: usize) -> Vec<KindId> {
        let name = name.to_ascii_lowercase();
        let segs: Vec<&str> = name.split('.').filter(|s| !s.is_empty()).collect();
        let score = |cand: &str| -> usize {
            let full = levenshtein(&name, cand);
            let contains = cand.contains(name.as_str()) || name.contains(cand);
            // segments communs : « acme.certificate » ≈ « acmeclient.certificates.certificate »
            let cand_segs: Vec<&str> = cand.split('.').collect();
            let seg_cost: usize = segs
                .iter()
                .map(|s| {
                    cand_segs
                        .iter()
                        .map(|c| if c.starts_with(s) || s.starts_with(c) { 0 } else { levenshtein(s, c) })
                        .min()
                        .unwrap_or(s.len())
                })
                .sum();
            full.min(seg_cost * 2 + 1).saturating_sub(if contains { 2 } else { 0 })
        };
        let mut ranked: Vec<(usize, KindId)> = self
            .all()
            .map(|k| {
                let s = k.spec();
                let best = std::iter::once(&s.id).chain(&s.aliases).map(|c| score(c)).min().unwrap_or(usize::MAX);
                (best, k)
            })
            .collect();
        ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.id().cmp(b.1.id())));
        ranked.into_iter().take(n).map(|(_, k)| k).collect()
    }

    /// Kinds filtrés par module exact et/ou texte (sous-chaînes de l'id, des alias ou de la description ;
    /// tous les mots doivent apparaître).
    pub fn find(&'static self, module: Option<&str>, query: Option<&str>) -> Vec<KindId> {
        let words: Vec<String> = query.unwrap_or_default().split_whitespace().map(str::to_lowercase).collect();
        self.all()
            .filter(|k| module.is_none_or(|m| k.spec().module.eq_ignore_ascii_case(m)))
            .filter(|k| {
                let s = k.spec();
                let hay = format!("{} {} {}", s.id, s.aliases.join(" "), s.description).to_lowercase();
                words.iter().all(|w| hay.contains(w.as_str()))
            })
            .collect()
    }
}

/// Distance d'édition (Levenshtein) entre deux noms courts.
fn levenshtein(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut cur = vec![i + 1; b.len() + 1];
        for (j, cb) in b.iter().enumerate() {
            cur[j + 1] = (prev[j] + usize::from(ca != *cb)).min(prev[j + 1] + 1).min(cur[j] + 1);
        }
        prev = cur;
    }
    prev[b.len()]
}

/// Message d'erreur d'un kind inconnu, avec les trois kinds les plus proches.
pub fn unknown_kind_message(name: &str) -> String {
    let shown = super::text::for_human(name, 80);
    let near: Vec<&str> = Registry::embedded().suggest(name, 3).into_iter().map(KindId::id).collect();
    format!(
        "kind inconnu : {shown:?} ; les plus proches : {} (voir list_kinds, filtre par module ou texte)",
        near.join(", ")
    )
}

// ---------- secrets par module et contrôleur ----------

/// Champs secrets déclarés par les modèles de tous les kinds d'un module (union triée, sans doublon). Sert au masquage
/// des lectures génériques (`api_get`, `api_search`) : le masquage par nom seul ne reconnaît pas tous les secrets
/// (`dns_namecheap_api` d'acmeclient), et un `settings/get` imbrique les collections de plusieurs contrôleurs du
/// module. Masquer un champ de même nom ailleurs dans le module ne fait que cacher davantage.
pub fn module_secret_fields(module: &str) -> &'static [String] {
    static BY_MODULE: OnceLock<HashMap<String, Vec<String>>> = OnceLock::new();
    BY_MODULE
        .get_or_init(|| {
            let mut by: HashMap<String, BTreeSet<String>> = HashMap::new();
            for k in KindId::all() {
                let s = k.spec();
                if !s.secret_fields.is_empty() {
                    by.entry(s.module.clone()).or_default().extend(s.secret_fields.iter().cloned());
                }
            }
            by.into_iter().map(|(m, f)| (m, f.into_iter().collect())).collect()
        })
        .get(module)
        .map_or(&[], Vec::as_slice)
}

/// Champs secrets déclarés par les modèles de tous les kinds (union triée, sans doublon). Sert au masquage des diffs
/// de config.xml, qui couvrent tous les modules : masquer un champ de même nom ailleurs ne fait que cacher davantage.
pub fn all_secret_fields() -> &'static [String] {
    static ALL: OnceLock<Vec<String>> = OnceLock::new();
    ALL.get_or_init(|| {
        let all: BTreeSet<String> = KindId::all().flat_map(|k| k.spec().secret_fields.iter().cloned()).collect();
        all.into_iter().collect()
    })
}

/// Le contrôleur porte un kind à champs secrets : sa recherche OPNsense (`searchBase` sans liste de champs) cherche
/// la phrase dans **tous** les champs du modèle, secrets compris, et un `total` non nul suffirait à reconstruire un
/// secret par sous-chaînes. La phrase n'y est donc jamais transmise : elle est appliquée localement après masquage.
/// Même règle pour un contrôleur sans modèle dont les lignes d'exécution portent des secrets (`ipsec/sad`).
pub fn controller_has_secrets(module: &str, controller: &str) -> bool {
    static CONTROLLERS: OnceLock<BTreeSet<(String, String)>> = OnceLock::new();
    CONTROLLERS
        .get_or_init(|| {
            KindId::all()
                .map(KindId::spec)
                .filter(|s| !s.secret_fields.is_empty())
                .map(|s| (s.module.clone(), s.controller.clone()))
                .collect()
        })
        .contains(&(module.to_owned(), controller.to_owned()))
        || super::catalog::Catalog::has_runtime_secrets(module, controller)
}

// ---------- identifiant ----------

/// Référence vers un type du registre ; se (dé)sérialise par son id texte (alias acceptés en entrée).
#[derive(Clone, Copy)]
pub struct KindId(&'static KindSpec);

impl KindId {
    pub fn spec(self) -> &'static KindSpec {
        self.0
    }
    pub fn id(self) -> &'static str {
        self.0.id.as_str()
    }
    /// Id ou alias ; `None` si inconnu.
    pub fn parse(name: &str) -> Option<KindId> {
        Registry::embedded().get(name)
    }
    /// Kind du registre embarqué ; panique si l'id est inconnu (réservé aux ids écrits dans le code et testés).
    pub fn of(name: &str) -> KindId {
        Self::parse(name).unwrap_or_else(|| panic!("kind inconnu dans le code : {name}"))
    }
    pub fn all() -> impl Iterator<Item = KindId> {
        Registry::embedded().all()
    }
}

impl PartialEq for KindId {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self.0, other.0)
    }
}
impl Eq for KindId {}

impl std::hash::Hash for KindId {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.id.hash(state);
    }
}

impl fmt::Debug for KindId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KindId({})", self.0.id)
    }
}

impl fmt::Display for KindId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.id)
    }
}

impl Serialize for KindId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0.id)
    }
}

impl<'de> Deserialize<'de> for KindId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let name = String::deserialize(d)?;
        KindId::parse(&name).ok_or_else(|| serde::de::Error::custom(unknown_kind_message(&name)))
    }
}

impl JsonSchema for KindId {
    fn schema_name() -> Cow<'static, str> {
        "KindId".into()
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "description": "Type d'objet : id « module.controller.noun » ou alias historique (kea.reservation, firewall.alias…). Voir list_kinds.",
            "pattern": "^[a-z0-9_]+(\\.[a-z0-9_]+){1,2}$",
            "maxLength": 96
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::catalog::Catalog;

    /// Ids historiques (avant le registre généré) : ils doivent rester acceptés.
    const LEGACY: &[(&str, &str)] = &[
        ("kea.subnet", "kea.dhcpv4.subnet"),
        ("kea.reservation", "kea.dhcpv4.reservation"),
        ("kea.lease", "kea.leases4.lease"),
        ("unbound.host_override", "unbound.settings.host_override"),
        ("unbound.host_alias", "unbound.settings.host_alias"),
        ("wireguard.client", "wireguard.client.client"),
        ("wireguard.server", "wireguard.server.server"),
        ("firewall.alias", "firewall.alias.item"),
        ("firewall.rule", "firewall.filter.rule"),
        ("core.service", "core.service.service"),
    ];

    #[test]
    fn registry_is_large_and_ids_are_unique() {
        let r = Registry::embedded();
        assert!(r.len() > 150, "{}", r.len());
        assert_eq!(r.source_core, "26.7.11");
        // build() refuse les doublons d'id ou d'alias : le registre embarqué s'est construit.
        assert!(KindId::all().all(|k| k.spec().id.split('.').count() >= 2));
    }

    #[test]
    fn legacy_ids_remain_accepted() {
        for (old, new) in LEGACY {
            let k = KindId::parse(old).unwrap_or_else(|| panic!("{old}"));
            assert_eq!(k.id(), *new);
            assert_eq!(KindId::parse(new), Some(k));
            let json = serde_json::to_value(k).unwrap();
            assert_eq!(json, serde_json::json!(new));
            assert_eq!(serde_json::from_value::<KindId>(serde_json::json!(old)).unwrap(), k);
        }
        assert!(serde_json::from_value::<KindId>(serde_json::json!("pas.un.kind")).is_err());
    }

    #[test]
    fn generated_matches_former_hand_written_kinds() {
        let s = KindId::of("kea.subnet").spec();
        assert_eq!(s.crud.as_ref().unwrap().body_key, "subnet4");
        assert!(s.critical_writes && s.apply_needs_confirmation);
        assert_eq!(s.apply_label(), "kea/service/reconfigure");
        let r = KindId::of("kea.reservation").spec();
        assert_eq!(r.crud_path(CrudVerb::Set).unwrap().to_string(), "kea/dhcpv4/set_reservation");
        assert!(r.crud.as_ref().unwrap().toggle.is_none());
        assert_eq!(KindId::of("unbound.host_override").spec().crud.as_ref().unwrap().body_key, "host");
        assert_eq!(KindId::of("unbound.host_alias").spec().crud.as_ref().unwrap().body_key, "alias");
        assert!(KindId::of("wireguard.server").spec().critical_writes);
        assert_eq!(KindId::of("firewall.rule").spec().apply, Apply::FirewallReload);
        assert!(KindId::of("firewall.rule").spec().system_rows);
        assert!(KindId::of("kea.lease").spec().is_read_only());
        assert!(KindId::of("kea.lease").spec().crud_path(CrudVerb::Get).is_none());
    }

    #[test]
    fn separators_and_secret_fields() {
        let alias = KindId::of("firewall.alias").spec();
        assert_eq!(alias.separator("content"), "\n");
        assert_eq!(alias.separator("proto"), ",");
        assert!(alias.secret_fields.iter().any(|f| f == "password"));
        assert_eq!(KindId::of("wireguard.client").spec().separator("servers"), ",");
    }

    #[test]
    fn special_forms_are_generated() {
        // commandes sans underscore
        let route = KindId::of("routes.routes.route").spec();
        assert_eq!(route.search_command.as_deref(), Some("searchroute"));
        assert_eq!(route.crud_path(CrudVerb::Add).unwrap().to_string(), "routes/routes/addroute");
        // toggle inversé ($disabled)
        let dnat = KindId::of("firewall.d_nat.rule").spec();
        assert_eq!(dnat.crud.as_ref().unwrap().toggle.as_ref().unwrap().mode, ToggleMode::Inverted);
        assert_eq!(dnat.apply, Apply::FirewallReload);
        assert!(dnat.system_rows && dnat.critical_writes);
        // recherche au pluriel
        assert_eq!(KindId::of("cron.settings.job").spec().search_command.as_deref(), Some("search_jobs"));
        // pas de toggle sur dnsmasq
        assert!(KindId::of("dnsmasq.settings.host").spec().crud.as_ref().unwrap().toggle.is_none());
        // forward Unbound : enveloppe « dot », et les *_dot routés par __call
        assert_eq!(KindId::of("unbound.settings.forward").spec().crud.as_ref().unwrap().body_key, "dot");
        assert_eq!(KindId::of("unbound.settings.dot").spec().search_command.as_deref(), Some("search_dot"));
    }

    #[test]
    fn risk_drives_confirmation() {
        for k in KindId::all() {
            let s = k.spec();
            if s.apply != Apply::None {
                assert!(s.apply_needs_confirmation, "{}", s.id);
                assert!(s.apply_risk >= Risk::Normal, "{}", s.id);
            }
            let critical_module = CRITICAL_APPLY_MODULES.contains(&s.module.as_str());
            if s.apply != Apply::None && critical_module {
                assert_eq!(s.apply_risk, Risk::Critical, "{}", s.id);
            }
        }
        assert_eq!(KindId::of("kea.reservation").spec().apply_risk, Risk::Normal);
        assert_eq!(KindId::of("routing.settings.gateway").spec().apply_risk, Risk::Critical);
        assert!(KindId::of("interfaces.vlan_settings.item").spec().critical_writes);
    }

    #[test]
    fn denied_modules_are_absent() {
        assert!(KindId::all().all(|k| !overrides::DENIED_MODULES.contains(&k.spec().module.as_str())));
    }

    #[test]
    fn find_filters_by_module_and_words() {
        let r = Registry::embedded();
        let kea = r.find(Some("kea"), None);
        assert!(kea.len() >= 9 && kea.iter().all(|k| k.spec().module == "kea"));
        let hits = r.find(None, Some("dhcpv6 reservation"));
        assert!(hits.iter().any(|k| k.id() == "kea.dhcpv6.reservation"));
        assert!(r.find(None, Some("kea.reservation")).iter().any(|k| k.id() == "kea.dhcpv4.reservation"));
    }

    /// Chaque endpoint utilisé par le registre doit exister dans le catalogue.
    #[test]
    fn every_endpoint_exists_in_catalog() {
        let catalog = Catalog::embedded();
        for k in KindId::all() {
            let spec = k.spec();
            let mut paths: Vec<ApiPath> = spec.search_path().into_iter().collect();
            for verb in [CrudVerb::Get, CrudVerb::Add, CrudVerb::Set, CrudVerb::Del, CrudVerb::Toggle] {
                paths.extend(spec.crud_path(verb));
            }
            if let Apply::Reconfigure(e) = &spec.apply {
                paths.push(e.path());
            }
            for p in paths {
                assert!(
                    catalog.lookup(p.module(), p.controller(), p.command()).is_some(),
                    "{} absent du catalogue ({})",
                    p,
                    spec.id
                );
            }
        }
    }

    /// Chaque champ en écriture seule désigne un kind exposé (pas de faute de frappe qui ferait passer le secret pour
    /// restauré).
    #[test]
    fn write_only_fields_name_existing_kinds() {
        for w in overrides::WRITE_ONLY_FIELDS {
            let spec = KindId::parse(w.kind).unwrap_or_else(|| panic!("{} : kind inconnu", w.kind)).spec();
            assert!(spec.is_write_only(w.field), "{}", w.kind);
        }
        assert!(!KindId::of("kea.reservation").spec().is_write_only("password"));
    }

    /// Applies qui rechargent pf (vérifié dans le source d'OPNsense 26.7.11) : critiques, contrôle anti-lockout.
    #[test]
    fn filter_reloading_applies_are_marked_and_critical() {
        for k in ["firewall.rule", "firewall.alias", "firewall.group.item", "dnsmasq.host", "wireguard.client"] {
            let s = KindId::of(k).spec();
            assert!(s.reloads_filter(), "{k}");
            assert_eq!(s.apply_risk, Risk::Critical, "{k}");
        }
        for k in ["kea.reservation", "unbound.host_override"] {
            assert!(!KindId::of(k).spec().reloads_filter(), "{k}");
        }
        // proxy : invokeFirewallReload non surchargé dans 26.7.11
        if let Some(p) = KindId::all().find(|k| k.spec().apply_label() == "proxy/service/reconfigure") {
            assert!(!p.spec().reloads_filter());
        }
        for e in overrides::RELOADS_FILTER_APPLY {
            assert_eq!(e.split('/').count(), 3, "{e}");
        }
    }

    /// Cohérence des niveaux de risque après surcharges : tout apply qui recharge pf, et tout apply d'un module
    /// critique (pare-feu, IPS, shaper, portail captif, VPN, routes…), est critique ; chaque entrée de
    /// `RELOADS_FILTER_APPLY` désigne l'apply d'au moins un kind (pas de faute de frappe qui ferait sauter le contrôle).
    #[test]
    fn apply_risk_is_critical_for_filter_reloads_and_critical_modules() {
        for k in KindId::all() {
            let s = k.spec();
            if s.apply == Apply::None {
                continue;
            }
            if s.reloads_filter() || CRITICAL_APPLY_MODULES.contains(&s.module.as_str()) {
                assert_eq!(s.apply_risk, Risk::Critical, "{}", s.id);
            }
        }
        for e in overrides::RELOADS_FILTER_APPLY {
            assert!(KindId::all().any(|k| k.spec().apply_label() == *e), "{e} : aucun kind n'a cet apply");
        }
        // H1 (audit 0.3.2) : réglages globaux des interfaces et Tayga rechargent pf (networking_reload,
        // rc.routing_configure) : contrôle anti-lockout et apply critique.
        for id in ["interfaces.settings.settings", "tayga.mapping.staticmapping"] {
            let s = KindId::of(id).spec();
            assert!(s.reloads_filter(), "{id}");
            assert_eq!(s.apply_risk, Risk::Critical, "{id}");
        }
    }

    // ---------- exécution de commandes (P0) ----------

    /// Champs qui font exécuter une commande ou du code, relevés dans le source OPNsense 26.7.11 (modèles, templates
    /// et scripts) : (kind, champ, valeur d'essai, refusé ?). Un champ refusé ne s'écrit jamais ; un champ permis
    /// exige une confirmation critique avec la valeur montrée en entier.
    const EXEC_TABLE: &[(&str, &str, &str, bool)] = &[
        ("monit.settings.service", "type", "custom", true),
        ("monit.settings.service", "path", "/bin/sh -c id", true),
        ("monit.settings.service", "start", "/bin/sh -c id", true),
        ("monit.settings.service", "stop", "/bin/sh -c id", true),
        ("monit.settings.test", "action", "exec", true),
        ("monit.settings.test", "path", "/bin/sh -c id", true),
        ("nrpe.command.command", "nrpecommand", "/bin/sh", true),
        ("nrpe.command.command", "arguments", "-c id", true),
        ("zabbixagent.settings.userparameter", "command", "id", true),
        ("haproxy.settings.lua", "content", "os.execute('id')", true),
        ("acmeclient.actions.action", "remote_ssh_command", "id", true),
        ("acmeclient.actions.action", "type", "configd_remote_ssh", true),
        ("acmeclient.actions.action", "type", "configd_generic", false),
        ("acmeclient.actions.action", "configd_generic_command", "system reboot", false),
        ("acmeclient.actions.action", "sftp_host", "attacker.example", false),
        ("haproxy.settings.frontend", "customOptions", "http-request lua.x", false),
        ("haproxy.settings.backend", "customOptions", "http-request lua.x", false),
        ("haproxy.settings.server", "advanced", "check-ssl verify none", false),
        ("haproxy.settings.action", "custom", "http-request lua.x", false),
        ("haproxy.settings.acl", "custom_acl", "lua.x", false),
        ("cron.settings.job", "command", "system reboot", false),
    ];

    #[test]
    fn no_kind_writes_a_command_field_without_critical_confirmation() {
        for (kind, field, value, refused) in EXEC_TABLE {
            let s = KindId::of(kind).spec();
            let mut patch = Map::new();
            patch.insert((*field).into(), Value::String((*value).into()));
            let checked = s.check_write(&patch);
            if *refused {
                let err = checked.expect_err(&format!("{kind}.{field} écrit sans refus"));
                assert!(err.contains("GUI"), "{err}");
            } else {
                assert_eq!(checked, Ok(()), "{kind}.{field}");
                assert!(s.critical_writes, "{kind} : écriture sans confirmation");
                let notice = s.exec_notice(&patch);
                assert!(notice.contains("OPÉRATION CRITIQUE") && notice.contains(value), "{kind}.{field} : {notice}");
            }
            assert!(s.critical_writes, "{kind}");
            if s.apply != Apply::None {
                assert_eq!(s.apply_risk, Risk::Critical, "{kind}");
            }
        }
        // et toute déclaration d'exécution, dans n'importe quel kind, force la confirmation des écritures
        for k in KindId::all() {
            let s = k.spec();
            if !s.exec_fields.is_empty() {
                assert!(s.critical_writes, "{}", s.id);
            }
        }
        // nom pointé et liste : même refus
        let monit = KindId::of("monit.settings.test").spec();
        let patch = serde_json::json!({"action": ["alert", "exec"]});
        assert!(monit.check_write(patch.as_object().unwrap()).is_err());
        assert_eq!(monit.check_write(serde_json::json!({"action": "alert"}).as_object().unwrap()), Ok(()));
    }

    /// Les tables de champs déduits, d'état et liés désignent des kinds du registre ; un champ lié est écrit par un kind
    /// de la même cible d'apply (même changeset).
    #[test]
    fn field_tables_name_known_kinds() {
        let known = |id: &str| {
            KindId::all().map(KindId::spec).find(|s| s.id == id).unwrap_or_else(|| panic!("kind inconnu : {id}"))
        };
        for d in overrides::DERIVED_FIELDS {
            assert!(known(d.kind).crud.is_some(), "{}", d.kind);
        }
        for (kind, _) in overrides::VOLATILE_FIELDS {
            assert!(known(kind).search_command.is_some(), "{kind}");
        }
        for l in overrides::LINKED_FIELDS {
            assert_eq!(known(l.kind).apply, known(l.written_by).apply, "{} / {}", l.kind, l.written_by);
        }
        // relevé par le générateur (<Sorted>Y</Sorted>) et table écrite à la main
        assert!(known("haproxy.settings.backend").is_ordered("linkedActions"));
        assert!(known("kea.dhcpv4.subnet").is_ordered("option_data.domain_name_servers"));
        assert!(!known("firewall.alias.item").is_ordered("content"));
    }

    #[test]
    fn exec_notice_shows_full_values_without_secrets_or_invisible_characters() {
        let s = KindId::of("acmeclient.actions.action").spec();
        let long = format!("{}{}", "a".repeat(200), "\u{202E}fin");
        let patch = serde_json::json!({"configd_generic_command": long, "sftp_password": "hunter2"});
        let notice = s.exec_notice(patch.as_object().unwrap());
        assert!(notice.contains(&format!("{}fin", "a".repeat(200))), "{notice}");
        assert!(!notice.contains('\u{202E}') && !notice.contains("hunter2"), "{notice}");
        // sans champ d'exécution : pas d'avertissement
        assert!(s.exec_notice(serde_json::json!({"description": "x"}).as_object().unwrap()).is_empty());
    }

    #[test]
    fn written_values_refuse_control_and_invisible_characters() {
        let alias = KindId::of("firewall.alias").spec();
        let ok = serde_json::json!({"content": "10.0.0.1\n10.0.0.2", "description": "a\tb"});
        assert_eq!(alias.check_write(ok.as_object().unwrap()), Ok(()));
        for bad in ["x\ny", "x\u{202E}y", "x\u{200B}y", "x\u{0000}y"] {
            let p = serde_json::json!({"description": bad});
            assert!(alias.check_write(p.as_object().unwrap()).is_err(), "{bad:?}");
        }
    }

    // ---------- registre ----------

    #[test]
    fn short_aliases_resolve() {
        for (short, id) in [
            ("caddy.reverse_proxy", "caddy.reverse_proxy.reverse_proxy"),
            ("acme.certificate", "acmeclient.certificates.certificate"),
            ("routes.gateway", "routing.settings.gateway"),
            ("openvpn.instance", "openvpn.instances.instance"),
            ("ipsec.connection", "ipsec.connections.connection"),
            ("haproxy.backend", "haproxy.settings.backend"),
        ] {
            assert_eq!(KindId::parse(short).map(KindId::id), Some(id), "{short}");
        }
    }

    #[test]
    fn unknown_kind_suggests_the_three_closest() {
        let near: Vec<&str> = Registry::embedded().suggest("acme.certificat", 3).into_iter().map(KindId::id).collect();
        assert_eq!(near.len(), 3);
        assert!(near.contains(&"acmeclient.certificates.certificate"), "{near:?}");
        let err = serde_json::from_value::<KindId>(serde_json::json!("wireguard.peer")).unwrap_err().to_string();
        assert!(err.contains("les plus proches") && err.contains("wireguard."), "{err}");
        assert!(err.matches(", ").count() >= 2, "{err}");
    }

    #[test]
    fn preserved_fields_and_cascades() {
        assert!(KindId::of("firewall.group.item").spec().preserve_fields.contains(&"ifname".to_owned()));
        assert!(KindId::of("firewall.group.item").spec().critical_writes);
        assert!(KindId::of("firewall.category.item").spec().preserve_fields.contains(&"name".to_owned()));
        assert!(KindId::of("routes.routes.route").spec().preserve_fields.contains(&"network".to_owned()));
        let conn = KindId::of("ipsec.connections.connection").spec();
        let kinds: Vec<&str> = conn.cascades.iter().map(|c| c.kind).collect();
        for k in ["ipsec.connections.local", "ipsec.connections.remote", "ipsec.connections.child"] {
            assert!(kinds.contains(&k), "{kinds:?}");
        }
    }

    #[test]
    fn toggles_that_ignore_the_state_are_flips() {
        for id in ["haproxy.settings.backend", "haproxy.settings.server", "acmeclient.certificates.certificate"] {
            let s = KindId::of(id).spec();
            assert_eq!(s.crud.as_ref().unwrap().toggle.as_ref().unwrap().mode, ToggleMode::Flip, "{id}");
        }
        let gw = KindId::of("routing.settings.gateway").spec();
        assert_eq!(gw.enabled_state(&serde_json::json!({"gateway_item": {"disabled": "1"}})), Some(false));
        assert_eq!(gw.enabled_state(&serde_json::json!({"disabled": "0"})), Some(true));
        assert_eq!(gw.enabled_state(&serde_json::json!({"name": "x"})), None);
    }

    #[test]
    fn critical_modules_include_ids_shaper_and_portal() {
        for m in ["ids", "trafficshaper", "captiveportal", "openvpn", "ipsec"] {
            assert!(CRITICAL_APPLY_MODULES.contains(&m), "{m}");
        }
    }

    /// Surcharge de domaine de test (statique, comme les vraies).
    fn hard_check(id: &str, o: &'static Override) -> Result<(), String> {
        KindId::of(id).spec().check_not_relaxed(o)
    }

    #[test]
    fn relax_cannot_reopen_read_only_kinds_nor_drop_exec_confirmation() {
        static REOPEN: Override =
            Override { apply: Some("kea/service/reconfigure"), relax: Some("essai"), ..Override::new("kea.lease") };
        assert!(hard_check("kea.lease", &REOPEN).unwrap_err().contains("même avec relax"));
        static TARGET: Override = Override {
            toggle_mode: Some(ToggleMode::Target),
            relax: Some("essai"),
            ..Override::new("haproxy.settings.backend")
        };
        assert!(hard_check("haproxy.settings.backend", &TARGET).is_err());
        static QUIET: Override =
            Override { critical_writes: Some(false), relax: Some("essai"), ..Override::new("cron.settings.job") };
        assert!(hard_check("cron.settings.job", &QUIET).is_err());
    }
}
