//! Surcharges écrites à la main du registre généré (`data/opnsense_models.json`).
//!
//! **Ajouter une surcharge** : une entrée `Override { …, ..Override::new("module.controller.noun") }` dans
//! [`OVERRIDES`]. Seuls les champs donnés changent ; un id inconnu fait échouer la construction du registre
//! (et donc les tests). Pour un type sans contrôleur CRUD généré, ajouter un [`ManualKind`] dans [`MANUAL`].
//! Pour retirer un type, l'ajouter à [`DENIED_KINDS`] (ou son module à [`DENIED_MODULES`]).
//!
//! **Domaines** (pare-feu, DNS/DHCP, système, VPN…) : un fichier `overrides/<domaine>.rs` expose un [`Domain`]
//! (surcharges, kinds manuels, kinds « settings », règles d'actions, contrôle des paramètres d'actions) et
//! s'enregistre par **une ligne** dans [`DOMAINS`]. Ordre de priorité (voir `docs/DESIGN.md`) :
//! 1. tables centrales de ce fichier (`DENIED_*`, [`OVERRIDES`], [`MANUAL`]) et `actions::RULES` ;
//! 2. contributions des domaines, dans l'ordre de [`DOMAINS`] : leurs surcharges s'appliquent après les surcharges
//!    centrales et se cumulent ; une règle d'action de domaine précise une règle centrale ;
//! 3. un domaine **ne peut pas assouplir** une décision centrale : risque d'apply abaissé, confirmation d'écriture
//!    retirée, `apply_none` sur un kind confirmé, règle d'action moins stricte que la règle centrale ou ouvrant un
//!    endpoint exclu du catalogue. La construction du registre échoue (surcharges) ou la règle centrale l'emporte
//!    (actions), sauf exception explicite : champ `relax` renseigné avec sa justification.
use serde_json::{Map, Value};

use super::{
    actions::Rule,
    kinds::{Cascade, KeyGen, Risk, ToggleMode},
};
use crate::opnsense::ApiPath;

mod dns_dhcp;
mod firewall;
pub mod system;
pub mod vpn_plugins;

/// Domaines enregistrés : une ligne par fichier `overrides/<domaine>.rs`.
pub const DOMAINS: &[Domain] = &[firewall::DOMAIN, dns_dhcp::DOMAIN, system::DOMAIN, vpn_plugins::DOMAIN];

/// Contrôle des paramètres d'une action : `None` = action hors du domaine, `Some(Err)` = refus avant confirmation.
pub type BodyCheck = fn(&ApiPath, Option<&Map<String, Value>>) -> Option<Result<(), String>>;

/// Contributions d'un domaine au registre et à la table des actions (champs vides par défaut : `..Domain::new(nom)`).
#[derive(Debug, Clone, Copy)]
pub struct Domain {
    pub name: &'static str,
    /// Surcharges de kinds, appliquées après [`OVERRIDES`] (plusieurs surcharges d'un même kind se cumulent).
    pub overrides: &'static [Override],
    /// Kinds écrits à la main, ajoutés après [`MANUAL`].
    pub manual: &'static [ManualKind],
    /// Kinds « settings » (modèle unique d'un contrôleur, get/update sans uuid).
    pub settings: &'static [SettingsKind],
    /// Règles d'actions : précisent `actions::RULES` sans pouvoir l'assouplir (voir `actions::find_rule`).
    pub rules: &'static [Rule],
    /// Contrôle des paramètres des actions du domaine, avant toute confirmation.
    pub check_body: Option<BodyCheck>,
}

impl Domain {
    pub const fn new(name: &'static str) -> Self {
        Self { name, overrides: &[], manual: &[], settings: &[], rules: &[], check_body: None }
    }
}

/// Toutes les surcharges : fichier central puis domaines (`true` = surcharge de domaine, qui ne peut pas assouplir).
pub fn all_overrides() -> impl Iterator<Item = (&'static Override, bool)> {
    OVERRIDES.iter().map(|o| (o, false)).chain(DOMAINS.iter().flat_map(|d| d.overrides.iter().map(|o| (o, true))))
}

/// Tous les kinds manuels : fichier central puis domaines.
pub fn all_manual() -> impl Iterator<Item = &'static ManualKind> {
    MANUAL.iter().chain(DOMAINS.iter().flat_map(|d| d.manual))
}

/// Kinds « settings » de tous les domaines.
pub fn all_settings() -> impl Iterator<Item = &'static SettingsKind> {
    DOMAINS.iter().flat_map(|d| d.settings)
}

/// Règles d'action des domaines, dans l'ordre de [`DOMAINS`].
pub fn domain_rules() -> impl Iterator<Item = &'static Rule> {
    DOMAINS.iter().flat_map(|d| d.rules)
}

/// Contrôles de paramètres d'actions des domaines.
pub fn body_checks() -> impl Iterator<Item = BodyCheck> {
    DOMAINS.iter().filter_map(|d| d.check_body)
}

/// Kind « settings » : le modèle unique d'un contrôleur (`module/controller/get` et `set` hérités
/// d'ApiMutableModelControllerBase, enveloppe `internalModelName`). Lu par `get` sans uuid (champs pointés,
/// collections résumées), modifié par `update` sans uuid : set partiel, diff, confirmation de l'humain.
#[derive(Debug, Clone, Copy)]
pub struct SettingsKind {
    pub id: &'static str,
    pub aliases: &'static [&'static str],
    pub description: &'static str,
    pub module: &'static str,
    pub controller: &'static str,
    /// `internalModelName` du contrôleur (clé d'enveloppe de get/set).
    pub body_key: &'static str,
    /// `module/controller/command` ou vide.
    pub apply: &'static str,
    /// Risque de l'apply imposé (sinon dérivé du module).
    pub apply_risk: Option<Risk>,
    pub secret_fields: &'static [&'static str],
    pub notes: &'static [&'static str],
}

/// Modules jamais exposés en kinds (comptes, clés d'API, graines TOTP : secrets et lockout).
pub const DENIED_MODULES: &[&str] = &["auth"];

/// Endpoints d'apply (`module/controller/commande`) qui rechargent aussi le filtre pf, vérifiés dans le source
/// d'OPNsense 26.7.11 : `invokeFirewallReload()` vrai (dnsmasq, portail captif, IPsec : `filter reload skip_alias`),
/// `filter reload` explicite (alias, groupes, affectations d'interfaces), Tor (`reconfigure` → `start` → reload),
/// WireGuard (rechargement si une instance est recréée), routes et passerelles (`rc.routing_configure` →
/// `filter_configure_sync`). Le proxy n'en fait pas partie (`invokeFirewallReload` non surchargé).
pub const RELOADS_FILTER_APPLY: &[&str] = &[
    "firewall/alias/reconfigure",
    "firewall/group/reconfigure",
    "dnsmasq/service/reconfigure",
    "captiveportal/service/reconfigure",
    "ipsec/service/reconfigure",
    "interfaces/assignment/reconfigure",
    "tor/service/reconfigure",
    "wireguard/service/reconfigure",
    "routes/routes/reconfigure",
    "routing/settings/reconfigure",
    "routing/group_settings/reconfigure",
];

/// Kinds générés retirés du registre.
pub const DENIED_KINDS: &[&str] = &[
    // jetons d'API Telegraf : le type ne porte qu'un secret
    "telegraf.key.key",
];

/// Surcharge d'un kind généré ou manuel. `None` / vide = valeur dérivée inchangée.
#[derive(Debug, Clone, Copy)]
pub struct Override {
    pub id: &'static str,
    /// Noms supplémentaires acceptés (ids historiques).
    pub aliases: &'static [&'static str],
    pub description: Option<&'static str>,
    /// Risque de l'apply (`Critical` = confirmation renforcée).
    pub apply_risk: Option<Risk>,
    /// create/update/toggle demandent une confirmation.
    pub critical_writes: Option<bool>,
    pub separators: &'static [(&'static str, &'static str)],
    pub secret_fields: &'static [&'static str],
    /// Recherche mêlant des lignes générées par OPNsense (lecture seule, paramètre `scope`).
    pub system_rows: bool,
    pub toggle_mode: Option<ToggleMode>,
    pub cascade: Option<Cascade>,
    pub preserve_fields: &'static [&'static str],
    /// Retire create/update/delete/toggle/apply.
    pub read_only: bool,
    /// L'écriture est effective sans apply.
    pub apply_none: bool,
    /// Endpoint d'application `module/controller/command` à la place de celui détecté (confirmé comme tout apply).
    pub apply: Option<&'static str>,
    pub notes: &'static [&'static str],
    /// Exception explicite (surcharge de domaine seulement) : justification qui autorise à assouplir une décision
    /// centrale (risque d'apply abaissé, confirmation retirée, `apply_none`).
    pub relax: Option<&'static str>,
    /// Génération de clé par l'API (déclencheur `<generate>`, toujours confirmée).
    pub keygen: Option<KeyGen>,
}

impl Override {
    pub const fn new(id: &'static str) -> Self {
        Self {
            id,
            aliases: &[],
            description: None,
            apply_risk: None,
            critical_writes: None,
            separators: &[],
            secret_fields: &[],
            system_rows: false,
            toggle_mode: None,
            cascade: None,
            preserve_fields: &[],
            read_only: false,
            apply_none: false,
            apply: None,
            notes: &[],
            relax: None,
            keygen: None,
        }
    }
}

const SAFE_DELETE: &[&str] =
    &["suppression refusée par OPNsense si l'objet est encore référencé (SafeDelete) ; pas d'action toggle"];

pub const OVERRIDES: &[Override] = &[
    // ---- ids historiques ----
    Override {
        aliases: &["kea.subnet"],
        description: Some("Sous-réseaux DHCPv4 Kea (pools, options)"),
        // reconfigure de Kea = arrêt/redémarrage complet : un sous-réseau modifié coupe le DHCP de tout un réseau
        critical_writes: Some(true),
        ..Override::new("kea.dhcpv4.subnet")
    },
    Override {
        aliases: &["kea.reservation"],
        description: Some("Réservations DHCPv4 Kea (MAC → IP, hostname, description)"),
        ..Override::new("kea.dhcpv4.reservation")
    },
    Override {
        aliases: &["unbound.host_override"],
        description: Some("Surcharges d'hôtes Unbound (A/AAAA/MX)"),
        cascade: Some(Cascade { kind: "unbound.settings.host_alias", field: "host" }),
        ..Override::new("unbound.settings.host_override")
    },
    Override {
        aliases: &["unbound.host_alias"],
        description: Some("Alias de surcharges d'hôtes Unbound"),
        ..Override::new("unbound.settings.host_alias")
    },
    Override {
        aliases: &["wireguard.client"],
        description: Some("Pairs WireGuard (clés, PSK, allowed IPs, keepalive)"),
        // setClientAction repart de servers=[] si le champ est absent : le pair serait détaché de ses instances.
        preserve_fields: &["servers"],
        ..Override::new("wireguard.client.client")
    },
    Override {
        aliases: &["wireguard.server"],
        description: Some("Instances WireGuard locales (interfaces wg)"),
        critical_writes: Some(true),
        ..Override::new("wireguard.server.server")
    },
    // ---- DNS ----
    Override { aliases: &["unbound.forward"], ..Override::new("unbound.settings.forward") },
    Override {
        aliases: &["unbound.acl"],
        // une ACL deny/refuse sur le LAN coupe le DNS de tout un réseau
        critical_writes: Some(true),
        ..Override::new("unbound.settings.acl")
    },
    Override { aliases: &["unbound.dnsbl"], ..Override::new("unbound.settings.dnsbl") },
    Override { aliases: &["dnsmasq.host"], notes: SAFE_DELETE, ..Override::new("dnsmasq.settings.host") },
    Override { aliases: &["dnsmasq.domain"], notes: SAFE_DELETE, ..Override::new("dnsmasq.settings.domain") },
    Override {
        aliases: &["dnsmasq.range"],
        critical_writes: Some(true),
        notes: SAFE_DELETE,
        ..Override::new("dnsmasq.settings.range")
    },
    Override { aliases: &["dnsmasq.option"], notes: SAFE_DELETE, ..Override::new("dnsmasq.settings.option") },
    Override { aliases: &["dnsmasq.tag"], notes: SAFE_DELETE, ..Override::new("dnsmasq.settings.tag") },
    Override { aliases: &["dnsmasq.boot"], notes: SAFE_DELETE, ..Override::new("dnsmasq.settings.boot") },
    // ---- DHCP ----
    Override { aliases: &["kea.option"], ..Override::new("kea.dhcpv4.option") },
    Override {
        aliases: &["kea.peer"],
        // pair HA mal configuré : DHCP en double ou absent
        critical_writes: Some(true),
        ..Override::new("kea.dhcpv4.peer")
    },
    Override { aliases: &["kea.subnet6"], critical_writes: Some(true), ..Override::new("kea.dhcpv6.subnet") },
    Override { aliases: &["kea.reservation6"], ..Override::new("kea.dhcpv6.reservation") },
    // ---- routage ----
    Override { aliases: &["routes.static"], ..Override::new("routes.routes.route") },
    Override { aliases: &["routing.gateway"], ..Override::new("routing.settings.gateway") },
    // ---- divers ----
    Override { aliases: &["cron.job"], ..Override::new("cron.settings.job") },
    Override { aliases: &["syslog.destination"], ..Override::new("syslog.settings.destination") },
];

/// CRUD d'un [`ManualKind`] (chaîne vide = action absente).
#[derive(Debug, Clone, Copy)]
pub struct ManualCrud {
    pub body_key: &'static str,
    pub get: &'static str,
    pub add: &'static str,
    pub set: &'static str,
    pub del: &'static str,
    pub toggle: &'static str,
    pub toggle_mode: ToggleMode,
}

/// Type écrit à la main : lecture seule sans contrôleur CRUD, ou routé par `__call` (invisible du générateur).
#[derive(Debug, Clone, Copy)]
pub struct ManualKind {
    pub id: &'static str,
    pub aliases: &'static [&'static str],
    pub description: &'static str,
    pub module: &'static str,
    pub controller: &'static str,
    pub search: &'static str,
    pub crud: Option<ManualCrud>,
    /// `module/controller/command` ou vide.
    pub apply: &'static str,
    pub apply_is_filter: bool,
    pub separators: &'static [(&'static str, &'static str)],
    pub secret_fields: &'static [&'static str],
}

const fn read_only(
    id: &'static str,
    aliases: &'static [&'static str],
    description: &'static str,
    module: &'static str,
    controller: &'static str,
) -> ManualKind {
    ManualKind {
        id,
        aliases,
        description,
        module,
        controller,
        search: "search",
        crud: None,
        apply: "",
        apply_is_filter: false,
        separators: &[],
        secret_fields: &[],
    }
}

pub const MANUAL: &[ManualKind] = &[
    read_only("kea.leases4.lease", &["kea.lease"], "Baux DHCPv4 Kea actifs (lecture seule)", "kea", "leases4"),
    read_only("kea.leases6.lease", &["kea.lease6"], "Baux DHCPv6 Kea actifs (lecture seule)", "kea", "leases6"),
    read_only(
        "dnsmasq.leases.lease",
        &["dnsmasq.lease"],
        "Baux DHCP dnsmasq actifs (lecture seule)",
        "dnsmasq",
        "leases",
    ),
    read_only(
        "core.service.service",
        &["core.service"],
        "Services système (état running) ; pilotage via service_control",
        "core",
        "service",
    ),
    // SettingsController::__call : les *_dot sont les *Forward avec type=dot (DNS over TLS).
    ManualKind {
        id: "unbound.settings.dot",
        aliases: &["unbound.dot"],
        description: "Forwarders DNS-over-TLS Unbound",
        module: "unbound",
        controller: "settings",
        search: "search_dot",
        crud: Some(ManualCrud {
            body_key: "dot",
            get: "get_dot",
            add: "add_dot",
            set: "set_dot",
            del: "del_dot",
            toggle: "toggle_dot",
            toggle_mode: ToggleMode::Target,
        }),
        apply: "unbound/service/reconfigure",
        apply_is_filter: false,
        separators: &[],
        secret_fields: &[],
    },
];
