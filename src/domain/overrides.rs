//! Surcharges écrites à la main du registre généré (`data/opnsense_models.json`).
//!
//! **Ajouter une surcharge** : une entrée `Override { …, ..Override::new("module.controller.noun") }` dans
//! [`OVERRIDES`]. Seuls les champs donnés changent ; un id inconnu fait échouer la construction du registre
//! (et donc les tests). Pour un type sans contrôleur CRUD généré, ajouter un [`ManualKind`] dans [`MANUAL`].
//! Pour retirer un type, l'ajouter à [`DENIED_KINDS`] (ou son module à [`DENIED_MODULES`]).
use super::{
    actions::Rule,
    kinds::{Cascade, Risk, ToggleMode},
};

pub mod system;

/// Tables d'un domaine (fichier `overrides/<domaine>.rs`) : surcharges, kinds manuels, kinds « settings » et
/// règles d'action. Chaque domaine s'enregistre par une ligne dans [`DOMAINS`].
#[derive(Debug, Clone, Copy)]
pub struct Domain {
    pub name: &'static str,
    pub overrides: &'static [Override],
    pub manual: &'static [ManualKind],
    pub settings: &'static [SettingsKind],
    /// Règles de l'outil `action`, consultées avant la table générale (`actions::RULES`).
    pub rules: &'static [Rule],
}

/// Domaines enregistrés (une ligne par fichier `overrides/<domaine>.rs`).
pub const DOMAINS: &[&Domain] = &[&system::DOMAIN];

/// Surcharges de la table centrale puis des domaines.
pub fn all_overrides() -> impl Iterator<Item = &'static Override> {
    OVERRIDES.iter().chain(DOMAINS.iter().flat_map(|d| d.overrides.iter()))
}

/// Kinds manuels de la table centrale puis des domaines.
pub fn all_manual() -> impl Iterator<Item = &'static ManualKind> {
    MANUAL.iter().chain(DOMAINS.iter().flat_map(|d| d.manual.iter()))
}

/// Kinds « settings » de tous les domaines.
pub fn all_settings() -> impl Iterator<Item = &'static SettingsKind> {
    DOMAINS.iter().flat_map(|d| d.settings.iter())
}

/// Règles d'action des domaines (prioritaires sur `actions::RULES`).
pub fn domain_rules() -> impl Iterator<Item = &'static Rule> {
    DOMAINS.iter().flat_map(|d| d.rules.iter())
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
    pub notes: &'static [&'static str],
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
            notes: &[],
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
    Override {
        aliases: &["firewall.alias"],
        description: Some("Alias du pare-feu (hôtes, réseaux, ports, URL tables)"),
        separators: &[("content", "\n")],
        notes: &["apply recharge les tables pf en direct : un alias vidé peut couper l'accès d'administration"],
        ..Override::new("firewall.alias.item")
    },
    Override {
        aliases: &["firewall.rule"],
        description: Some("Règles de filtrage MVC (Firewall > Rules [new] / Automation)"),
        system_rows: true,
        ..Override::new("firewall.filter.rule")
    },
    // ---- NAT : même rechargement pf que le filtre, règles automatiques en lecture seule ----
    Override {
        aliases: &["firewall.d_nat", "firewall.port_forward"],
        description: Some("NAT de destination (port-forward)"),
        system_rows: true,
        critical_writes: Some(true),
        toggle_mode: Some(ToggleMode::Inverted),
        notes: &[
            "expose des services internes : vérifier qu'aucune règle ne masque la WebGUI ou SSH sur le WAN",
            "apply recharge tout le pare-feu (règles, NAT, alias en attente)",
        ],
        ..Override::new("firewall.d_nat.rule")
    },
    Override {
        aliases: &["firewall.source_nat", "firewall.outbound_nat"],
        description: Some("NAT sortant (règles manuelles ; ignorées en mode automatique)"),
        system_rows: true,
        critical_writes: Some(true),
        notes: &[
            "désactiver la règle LAN→WAN coupe l'accès Internet ; le mode se lit par api_get firewall/source_nat/get",
        ],
        ..Override::new("firewall.source_nat.rule")
    },
    Override {
        aliases: &["firewall.one_to_one"],
        description: Some("NAT 1:1"),
        system_rows: true,
        ..Override::new("firewall.one_to_one.rule")
    },
    Override {
        aliases: &["firewall.npt"],
        description: Some("NAT IPv6 (NPTv6)"),
        ..Override::new("firewall.npt.rule")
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
    Override { aliases: &["firewall.category"], ..Override::new("firewall.category.item") },
    Override { aliases: &["firewall.group"], ..Override::new("firewall.group.item") },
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
