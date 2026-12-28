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
//!    retirée, `apply_none` sur un kind confirmé, règle d'action moins stricte que la règle centrale ou que le défaut
//!    du module (critique pour pare-feu, interfaces, routes, VPN…), ou ouvrant un endpoint exclu du catalogue. La
//!    construction du registre échoue (surcharges) ou la règle la plus stricte l'emporte (actions), sauf exception
//!    explicite : champ `relax` renseigné avec sa justification ;
//! 4. **jamais**, même avec `relax` : rouvrir un kind en lecture seule, retirer un champ secret, déclarer « à état »
//!    un toggle qui ne fait que basculer, retirer la confirmation d'un kind qui exécute des commandes
//!    ([`ExecField`]).
//!
//! **Exécution de commandes** (Monit, NRPE, Zabbix, HAProxy Lua, automatisations ACME, cron) : les champs concernés
//! sont déclarés ici ([`ExecField`]) ; une commande ou du code arbitraire est refusé avant toute confirmation (à
//! saisir dans la GUI), une action configd ou des options brutes sont confirmées en critique avec la valeur affichée
//! en entier. Les mêmes champs sont refusés dans le corps de l'outil `action` (`set` global d'un module).
use serde_json::{Map, Value};

use super::{
    actions::Rule,
    kinds::{Cascade, ExecField, KeyGen, Risk, ToggleMode},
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
/// `filter_configure_sync`), réglages globaux des interfaces (`interface settings configure` → `pluginctl -c
/// networking_reload` → `filter_configure`), Tayga (`reconfigure` = `stop` puis `start` →
/// `rc.routing_configure`). Le proxy n'en fait pas partie (`invokeFirewallReload` non surchargé).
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
    "interfaces/settings/reconfigure",
    "tayga/service/reconfigure",
];

/// Actions (outil `action`, hors apply des kinds) qui rechargent aussi le filtre pf, vérifiées dans le source
/// d'OPNsense 26.7.11 : Tor `start`/`restart` (`configdRun('filter reload')`), FTP proxy `reload` (`callBackend('reload')`
/// → `filter reload`), signature ACME (validations HTTP et TLS-ALPN : `pfctl -f` d'une ancre puis `filter reload` au
/// nettoyage), CrowdSec `reconfigure` (`reconfigure.sh` → `configctl filter reload`), WireGuard `start`/`restart`
/// (`wg-service-control.php` : rechargement si une instance est recréée), Tayga `start`/`restart`
/// (`rc.routing_configure` → `filter_configure_sync`). Les écritures pare-feu en attente y seraient chargées sans
/// contrôle : action critique, refusée tant qu'elles existent, contrôle anti-lockout et sonde de l'API.
pub const RELOADS_FILTER_ACTIONS: &[&str] = &[
    "tor/service/start",
    "tor/service/restart",
    "ftpproxy/service/reload",
    "acmeclient/certificates/sign",
    "acmeclient/service/signallcerts",
    "crowdsec/service/reconfigure",
    "wireguard/service/start",
    "wireguard/service/restart",
    "tayga/service/start",
    "tayga/service/restart",
];

/// Services dont `start` et `restart` par `service_control` (`core/service/{start,restart}/{nom}`, commandes
/// `configd` déclarées par `*_services()`) rechargent aussi le filtre pf, vérifiés dans le source d'OPNsense
/// 26.7.11 : WireGuard (`wireguard start|restart` → `wg-service-control.php` → `filter reload` quand l'instance est
/// recréée), Tayga (`tayga start|restart` → `rc.routing_configure` → `filter_configure_sync`), OpenVPN (instances
/// historiques : `openvpn_configure_single` → `filter reload`). Contrôlés comme les actions qui rechargent pf.
pub const RELOADS_FILTER_SERVICES: &[&str] = &["wireguard", "tayga", "openvpn"];

/// Champ en écriture seule (`UpdateOnlyTextField` d'OPNsense) : relu toujours vide (`__toString` renvoie ""), et
/// une valeur vide envoyée est ignorée (`setValue`). Une pre-image n'en contient donc jamais la valeur : un rollback
/// ne peut ni le restaurer ni recréer l'objet s'il est requis (`required`).
#[derive(Debug, Clone, Copy)]
pub struct WriteOnlyField {
    pub kind: &'static str,
    pub field: &'static str,
    /// `Required=Y` dans le modèle : l'objet ne peut pas être recréé sans le secret.
    pub required: bool,
}

/// Champs en écriture seule des kinds exposés, relevés dans les modèles d'OPNsense 26.7.11 (Caddy.xml, DynDNS.xml ;
/// les autres `UpdateOnlyTextField` des plugins ne sont pas exposés en kinds).
pub const WRITE_ONLY_FIELDS: &[WriteOnlyField] = &[
    WriteOnlyField { kind: "caddy.reverse_proxy.basic_auth", field: "basicauthpass", required: true },
    WriteOnlyField { kind: "dyndns.accounts.item", field: "password", required: false },
];

/// Champ déduit par OPNsense d'autres objets, présent dans la lecture d'un kind mais jamais écrit par lui : refusé à
/// l'écriture (`KindSpec::check_write`) et retiré des corps rejoués par un rollback.
#[derive(Debug, Clone, Copy)]
pub struct DerivedField {
    pub kind: &'static str,
    pub field: &'static str,
    /// Ce qu'il faut écrire à la place.
    pub instead: &'static str,
}

/// Champs déduits, relevés dans le source d'OPNsense 26.7.11.
pub const DERIVED_FIELDS: &[DerivedField] = &[
    // AliasReflector::setValue crée et supprime réellement les objets alias, sans confirmation ni pre-image.
    DerivedField {
        kind: "unbound.settings.host_override",
        field: "aliases",
        instead: "créer, modifier ou supprimer les alias avec unbound.host_alias (host = uuid de l'override)",
    },
    // ConnnectionField : sélecteurs de trafic des enfants, relus seulement.
    DerivedField {
        kind: "ipsec.connections.connection",
        field: "local_ts",
        instead: "écrire local_ts de l'objet ipsec.child rattaché",
    },
    DerivedField {
        kind: "ipsec.connections.connection",
        field: "remote_ts",
        instead: "écrire remote_ts de l'objet ipsec.child rattaché",
    },
    // VipSettingsController : l'adresse est lue et écrite par `network`, qui l'emporte sur ces deux champs.
    DerivedField {
        kind: "interfaces.vip_settings.item",
        field: "subnet",
        instead: "écrire network (adresse/préfixe, ex. 10.0.0.5/24)",
    },
    DerivedField {
        kind: "interfaces.vip_settings.item",
        field: "subnet_bits",
        instead: "écrire network (adresse/préfixe, ex. 10.0.0.5/24)",
    },
];

/// Colonnes d'état ajoutées par la recherche d'un kind, recalculées en direct (latence d'une passerelle, état d'un
/// service, statistiques…) : exclues de l'empreinte, en plus des champs volatils de tous les kinds
/// (`fingerprint::is_volatile`). Déclarées par kind : ailleurs, `status` ou `source` sont de la configuration. Relevé
/// dans les `search*Action` et les champs `volatile="true"` d'OPNsense 26.7.11.
pub const VOLATILE_FIELDS: &[(&str, &[&str])] = &[
    // `defaultgw` : passerelle par défaut active ; la valeur configurée est rendue dans `upstream`.
    ("routing.settings.gateway", &["delay", "stddev", "loss", "status", "label_class", "defaultgw"]),
    // `gateways` : états des membres ; les membres configurés sont dans item, item2…
    ("routing.group_settings.gateway_group", &["gateways"]),
    ("dhcrelay.settings.relay", &["status"]),
    ("udpbroadcastrelay.settings.relay", &["status"]),
    ("dyndns.accounts.item", &["current_ip", "current_mtime"]),
    // Règles et NAT : `alias_meta_*` (description et résumé des alias, libellés des interfaces) et `category_colors`
    // (nom et couleur des catégories) sont ajoutés pour l'affichage ; `prio_group` (`volatile="true"`) est déduit de
    // l'interface et de ses groupes. Modifier un alias, une catégorie ou un groupe ne modifie pas les règles qui les
    // citent.
    (
        "firewall.filter.rule",
        &[
            "alias_meta_source_net",
            "alias_meta_source_port",
            "alias_meta_destination_net",
            "alias_meta_destination_port",
            "category_colors",
            "prio_group",
        ],
    ),
    (
        "firewall.d_nat.rule",
        &[
            "alias_meta_source.network",
            "alias_meta_source.port",
            "alias_meta_destination.network",
            "alias_meta_destination.port",
            "alias_meta_target",
            "alias_meta_local-port",
            "category_colors",
            "prio_group",
        ],
    ),
    (
        "firewall.source_nat.rule",
        &[
            "alias_meta_source_net",
            "alias_meta_source_port",
            "alias_meta_destination_net",
            "alias_meta_destination_port",
            "alias_meta_target",
            "alias_meta_target_port",
            "category_colors",
            "prio_group",
        ],
    ),
    (
        "firewall.one_to_one.rule",
        &["alias_meta_source_net", "alias_meta_destination_net", "category_colors", "prio_group"],
    ),
    ("firewall.npt.rule", &["category_colors", "prio_group"]),
    // libellé et origine de la règle installée, relus à chaque recherche (mise à jour quotidienne des règles)
    ("ids.settings.policy_rule", &["msg", "source"]),
];

/// Champ de la ligne de recherche d'un kind qui change quand un **autre** kind de la même cible d'apply est écrit :
/// une différence limitée à ces champs n'est pas une dérive quand nous avons écrit dans cet autre kind.
#[derive(Debug, Clone, Copy)]
pub struct LinkedField {
    pub kind: &'static str,
    pub field: &'static str,
    /// Kind dont une écriture change ce champ.
    pub written_by: &'static str,
}

const fn linked(kind: &'static str, field: &'static str, written_by: &'static str) -> LinkedField {
    LinkedField { kind, field, written_by }
}

/// Champs liés, relevés dans le source d'OPNsense 26.7.11.
pub const LINKED_FIELDS: &[LinkedField] = &[
    linked("unbound.settings.host_override", "aliases", "unbound.settings.host_alias"),
    linked("unbound.settings.host_override", "_children", "unbound.settings.host_alias"),
    // setClientAction et delClientAction réécrivent `peers` des instances ; `servers` d'un pair en est le reflet.
    linked("wireguard.server.server", "peers", "wireguard.client.client"),
    linked("wireguard.client.client", "servers", "wireguard.server.server"),
    linked("ipsec.connections.connection", "local_ts", "ipsec.connections.child"),
    linked("ipsec.connections.connection", "remote_ts", "ipsec.connections.child"),
];

/// Listes dont l'ordre a un sens et que le générateur ne peut pas reconnaître (`AsList` ne le dit pas), ajoutées aux
/// relations `<Sorted>` de `ordered_fields` : serveurs essayés dans l'ordre, suffixes de recherche, première adresse
/// d'une interface. Ailleurs, deux listes de mêmes éléments sont égales pour les contrôles après écriture.
pub const ORDERED_FIELDS: &[(&str, &[&str])] = &[
    (
        "kea.dhcpv4.subnet",
        &[
            "option_data.domain_name_servers",
            "option_data.domain_search",
            "option_data.routers",
            "option_data.ntp_servers",
            "option_data.time_servers",
        ],
    ),
    (
        "kea.dhcpv4.reservation",
        &[
            "option_data.domain_name_servers",
            "option_data.domain_search",
            "option_data.routers",
            "option_data.ntp_servers",
            "option_data.time_servers",
        ],
    ),
    ("kea.dhcpv6.subnet", &["option_data.dns_servers", "option_data.domain_search"]),
    ("kea.dhcpv6.reservation", &["domain_search"]),
    ("radvd.settings.entry", &["RDNSS", "DNSSL"]),
    ("openvpn.instances.instance", &["remote", "dns_servers", "dns_domain", "dns_domain_search", "ntp_servers"]),
    (
        "openvpn.client_overwrites.cso",
        &["dns_servers", "dns_domain", "dns_domain_search", "ntp_servers", "wins_servers"],
    ),
    ("wireguard.server.server", &["dns", "tunneladdress"]),
    ("ipsec.connections.connection", &["remote_addrs"]),
    ("ipsec.pools.pool", &["dns"]),
    ("haproxy.settings.resolver", &["nameservers"]),
    ("nginx.settings.location", &["index"]),
    ("freeradius.dhcp.dhcp", &["dns"]),
    ("freeradius.proxy.homeserverpool", &["homeservers"]),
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
    /// Kinds supprimés avec l'objet (cumulés d'une surcharge à l'autre).
    pub cascades: &'static [Cascade],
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
    /// Champs qui font exécuter une commande : refusés ou confirmés en critique (cumulés, jamais retirés).
    pub exec_fields: &'static [ExecField],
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
            cascades: &[],
            preserve_fields: &[],
            read_only: false,
            apply_none: false,
            apply: None,
            notes: &[],
            relax: None,
            keygen: None,
            exec_fields: &[],
        }
    }
}

/// Champs d'exécution des modules sans kind exposé, refusés dans le corps de l'outil `action` (module, champ).
pub const ACTION_EXEC_FIELDS: &[(&str, ExecField)] = &[(
    "relayd",
    ExecField::forbidden("path", "script de contrôle d'une table exécuté par relayd (contrôle de type script)"),
)];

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
        cascades: &[Cascade { kind: "unbound.settings.host_alias", field: "host" }],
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
    // ---- alias courts (plugins et cas courants) ----
    Override { aliases: &["routes.gateway"], ..Override::new("routing.settings.gateway") },
    Override { aliases: &["routes.gateway_group"], ..Override::new("routing.group_settings.gateway_group") },
    Override { aliases: &["routes.route"], ..Override::new("routes.routes.route") },
    Override { aliases: &["openvpn.instance"], ..Override::new("openvpn.instances.instance") },
    Override { aliases: &["openvpn.static_key"], ..Override::new("openvpn.instances.static_key") },
    Override { aliases: &["openvpn.cso"], ..Override::new("openvpn.client_overwrites.cso") },
    Override { aliases: &["ipsec.connection"], ..Override::new("ipsec.connections.connection") },
    Override { aliases: &["ipsec.local"], ..Override::new("ipsec.connections.local") },
    Override { aliases: &["ipsec.remote"], ..Override::new("ipsec.connections.remote") },
    Override { aliases: &["ipsec.child"], ..Override::new("ipsec.connections.child") },
    Override { aliases: &["ipsec.psk"], ..Override::new("ipsec.pre_shared_keys.item") },
    Override { aliases: &["ipsec.key_pair"], ..Override::new("ipsec.key_pairs.item") },
    Override { aliases: &["ipsec.pool"], ..Override::new("ipsec.pools.pool") },
    Override { aliases: &["ipsec.vti"], ..Override::new("ipsec.vti.vti") },
    Override {
        aliases: &["caddy.reverse_proxy", "caddy.domain"],
        ..Override::new("caddy.reverse_proxy.reverse_proxy")
    },
    Override { aliases: &["caddy.handle"], ..Override::new("caddy.reverse_proxy.handle") },
    Override { aliases: &["caddy.subdomain"], ..Override::new("caddy.reverse_proxy.subdomain") },
    Override { aliases: &["caddy.basic_auth"], ..Override::new("caddy.reverse_proxy.basic_auth") },
    Override { aliases: &["caddy.header"], ..Override::new("caddy.reverse_proxy.header") },
    Override { aliases: &["caddy.access_list"], ..Override::new("caddy.reverse_proxy.access_list") },
    Override { aliases: &["caddy.layer4"], ..Override::new("caddy.reverse_proxy.layer4") },
    Override {
        aliases: &["acme.certificate", "acmeclient.certificate"],
        ..Override::new("acmeclient.certificates.certificate")
    },
    Override { aliases: &["acme.account", "acmeclient.account"], ..Override::new("acmeclient.accounts.account") },
    Override {
        aliases: &["acme.validation", "acmeclient.validation"],
        ..Override::new("acmeclient.validations.validation")
    },
    Override { aliases: &["acme.action", "acmeclient.action"], ..Override::new("acmeclient.actions.action") },
    Override { aliases: &["haproxy.frontend"], ..Override::new("haproxy.settings.frontend") },
    Override { aliases: &["haproxy.backend"], ..Override::new("haproxy.settings.backend") },
    Override { aliases: &["haproxy.server"], ..Override::new("haproxy.settings.server") },
    Override { aliases: &["haproxy.acl"], ..Override::new("haproxy.settings.acl") },
    Override { aliases: &["haproxy.action"], ..Override::new("haproxy.settings.action") },
    Override { aliases: &["haproxy.healthcheck"], ..Override::new("haproxy.settings.healthcheck") },
    Override { aliases: &["haproxy.user"], ..Override::new("haproxy.settings.user") },
    Override { aliases: &["haproxy.group"], ..Override::new("haproxy.settings.group") },
    Override { aliases: &["haproxy.lua"], ..Override::new("haproxy.settings.lua") },
    Override { aliases: &["nginx.location"], ..Override::new("nginx.settings.location") },
    Override { aliases: &["nginx.httpserver"], ..Override::new("nginx.settings.httpserver") },
    Override { aliases: &["nginx.upstream"], ..Override::new("nginx.settings.upstream") },
    Override { aliases: &["nginx.upstreamserver"], ..Override::new("nginx.settings.upstreamserver") },
    Override { aliases: &["nginx.streamserver"], ..Override::new("nginx.settings.streamserver") },
    Override { aliases: &["frr.bgp.neighbor", "bgp.neighbor"], ..Override::new("quagga.bgp.neighbor") },
    Override { aliases: &["frr.ospf.area"], ..Override::new("quagga.ospfsettings.area") },
    Override { aliases: &["frr.ospf.interface"], ..Override::new("quagga.ospfsettings.interface") },
    Override { aliases: &["frr.ospf.network"], ..Override::new("quagga.ospfsettings.network") },
    Override { aliases: &["frr.static.route"], ..Override::new("quagga.static.route") },
    Override { aliases: &["tailscale.subnet"], ..Override::new("tailscale.settings.subnet") },
    Override { aliases: &["zerotier.network"], ..Override::new("zerotier.network.network") },
    // ---- secrets que ni le type de champ ni le nom ne trahissent (TextField), vérifiés dans les formulaires ----
    Override {
        // « API Key » (namecheap, dnsexit), « API Password » (netcup), « KAS Authdata » (type password du formulaire)
        secret_fields: &["dns_namecheap_api", "dns_dnsexit_api", "dns_kas_authdata", "dns_netcup_pw"],
        ..Override::new("acmeclient.validations.validation")
    },
    Override {
        // cookie d'authentification client d'un service onion (secret partagé)
        secret_fields: &["auth_cookie"],
        ..Override::new("tor.general.hidservauth")
    },
    // ---- exécution de commandes (P0, vérifié dans le source 26.7.11) ----
    // Monit tourne en root : « check program … with path "{{path}}" », « start/stop program = … »,
    // « if … then exec {{test.path}} » (template OPNsense/Monit/monitrc).
    Override {
        exec_fields: &[
            ExecField::values("type", &["custom"], "type custom = « check program » : Monit exécute path en root"),
            ExecField::forbidden("path", "programme exécuté en root par Monit pour le type custom"),
            ExecField::forbidden("start", "commande de démarrage exécutée en root par Monit"),
            ExecField::forbidden("stop", "commande d'arrêt exécutée en root par Monit"),
        ],
        notes: &["type custom, path, start et stop (commandes exécutées en root par Monit) : à saisir dans la GUI"],
        ..Override::new("monit.settings.service")
    },
    Override {
        exec_fields: &[
            ExecField::values("action", &["exec"], "action exec : Monit exécute path en root quand le test échoue"),
            ExecField::forbidden("path", "commande exécutée en root par Monit (action exec)"),
        ],
        notes: &["action exec et path (commande exécutée en root) : à saisir dans la GUI"],
        ..Override::new("monit.settings.test")
    },
    Override {
        exec_fields: &[
            ExecField::forbidden("nrpecommand", "commande exécutée par l'agent NRPE à la demande du serveur Nagios"),
            ExecField::forbidden("arguments", "arguments de la commande exécutée par l'agent NRPE"),
        ],
        notes: &["commandes NRPE : création et modification réservées à la GUI (exécution de commandes)"],
        ..Override::new("nrpe.command.command")
    },
    Override {
        exec_fields: &[ExecField::forbidden(
            "command",
            "UserParameter : commande shell exécutée par l'agent Zabbix à chaque collecte",
        )],
        notes: &["UserParameter (commande shell) : création et modification réservées à la GUI"],
        ..Override::new("zabbixagent.settings.userparameter")
    },
    Override {
        exec_fields: &[ExecField::forbidden(
            "content",
            "script Lua chargé par HAProxy (io.popen, os.execute : exécution de commandes)",
        )],
        notes: &["contenu des scripts Lua réservé à la GUI (exécution de code par HAProxy)"],
        ..Override::new("haproxy.settings.lua")
    },
    Override {
        exec_fields: &[
            ExecField::critical("customOptions", "lignes brutes injectées dans la configuration HAProxy"),
            ExecField::critical("ssl_customOptions", "options brutes injectées dans les lignes bind de HAProxy"),
        ],
        ..Override::new("haproxy.settings.frontend")
    },
    Override {
        exec_fields: &[ExecField::critical(
            "customOptions",
            "lignes brutes injectées dans la configuration HAProxy (external-check…)",
        )],
        ..Override::new("haproxy.settings.backend")
    },
    Override {
        exec_fields: &[ExecField::critical("advanced", "options brutes injectées dans la ligne server de HAProxy")],
        ..Override::new("haproxy.settings.server")
    },
    Override {
        exec_fields: &[ExecField::critical("custom", "règle brute injectée dans la configuration HAProxy")],
        ..Override::new("haproxy.settings.action")
    },
    Override {
        exec_fields: &[ExecField::critical("custom_acl", "condition brute injectée dans la configuration HAProxy")],
        ..Override::new("haproxy.settings.acl")
    },
    Override {
        exec_fields: &[
            ExecField::forbidden("remote_ssh_command", "commande shell exécutée par SSH sur un hôte distant"),
            ExecField::values(
                "type",
                &["configd_remote_ssh"],
                "commande SSH distante (remote_ssh_command) exécutée après chaque émission",
            ),
            ExecField::critical(
                "type",
                "automatisation exécutée après chaque émission (envoi du certificat et de sa clé)",
            ),
            ExecField::critical("configd", "action configd exécutée en root après chaque émission"),
            ExecField::critical("configd_generic_command", "action configd exécutée en root après chaque émission"),
            ExecField::critical("sftp_host", "hôte qui reçoit le certificat et sa clé privée"),
            ExecField::critical("remote_ssh_host", "hôte joint par SSH avec l'identité du pare-feu"),
        ],
        notes: &[
            "automatisations : action configd ou envoi du certificat et de sa clé vers un hôte ; chaque écriture est confirmée en critique avec les valeurs complètes",
            "remote_ssh_command (commande shell distante) : réservé à la GUI",
        ],
        ..Override::new("acmeclient.actions.action")
    },
    Override {
        exec_fields: &[
            ExecField::critical("command", "action configd exécutée en root par cron (liste fermée d'OPNsense)"),
            ExecField::critical("parameters", "paramètres passés à l'action configd"),
        ],
        ..Override::new("cron.settings.job")
    },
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
