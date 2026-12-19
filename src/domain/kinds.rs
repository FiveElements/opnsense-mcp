//! Types d'objets gérés en CRUD (P1) : un registre déclaratif plutôt qu'un outil par endpoint.
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::opnsense::ApiPath;

/// Identifiant d'un type d'objet OPNsense.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum KindId {
    #[serde(rename = "kea.subnet")]
    KeaSubnet,
    #[serde(rename = "kea.reservation")]
    KeaReservation,
    #[serde(rename = "kea.lease")]
    KeaLease,
    #[serde(rename = "unbound.host_override")]
    UnboundHostOverride,
    #[serde(rename = "unbound.host_alias")]
    UnboundHostAlias,
    #[serde(rename = "wireguard.client")]
    WireguardClient,
    #[serde(rename = "wireguard.server")]
    WireguardServer,
    #[serde(rename = "firewall.alias")]
    FirewallAlias,
    #[serde(rename = "firewall.rule")]
    FirewallRule,
    #[serde(rename = "core.service")]
    CoreService,
}

impl KindId {
    pub const ALL: [KindId; 10] = [
        KindId::KeaSubnet,
        KindId::KeaReservation,
        KindId::KeaLease,
        KindId::UnboundHostOverride,
        KindId::UnboundHostAlias,
        KindId::WireguardClient,
        KindId::WireguardServer,
        KindId::FirewallAlias,
        KindId::FirewallRule,
        KindId::CoreService,
    ];

    pub fn spec(self) -> &'static KindSpec {
        match self {
            KindId::KeaSubnet => &KEA_SUBNET,
            KindId::KeaReservation => &KEA_RESERVATION,
            KindId::KeaLease => &KEA_LEASE,
            KindId::UnboundHostOverride => &UNBOUND_HOST_OVERRIDE,
            KindId::UnboundHostAlias => &UNBOUND_HOST_ALIAS,
            KindId::WireguardClient => &WIREGUARD_CLIENT,
            KindId::WireguardServer => &WIREGUARD_SERVER,
            KindId::FirewallAlias => &FIREWALL_ALIAS,
            KindId::FirewallRule => &FIREWALL_RULE,
            KindId::CoreService => &CORE_SERVICE,
        }
    }
}

/// Opérations CRUD d'un type : `<verbe>_<noun>` sur le contrôleur, corps enveloppé dans `body_key`.
#[derive(Debug)]
pub struct Crud {
    pub noun: &'static str,
    pub body_key: &'static str,
    /// `None` : pas d'action toggle. `Some(true)` : `toggle_<noun>/<uuid>/<0|1>` accepte l'état cible.
    pub toggle: Option<bool>,
}

/// Comment appliquer les modifications en attente.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Apply {
    /// Rien à appliquer (lecture seule).
    None,
    /// POST sur l'endpoint de reconfiguration du service.
    Reconfigure { module: &'static str, controller: &'static str, command: &'static str },
    /// POST firewall/filter/apply (rechargement ; pas de rollback automatique depuis 26.x).
    FirewallReload,
}

#[derive(Debug)]
pub struct KindSpec {
    pub id: &'static str,
    pub description: &'static str,
    pub module: &'static str,
    pub controller: &'static str,
    pub search_command: &'static str,
    pub crud: Option<Crud>,
    pub apply: Apply,
    /// L'application doit être confirmée par l'utilisateur (élicitation).
    pub apply_needs_confirmation: bool,
    /// update/toggle demandent aussi une confirmation (objet dont dépend tout un service).
    pub critical_writes: bool,
    /// Séparateur de liste par champ quand ce n'est pas la virgule (ex. `content` d'un alias : retour ligne).
    pub list_separators: &'static [(&'static str, &'static str)],
}

impl KindSpec {
    pub fn search_path(&self) -> ApiPath {
        ApiPath::new(self.module, self.controller, self.search_command)
    }

    /// Chemin `<verb>_<noun>` (get/add/set/del/toggle) ; `None` si le type est en lecture seule.
    pub fn crud_path(&self, verb: CrudVerb) -> Option<ApiPath> {
        let crud = self.crud.as_ref()?;
        Some(ApiPath::new(self.module, self.controller, &format!("{}_{}", verb.as_str(), crud.noun)))
    }

    /// Description lisible de l'application (« kea/service/reconfigure »).
    pub fn apply_label(&self) -> String {
        match self.apply {
            Apply::None => "aucune".into(),
            Apply::Reconfigure { module, controller, command } => format!("{module}/{controller}/{command}"),
            Apply::FirewallReload => "firewall/filter/apply".into(),
        }
    }

    /// Séparateur de liste du champ `field` (virgule par défaut).
    pub fn separator(&self, field: &str) -> &'static str {
        self.list_separators.iter().find(|(f, _)| *f == field).map_or(",", |(_, s)| s)
    }

    pub fn is_read_only(&self) -> bool {
        self.crud.is_none()
    }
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
    fn as_str(self) -> &'static str {
        match self {
            CrudVerb::Get => "get",
            CrudVerb::Add => "add",
            CrudVerb::Set => "set",
            CrudVerb::Del => "del",
            CrudVerb::Toggle => "toggle",
        }
    }
}

const KEA_RECONFIGURE: Apply = Apply::Reconfigure { module: "kea", controller: "service", command: "reconfigure" };
const UNBOUND_RECONFIGURE: Apply =
    Apply::Reconfigure { module: "unbound", controller: "service", command: "reconfigure" };
const WG_RECONFIGURE: Apply = Apply::Reconfigure { module: "wireguard", controller: "service", command: "reconfigure" };

static KEA_SUBNET: KindSpec = KindSpec {
    id: "kea.subnet",
    description: "Sous-réseaux DHCPv4 Kea (pools, options)",
    module: "kea",
    controller: "dhcpv4",
    search_command: "search_subnet",
    crud: Some(Crud { noun: "subnet", body_key: "subnet4", toggle: None }),
    apply: KEA_RECONFIGURE,
    // reconfigure de Kea = arrêt/redémarrage complet (reconfigureForceRestart) : coupure DHCP
    apply_needs_confirmation: true,
    critical_writes: true,
    list_separators: &[],
};
static KEA_RESERVATION: KindSpec = KindSpec {
    id: "kea.reservation",
    description: "Réservations DHCPv4 Kea (MAC → IP, hostname, description)",
    module: "kea",
    controller: "dhcpv4",
    search_command: "search_reservation",
    crud: Some(Crud { noun: "reservation", body_key: "reservation", toggle: None }),
    apply: KEA_RECONFIGURE,
    apply_needs_confirmation: true,
    critical_writes: false,
    list_separators: &[],
};
static KEA_LEASE: KindSpec = KindSpec {
    id: "kea.lease",
    description: "Baux DHCPv4 Kea actifs (lecture seule)",
    module: "kea",
    controller: "leases4",
    search_command: "search",
    crud: None,
    apply: Apply::None,
    apply_needs_confirmation: false,
    critical_writes: false,
    list_separators: &[],
};
static UNBOUND_HOST_OVERRIDE: KindSpec = KindSpec {
    id: "unbound.host_override",
    description: "Surcharges d'hôtes Unbound (A/AAAA/MX)",
    module: "unbound",
    controller: "settings",
    search_command: "search_host_override",
    crud: Some(Crud { noun: "host_override", body_key: "host", toggle: Some(true) }),
    apply: UNBOUND_RECONFIGURE,
    apply_needs_confirmation: true,
    critical_writes: false,
    list_separators: &[],
};
static UNBOUND_HOST_ALIAS: KindSpec = KindSpec {
    id: "unbound.host_alias",
    description: "Alias de surcharges d'hôtes Unbound",
    module: "unbound",
    controller: "settings",
    search_command: "search_host_alias",
    crud: Some(Crud { noun: "host_alias", body_key: "alias", toggle: Some(true) }),
    apply: UNBOUND_RECONFIGURE,
    apply_needs_confirmation: true,
    critical_writes: false,
    list_separators: &[],
};
static WIREGUARD_CLIENT: KindSpec = KindSpec {
    id: "wireguard.client",
    description: "Pairs WireGuard (clés, PSK, allowed IPs, keepalive)",
    module: "wireguard",
    controller: "client",
    search_command: "search_client",
    crud: Some(Crud { noun: "client", body_key: "client", toggle: Some(true) }),
    apply: WG_RECONFIGURE,
    apply_needs_confirmation: true,
    critical_writes: false,
    list_separators: &[],
};
static WIREGUARD_SERVER: KindSpec = KindSpec {
    id: "wireguard.server",
    description: "Instances WireGuard locales (interfaces wg)",
    module: "wireguard",
    controller: "server",
    search_command: "search_server",
    crud: Some(Crud { noun: "server", body_key: "server", toggle: Some(true) }),
    apply: WG_RECONFIGURE,
    apply_needs_confirmation: true,
    critical_writes: true,
    list_separators: &[],
};
static FIREWALL_ALIAS: KindSpec = KindSpec {
    id: "firewall.alias",
    description: "Alias du pare-feu (hôtes, réseaux, ports, URL tables)",
    module: "firewall",
    controller: "alias",
    search_command: "search_item",
    crud: Some(Crud { noun: "item", body_key: "alias", toggle: Some(true) }),
    apply: Apply::Reconfigure { module: "firewall", controller: "alias", command: "reconfigure" },
    // recharge les tables pf en direct : un alias vidé peut couper l'accès d'administration
    apply_needs_confirmation: true,
    critical_writes: false,
    list_separators: &[("content", "\n")],
};
static FIREWALL_RULE: KindSpec = KindSpec {
    id: "firewall.rule",
    description: "Règles de filtrage MVC (Firewall > Rules [new] / Automation)",
    module: "firewall",
    controller: "filter",
    search_command: "search_rule",
    crud: Some(Crud { noun: "rule", body_key: "rule", toggle: Some(true) }),
    apply: Apply::FirewallReload,
    apply_needs_confirmation: true,
    critical_writes: false,
    list_separators: &[],
};
static CORE_SERVICE: KindSpec = KindSpec {
    id: "core.service",
    description: "Services système (état running) ; pilotage via service_control",
    module: "core",
    controller: "service",
    search_command: "search",
    crud: None,
    apply: Apply::None,
    apply_needs_confirmation: false,
    critical_writes: false,
    list_separators: &[],
};

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::domain::catalog::Catalog;

    #[test]
    fn ids_roundtrip_through_serde() {
        for k in KindId::ALL {
            let json = serde_json::to_value(k).unwrap();
            assert_eq!(json.as_str().unwrap(), k.spec().id);
            assert_eq!(serde_json::from_value::<KindId>(json).unwrap(), k);
        }
    }

    #[test]
    fn ids_are_unique() {
        let ids: HashSet<_> = KindId::ALL.iter().map(|k| k.spec().id).collect();
        assert_eq!(ids.len(), KindId::ALL.len());
    }

    #[test]
    fn crud_paths_follow_noun_convention() {
        let spec = KindId::KeaReservation.spec();
        assert_eq!(spec.crud_path(CrudVerb::Set).unwrap().to_string(), "kea/dhcpv4/set_reservation");
        assert!(KindId::KeaLease.spec().crud_path(CrudVerb::Get).is_none());
    }

    #[test]
    fn alias_content_uses_newline_separator() {
        assert_eq!(KindId::FirewallAlias.spec().separator("content"), "\n");
        assert_eq!(KindId::FirewallAlias.spec().separator("proto"), ",");
        assert_eq!(KindId::WireguardClient.spec().separator("servers"), ",");
    }

    #[test]
    fn every_reconfigure_needs_confirmation() {
        for k in KindId::ALL {
            let spec = k.spec();
            if spec.apply != Apply::None {
                assert!(spec.apply_needs_confirmation, "{}", spec.id);
            }
        }
        assert!(KindId::KeaSubnet.spec().critical_writes && KindId::WireguardServer.spec().critical_writes);
    }

    /// Chaque endpoint utilisé par le registre doit exister dans le catalogue officiel.
    #[test]
    fn every_endpoint_exists_in_catalog() {
        let catalog = Catalog::embedded();
        for k in KindId::ALL {
            let spec = k.spec();
            let mut paths = vec![spec.search_path()];
            if spec.crud.is_some() {
                for verb in [CrudVerb::Get, CrudVerb::Add, CrudVerb::Set, CrudVerb::Del] {
                    paths.push(spec.crud_path(verb).unwrap());
                }
                if spec.crud.as_ref().is_some_and(|c| c.toggle.is_some()) {
                    paths.push(spec.crud_path(CrudVerb::Toggle).unwrap());
                }
            }
            if let Apply::Reconfigure { module, controller, command } = spec.apply {
                paths.push(ApiPath::new(module, controller, command));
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
}
