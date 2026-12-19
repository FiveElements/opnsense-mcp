//! Catalogue des endpoints OPNsense 26.7.11, généré par le collecteur de opnsense/docs sur les sources du tag
//! (voir `examples/gen_catalog.rs`), et politique des lectures génériques (`api_get`, `api_search`).
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

static RAW: &str = include_str!("../../data/opnsense_endpoints.json");

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Endpoint {
    pub group: String,
    pub verb: String,
    pub module: String,
    pub controller: String,
    pub command: String,
    pub params: String,
    #[serde(default)]
    pub r#abstract: bool,
}

impl Endpoint {
    pub fn allows_get(&self) -> bool {
        self.verb.split(',').any(|v| v == "GET")
    }
    pub fn path(&self) -> String {
        format!("{}/{}/{}", self.module, self.controller, self.command)
    }
}

/// Préfixes de commandes GET réputées sans effet de bord.
const READ_PREFIXES: &[&str] =
    &["get", "search", "list", "status", "show", "info", "stats", "read", "query", "overview", "running"];
/// Commandes GET explicitement autorisées malgré leur nom.
const READ_EXACT: &[&str] = &["aliases", "upgradestatus", "providers"];
/// Lectures GET sans effet de bord dont le nom n'a pas de préfixe de lecture (journal du pare-feu, états pf,
/// ressources système, statistiques Unbound…). Restent refusés : flux sans fin (`stream*`), exports CSV ou
/// porteurs de secrets, contenu de trafic, sondes réseau, configurations générées.
const READ_PATHS: &[(&str, &str, &str)] = &[
    ("captiveportal", "session", "zones"),
    ("core", "hasync_status", "services"),
    ("core", "hasync_status", "version"),
    ("core", "snapshots", "is_supported"),
    ("diagnostics", "firewall", "log"),
    ("diagnostics", "firewall", "log_filters"),
    ("diagnostics", "firewall", "pf_states"),
    ("diagnostics", "firewall", "pf_statistics"),
    ("diagnostics", "netflow", "cache_stats"),
    ("diagnostics", "netflow", "is_enabled"),
    ("diagnostics", "networkinsight", "timeserie"),
    ("diagnostics", "networkinsight", "top"),
    ("diagnostics", "packet_capture", "mac_info"),
    ("diagnostics", "system", "memory"),
    ("diagnostics", "system", "system_disk"),
    ("diagnostics", "system", "system_information"),
    ("diagnostics", "system", "system_mbuf"),
    ("diagnostics", "system", "system_resources"),
    ("diagnostics", "system", "system_swap"),
    ("diagnostics", "system", "system_temperature"),
    ("diagnostics", "system", "system_time"),
    ("diagnostics", "traffic", "interface"),
    ("diagnostics", "traffic", "top"),
    ("firewall", "alias", "export"),
    ("firewall", "filter_util", "rule_stats"),
    ("firewall", "migration", "count_outbound"),
    ("firewall", "migration", "count_rules"),
    ("interfaces", "assignment", "pending"),
    ("interfaces", "overview", "interfaces_info"),
    ("ipsec", "connections", "connection_exists"),
    ("ipsec", "connections", "is_enabled"),
    ("ipsec", "leases", "pools"),
    ("ntpd", "service", "gps"),
    ("ntpd", "service", "meta"),
    ("trafficshaper", "service", "statistics"),
    ("trust", "ca", "ca_info"),
    ("trust", "ca", "ca_list"),
    ("trust", "cert", "ca_info"),
    ("trust", "cert", "ca_list"),
    ("unbound", "overview", "is_block_list_enabled"),
    ("unbound", "overview", "is_enabled"),
    ("unbound", "overview", "rolling"),
    ("unbound", "overview", "totals"),
    // plugins
    ("bind", "general", "zoneshow"),
    ("chrony", "service", "chronysources"),
    ("chrony", "service", "chronysourcestats"),
    ("chrony", "service", "chronytracking"),
    ("clamav", "service", "version"),
    ("dechw", "info", "power_status"),
    ("haproxy", "statistics", "counters"),
    ("haproxy", "statistics", "tables"),
    ("lldpd", "service", "neighbor"),
    ("nginx", "logs", "accesses"),
    ("nginx", "logs", "errors"),
    ("nginx", "logs", "tls_handshakes"),
    ("nginx", "service", "vts"),
    ("nut", "diagnostics", "upsstatus"),
    ("quagga", "diagnostics", "bfdcounters"),
    ("quagga", "diagnostics", "bfdneighbors"),
    ("quagga", "diagnostics", "bfdstaticroute"),
    ("quagga", "diagnostics", "bfdsummary"),
    ("quagga", "diagnostics", "bgpneighbors"),
    ("quagga", "diagnostics", "bgpsummary"),
    ("quagga", "diagnostics", "ospfdatabase"),
    ("quagga", "diagnostics", "ospfinterface"),
    ("quagga", "diagnostics", "ospfoverview"),
    ("quagga", "diagnostics", "ospfv3interface"),
    ("quagga", "diagnostics", "ospfv3overview"),
    ("relayd", "status", "sum"),
    ("tailscale", "status", "ip"),
    ("tailscale", "status", "net"),
    ("tor", "service", "circuits"),
    ("tor", "service", "streams"),
    ("vnstat", "service", "daily"),
    ("vnstat", "service", "hourly"),
    ("vnstat", "service", "interface_list"),
    ("vnstat", "service", "monthly"),
    ("vnstat", "service", "yearly"),
];
/// Préfixes des recherches POST lues par `api_search` (`searchBase` : `current`, `rowCount`, `searchPhrase`, `sort`).
const SEARCH_PREFIXES: &[&str] = &["search", "query"];
/// Contrôleurs exclus (exposeraient la configuration complète et ses secrets).
const DENIED_CONTROLLERS: &[(&str, &str)] = &[("core", "backup")];
/// Lectures GET d'un contrôleur exclu, autorisées une à une : liste des sauvegardes (horodatage, auteur, taille),
/// fournisseurs, et diff entre deux révisions, masqué ligne par ligne (`Redactor::redact_config_diff`).
const READ_EXCEPTIONS: &[(&str, &str, &str)] =
    &[("core", "backup", "backups"), ("core", "backup", "providers"), ("core", "backup", "diff")];
/// Lectures renvoyant des lignes brutes de config.xml (à masquer ligne par ligne, pas par nom de champ JSON).
const CONFIG_TEXT_READS: &[(&str, &str, &str)] = &[("core", "backup", "diff")];
/// Modules exclus en bloc (comptes, graines TOTP, jetons).
const DENIED_MODULES: &[&str] = &["auth"];
/// Contrôleurs concrets absents de la documentation car ils n'ajoutent rien à leur classe de base abstraite.
const INHERITED: &[(&str, &str, &str)] = &[
    ("kea", "leases4", "leases"),
    ("kea", "leases6", "leases"),
    // apply, get/set et list_* de FilterBaseController (NAT)
    ("firewall", "d_nat", "filter_base"),
    ("firewall", "source_nat", "filter_base"),
    ("firewall", "one_to_one", "filter_base"),
    ("firewall", "npt", "filter_base"),
];
/// Commandes GET qui génèrent ou exposent du matériel secret.
const DENIED_COMMANDS: &[&str] = &["key_pair", "psk", "get_client_builder"];
/// Chemins GET exclus un par un : effets de bord (rechargement de templates, sondes réseau)
/// ou exposition de matériel secret (keytab, clés statiques, configuration générée).
const DENIED_PATHS: &[(&str, &str, &str)] = &[
    // configctl : rechargement de templates HAProxy
    ("haproxy", "maintenance", "search_server"),
    ("haproxy", "maintenance", "search_certificate_diff"),
    // rechargement de templates + archive zip
    ("proxy", "template", "get"),
    ("captiveportal", "template", "get_template"),
    // ping, résolution DNS, lecture du keytab Kerberos
    ("proxysso", "service", "get_check_list"),
    ("proxysso", "service", "showkeytab"),
    // configuration nginx générée (certificats, mots de passe)
    ("nginx", "settings", "showconfig"),
    // clés statiques et jetons
    ("openvpn", "instances", "get_static_key"),
    ("telegraf", "key", "get"),
    ("telegraf", "key", "get_key"),
];

pub struct Catalog {
    endpoints: Vec<Endpoint>,
}

impl Catalog {
    pub fn embedded() -> &'static Catalog {
        static CATALOG: OnceLock<Catalog> = OnceLock::new();
        CATALOG.get_or_init(|| Catalog::from_json(RAW).expect("catalogue embarqué valide"))
    }

    pub fn from_json(raw: &str) -> Result<Self, serde_json::Error> {
        Ok(Self { endpoints: serde_json::from_str(raw)? })
    }

    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }

    pub fn lookup(&self, module: &str, controller: &str, command: &str) -> Option<&Endpoint> {
        let direct = self
            .endpoints
            .iter()
            .find(|e| !e.r#abstract && e.module == module && e.controller == controller && e.command == command);
        direct.or_else(|| {
            let (_, _, base) = INHERITED.iter().find(|(m, c, _)| *m == module && *c == controller)?;
            self.endpoints.iter().find(|e| e.module == module && e.controller == *base && e.command == command)
        })
    }

    /// Recherche par module exact et/ou mots-clés : chaque mot doit apparaître dans le chemin (« / », « _ » et
    /// espaces séparent les mots : « firewall log » trouve diagnostics/firewall/log).
    pub fn find(&self, module: Option<&str>, query: Option<&str>, limit: usize) -> Vec<&Endpoint> {
        let words: Vec<String> = query
            .unwrap_or_default()
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|w| !w.is_empty())
            .map(str::to_ascii_lowercase)
            .collect();
        self.endpoints
            .iter()
            .filter(|e| !e.r#abstract)
            .filter(|e| module.is_none_or(|m| e.module.eq_ignore_ascii_case(m)))
            .filter(|e| {
                let p = e.path();
                words.iter().all(|w| p.contains(w.as_str()))
            })
            .take(limit)
            .collect()
    }

    /// Endpoint exclu de toute lecture ou action générique (comptes, sauvegardes, générateurs de secrets…).
    pub fn is_denied(module: &str, controller: &str, command: &str) -> bool {
        if Self::is_read_exception(module, controller, command) {
            return false;
        }
        DENIED_MODULES.contains(&module)
            || DENIED_CONTROLLERS.contains(&(module, controller))
            || DENIED_COMMANDS.contains(&command)
            || DENIED_PATHS.contains(&(module, controller, command))
    }

    /// Lecture autorisée par exception dans un contrôleur exclu (`core/backup/backups`, `diff`…).
    pub fn is_read_exception(module: &str, controller: &str, command: &str) -> bool {
        READ_EXCEPTIONS.contains(&(module, controller, command))
    }

    /// La réponse contient des lignes de config.xml (diff de sauvegardes) : masquage ligne par ligne obligatoire.
    pub fn is_config_text(module: &str, controller: &str, command: &str) -> bool {
        CONFIG_TEXT_READS.contains(&(module, controller, command))
    }

    /// Un endpoint peut-il être appelé en POST par l'outil de recherche générique (`api_search`) ?
    /// Recherches `search*`/`query*` acceptant POST, et lecteur de journaux `diagnostics/log/<module>/<scope>`
    /// (routé par `__call`, absent du catalogue ; `clear`, `export` et `live` refusés). Mêmes refus qu'`api_get`.
    pub fn is_safe_search(&self, path: &crate::opnsense::ApiPath) -> Result<(), String> {
        let (module, controller, command) = (path.module(), path.controller(), path.command());
        if (module, controller) == ("diagnostics", "log") {
            return match path.args() {
                [_scope] => Ok(()),
                _ => Err(format!(
                    "{path} : lecteur de journaux attendu sous la forme diagnostics/log/<module>/<scope> (effacement et flux refusés)"
                )),
            };
        }
        let e = self
            .lookup(module, controller, command)
            .ok_or_else(|| format!("{module}/{controller}/{command} absent du catalogue"))?;
        if !e.verb.split(',').any(|v| v == "POST") {
            return Err(format!("{} n'accepte pas POST : utiliser api_get", e.path()));
        }
        if Self::is_denied(module, controller, command) {
            return Err(format!("{} est exclu (secrets ou effets de bord)", e.path()));
        }
        if !SEARCH_PREFIXES.iter().any(|p| command.starts_with(p)) {
            return Err(format!("{} n'est pas une recherche (search*/query*)", e.path()));
        }
        Ok(())
    }

    /// Un endpoint peut-il être appelé par l'outil générique de lecture ?
    pub fn is_safe_read(&self, module: &str, controller: &str, command: &str) -> Result<&Endpoint, String> {
        let e = self
            .lookup(module, controller, command)
            .ok_or_else(|| format!("{module}/{controller}/{command} absent du catalogue"))?;
        if !e.allows_get() {
            return Err(format!("{} n'accepte pas GET", e.path()));
        }
        if Self::is_denied(module, controller, command) {
            return Err(format!("{} est exclu (secrets ou effets de bord)", e.path()));
        }
        let read_like = READ_EXACT.contains(&command)
            || Self::is_read_exception(module, controller, command)
            || READ_PATHS.contains(&(module, controller, command))
            || READ_PREFIXES.iter().any(|p| command.starts_with(p));
        if !read_like {
            return Err(format!("{} n'est pas une lecture reconnue", e.path()));
        }
        Ok(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_catalog_loads() {
        let c = Catalog::embedded();
        assert!(c.len() > 2000);
        assert!(c.lookup("core", "system", "status").is_some());
        // hérité d'un contrôleur abstrait
        assert!(c.lookup("kea", "leases4", "search").is_some());
        assert!(c.lookup("kea", "leases", "search").is_none());
    }

    #[test]
    fn safe_read_policy() {
        let c = Catalog::embedded();
        assert!(c.is_safe_read("core", "system", "status").is_ok());
        assert!(c.is_safe_read("kea", "dhcpv4", "search_reservation").is_ok());
        // GET avec effet de bord
        assert!(c.is_safe_read("firewall", "filter", "toggle_rule_log").is_err());
        assert!(c.is_safe_read("wireguard", "client", "add_client").is_err());
        // secrets
        assert!(c.is_safe_read("core", "backup", "download").is_err());
        assert!(c.is_safe_read("wireguard", "server", "key_pair").is_err());
        assert!(
            c.find(Some("auth"), Some("get"), 50)
                .iter()
                .all(|e| c.is_safe_read(&e.module, &e.controller, &e.command).is_err())
        );
        // POST uniquement
        assert!(c.is_safe_read("core", "system", "reboot").is_err());
        assert!(c.is_safe_read("nope", "nope", "get").is_err());
    }

    #[test]
    fn denied_paths_are_refused_and_exist() {
        let c = Catalog::embedded();
        for (m, ctl, cmd) in DENIED_PATHS {
            // le chemin existe et serait sinon accepté comme lecture
            assert!(c.lookup(m, ctl, cmd).is_some(), "{m}/{ctl}/{cmd} absent du catalogue");
            let err = c.is_safe_read(m, ctl, cmd).unwrap_err();
            assert!(err.contains("exclu"), "{m}/{ctl}/{cmd}: {err}");
        }
        // les lectures voisines restent permises
        assert!(c.is_safe_read("haproxy", "settings", "search_servers").is_ok());
        assert!(c.is_safe_read("openvpn", "instances", "search_static_key").is_ok());
    }

    #[test]
    fn read_paths_exist_and_are_readable() {
        let c = Catalog::embedded();
        for (m, ctl, cmd) in READ_PATHS {
            assert!(c.is_safe_read(m, ctl, cmd).is_ok(), "{m}/{ctl}/{cmd}: {:?}", c.is_safe_read(m, ctl, cmd));
        }
        // flux sans fin, contenu de trafic, secrets : toujours refusés
        for (m, ctl, cmd) in [
            ("diagnostics", "firewall", "stream_log"),
            ("diagnostics", "packet_capture", "download"),
            ("unbound", "diagnostics", "dumpcache"),
            ("trust", "cert", "raw_dump"),
            ("openvpn", "export", "accounts"),
        ] {
            assert!(c.is_safe_read(m, ctl, cmd).is_err(), "{m}/{ctl}/{cmd}");
        }
    }

    #[test]
    fn safe_search_policy() {
        let c = Catalog::embedded();
        let p = |s: &str| crate::opnsense::ApiPath::parse(s).unwrap();
        assert!(c.is_safe_search(&p("unbound/settings/search_forward")).is_ok());
        assert!(c.is_safe_search(&p("diagnostics/firewall/query_states")).is_ok());
        assert!(c.is_safe_search(&p("diagnostics/log/core/system")).is_ok());
        assert!(c.is_safe_search(&p("diagnostics/log/core/system/clear")).is_err());
        assert!(c.is_safe_search(&p("diagnostics/log/core")).is_err());
        assert!(c.is_safe_search(&p("auth/user/search")).is_err());
        assert!(c.is_safe_search(&p("haproxy/maintenance/search_server")).is_err());
        assert!(c.is_safe_search(&p("core/system/reboot")).is_err());
        assert!(c.is_safe_search(&p("kea/dhcpv4/add_reservation")).is_err());
        assert!(c.is_safe_search(&p("nope/nope/search")).is_err());
    }

    #[test]
    fn nat_inherits_filter_base_apply() {
        let c = Catalog::embedded();
        for ctl in ["d_nat", "source_nat", "one_to_one", "npt"] {
            assert!(c.lookup("firewall", ctl, "apply").is_some(), "{ctl}");
        }
        assert!(c.lookup("unbound", "settings", "search_dot").is_some());
        assert!(c.lookup("unbound", "overview", "rolling").is_some());
    }

    #[test]
    fn find_filters_by_module_and_query() {
        let c = Catalog::embedded();
        assert!(c.find(None, Some("firewall log"), 50).iter().any(|e| e.path() == "diagnostics/firewall/log"));
        let c = Catalog::embedded();
        let hits = c.find(Some("kea"), Some("reservation"), 100);
        assert!(!hits.is_empty());
        assert!(hits.iter().all(|e| e.module == "kea" && e.path().contains("reservation")));
        assert_eq!(c.find(None, None, 5).len(), 5);
    }
}
