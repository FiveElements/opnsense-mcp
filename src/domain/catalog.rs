//! Catalogue des endpoints OPNsense, généré depuis la documentation officielle (opnsense/docs).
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
/// Contrôleurs exclus (exposeraient la configuration complète et ses secrets).
const DENIED_CONTROLLERS: &[(&str, &str)] = &[("core", "backup")];
/// Modules exclus en bloc (comptes, graines TOTP, jetons).
const DENIED_MODULES: &[&str] = &["auth"];
/// Contrôleurs concrets absents de la documentation car ils n'ajoutent rien à leur classe de base abstraite.
const INHERITED: &[(&str, &str, &str)] = &[("kea", "leases4", "leases"), ("kea", "leases6", "leases")];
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

    /// Recherche par module exact et/ou mot-clé (sous-chaîne du chemin).
    pub fn find(&self, module: Option<&str>, query: Option<&str>, limit: usize) -> Vec<&Endpoint> {
        let q = query.map(str::to_ascii_lowercase);
        self.endpoints
            .iter()
            .filter(|e| !e.r#abstract)
            .filter(|e| module.is_none_or(|m| e.module.eq_ignore_ascii_case(m)))
            .filter(|e| q.as_deref().is_none_or(|q| e.path().contains(q)))
            .take(limit)
            .collect()
    }

    /// Un endpoint peut-il être appelé par l'outil générique de lecture ?
    pub fn is_safe_read(&self, module: &str, controller: &str, command: &str) -> Result<&Endpoint, String> {
        let e = self
            .lookup(module, controller, command)
            .ok_or_else(|| format!("{module}/{controller}/{command} absent du catalogue"))?;
        if !e.allows_get() {
            return Err(format!("{} n'accepte pas GET", e.path()));
        }
        if DENIED_MODULES.contains(&module)
            || DENIED_CONTROLLERS.contains(&(module, controller))
            || DENIED_COMMANDS.contains(&command)
            || DENIED_PATHS.contains(&(module, controller, command))
        {
            return Err(format!("{} est exclu (secrets ou effets de bord)", e.path()));
        }
        let read_like = READ_EXACT.contains(&command) || READ_PREFIXES.iter().any(|p| command.starts_with(p));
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
    fn find_filters_by_module_and_query() {
        let c = Catalog::embedded();
        let hits = c.find(Some("kea"), Some("reservation"), 100);
        assert!(!hits.is_empty());
        assert!(hits.iter().all(|e| e.module == "kea" && e.path().contains("reservation")));
        assert_eq!(c.find(None, None, 5).len(), 5);
    }
}
