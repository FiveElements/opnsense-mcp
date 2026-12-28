//! Resources MCP : état lisible et sans secrets (P5).
use serde_json::{Value, json};

use crate::{
    app::{OpnsenseService, SearchOptions, ServiceError, confirmation_needs},
    domain::kinds::{Apply, CrudVerb, KindId, Registry},
};

pub struct ResourceDef {
    pub uri: &'static str,
    pub name: &'static str,
    pub description: &'static str,
}

pub const RESOURCES: &[ResourceDef] = &[
    ResourceDef { uri: "opnsense://kinds", name: "kinds", description: "Types d'objets gérés et leurs opérations" },
    ResourceDef {
        uri: "opnsense://status/system",
        name: "system-status",
        description: "État système (core/system/status)",
    },
    ResourceDef { uri: "opnsense://status/services", name: "services", description: "Services et état running" },
    ResourceDef {
        uri: "opnsense://status/wireguard",
        name: "wireguard",
        description: "Pairs WireGuard et derniers handshakes",
    },
    ResourceDef {
        uri: "opnsense://kea/leases",
        name: "kea-leases",
        description: "Baux DHCPv4 Kea actifs (500 au plus ; truncated=true au-delà : utiliser search kea.lease)",
    },
];

/// Baux renvoyés au plus par la resource `opnsense://kea/leases`.
const LEASES_MAX: u64 = 500;

/// Fiche détaillée d'un type (list_kinds filtré).
pub fn kind_view(k: KindId) -> Value {
    let s = k.spec();
    let ops: Vec<&str> = [
        (s.search_command.is_some(), "search"),
        (s.crud_command(CrudVerb::Get).is_some(), "get"),
        (s.crud_command(CrudVerb::Add).is_some(), "create"),
        (s.crud_command(CrudVerb::Set).is_some(), "update"),
        (s.crud_command(CrudVerb::Del).is_some(), "delete"),
        (s.crud_command(CrudVerb::Toggle).is_some(), "toggle"),
        (s.apply != Apply::None, "apply"),
    ]
    .into_iter()
    .filter_map(|(ok, name)| ok.then_some(name))
    .collect();
    let mut v = json!({
        "kind": s.id,
        "description": s.description,
        "read_only": s.is_read_only(),
        "operations": ops,
        "endpoint": format!("{}/{}", s.module, s.controller),
        "body_key": s.crud.as_ref().map(|c| c.body_key.as_str()),
        "apply": s.apply_label(),
        "apply_risk": s.apply_risk,
        "apply_needs_confirmation": s.apply_needs_confirmation,
        "critical_writes": s.critical_writes,
        // besoin réel par opération (critical_writes seul n'en dit qu'une partie) : always, when_disabling,
        // when_enabled_changes ou no
        "confirmation": confirmation_needs(s),
    });
    if let Some(o) = v.as_object_mut() {
        if !s.aliases.is_empty() {
            o.insert("aliases".into(), json!(s.aliases));
        }
        if let Some(t) = s.crud.as_ref().and_then(|c| c.toggle.as_ref()) {
            o.insert("toggle".into(), json!(t.mode));
        }
        if s.singleton {
            o.insert("singleton".into(), json!("réglages globaux : get et update sans uuid (champs pointés)"));
        }
        if s.system_rows {
            o.insert("system_rows".into(), json!("lignes générées par OPNsense en lecture seule (paramètre scope)"));
        }
        if !s.notes.is_empty() {
            o.insert("notes".into(), json!(s.notes));
        }
    }
    v
}

/// Résumé de tous les types (resource `opnsense://kinds`) : id, alias et description.
pub fn kinds_overview() -> Value {
    let r = Registry::embedded();
    let kinds: Vec<Value> = r
        .all()
        .map(|k| {
            let s = k.spec();
            let mut v = json!({ "kind": s.id, "description": s.description, "read_only": s.is_read_only() });
            if !s.aliases.is_empty() {
                v["aliases"] = json!(s.aliases);
            }
            v
        })
        .collect();
    json!({ "count": kinds.len(), "opnsense": r.source_core, "kinds": kinds })
}

/// list_kinds : sans filtre, les modules et leur nombre de types ; avec `module` ou `query`, les fiches détaillées.
pub fn kinds_list(module: Option<&str>, query: Option<&str>, limit: usize) -> Value {
    let r = Registry::embedded();
    if module.is_none() && query.is_none() {
        let mut modules: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
        for k in r.all() {
            *modules.entry(k.spec().module.as_str()).or_default() += 1;
        }
        let aliases: Vec<Value> = r
            .all()
            .filter(|k| !k.spec().aliases.is_empty())
            .map(|k| json!({ "kind": k.id(), "aliases": k.spec().aliases }))
            .collect();
        return json!({
            "count": r.len(),
            "opnsense": r.source_core,
            "modules": modules,
            "aliases": aliases,
            "hint": "list_kinds(module=\"kea\") ou list_kinds(query=\"nat\") pour les fiches ; un kind s'écrit module.controller.noun ou par son alias",
        });
    }
    let hits = r.find(module, query);
    let kinds: Vec<Value> = hits.iter().take(limit).map(|k| kind_view(*k)).collect();
    json!({ "count": hits.len(), "truncated": hits.len() > kinds.len(), "kinds": kinds })
}

pub async fn read(svc: &OpnsenseService, uri: &str) -> Option<Result<Value, ServiceError>> {
    Some(match uri {
        "opnsense://kinds" => Ok(kinds_overview()),
        "opnsense://status/system" => svc.system_status().await,
        "opnsense://status/services" => svc.services().await,
        "opnsense://status/wireguard" => svc.wireguard_status().await,
        "opnsense://kea/leases" => {
            let opts = SearchOptions { rows: Some(LEASES_MAX), ..Default::default() };
            svc.search(KindId::of("kea.lease"), &opts).await.and_then(|p| {
                let truncated = p.total > p.rows.len() as u64;
                let mut v = serde_json::to_value(p).map_err(|e| ServiceError::Unexpected(e.to_string()))?;
                v["truncated"] = Value::Bool(truncated);
                Ok(v)
            })
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `list_kinds` annonce le besoin réel de confirmation, que `critical_writes: false` laissait croire nul.
    #[test]
    fn kind_view_tells_what_each_operation_asks() {
        let needs = |k: &str| kind_view(KindId::of(k))["confirmation"].clone();
        assert_eq!(kind_view(KindId::of("firewall.rule"))["critical_writes"], false);
        assert_eq!(
            needs("firewall.rule"),
            json!({"create": "always", "update": "when_enabled_changes", "delete": "always", "toggle": "always",
                "apply": "always"})
        );
        assert_eq!(
            needs("unbound.host_override"),
            json!({"create": "no", "update": "when_disabling", "delete": "always", "toggle": "when_disabling",
                "apply": "always"})
        );
        assert_eq!(needs("kea.subnet")["update"], "always");
        assert_eq!(needs("kea.lease"), json!({}), "lecture seule");
    }
}
