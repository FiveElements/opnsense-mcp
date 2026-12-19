//! Resources MCP : état lisible et sans secrets (P5).
use serde_json::{Value, json};

use crate::{
    app::{OpnsenseService, SearchOptions, ServiceError},
    domain::kinds::KindId,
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

pub fn kinds_overview() -> Value {
    let kinds: Vec<Value> = KindId::ALL
        .iter()
        .map(|k| {
            let s = k.spec();
            json!({
                "kind": s.id,
                "description": s.description,
                "read_only": s.is_read_only(),
                "endpoint": format!("{}/{}", s.module, s.controller),
                "body_key": s.crud.as_ref().map(|c| c.body_key),
                "apply": s.apply_label(),
                "apply_needs_confirmation": s.apply_needs_confirmation,
            })
        })
        .collect();
    json!({ "kinds": kinds })
}

pub async fn read(svc: &OpnsenseService, uri: &str) -> Option<Result<Value, ServiceError>> {
    Some(match uri {
        "opnsense://kinds" => Ok(kinds_overview()),
        "opnsense://status/system" => svc.system_status().await,
        "opnsense://status/services" => svc.services().await,
        "opnsense://status/wireguard" => svc.wireguard_status().await,
        "opnsense://kea/leases" => {
            let opts = SearchOptions { rows: Some(LEASES_MAX), ..Default::default() };
            svc.search(KindId::KeaLease, &opts).await.and_then(|p| {
                let truncated = p.total > p.rows.len() as u64;
                let mut v = serde_json::to_value(p).map_err(|e| ServiceError::Unexpected(e.to_string()))?;
                v["truncated"] = Value::Bool(truncated);
                Ok(v)
            })
        }
        _ => return None,
    })
}
