//! Prompts du domaine DNS et DHCP : réserver une IP, bloquer un domaine (publier un hôte : skill dns-dhcp-host).
use rmcp::{
    ErrorData as McpError,
    handler::server::wrapper::Parameters,
    model::{PromptMessage, Role},
    prompt, prompt_router, schemars,
};
use serde::Deserialize;

use crate::mcp::server::OpnsenseMcp;

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ReserveIpArgs {
    /// Adresse MAC de l'appareil (ou fragment pour la retrouver dans les baux)
    pub mac: String,
    /// IP souhaitée ; sinon à proposer dans le sous-réseau, hors pools dynamiques
    pub ip: Option<String>,
    /// Nom d'hôte
    pub hostname: Option<String>,
    /// Serveur DHCP : « kea » (défaut) ou « dnsmasq »
    pub server: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct BlockDomainArgs {
    /// Domaine à bloquer (ex. ads.example.com)
    pub domain: String,
    /// Bloquer aussi tous les sous-domaines (« true » ou « false »)
    #[serde(default, deserialize_with = "flag")]
    pub subdomains: Option<bool>,
    /// Réseaux clients concernés (CIDR séparés par des virgules) ; tous par défaut
    pub source_nets: Option<String>,
}

pub fn reserve_ip(a: &ReserveIpArgs) -> String {
    let ip = a.ip.as_deref().unwrap_or("à proposer");
    let host = a.hostname.as_deref().unwrap_or("à demander");
    if a.server.as_deref().is_some_and(|s| s.eq_ignore_ascii_case("dnsmasq")) {
        return format!(
            "Objectif : réserver l'IP {ip} pour {mac} ({host}) avec dnsmasq.\n\
1. search(kind=\"dnsmasq.lease\", phrase=\"{mac}\") : bail actuel et réseau.\n\
2. search(kind=\"dnsmasq.range\") : l'IP doit être sur le réseau de la plage mais hors de start_addr–end_addr ; \
search(kind=\"dnsmasq.host\", phrase=\"{ip}\") : aucune autre réservation.\n\
3. create(kind=\"dnsmasq.host\", item={{host: \"{host}\", domain, ip: \"{ip}\", hwaddr: \"{mac}\"}}, dry_run=true) ; \
une seule IPv4, pas de joker. Montrer le diff, puis dry_run=false.\n\
4. apply(kind=\"dnsmasq.host\") : l'utilisateur confirme (dnsmasq redémarre : courte coupure DNS et DHCP).\n\
En cas d'échec, citer les validations renvoyées.",
            mac = a.mac,
        );
    }
    format!(
        "Objectif : réserver l'IP {ip} pour {mac} ({host}) avec Kea.\n\
1. search(kind=\"kea.lease\", phrase=\"{mac}\") : bail actuel et sous-réseau.\n\
2. search(kind=\"kea.subnet\") puis get(kind=\"kea.subnet\", uuid) : relever subnet et pools (une plage par ligne).\n\
3. L'IP doit être DANS le sous-réseau et de préférence HORS des pools ; vérifier search(kind=\"kea.reservation\", phrase=\"{ip}\").\n\
4. create(kind=\"kea.reservation\", item={{subnet: \"<uuid du sous-réseau>\", ip_address: \"{ip}\", hw_address: \"{mac}\", hostname: \"{host}\"}}, dry_run=true) ; \
hw_address OU client_id, jamais les deux. Montrer le diff, puis dry_run=false.\n\
5. apply(kind=\"kea.reservation\") : l'utilisateur confirme (Kea est arrêté puis redémarré : courte coupure DHCP).\n\
6. L'appareil prend l'IP au renouvellement de son bail ; pour forcer, proposer action(path=\"kea/leases4/del_lease/<IP actuelle>\") (confirmée).\n\
En cas d'échec, citer les validations renvoyées.",
        mac = a.mac,
    )
}

/// Booléen d'argument de prompt : MCP transmet les arguments de `prompts/get` en chaînes (« true », « false »),
/// un booléen JSON reste accepté. Une autre valeur est refusée (erreur d'argument) plutôt que devinée.
fn flag<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<bool>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Bool(bool),
        Text(String),
    }
    match Option::<Raw>::deserialize(d)? {
        None => Ok(None),
        Some(Raw::Bool(b)) => Ok(Some(b)),
        Some(Raw::Text(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "" => Ok(None),
            "true" | "oui" | "yes" | "1" => Ok(Some(true)),
            "false" | "non" | "no" | "0" => Ok(Some(false)),
            other => {
                Err(serde::de::Error::custom(format!("booléen attendu (« true » ou « false »), reçu « {other} »")))
            }
        },
    }
}

pub fn block_domain(a: &BlockDomainArgs) -> String {
    let field = if a.subdomains.unwrap_or(false) { "wildcards" } else { "blocklists" };
    let nets = a.source_nets.as_deref().unwrap_or("");
    format!(
        "Objectif : bloquer {dom}{sub} avec la DNSBL d'Unbound.\n\
1. search(kind=\"unbound.dnsbl\") : politiques existantes (description, source_nets).\n\
2a. Une politique convient{nets_hint} : ajouter ce seul domaine, sans réécrire la liste : \
action(path=\"unbound/settings/update_blocklist\", body={{uuid: \"<uuid de la politique>\", domain: \"{dom}\", type: \"{field}\"}}) \
(confirmée par l'utilisateur ; OPNsense ajoute l'entrée à la liste existante et la retire des listes d'autorisation). \
Ne jamais faire update du champ {field} : une liste recopiée de travers perdrait des domaines.\n\
2b. Sinon : create(kind=\"unbound.dnsbl\", item={{description: \"Blocage manuel\", {field}: \"{dom}\"{nets_item}}}, dry_run=true), puis dry_run=false.\n\
3. apply(kind=\"unbound.dnsbl\") : l'utilisateur confirme (unbound/service/dnsbl retélécharge les listes).\n\
4. Vérifier : action(path=\"unbound/diagnostics/test_blocklist\", body={{domain: \"{dom}\"}}) (lecture, sans confirmation).",
        dom = a.domain,
        sub = if field == "wildcards" { " et ses sous-domaines" } else { "" },
        nets_hint = if nets.is_empty() { String::new() } else { format!(" (source_nets couvrant {nets})") },
        nets_item = if nets.is_empty() { String::new() } else { format!(", source_nets: \"{nets}\"") },
    )
}

#[prompt_router(router = "dns_dhcp_prompt_router", vis = "pub(super)")]
impl OpnsenseMcp {
    /// Réserver une IP à un appareil (Kea ou dnsmasq) : bail → réservation hors pool → apply
    #[prompt(name = "reserve-ip")]
    async fn reserve_ip(&self, Parameters(a): Parameters<ReserveIpArgs>) -> Result<Vec<PromptMessage>, McpError> {
        Ok(vec![PromptMessage::new_text(Role::User, reserve_ip(&a))])
    }

    /// Bloquer un domaine avec la DNSBL d'Unbound, puis le vérifier
    #[prompt(name = "block-domain")]
    async fn block_domain(&self, Parameters(a): Parameters<BlockDomainArgs>) -> Result<Vec<PromptMessage>, McpError> {
        Ok(vec![PromptMessage::new_text(Role::User, block_domain(&a))])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds_exist(text: &str) {
        for cap in text.split("kind=\"").skip(1) {
            let id = cap.split('"').next().unwrap_or_default();
            assert!(crate::domain::kinds::KindId::parse(id).is_some(), "kind inconnu dans un prompt : {id}");
        }
    }

    #[test]
    fn prompts_use_existing_kinds_and_safe_flows() {
        let kea = reserve_ip(&ReserveIpArgs {
            mac: "aa:bb".into(),
            ip: Some("10.0.0.20".into()),
            hostname: None,
            server: None,
        });
        assert!(kea.contains("kea.reservation") && kea.contains("dry_run=true") && kea.contains("HORS des pools"));
        let dm = reserve_ip(&ReserveIpArgs {
            mac: "aa:bb".into(),
            ip: None,
            hostname: None,
            server: Some("dnsmasq".into()),
        });
        assert!(dm.contains("dnsmasq.host") && !dm.contains("kea.reservation"));
        let block =
            block_domain(&BlockDomainArgs { domain: "ads.example".into(), subdomains: Some(true), source_nets: None });
        assert!(block.contains("wildcards") && block.contains("apply(kind=\"unbound.dnsbl\")"));
        // Ajout entrée par entrée : jamais de réécriture de la liste entière.
        assert!(block.contains("unbound/settings/update_blocklist") && block.contains("type: \"wildcards\""));
        assert!(!block.contains("<valeur actuelle>"), "{block}");
        for t in [kea, dm, block] {
            kinds_exist(&t);
        }
    }

    /// Arguments de prompt MCP = chaînes : « true »/« false » acceptés, comme un booléen JSON.
    #[test]
    fn subdomains_accepts_string_and_bool() {
        let parse = |v: serde_json::Value| serde_json::from_value::<BlockDomainArgs>(v).map(|a| a.subdomains);
        let d = "ads.example";
        for (raw, want) in [
            (serde_json::json!("true"), Some(true)),
            (serde_json::json!("True"), Some(true)),
            (serde_json::json!("false"), Some(false)),
            (serde_json::json!(""), None),
            (serde_json::json!(true), Some(true)),
            (serde_json::json!(false), Some(false)),
            (serde_json::Value::Null, None),
        ] {
            assert_eq!(parse(serde_json::json!({"domain": d, "subdomains": raw})).ok(), Some(want), "{raw}");
        }
        assert_eq!(parse(serde_json::json!({"domain": d})).ok(), Some(None));
        assert!(parse(serde_json::json!({"domain": d, "subdomains": "peut-être"})).is_err());
        assert!(parse(serde_json::json!({"domain": d, "subdomains": 1})).is_err());
    }

    #[test]
    fn prompt_actions_are_classified_as_expected() {
        use crate::{
            domain::actions::{ActionRisk, classify},
            opnsense::ApiPath,
        };
        let risk = |p: &str| classify(&ApiPath::parse(p).unwrap()).map(|a| a.risk);
        assert_eq!(risk("kea/leases4/del_lease/10.0.0.20"), Ok(ActionRisk::Confirm));
        assert_eq!(risk("unbound/settings/update_blocklist"), Ok(ActionRisk::Confirm));
        assert_eq!(risk("unbound/diagnostics/test_blocklist"), Ok(ActionRisk::None));
        assert!(risk("unbound/diagnostics/listlocaldata").unwrap_err().contains("api_get"));
    }
}
