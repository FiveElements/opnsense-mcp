//! Prompts du domaine pare-feu et NAT : « ouvrir un port » et « bloquer un hôte ».
//!
//! Routeur de prompts propre au domaine, ajouté à celui du serveur (`PromptRouter` se combine par `+`).
use rmcp::{
    ErrorData as McpError,
    handler::server::wrapper::Parameters,
    model::{PromptMessage, Role},
    prompt, prompt_router, schemars,
};
use serde::Deserialize;

use super::server::OpnsenseMcp;

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct OpenPortArgs {
    /// IP interne du service (de préférence réservée en DHCP)
    pub target_ip: String,
    /// Port du service sur l'hôte interne
    pub port: String,
    /// Port exposé (par défaut : le même)
    pub external_port: Option<String>,
    /// tcp (défaut), udp ou tcp/udp
    pub protocol: Option<String>,
    /// Interface d'entrée (défaut : wan)
    pub interface: Option<String>,
    /// Source autorisée (défaut : any ; un alias d'IP ou de pays est plus sûr)
    pub source: Option<String>,
    /// Description
    pub description: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct BlockHostArgs {
    /// IP ou réseau CIDR à bloquer
    pub address: String,
    /// Alias de blocage (défaut : BLOCKED_HOSTS)
    pub alias: Option<String>,
    /// Interface de la règle de blocage (défaut : wan)
    pub interface: Option<String>,
}

pub fn open_port(a: &OpenPortArgs) -> String {
    let ext = a.external_port.as_deref().unwrap_or(&a.port);
    let proto = a.protocol.as_deref().unwrap_or("tcp");
    let iface = a.interface.as_deref().unwrap_or("wan");
    let src = a.source.as_deref().unwrap_or("any");
    format!(
        "Objectif : exposer {ext}/{proto} de l'interface {iface} vers {ip}:{port} (source {src}).\n\
1. Garde-fous : refuser {ext} s'il s'agit du port de la WebGUI/de l'API ou de SSH sur {iface} (une redirection les masquerait) ; \
search(kind=\"firewall.port_forward\", phrase=\"{ext}\") pour éviter un doublon ; search(kind=\"kea.reservation\", phrase=\"{ip}\") : \
la cible doit avoir une adresse fixe (sinon proposer le prompt add-device).\n\
2. create(kind=\"firewall.port_forward\", item={{interface: \"{iface}\", ipprotocol: \"inet\", protocol: \"{proto}\", \
\"source.network\": \"{src}\", \"destination.network\": \"{iface}ip\", \"destination.port\": \"{ext}\", target: \"{ip}\", \
\"local-port\": \"{port}\", pass: \"pass\", descr: \"{desc}\"}}, dry_run=true) : montrer le diff, puis dry_run=false \
(l'utilisateur confirme). pass=\"pass\" fait générer la règle de filtrage associée ; sans lui, créer une règle \
firewall.rule pass correspondante.\n\
3. apply(kind=\"firewall.port_forward\") : contrôle anti-lockout puis confirmation renforcée ; tout ce qui est en attente \
dans le pare-feu est appliqué.\n\
4. Vérifier : search(kind=\"firewall.port_forward\", phrase=\"{ext}\") et le journal (api_get diagnostics/firewall/log).\n\
Conseiller de restreindre la source (alias d'IP ou GeoIP) plutôt que any.",
        ip = a.target_ip,
        port = a.port,
        desc = a.description.as_deref().unwrap_or("port-forward"),
    )
}

pub fn block_host(a: &BlockHostArgs) -> String {
    let alias = a.alias.as_deref().unwrap_or("BLOCKED_HOSTS");
    let iface = a.interface.as_deref().unwrap_or("wan");
    format!(
        "Objectif : bloquer {addr}.\n\
1. Garde-fou : ne jamais bloquer l'adresse de l'API ni le poste d'administration ; en cas de doute, demander à l'utilisateur.\n\
2. search(kind=\"firewall.alias\", phrase=\"{alias}\").\n\
   - Alias existant (type host ou network) : action(path=\"firewall/alias_util/add/{alias}\", body={{address: \"{addr}\"}}), \
dry_run=true pour le risque puis dry_run=false (confirmation) : effet immédiat dans la table pf, enregistré dans la \
configuration, sans toucher aux autres entrées ni recharger le pare-feu.\n\
   - Sinon : create(kind=\"firewall.alias\", item={{name: \"{alias}\", type: \"network\", content: \"{addr}\", \
description: \"Hôtes bloqués\"}}), puis create(kind=\"firewall.rule\", item={{action: \"block\", interface: \"{iface}\", \
direction: \"in\", ipprotocol: \"inet46\", source_net: \"{alias}\", sequence: \"1\", description: \"Blocage {alias}\"}}) \
(dry_run d'abord), puis apply(kind=\"firewall.alias\") (recharge tout le pare-feu après contrôle anti-lockout).\n\
3. Couper les connexions déjà ouvertes : action(path=\"diagnostics/firewall/kill_states\", body={{filter: \"{addr}\"}}) \
(confirmation ; filtre IP ou CIDR uniquement).\n\
4. Vérifier : api_get firewall/alias_util/list/{alias} et le journal (api_get diagnostics/firewall/log).\n\
Pour lever le blocage : action(path=\"firewall/alias_util/delete/{alias}\", body={{address: \"{addr}\"}}).",
        addr = a.address,
    )
}

#[prompt_router(router = "firewall_prompt_router", vis = "pub(super)")]
impl OpnsenseMcp {
    /// Ouvrir un port : port-forward vers un hôte interne, avec garde-fous WebGUI/SSH et contrôle anti-lockout
    #[prompt(name = "open-port")]
    async fn open_port_prompt(&self, Parameters(a): Parameters<OpenPortArgs>) -> Result<Vec<PromptMessage>, McpError> {
        Ok(vec![PromptMessage::new_text(Role::User, open_port(&a))])
    }

    /// Bloquer un hôte : alias de blocage complété entrée par entrée, règle block et coupure des états
    #[prompt(name = "block-host")]
    async fn block_host_prompt(
        &self,
        Parameters(a): Parameters<BlockHostArgs>,
    ) -> Result<Vec<PromptMessage>, McpError> {
        Ok(vec![PromptMessage::new_text(Role::User, block_host(&a))])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{actions::classify, kinds::KindId};
    use crate::opnsense::ApiPath;

    fn texts() -> Vec<String> {
        vec![
            open_port(&OpenPortArgs {
                target_ip: "192.168.1.10".into(),
                port: "443".into(),
                external_port: Some("8443".into()),
                protocol: None,
                interface: None,
                source: None,
                description: None,
            }),
            block_host(&BlockHostArgs { address: "203.0.113.7".into(), alias: None, interface: None }),
        ]
    }

    #[test]
    fn prompts_reference_existing_kinds_and_actions() {
        for t in texts() {
            for cap in t.split("kind=\"").skip(1) {
                let id = cap.split('"').next().unwrap();
                assert!(KindId::parse(id).is_some(), "kind inconnu : {id}");
            }
            for cap in t.split("path=\"").skip(1) {
                let p = cap.split('"').next().unwrap();
                assert!(classify(&ApiPath::parse(p).unwrap()).is_ok(), "action inconnue : {p}");
            }
        }
    }

    #[test]
    fn open_port_uses_nested_fields_and_defaults() {
        let t = &texts()[0];
        assert!(t.contains("\"destination.port\": \"8443\"") && t.contains("\"local-port\": \"443\""), "{t}");
        assert!(t.contains("interface: \"wan\"") && t.contains("protocol: \"tcp\""), "{t}");
        assert!(t.contains("anti-lockout"));
    }

    #[test]
    fn block_host_adds_one_entry_and_kills_states() {
        let t = &texts()[1];
        assert!(t.contains("firewall/alias_util/add/BLOCKED_HOSTS") && t.contains("kill_states"), "{t}");
    }
}
