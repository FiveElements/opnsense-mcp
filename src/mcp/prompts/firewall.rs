//! Prompts du domaine pare-feu et NAT : « bloquer un hôte » (la redirection de port est le skill port-forward).
//!
//! Routeur de prompts propre au domaine, réuni aux autres par `prompts::domain_routers`.
use rmcp::{
    ErrorData as McpError,
    handler::server::wrapper::Parameters,
    model::{PromptMessage, Role},
    prompt, prompt_router, schemars,
};
use serde::Deserialize;

use crate::mcp::server::OpnsenseMcp;

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct BlockHostArgs {
    /// IP ou réseau CIDR à bloquer
    pub address: String,
    /// Alias de blocage (défaut : BLOCKED_HOSTS)
    pub alias: Option<String>,
    /// Interface de la règle de blocage (défaut : wan)
    pub interface: Option<String>,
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
configuration, sans toucher aux autres entrées ni recharger le pare-feu. L'alias ne bloque rien à lui seul : \
search(kind=\"firewall.rule\", phrase=\"{alias}\") doit montrer une règle action block, active (enabled=1), dont source_net \
cite {alias}, sur l'interface d'arrivée de l'hôte et avant les règles pass (sequence). Règle désactivée : toggle(enabled=true) ; \
règle absente : la créer comme ci-dessous ; dans les deux cas, apply(kind=\"firewall.rule\") ensuite.\n\
   - Sinon : create(kind=\"firewall.alias\", item={{name: \"{alias}\", type: \"network\", content: \"{addr}\", \
description: \"Hôtes bloqués\"}}), puis create(kind=\"firewall.rule\", item={{action: \"block\", interface: \"{iface}\", \
direction: \"in\", ipprotocol: \"inet46\", source_net: \"{alias}\", sequence: \"1\", description: \"Blocage {alias}\"}}) \
(dry_run d'abord), puis apply(kind=\"firewall.alias\") (recharge tout le pare-feu après contrôle anti-lockout).\n\
3. Couper les connexions déjà ouvertes : action(path=\"diagnostics/firewall/kill_states\", body={{filter: \"{addr}\"}}) \
(confirmation ; filtre IP ou CIDR uniquement).\n\
4. Vérifier : api_get firewall/alias_util/list/{alias} et le journal (api_get diagnostics/firewall/log). N'annoncer \
le blocage que si une règle block active cite l'alias.\n\
Pour lever le blocage : action(path=\"firewall/alias_util/delete/{alias}\", body={{address: \"{addr}\"}}).",
        addr = a.address,
    )
}

#[prompt_router(router = "firewall_prompt_router", vis = "pub(super)")]
impl OpnsenseMcp {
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
        vec![block_host(&BlockHostArgs { address: "203.0.113.7".into(), alias: None, interface: None })]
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
    fn block_host_adds_one_entry_and_kills_states() {
        let t = &texts()[0];
        assert!(t.contains("firewall/alias_util/add/BLOCKED_HOSTS") && t.contains("kill_states"), "{t}");
    }

    /// Un alias existant ne bloque rien sans règle : la règle est vérifiée avant de couper les états.
    #[test]
    fn block_host_checks_that_a_rule_uses_an_existing_alias() {
        let t = &texts()[0];
        let check = t.find("search(kind=\"firewall.rule\", phrase=\"BLOCKED_HOSTS\")").expect("règle vérifiée");
        assert!(check < t.find("kill_states").unwrap(), "{t}");
        assert!(t.contains("apply(kind=\"firewall.rule\")"), "règle créée ou réactivée : à appliquer ({t})");
    }
}
