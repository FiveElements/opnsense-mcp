//! Workflows d'administration exposés comme prompts MCP.
use rmcp::{handler::server::router::prompt::PromptRouter, schemars};
use serde::Deserialize;

use super::server::OpnsenseMcp;

// Prompts des domaines : un fichier par domaine, chacun avec son routeur, réunis par [`domain_routers`].
mod dns_dhcp;
mod firewall;

/// Routeurs de prompts des domaines, ajoutés à celui du serveur (prompts généraux).
pub(super) fn domain_routers() -> PromptRouter<OpnsenseMcp> {
    OpnsenseMcp::firewall_prompt_router() + OpnsenseMcp::dns_dhcp_prompt_router()
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct AddDeviceArgs {
    /// Adresse MAC de l'appareil (ou fragment pour le retrouver dans les baux)
    pub mac: String,
    /// Nom d'hôte souhaité
    pub hostname: String,
    /// IP fixe souhaitée (hors pool dynamique) ; sinon à proposer
    pub ip: Option<String>,
    /// Description
    pub description: Option<String>,
    /// Alias de pare-feu à compléter (ex. alias IoT)
    pub iot_alias: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct RotatePskArgs {
    /// Nom du pair WireGuard
    pub peer: String,
}

pub fn add_device(a: &AddDeviceArgs) -> String {
    format!(
        "Objectif : déclarer l'appareil {mac} sous le nom {host}.\n\
1. search(kind=\"kea.lease\", phrase=\"{mac}\") pour retrouver le bail et le sous-réseau.\n\
2. search(kind=\"kea.subnet\") puis get(kind=\"kea.subnet\", uuid) : relever le pool dynamique.\n\
3. Choisir l'IP {ip} — elle doit être dans le sous-réseau mais HORS du pool ; vérifier qu'aucune réservation ne l'utilise (search kea.reservation).\n\
4. create(kind=\"kea.reservation\", item={{subnet, hw_address, ip_address, hostname: \"{host}\", description: \"{desc}\"}}, dry_run=true), montrer le résultat, puis dry_run=false.\n\
5. {iot}\n\
6. apply(kind=\"kea.reservation\").\n\
En cas d'échec, citer les validations renvoyées.",
        mac = a.mac,
        host = a.hostname,
        ip = a.ip.as_deref().unwrap_or("à proposer"),
        desc = a.description.as_deref().unwrap_or(""),
        iot = match &a.iot_alias {
            Some(alias) => format!(
                "Ajouter l'IP à l'alias {alias} (type host ou network) une entrée à la fois, sans réécrire la liste : \
action(path=\"firewall/alias_util/add/{alias}\", body={{address: \"<IP réservée>\"}}) (confirmée par l'utilisateur, effet immédiat sur pf, rien à appliquer). \
Ne jamais faire update du champ content : une liste recopiée de travers perdrait des entrées. Pour retirer : firewall/alias_util/delete/{alias}."
            ),
            None => "Pas d'alias de pare-feu à modifier.".into(),
        },
    )
}

pub fn rotate_psk(a: &RotatePskArgs) -> String {
    format!(
        "Objectif : faire tourner le PSK du pair {p}.\n\
1. search(kind=\"wireguard.client\", phrase=\"{p}\") → uuid.\n\
2. Le nouveau PSK est généré par OPNsense : psk: \"<generate>\" (après confirmation de l'utilisateur, jamais renvoyé). Ne jamais demander ni écrire de PSK dans la conversation.\n\
3. get(kind=\"wireguard.client\", uuid) : relever le champ servers (instances du pair, ex. \"u1,u2\").\n\
4. update(kind=\"wireguard.client\", uuid, item={{psk: \"<generate>\", servers: \"<valeur relevée>\"}}, dry_run=true) puis dry_run=false, une seule fois (chaque appel génère une nouvelle clé). \
Sans servers, OPNsense détacherait le pair de toutes ses instances (le serveur MCP réinjecte la valeur courante, mais la passer explicitement reste plus sûr) ; servers est une chaîne séparée par des virgules, jamais un tableau.\n\
5. apply(kind=\"wireguard.client\") (confirmation de l'utilisateur ; coupure possible des tunnels), puis rappeler à l'utilisateur de copier lui-même le nouveau PSK depuis l'interface OPNsense (VPN > WireGuard > Peers) vers l'appareil ; vérifier le handshake via opnsense://status/wireguard.",
        p = a.peer,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_device_mentions_alias_only_when_given() {
        let mut a =
            AddDeviceArgs { mac: "aa:bb".into(), hostname: "tv".into(), ip: None, description: None, iot_alias: None };
        assert!(!add_device(&a).contains("alias_util"));
        a.iot_alias = Some("IOT".into());
        let text = add_device(&a);
        assert!(text.contains("IOT") && text.contains("alias_util"));
    }

    #[test]
    fn rotate_psk_keeps_peer_servers() {
        let text = rotate_psk(&RotatePskArgs { peer: "p".into() });
        assert!(text.contains("servers"), "{text}");
        assert!(!text.contains("item={psk: \"<generate>\"}"), "un update {{psk}} seul détacherait le pair");
    }

    /// Les PSK sont générés par OPNsense (« <generate> ») : aucun secret ne transite par la conversation.
    #[test]
    fn psk_prompts_never_route_secrets_through_the_conversation() {
        let rotate = rotate_psk(&RotatePskArgs { peer: "p".into() });
        let peer = crate::mcp::skills::SKILLS.iter().find(|s| s.name == "wireguard-peer").map(|s| s.text.to_owned());
        for t in [&rotate, &peer.unwrap_or_default()] {
            assert!(t.contains("psk: \"<generate>\""), "{t}");
            assert!(!t.contains("wg genpsk") && !t.contains("<nouveau>"), "{t}");
        }
    }

    /// L'alias est complété entrée par entrée (alias_util), jamais par réécriture de toute la liste.
    #[test]
    fn add_device_adds_one_alias_entry() {
        let a = AddDeviceArgs {
            mac: "aa:bb".into(),
            hostname: "tv".into(),
            ip: None,
            description: None,
            iot_alias: Some("IOT".into()),
        };
        let text = add_device(&a);
        assert!(text.contains("firewall/alias_util/add/IOT"), "{text}");
        assert!(!text.contains("update du champ content (liste"), "{text}");
        assert!(!text.contains("apply(kind=\"firewall.alias\")"), "{text}");
    }

    #[test]
    fn prompts_reference_existing_kinds() {
        let texts = [rotate_psk(&RotatePskArgs { peer: "p".into() })];
        for t in texts {
            for cap in t.split("kind=\"").skip(1) {
                let id = cap.split('"').next().unwrap();
                assert!(crate::domain::kinds::KindId::parse(id).is_some(), "kind inconnu dans un prompt: {id}");
            }
        }
    }
}
