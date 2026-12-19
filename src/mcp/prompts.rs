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
pub struct PublishServiceArgs {
    /// Nom d'hôte DNS (sans domaine)
    pub hostname: String,
    /// Domaine local
    pub domain: String,
    /// IP cible
    pub target_ip: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct WireguardPeerArgs {
    /// Nom du pair
    pub name: String,
    /// Nom ou uuid de l'instance WireGuard
    pub server: String,
    /// Adresse tunnel du pair, ex. 10.10.0.5/32
    pub tunnel_address: String,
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
6. apply(kind=\"kea.reservation\"){apply_alias}.\n\
En cas d'échec, citer les validations renvoyées.",
        mac = a.mac,
        host = a.hostname,
        ip = a.ip.as_deref().unwrap_or("à proposer"),
        desc = a.description.as_deref().unwrap_or(""),
        iot = match &a.iot_alias {
            Some(alias) => format!(
                "Ajouter l'IP à l'alias {alias} : search(kind=\"firewall.alias\", phrase=\"{alias}\"), get, puis update du champ content (liste séparée par des retours ligne) avec dry_run=true d'abord."
            ),
            None => "Pas d'alias de pare-feu à modifier.".into(),
        },
        apply_alias = if a.iot_alias.is_some() { " puis apply(kind=\"firewall.alias\")" } else { "" },
    )
}

pub fn publish_service(a: &PublishServiceArgs) -> String {
    format!(
        "Objectif : publier {h}.{d} vers {ip}.\n\
1. search(kind=\"unbound.host_override\", phrase=\"{h}\") : éviter les doublons.\n\
2. search(kind=\"kea.reservation\", phrase=\"{ip}\") : s'assurer que {ip} est réservée (sinon proposer une réservation).\n\
3. create(kind=\"unbound.host_override\", item={{hostname: \"{h}\", domain: \"{d}\", rr: \"A\", server: \"{ip}\", description}}, dry_run=true), puis dry_run=false.\n\
4. apply(kind=\"unbound.host_override\") — l'utilisateur devra confirmer.\n\
5. Si un reverse proxy (Caddy) est utilisé, indiquer la configuration à ajouter ; ne pas la modifier sans demande explicite.",
        h = a.hostname,
        d = a.domain,
        ip = a.target_ip,
    )
}

pub fn wireguard_peer(a: &WireguardPeerArgs) -> String {
    format!(
        "Objectif : ajouter le pair WireGuard {n} sur l'instance {s} (adresse {t}).\n\
- La clé privée du pair est générée côté appareil (ou via le Peer generator de l'interface OPNsense) et n'est JAMAIS stockée ni affichée ici.\n\
- Utiliser un PSK, keepalive 25.\n\
1. search(kind=\"wireguard.server\", phrase=\"{s}\") pour obtenir l'uuid de l'instance.\n\
2. create(kind=\"wireguard.client\", item={{name: \"{n}\", pubkey, psk, tunneladdress: \"{t}\", keepalive: \"25\", servers: \"<uuid instance>\" (chaîne, uuids séparés par des virgules)}}, dry_run=true), puis dry_run=false.\n\
3. apply(kind=\"wireguard.client\"), puis vérifier la resource opnsense://status/wireguard après la première connexion.\n\
Le PSK n'est jamais relu : les secrets apparaissent comme <set>.",
        n = a.name,
        s = a.server,
        t = a.tunnel_address,
    )
}

pub fn rotate_psk(a: &RotatePskArgs) -> String {
    format!(
        "Objectif : faire tourner le PSK du pair {p}.\n\
1. search(kind=\"wireguard.client\", phrase=\"{p}\") → uuid.\n\
2. Générer un nouveau PSK hors de ce contexte (wg genpsk côté utilisateur) ; ne jamais l'écrire dans la conversation au-delà de l'appel.\n\
3. get(kind=\"wireguard.client\", uuid) : relever le champ servers (instances du pair, ex. \"u1,u2\").\n\
4. update(kind=\"wireguard.client\", uuid, item={{psk: <nouveau>, servers: \"<valeur relevée>\"}}, dry_run=true) puis dry_run=false. \
Sans servers, OPNsense détacherait le pair de toutes ses instances (le serveur MCP réinjecte la valeur courante, mais la passer explicitement reste plus sûr) ; servers est une chaîne séparée par des virgules, jamais un tableau.\n\
5. apply(kind=\"wireguard.client\") (confirmation de l'utilisateur ; coupure possible des tunnels) et rappeler à l'utilisateur de mettre à jour l'appareil ; vérifier le handshake via opnsense://status/wireguard.",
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
        assert!(!add_device(&a).contains("firewall.alias"));
        a.iot_alias = Some("IOT".into());
        let text = add_device(&a);
        assert!(text.contains("IOT") && text.contains("firewall.alias"));
    }

    #[test]
    fn rotate_psk_keeps_peer_servers() {
        let text = rotate_psk(&RotatePskArgs { peer: "p".into() });
        assert!(text.contains("servers"), "{text}");
        assert!(!text.contains("item={psk: <nouveau>}"), "un update {{psk}} seul détacherait le pair");
    }

    #[test]
    fn prompts_reference_existing_kinds() {
        let texts = [
            publish_service(&PublishServiceArgs {
                hostname: "h".into(),
                domain: "d".into(),
                target_ip: "1.2.3.4".into(),
            }),
            wireguard_peer(&WireguardPeerArgs { name: "n".into(), server: "s".into(), tunnel_address: "t".into() }),
            rotate_psk(&RotatePskArgs { peer: "p".into() }),
        ];
        for t in texts {
            for cap in t.split("kind=\"").skip(1) {
                let id = cap.split('"').next().unwrap();
                assert!(crate::domain::kinds::KindId::parse(id).is_some(), "kind inconnu dans un prompt: {id}");
            }
        }
    }
}
