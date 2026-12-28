//! Skills MCP (SEP-2640, extension `io.modelcontextprotocol/skills`) : guides courts chargés à la demande.
//!
//! Quatre skills embarqués dans le binaire (`skills/<nom>/SKILL.md`), servis par `skills/list`, `skills/get` et
//! `resources/read` (`skill://<nom>/SKILL.md`). Repli pour les clients sans l'extension : les mêmes fichiers sont
//! listés en resources, et chaque skill est aussi un prompt du même nom (argument facultatif). Rien n'est ajouté aux
//! descriptions d'outils : une ligne des instructions du serveur pointe vers eux.
use rmcp::{
    ErrorData as McpError,
    handler::server::wrapper::Parameters,
    model::{
        GetSkillResult, ListSkillsResult, PromptMessage, Resource, Role, Skill, SkillFrontmatter, SkillResource,
        SkillResources,
    },
    prompt, prompt_router, schemars,
};
use serde::Deserialize;

use super::server::OpnsenseMcp;

/// Un skill embarqué.
pub struct SkillDef {
    pub name: &'static str,
    pub text: &'static str,
}

/// Skills servis (ordre des URI).
pub const SKILLS: &[SkillDef] = &[
    SkillDef { name: "dns-dhcp-host", text: include_str!("../../skills/dns-dhcp-host/SKILL.md") },
    SkillDef { name: "firewall-change", text: include_str!("../../skills/firewall-change/SKILL.md") },
    SkillDef { name: "port-forward", text: include_str!("../../skills/port-forward/SKILL.md") },
    SkillDef { name: "wireguard-peer", text: include_str!("../../skills/wireguard-peer/SKILL.md") },
];

/// Type MIME des fichiers de skill.
const MARKDOWN: &str = "text/markdown";

/// URI du `SKILL.md` d'un skill.
pub fn uri(name: &str) -> String {
    format!("skill://{name}/SKILL.md")
}

/// `name` et `description` du bloc d'en-tête (`---` … `---`), et corps qui suit.
/// Fins de ligne \n ou \r\n (extraction Git sous Windows).
fn split(text: &str) -> (Option<&str>, Option<&str>, &str) {
    let mut offset = 0;
    let mut lines = text.split_inclusive('\n').map(|l| {
        offset += l.len();
        (l.trim_end(), offset)
    });
    if lines.next().map(|(l, _)| l) != Some("---") {
        return (None, None, text);
    }
    let mut head = Vec::new();
    for (line, end) in lines {
        if line == "---" {
            let field = |key: &str| {
                head.iter().find_map(|l: &&str| l.strip_prefix(key).and_then(|v| v.strip_prefix(':')).map(str::trim))
            };
            return (field("name"), field("description"), text[end..].trim_start());
        }
        head.push(line);
    }
    (None, None, text)
}

impl SkillDef {
    pub fn description(&self) -> &'static str {
        split(self.text).1.unwrap_or_default()
    }

    /// Texte sans l'en-tête (contenu des prompts de repli).
    pub fn body(&self) -> &'static str {
        split(self.text).2
    }

    /// Entrée de `skills/list` et `skills/get` : en-tête et manifeste (empreinte SHA-256 du fichier).
    pub fn skill(&self) -> Skill {
        let uri = uri(self.name);
        let frontmatter = SkillFrontmatter::new(self.name, self.description());
        let files = vec![SkillResource::from_bytes(uri.clone(), self.text.as_bytes())];
        Skill::new(uri, frontmatter, SkillResources::Files(files))
    }

    /// Resource du `SKILL.md` (repli pour les clients sans l'extension).
    pub fn resource(&self) -> Resource {
        Resource::new(uri(self.name), format!("skill-{}", self.name))
            .with_description(self.description())
            .with_mime_type(MARKDOWN)
    }
}

/// Réponse à `skills/list` : tous les skills sur une page.
pub fn list() -> ListSkillsResult {
    ListSkillsResult::with_all_items(SKILLS.iter().map(SkillDef::skill).collect())
}

/// Réponse à `skills/get` ; `-32602` pour une URI inconnue.
pub fn get(requested: &str) -> Result<GetSkillResult, McpError> {
    SKILLS
        .iter()
        .find(|s| uri(s.name) == requested)
        .map(|s| GetSkillResult::new(s.skill()))
        .ok_or_else(|| McpError::invalid_params(format!("skill inconnu : {requested}"), None))
}

/// Contenu d'un fichier de skill (`resources/read`), `None` hors des skills.
pub fn read(requested: &str) -> Option<&'static str> {
    SKILLS.iter().find(|s| uri(s.name) == requested).map(|s| s.text)
}

/// Resources de repli.
pub fn resources() -> Vec<Resource> {
    SKILLS.iter().map(SkillDef::resource).collect()
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct SkillPromptArgs {
    /// Demande ou paramètres de l'utilisateur (facultatif)
    pub request: Option<String>,
}

fn prompt_text(name: &str, a: &SkillPromptArgs) -> String {
    let body = SKILLS.iter().find(|s| s.name == name).map(SkillDef::body).unwrap_or_default();
    match a.request.as_deref().map(str::trim).filter(|r| !r.is_empty()) {
        Some(r) => format!("{body}\nDemande de l'utilisateur : {r}"),
        None => body.to_owned(),
    }
}

#[prompt_router(router = "skills_prompt_router", vis = "pub(super)")]
impl OpnsenseMcp {
    /// Modifier règles, NAT ou alias sans perdre l'accès : ordre, un seul apply, anti-lockout, vérification (skill)
    #[prompt(name = "firewall-change")]
    async fn skill_firewall_change(
        &self,
        Parameters(a): Parameters<SkillPromptArgs>,
    ) -> Result<Vec<PromptMessage>, McpError> {
        Ok(vec![PromptMessage::new_text(Role::User, prompt_text("firewall-change", &a))])
    }

    /// Redirection de port avec sa règle associée, alias de source, suppression propre (skill)
    #[prompt(name = "port-forward")]
    async fn skill_port_forward(
        &self,
        Parameters(a): Parameters<SkillPromptArgs>,
    ) -> Result<Vec<PromptMessage>, McpError> {
        Ok(vec![PromptMessage::new_text(Role::User, prompt_text("port-forward", &a))])
    }

    /// Publier un hôte : override Unbound puis réservation Kea hors pool, apply, caches (skill)
    #[prompt(name = "dns-dhcp-host")]
    async fn skill_dns_dhcp_host(
        &self,
        Parameters(a): Parameters<SkillPromptArgs>,
    ) -> Result<Vec<PromptMessage>, McpError> {
        Ok(vec![PromptMessage::new_text(Role::User, prompt_text("dns-dhcp-host", &a))])
    }

    /// Ajouter un pair WireGuard : PSK générée, allowed IPs, apply, contrôle du handshake (skill)
    #[prompt(name = "wireguard-peer")]
    async fn skill_wireguard_peer(
        &self,
        Parameters(a): Parameters<SkillPromptArgs>,
    ) -> Result<Vec<PromptMessage>, McpError> {
        Ok(vec![PromptMessage::new_text(Role::User, prompt_text("wireguard-peer", &a))])
    }
}

#[cfg(test)]
mod tests {
    use rmcp::model::validate_skills;

    use super::*;
    use crate::domain::{actions::classify, kinds::KindId};
    use crate::opnsense::ApiPath;

    #[test]
    fn skills_are_valid_and_match_their_frontmatter() {
        let listed = list();
        validate_skills(&listed.skills).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(listed.skills.len(), 4);
        for s in SKILLS {
            let (name, description, body) = split(s.text);
            assert_eq!(name, Some(s.name), "en-tête de {}", s.name);
            assert!(description.is_some_and(|d| !d.is_empty() && d.len() <= 1024), "{}", s.name);
            assert!(body.starts_with("# "), "{}", s.name);
            let skill = get(&uri(s.name)).unwrap_or_else(|e| panic!("{e:?}")).skill;
            skill.validate().unwrap_or_else(|e| panic!("{e}"));
            let SkillResources::Files(files) = &skill.resources else { panic!("manifeste attendu") };
            files[0].verify(s.text.as_bytes()).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(read(&uri(s.name)), Some(s.text));
        }
        assert!(get("skill://inconnu/SKILL.md").is_err());
        assert!(read("opnsense://kinds").is_none());
    }

    /// Une page par skill, sans IP, nom d'hôte ni convention propre à un réseau (dépôt public).
    #[test]
    fn skills_are_short_and_generic() {
        let ip = regex_like_ipv4;
        for s in SKILLS {
            assert!(s.text.lines().count() <= 60, "{} : une page au plus", s.name);
            assert!(!ip(s.text), "{} contient une adresse IP", s.name);
            for word in [".lan", ".home", ".local", "192.168", "10.0.", "172.16"] {
                assert!(!s.text.contains(word), "{} contient {word}", s.name);
            }
        }
    }

    fn regex_like_ipv4(text: &str) -> bool {
        text.split(|c: char| !(c.is_ascii_digit() || c == '.'))
            .filter(|w| *w != "0.0.0.0")
            .any(|w| w.split('.').count() == 4 && w.split('.').all(|p| !p.is_empty() && p.parse::<u8>().is_ok()))
    }

    #[test]
    fn skills_reference_existing_kinds_and_actions() {
        for s in SKILLS {
            for cap in s.text.split("kind=\"").skip(1) {
                let id = cap.split('"').next().unwrap_or_default();
                assert!(KindId::parse(id).is_some(), "{} : kind inconnu {id}", s.name);
            }
        }
        // Actions citées par les skills : connues de l'outil action.
        for p in ["firewall/alias_util/add/X", "firewall/alias_util/delete/X", "kea/leases4/del_lease/192.0.2.1"] {
            assert!(classify(&ApiPath::parse(p).unwrap_or_else(|e| panic!("{e}"))).is_ok(), "{p}");
        }
    }

    /// L'apply des règles et NAT est un `filter reload skip_alias` : un lot qui contient un alias s'applique par
    /// `firewall.alias`, sinon l'alias reste en attente.
    #[test]
    fn port_forward_skill_applies_the_alias_target_when_the_batch_has_an_alias() {
        let text = read(&uri("port-forward")).unwrap_or_default();
        let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(flat.contains("lot avec un alias → apply(kind=\"firewall.alias\")"), "{flat}");
        assert!(flat.contains("sans alias → apply(kind=\"firewall.port_forward\")"), "{flat}");
        assert!(flat.contains("alias supprimé dans le lot → firewall.alias"), "{flat}");
        let reloads = |kind: &str| KindId::parse(kind).is_some_and(|k| k.spec().reloads_filter());
        assert!(reloads("firewall.alias") && reloads("firewall.port_forward"));
    }

    #[test]
    fn frontmatter_parsing_accepts_crlf() {
        let (name, description, body) = split("---\r\nname: x\r\ndescription: d\r\n---\r\n\r\n# T\r\n");
        assert_eq!((name, description, body), (Some("x"), Some("d"), "# T\r\n"));
    }

    #[test]
    fn prompts_fall_back_to_the_skill_body() {
        let plain = prompt_text("port-forward", &SkillPromptArgs { request: None });
        assert!(plain.starts_with("# Redirection de port") && !plain.contains("name: port-forward"), "{plain}");
        let asked = prompt_text("port-forward", &SkillPromptArgs { request: Some("ouvrir 443".into()) });
        assert!(asked.ends_with("Demande de l'utilisateur : ouvrir 443"), "{asked}");
    }
}
