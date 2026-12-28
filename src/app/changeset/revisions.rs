//! Historique des révisions de `config.xml` (`core/backup/backups/this`) et diff entre deux révisions
//! (`core/backup/diff/this/{a}/{b}`), masqué ligne par ligne.
use serde::Serialize;
use serde_json::Value;

use crate::{
    backup::ConfigRevision,
    domain::redact::Redactor,
    opnsense::{ApiError, ApiPath, OpnsenseApi},
};

/// Lignes de diff renvoyées au plus (le reste est signalé par `truncated`).
pub const MAX_DIFF_LINES: usize = 400;
/// Longueur maximale d'une ligne de diff renvoyée.
const MAX_LINE_CHARS: usize = 300;

/// Révisions connues d'OPNsense, plus récentes en premier. Historique borné : OPNsense renvoie les fichiers de
/// `/conf/backup`, dont il ne garde que `system > backupcount`.
pub async fn fetch_revisions(api: &dyn OpnsenseApi) -> Result<Vec<ConfigRevision>, ApiError> {
    let resp = api.get(&ApiPath::new("core", "backup", "backups").arg("this")?).await?;
    let items = resp.get("items").and_then(Value::as_array).cloned().unwrap_or_default();
    let text = |v: &Value, k: &str| -> String {
        match v.get(k) {
            Some(Value::String(s)) => clean(s, 120),
            Some(Value::Number(n)) => n.to_string(),
            _ => String::new(),
        }
    };
    let mut revs: Vec<ConfigRevision> = items
        .iter()
        .map(|i| ConfigRevision {
            id: text(i, "id"),
            time: text(i, "time"),
            time_iso: text(i, "time_iso"),
            username: text(i, "username"),
            description: text(i, "description"),
        })
        .filter(|r| !r.id.is_empty())
        .collect();
    revs.sort_by(|a, b| b.epoch().unwrap_or_default().total_cmp(&a.epoch().unwrap_or_default()));
    Ok(revs)
}

/// Compte auteur de la révision créée par l'écriture `path` envoyée après la révision `start` : OPNsense décrit chaque
/// révision par l'URI de la requête (`Core/Config.php`, « /api/<chemin> made changes », suite traduite). `None` si
/// aucune ne correspond, ou si plusieurs comptes ont appelé le même endpoint (la GUI utilise la même API) : mieux vaut
/// un compte inconnu qu'un tiers pris pour le MCP.
pub fn author_of<'a>(revs: &'a [ConfigRevision], start: &ConfigRevision, path: &str) -> Option<&'a str> {
    let since = start.epoch()?;
    let uri = format!("/api/{path}");
    let mut authors = revs
        .iter()
        .filter(|r| r.id != start.id && r.epoch().is_some_and(|t| t > since))
        .filter(|r| r.description.split_whitespace().any(|w| w.trim_end_matches('/').ends_with(&uri)))
        .map(|r| r.username.as_str());
    let first = authors.next().filter(|u| !u.is_empty())?;
    authors.all(|u| u == first).then_some(first)
}

fn clean(s: &str, max: usize) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(max).collect()
}

/// Diff masqué entre deux révisions.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConfigDiff {
    pub from: String,
    pub to: String,
    pub lines: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

/// Diff unifié de `from` (ancienne révision, `---`) vers `to` (nouvelle, `+++`) : lignes du `config.xml` brut
/// (secrets compris, échappées en HTML), passées une à une au masquage avant de quitter cette fonction.
/// `core/backup/diff/this/{a}/{b}` d'OPNsense produit le diff de `b` vers `a` : il est donc appelé avec
/// `{to}/{from}` pour que les lignes `-` soient l'ancien état et les `+` le nouveau, comme `from`/`to`.
pub async fn config_diff(
    api: &dyn OpnsenseApi,
    redactor: &Redactor,
    extra: &[String],
    from: &str,
    to: &str,
) -> Result<ConfigDiff, ApiError> {
    let path = ApiPath::new("core", "backup", "diff").arg("this")?.arg(to)?.arg(from)?;
    let resp = api.get(&path).await?;
    let raw: Vec<String> = match resp.get("items") {
        Some(Value::Array(items)) => items.iter().map(|l| l.as_str().unwrap_or_default().to_owned()).collect(),
        Some(Value::String(s)) => s.lines().map(str::to_owned).collect(),
        _ => Vec::new(),
    };
    let mut lines = redact_diff_lines(redactor, raw.iter().map(String::as_str), extra);
    let truncated = lines.len() > MAX_DIFF_LINES;
    lines.truncate(MAX_DIFF_LINES);
    Ok(ConfigDiff { from: from.to_owned(), to: to.to_owned(), lines, truncated })
}

/// Masque des lignes de diff de `config.xml` (voir [`Redactor::redact_config_diff_lines`] : décodage HTML, blocs
/// `<revision>` retirés, balises secrètes par nom ou déclarées par les modèles (`extra`), matériel cryptographique)
/// et coupe les lignes trop longues.
pub fn redact_diff_lines<'a>(
    redactor: &Redactor,
    lines: impl IntoIterator<Item = &'a str>,
    extra: &[String],
) -> Vec<String> {
    redactor
        .redact_config_diff_lines(lines, extra)
        .into_iter()
        .map(|full| {
            if full.chars().count() > MAX_LINE_CHARS {
                let mut cut: String = full.chars().take(MAX_LINE_CHARS).collect();
                cut.push('…');
                cut
            } else {
                full
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Compte du MCP : auteur de la révision qui cite notre écriture, jamais celui d'une révision intercalée ; endpoint
    /// appelé par deux comptes : inconnu.
    #[test]
    fn author_is_read_from_the_revision_of_our_write() {
        let rev = |n: u32, user: &str, description: &str| ConfigRevision {
            id: format!("config-{n}.xml"),
            time: n.to_string(),
            time_iso: String::new(),
            username: user.into(),
            description: description.into(),
        };
        let start = rev(1, "root@gui", "/api/kea/dhcpv4/add_reservation made changes");
        let ours = rev(2, "mcp@host", "/api/kea/dhcpv4/add_reservation made changes");
        let gui = rev(3, "root@gui", "/firewall_rules.php made changes");
        let path = "kea/dhcpv4/add_reservation";
        let revs = [gui.clone(), ours.clone(), start.clone()];
        assert_eq!(author_of(&revs, &start, path), Some("mcp@host"));
        assert_eq!(author_of(&[gui, start.clone()], &start, path), None);
        let same = rev(4, "root@gui", "/api/kea/dhcpv4/add_reservation made changes");
        assert_eq!(author_of(&[same, ours, start.clone()], &start, path), None);
        assert_eq!(author_of(&revs, &start, "kea/dhcpv4/add_res"), None);
    }

    #[test]
    fn secret_tags_are_masked_line_by_line() {
        let r = Redactor::default();
        let lines = [
            "--- config-1.xml",
            "@@ -1,4 +1,4 @@",
            "-        <psk>OLDSECRET</psk>",
            "+        <psk>NEWSECRET</psk>",
            "         <name>phone</name>",
            "+        <password>$2y$10$abc</password><descr>x</descr>",
            "-        <privkey>",
            "-          AAAAB3NzaC1yc2EAAAADAQABAAABAQ",
            "-        </privkey>",
            "+        <description>pas un secret</description>",
            "         <basicauthpass/>",
        ];
        let out = redact_diff_lines(&r, lines, &[]);
        let joined = out.join("\n");
        for secret in ["OLDSECRET", "NEWSECRET", "$2y$10$abc", "AAAAB3NzaC1yc2EAAAADAQABAAABAQ"] {
            assert!(!joined.contains(secret), "{secret} : {joined}");
        }
        assert_eq!(out[2], "-        <psk><set></psk>");
        assert_eq!(out[5], "+        <password><set></password><descr>x</descr>");
        assert_eq!(out[7], "-<set>");
        assert_eq!(out[8], "-<set></privkey>");
        assert!(out[9].contains("pas un secret"));
        assert_eq!(out[10], "         <basicauthpass/>");
    }

    /// OPNsense renvoie le diff de `{b}` vers `{a}` : appelé avec `{to}/{from}` pour aller de l'ancien (`-`) au nouveau
    /// (`+`), cohérent avec `from`/`to` ; lignes échappées en HTML décodées et masquées.
    #[tokio::test]
    async fn diff_goes_from_old_to_new_and_is_masked() {
        let api = crate::opnsense::fake::FakeApi::new().on(
            "core/backup/diff/this/config-200.xml/config-100.xml",
            serde_json::json!({"items": [
                "--- /conf/backup/config-100.xml",
                "+++ /conf/backup/config-200.xml",
                "@@ -1,6 +1,6 @@",
                " &lt;revision&gt;",
                "-  &lt;user_apitoken&gt;OLDAPITOKEN&lt;/user_apitoken&gt;",
                "+  &lt;user_apitoken&gt;NEWAPITOKEN&lt;/user_apitoken&gt;",
                " &lt;/revision&gt;",
                "-  &lt;enabled&gt;1&lt;/enabled&gt;",
                "+  &lt;enabled&gt;0&lt;/enabled&gt;",
            ]}),
        );
        let d = config_diff(&api, &Redactor::default(), &[], "config-100.xml", "config-200.xml").await.unwrap();
        assert_eq!(api.paths(), ["GET core/backup/diff/this/config-200.xml/config-100.xml"]);
        assert_eq!((d.from.as_str(), d.to.as_str()), ("config-100.xml", "config-200.xml"));
        assert_eq!(
            d.lines,
            [
                "--- /conf/backup/config-100.xml",
                "+++ /conf/backup/config-200.xml",
                "@@ -1,6 +1,6 @@",
                "-  <enabled>1</enabled>",
                "+  <enabled>0</enabled>",
            ]
        );
    }

    #[test]
    fn key_material_is_masked_anywhere() {
        let r = Redactor::default();
        let key = "YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
        let out = redact_diff_lines(&r, [format!("+  <pubkey_other>{key}</pubkey_other>").as_str()], &[]);
        assert!(!out[0].contains(key), "{}", out[0]);
    }
}
