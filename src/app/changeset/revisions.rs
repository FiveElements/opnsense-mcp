//! Historique des révisions de `config.xml` (`core/backup/backups/this`) et diff entre deux révisions
//! (`core/backup/diff/this/{a}/{b}`), masqué ligne par ligne.
use serde::Serialize;
use serde_json::Value;

use crate::{
    backup::ConfigRevision,
    domain::redact::{Redactor, SET},
    opnsense::{ApiError, ApiPath, OpnsenseApi},
};

/// Lignes de diff renvoyées au plus (le reste est signalé par `truncated`).
pub const MAX_DIFF_LINES: usize = 400;
/// Longueur maximale d'une ligne de diff renvoyée.
const MAX_LINE_CHARS: usize = 300;

/// Révisions connues d'OPNsense, plus récentes en premier (OPNsense 26.7 en renvoie 5).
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

/// `core/backup/diff/this/{from}/{to}` : lignes de diff unifié du `config.xml` brut (secrets compris),
/// passées une à une au masquage avant de quitter cette fonction.
pub async fn config_diff(
    api: &dyn OpnsenseApi,
    redactor: &Redactor,
    from: &str,
    to: &str,
) -> Result<ConfigDiff, ApiError> {
    let path = ApiPath::new("core", "backup", "diff").arg("this")?.arg(from)?.arg(to)?;
    let resp = api.get(&path).await?;
    let raw: Vec<String> = match resp.get("items") {
        Some(Value::Array(items)) => items.iter().map(|l| l.as_str().unwrap_or_default().to_owned()).collect(),
        Some(Value::String(s)) => s.lines().map(str::to_owned).collect(),
        _ => Vec::new(),
    };
    let mut lines = redact_diff_lines(redactor, raw.iter().map(String::as_str));
    let truncated = lines.len() > MAX_DIFF_LINES;
    lines.truncate(MAX_DIFF_LINES);
    Ok(ConfigDiff { from: from.to_owned(), to: to.to_owned(), lines, truncated })
}

/// Masque des lignes de `config.xml` (ou de diff) : valeur des balises dont le nom désigne un secret
/// (`<psk>`, `<password>`, `<privkey>`…), y compris sur plusieurs lignes, puis matériel cryptographique
/// reconnaissable (PEM, clés base64) partout.
pub fn redact_diff_lines<'a>(redactor: &Redactor, lines: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut open_secret: Option<String> = None;
    lines
        .map(|line| {
            let (prefix, body) = split_diff_prefix(line);
            let masked = if let Some(tag) = open_secret.clone() {
                let close = format!("</{tag}>");
                match body.find(&close) {
                    Some(pos) => {
                        open_secret = None;
                        format!("{SET}{}", mask_tags(redactor, &body[pos..], &mut open_secret))
                    }
                    None => SET.to_owned(),
                }
            } else {
                mask_tags(redactor, body, &mut open_secret)
            };
            let full = format!("{prefix}{}", redactor.redact_text(&masked));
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

fn split_diff_prefix(line: &str) -> (&str, &str) {
    match line.chars().next() {
        Some(c @ ('+' | '-' | ' ')) => line.split_at(c.len_utf8()),
        _ => ("", line),
    }
}

/// Remplace la valeur des balises secrètes d'une ligne ; une balise ouverte sans fermeture sur la ligne
/// masque la suite et les lignes suivantes jusqu'à sa fermeture.
fn mask_tags(redactor: &Redactor, body: &str, open_secret: &mut Option<String>) -> String {
    let mut out = String::with_capacity(body.len());
    let mut rest = body;
    while let Some(start) = rest.find('<') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('>') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let tag_text = &after[..end];
        out.push('<');
        out.push_str(tag_text);
        out.push('>');
        rest = &after[end + 1..];
        let name = tag_text.split_whitespace().next().unwrap_or_default();
        let opening = !name.is_empty() && !name.starts_with(['/', '?', '!']) && !tag_text.ends_with('/');
        if opening && redactor.is_secret_field(name) {
            let close = format!("</{name}>");
            match rest.find(&close) {
                Some(pos) => {
                    out.push_str(if rest[..pos].is_empty() { "" } else { SET });
                    rest = &rest[pos..];
                }
                None => {
                    if !rest.trim().is_empty() {
                        out.push_str(SET);
                    }
                    *open_secret = Some(name.to_owned());
                    return out;
                }
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let out = redact_diff_lines(&r, lines.into_iter());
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

    #[test]
    fn key_material_is_masked_anywhere() {
        let r = Redactor::default();
        let key = "YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
        let out = redact_diff_lines(&r, [format!("+  <pubkey_other>{key}</pubkey_other>").as_str()].into_iter());
        assert!(!out[0].contains(key), "{}", out[0]);
    }
}
