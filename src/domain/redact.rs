//! Masquage des secrets côté serveur (P2) : rien de sensible ne sort vers l'agent.
use serde_json::{Map, Value};

use crate::opnsense::ApiError;

pub const SET: &str = "<set>";
pub const EMPTY: &str = "<empty>";

/// Fragments de noms de champs considérés comme secrets (comparaison insensible à la casse).
const SECRET_FRAGMENTS: &[&str] = &[
    "psk",
    "preshared",
    "privkey",
    "private",
    "password",
    "passwd",
    "secret",
    "token",
    "passphrase",
    "prv",
    "crt",
    "certificate",
    "seed",
    "community",
    "bindpw",
    "otp",
    "hash",
    "hmac",
    "salt",
    "credential",
];

/// Noms exacts considérés comme secrets.
const SECRET_EXACT: &[&str] = &["cert", "pwd"];

/// Tout nom contenant ce fragment est secret (dns_cf_key, auth_key, tsig_key, apikey…), sauf liste blanche.
const KEY_FRAGMENT: &str = "key";

/// Fragments contenant « key » mais désignant des métadonnées non secrètes.
/// Ils sont retirés du nom avant la recherche de `key`.
const KEY_ALLOWLIST: &[&str] = &[
    "keepalive",
    "keytype",
    "key_type",
    "keysize",
    "key_size",
    "keylength",
    "key_length",
    "keyusage",
    "key_usage",
    "keyexchange",
    "key_exchange",
    "keyingtries",
    "rekey",
    "keyword",
    "keyname",
    "key_name",
    "keyalg",
    "key_alg",
];

/// Suffixe secret (basicauthpass, smtp_pass…), hors exceptions.
const PASS_SUFFIX: &str = "pass";
const PASS_ALLOWLIST: &[&str] = &["bypass", "compass"];

const PUBLIC_KEY_FRAGMENTS: &[&str] = &["pubkey", "public_key", "public-key", "publickey"];

/// Début de « -----BEGIN » encodé en base64 (PEM ré-encodé, ex. certificats OPNsense).
const PEM_BASE64: &str = "LS0tLS1CRUdJTi";

#[derive(Debug, Clone, Copy, Default)]
pub struct Redactor {
    pub redact_pubkeys: bool,
}

impl Redactor {
    pub fn new(redact_pubkeys: bool) -> Self {
        Self { redact_pubkeys }
    }

    fn is_public_key_field(name: &str) -> bool {
        PUBLIC_KEY_FRAGMENTS.iter().any(|f| name.contains(f))
    }

    pub fn is_secret_field(&self, name: &str) -> bool {
        let n = name.to_ascii_lowercase();
        if Self::is_public_key_field(&n) {
            return self.redact_pubkeys;
        }
        if SECRET_EXACT.contains(&n.as_str()) || SECRET_FRAGMENTS.iter().any(|f| n.contains(f)) {
            return true;
        }
        if n.ends_with(PASS_SUFFIX) && !PASS_ALLOWLIST.iter().any(|a| n.ends_with(a)) {
            return true;
        }
        let stripped = KEY_ALLOWLIST.iter().fold(n, |acc, a| acc.replace(a, "_"));
        stripped.contains(KEY_FRAGMENT)
    }

    /// Copie masquée d'une valeur JSON.
    pub fn redact(&self, value: &Value) -> Value {
        match value {
            Value::Object(map) => Value::Object(self.redact_map(map)),
            Value::Array(items) => Value::Array(items.iter().map(|v| self.redact(v)).collect()),
            Value::String(s) if looks_like_key_material(s) => Value::String(SET.into()),
            other => other.clone(),
        }
    }

    fn redact_map(&self, map: &Map<String, Value>) -> Map<String, Value> {
        map.iter()
            .map(|(k, v)| {
                let v = if self.is_secret_field(k) {
                    Value::String(mask(v).into())
                } else if Self::is_public_key_field(&k.to_ascii_lowercase()) {
                    // Clé publique explicitement nommée : ne pas la confondre avec une clé privée (même format).
                    v.clone()
                } else {
                    self.redact(v)
                };
                (k.clone(), v)
            })
            .collect()
    }

    /// Comme [`Self::redact`], en masquant aussi les champs secrets connus d'un modèle (`extra` : noms, éventuellement
    /// pointés ; comparés au nom complet ou à son dernier segment).
    pub fn redact_fields(&self, value: &Value, extra: &[String]) -> Value {
        let redacted = self.redact(value);
        if extra.is_empty() { redacted } else { mask_named(&redacted, extra) }
    }

    /// Le champ est-il secret, par son nom ou parce que le modèle le déclare (`extra`) ?
    pub fn is_secret_field_in(&self, name: &str, extra: &[String]) -> bool {
        self.is_secret_field(name) || is_listed(name, extra)
    }

    /// Masque le matériel cryptographique reconnaissable dans un texte libre (messages d'erreur OPNsense).
    pub fn redact_text(&self, text: &str) -> String {
        redact_base64_tokens(&redact_pem_blocks(text))
    }

    /// Réponse d'un diff de config.xml (`core/backup/diff` : `{"items": [lignes]}`, échappées en HTML) : chaque ligne
    /// est décodée puis masquée par nom d'élément XML (`<password>…</password>` → `<password><set></password>`,
    /// y compris sur plusieurs lignes), puis par forme (PEM, clés base64). Le reste de la réponse est masqué normalement.
    pub fn redact_config_diff(&self, value: &Value) -> Value {
        let mut out = self.redact(value);
        if let Some(items) = value.get("items").and_then(Value::as_array)
            && let Some(o) = out.as_object_mut()
        {
            let mut open: Option<String> = None;
            let lines = items
                .iter()
                .map(|l| {
                    Value::String(self.redact_config_line(&unescape_html(l.as_str().unwrap_or_default()), &mut open))
                })
                .collect();
            o.insert("items".into(), Value::Array(lines));
        }
        out
    }

    /// Masque une ligne de diff de config.xml ; `open` = élément secret ouvert sur une ligne précédente.
    fn redact_config_line(&self, line: &str, open: &mut Option<String>) -> String {
        let header = line.starts_with("+++") || line.starts_with("---") || line.starts_with("@@");
        let (prefix, body) = match line.chars().next() {
            Some(c @ ('+' | '-' | ' ')) if !header => line.split_at(c.len_utf8()),
            _ => ("", line),
        };
        if header {
            return self.redact_text(line);
        }
        if let Some(tag) = open.clone() {
            let close = format!("</{tag}>");
            return match body.find(&close) {
                Some(i) => {
                    *open = None;
                    format!("{prefix}{SET}{}", self.redact_xml_body(&body[i..], open))
                }
                None => format!("{prefix}{SET}"),
            };
        }
        format!("{prefix}{}", self.redact_xml_body(body, open))
    }

    /// Remplace le contenu des éléments secrets d'un fragment XML ; un élément secret non fermé ouvre `open`.
    fn redact_xml_body(&self, body: &str, open: &mut Option<String>) -> String {
        let mut out = String::with_capacity(body.len());
        let mut rest = body;
        while let Some(lt) = rest.find('<') {
            out.push_str(&rest[..lt]);
            let after = &rest[lt + 1..];
            let Some(gt) = after.find('>') else {
                out.push_str(&rest[lt..]);
                rest = "";
                break;
            };
            let tag = &after[..gt];
            out.push('<');
            out.push_str(tag);
            out.push('>');
            rest = &after[gt + 1..];
            let name = tag.split_whitespace().next().unwrap_or_default();
            let opening =
                !tag.starts_with('/') && !tag.starts_with('!') && !tag.starts_with('?') && !tag.ends_with('/');
            if opening && self.is_secret_field(name) {
                let close = format!("</{name}>");
                match rest.find(&close) {
                    Some(i) => {
                        out.push_str(if rest[..i].is_empty() { EMPTY } else { SET });
                        rest = &rest[i..];
                    }
                    None => {
                        out.push_str(SET);
                        *open = Some(name.to_owned());
                        rest = "";
                    }
                }
            }
        }
        out.push_str(rest);
        self.redact_text(&out)
    }

    /// Erreur OPNsense dont les messages et validations ont été masqués.
    pub fn redact_error(&self, err: ApiError) -> ApiError {
        err.map_text(|s| self.redact_text(s))
    }
}

fn is_listed(name: &str, extra: &[String]) -> bool {
    extra.iter().any(|f| f == name || f.rsplit('.').next() == Some(name))
}

fn mask_named(value: &Value, extra: &[String]) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| {
                    let v = if is_listed(k, extra) { Value::String(mask(v).into()) } else { mask_named(v, extra) };
                    (k.clone(), v)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(|v| mask_named(v, extra)).collect()),
        other => other.clone(),
    }
}

/// Décode l'échappement HTML appliqué par OPNsense aux lignes de diff (`htmlspecialchars`).
fn unescape_html(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#039;", "'")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

/// `<set>` / `<empty>` selon que le secret est renseigné.
pub fn mask(v: &Value) -> &'static str {
    let empty = match v {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty() || is_unselected_options(o),
        Value::Bool(_) | Value::Number(_) => false,
    };
    if empty { EMPTY } else { SET }
}

/// Champ « select » OPNsense dont aucune option n'est sélectionnée.
fn is_unselected_options(o: &Map<String, Value>) -> bool {
    o.values().all(|opt| opt.get("selected").is_some_and(|s| s == 0 || s == false))
}

/// Matériel cryptographique reconnaissable quel que soit le nom du champ :
/// PEM en clair ou ré-encodé en base64, clé de 32 octets en base64 (WireGuard).
fn looks_like_key_material(s: &str) -> bool {
    if s.contains(PEM_BASE64) || is_base64_key32(s.trim()) {
        return true;
    }
    let Some(pos) = s.find("-----BEGIN ") else { return false };
    let header = s[pos..].lines().next().unwrap_or_default().to_ascii_uppercase();
    header.contains("KEY") || header.contains("CERTIFICATE")
}

fn is_base64_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '+' || c == '/'
}

/// 32 octets encodés en base64 : 43 caractères puis `=` (format des clés WireGuard).
fn is_base64_key32(s: &str) -> bool {
    s.len() == 44 && s.ends_with('=') && s[..43].chars().all(is_base64_char)
}

/// Remplace chaque bloc `-----BEGIN …-----END …-----` (ou jusqu'à la fin s'il n'est pas fermé).
fn redact_pem_blocks(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN ") {
        out.push_str(&rest[..start]);
        out.push_str(SET);
        let after = &rest[start..];
        rest = match after.find("-----END ") {
            Some(end) => {
                let tail = &after[end + "-----END ".len()..];
                match tail.find("-----") {
                    Some(close) => &tail[close + 5..],
                    None => "",
                }
            }
            None => "",
        };
    }
    out.push_str(rest);
    out
}

/// Remplace les jetons base64 ressemblant à une clé (32 octets) ou à un PEM encodé.
fn redact_base64_tokens(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut token = String::new();
    let flush = |token: &mut String, out: &mut String| {
        if is_base64_key32(token) || token.contains(PEM_BASE64) {
            out.push_str(SET);
        } else {
            out.push_str(token);
        }
        token.clear();
    };
    for c in text.chars() {
        let padding = token.chars().rev().take_while(|&p| p == '=').count();
        // Le padding `=` (2 au plus) ne s'ajoute qu'après des caractères base64 et clôt le jeton.
        let extends = if c == '=' { !token.is_empty() && padding < 2 } else { is_base64_char(c) && padding == 0 };
        if extends {
            token.push(c);
        } else {
            flush(&mut token, &mut out);
            if is_base64_char(c) {
                token.push(c);
            } else {
                out.push(c);
            }
        }
    }
    flush(&mut token, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::*;

    const WG_KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";

    #[test]
    fn masks_common_secrets() {
        let r = Redactor::default();
        let out = r.redact(&json!({
            "client": {
                "name": "phone",
                "psk": "abc=",
                "privkey": "",
                "pubkey": "PUB=",
                "password": "x",
                "api_key": "k",
                "token": "t",
                "tunneladdress": "10.0.0.2/32"
            }
        }));
        assert_eq!(
            out,
            json!({"client": {
                "name": "phone", "psk": SET, "privkey": EMPTY, "pubkey": "PUB=",
                "password": SET, "api_key": SET, "token": SET, "tunneladdress": "10.0.0.2/32"
            }})
        );
    }

    #[test]
    fn masks_openvpn_static_key() {
        let r = Redactor::default();
        let v =
            r.redact(&json!({"x": "-----BEGIN OpenVPN Static key V1-----\nabc\n-----END OpenVPN Static key V1-----"}));
        assert_eq!(v, json!({"x": SET}));
    }

    #[test]
    fn pubkeys_optional() {
        let r = Redactor::new(true);
        assert_eq!(r.redact(&json!({"pubkey": "PUB="})), json!({"pubkey": SET}));
        assert_eq!(r.redact(&json!({"serverpubkey": WG_KEY})), json!({"serverpubkey": SET}));
    }

    #[test]
    fn masks_pem_anywhere_and_in_search_rows() {
        let r = Redactor::default();
        let pem = "-----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY-----";
        let out = r.redact(&json!({"rows": [{"descr": "ok", "blob": pem}]}));
        assert_eq!(out, json!({"rows": [{"descr": "ok", "blob": SET}]}));
    }

    #[test]
    fn does_not_mask_innocent_fields() {
        let r = Redactor::default();
        for f in [
            "description",
            "hostname",
            "hw_address",
            "keepalive",
            "persistent_keepalive",
            "provider",
            "endpoint",
            "keytype",
            "key_type",
            "keysize",
            "keyexchange",
            "rekey_time",
            "keyingtries",
            "pubkey",
            "serverpubkey",
            "public_key",
            "bypass",
            "action",
            "default",
        ] {
            assert!(!r.is_secret_field(f), "{f}");
        }
    }

    #[test]
    fn masks_secret_field_names() {
        let r = Redactor::default();
        for f in [
            "key",
            "Key",
            "PSK",
            "ldap_password",
            "tls_crt",
            "prv",
            "client_secret",
            "otp_seed",
            "community",
            "bindpw",
            // trous signalés par l'audit
            "dns_cf_key",
            "auth_key",
            "tsig_key",
            "apikey",
            "api_key",
            "authkey",
            "setupkey",
            "enckey",
            "basicauthpass",
            "pass",
            "smtp_pass",
            "pwd",
            "cert",
            "password_hash",
            "hmac",
            "salt",
            "credentials",
            "keytab",
        ] {
            assert!(r.is_secret_field(f), "{f}");
        }
    }

    #[test]
    fn content_detection_masks_wireguard_keys_and_base64_pem() {
        let r = Redactor::default();
        let out = r.redact(&json!({
            "descr": WG_KEY,
            "blob": "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t",
            "short": "abc=",
            "almost": "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmkA"
        }));
        assert_eq!(
            out,
            json!({"descr": SET, "blob": SET, "short": "abc=", "almost": "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmkA"})
        );
    }

    #[test]
    fn named_public_key_is_not_mistaken_for_private() {
        let r = Redactor::default();
        assert_eq!(r.redact(&json!({"pubkey": WG_KEY})), json!({"pubkey": WG_KEY}));
        assert_eq!(
            r.redact(&json!({"rows": [{"pubkey": WG_KEY, "psk": WG_KEY}]})),
            json!({"rows": [{"pubkey": WG_KEY, "psk": SET}]})
        );
    }

    #[test]
    fn redact_text_masks_keys_in_free_text() {
        let r = Redactor::default();
        let pem = "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----";
        assert_eq!(r.redact_text(&format!("bad value: {pem} end")), format!("bad value: {SET} end"));
        assert_eq!(r.redact_text("x -----BEGIN RSA PRIVATE KEY-----\nMIIB"), format!("x {SET}"));
        assert_eq!(r.redact_text(&format!("psk={WG_KEY}, ok")), format!("psk={SET}, ok"));
        assert_eq!(r.redact_text("cert LS0tLS1CRUdJTiBDRVJU== bad"), format!("cert {SET} bad"));
        let plain = "A valid MAC address is required (aa:bb:cc:dd:ee:ff).";
        assert_eq!(r.redact_text(plain), plain);
    }

    #[test]
    fn redact_error_scrubs_messages_and_validations() {
        let r = Redactor::default();
        let http = ApiError::Http { status: 500, message: format!("invalid key {WG_KEY}") };
        assert_eq!(r.redact_error(http).to_string(), format!("OPNsense a répondu HTTP 500: invalid key {SET}"));

        let mut validations = BTreeMap::new();
        validations.insert("client.psk".to_string(), format!("{WG_KEY} is not valid"));
        validations.insert("client.name".to_string(), "required".to_string());
        let err = r.redact_error(ApiError::Rejected { result: "failed".into(), validations });
        let json = err.to_json();
        assert_eq!(json["validations"]["client.psk"], format!("{SET} is not valid"));
        assert_eq!(json["validations"]["client.name"], "required");
        assert!(!json.to_string().contains(WG_KEY));

        let t = r.redact_error(ApiError::Transport(format!("tls: {WG_KEY}")));
        assert!(!t.to_string().contains(WG_KEY));
    }

    #[test]
    fn select_options_are_set_or_empty() {
        assert_eq!(mask(&json!({"a": {"value": "A", "selected": 0}})), EMPTY);
        assert_eq!(mask(&json!({"a": {"value": "A", "selected": 1}})), SET);
    }

    #[test]
    fn config_diff_masks_secret_elements_line_by_line() {
        let r = Redactor::default();
        let resp = json!({"items": [
            "--- /conf/backup/config-2.xml",
            "+++ /conf/backup/config-1.xml",
            "@@ -1,4 +1,4 @@",
            "-      &lt;password&gt;hunter2&lt;/password&gt;",
            "+      &lt;password&gt;s3cret&lt;/password&gt;",
            " &lt;descr&gt;LAN &amp;amp; IoT&lt;/descr&gt;",
            "+&lt;prv&gt;LS0tLS1CRUdJTiBQUklWQVRF",
            "+QUJD",
            "+&lt;/prv&gt;&lt;descr&gt;cle&lt;/descr&gt;",
            "-&lt;psk&gt;&lt;/psk&gt;",
            "+&lt;authorizedkeys&gt;c3NoLXJzYSBBQUFB&lt;/authorizedkeys&gt;",
        ]});
        let out = r.redact_config_diff(&resp);
        let lines: Vec<&str> = out["items"].as_array().unwrap().iter().map(|l| l.as_str().unwrap()).collect();
        assert_eq!(lines[3], "-      <password><set></password>");
        assert_eq!(lines[4], "+      <password><set></password>");
        assert_eq!(lines[5], " <descr>LAN &amp; IoT</descr>");
        assert_eq!(lines[6], "+<prv><set>");
        assert_eq!(lines[7], "+<set>");
        assert_eq!(lines[8], "+<set></prv><descr>cle</descr>");
        assert_eq!(lines[9], "-<psk><empty></psk>");
        assert_eq!(lines[10], "+<authorizedkeys><set></authorizedkeys>");
        let all = out.to_string();
        for s in ["hunter2", "s3cret", "LS0tLS1CRUdJTi", "QUJD", "c3NoLXJzYSBBQUFB"] {
            assert!(!all.contains(s), "{s}");
        }
    }
}
