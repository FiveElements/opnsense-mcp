//! Masquage des secrets côté serveur (P2) : rien de sensible ne sort vers l'agent.
use serde_json::{Map, Value};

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
    "apikey",
    "api_key",
    "token",
    "passphrase",
    "prv",
    "crt",
    "certificate",
    "authkey",
    "shared_key",
    "sharedkey",
    "seed",
    "community",
    "bindpw",
    "enckey",
    "setupkey",
    "otp",
];

/// Noms exacts considérés comme secrets.
const SECRET_EXACT: &[&str] = &["key", "cert", "pass", "pwd"];

const PUBLIC_KEY_FRAGMENTS: &[&str] = &["pubkey", "public_key", "public-key", "publickey"];

#[derive(Debug, Clone, Copy, Default)]
pub struct Redactor {
    pub redact_pubkeys: bool,
}

impl Redactor {
    pub fn new(redact_pubkeys: bool) -> Self {
        Self { redact_pubkeys }
    }

    pub fn is_secret_field(&self, name: &str) -> bool {
        let n = name.to_ascii_lowercase();
        if self.redact_pubkeys && PUBLIC_KEY_FRAGMENTS.iter().any(|f| n.contains(f)) {
            return true;
        }
        if PUBLIC_KEY_FRAGMENTS.iter().any(|f| n.contains(f)) {
            return false;
        }
        SECRET_EXACT.contains(&n.as_str()) || SECRET_FRAGMENTS.iter().any(|f| n.contains(f))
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
                let v = if self.is_secret_field(k) { Value::String(mask(v).into()) } else { self.redact(v) };
                (k.clone(), v)
            })
            .collect()
    }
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

/// Matériel cryptographique reconnaissable quel que soit le nom du champ (PEM).
fn looks_like_key_material(s: &str) -> bool {
    let Some(pos) = s.find("-----BEGIN ") else { return false };
    let header = s[pos..].lines().next().unwrap_or_default().to_ascii_uppercase();
    header.contains("KEY") || header.contains("CERTIFICATE")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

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
        for f in ["description", "hostname", "hw_address", "keepalive", "monkey", "provider", "endpoint"] {
            assert!(!r.is_secret_field(f), "{f}");
        }
        for f in ["key", "PSK", "ldap_password", "tls_crt", "prv", "client_secret", "otp_seed", "community", "bindpw"] {
            assert!(r.is_secret_field(f), "{f}");
        }
    }

    #[test]
    fn select_options_are_set_or_empty() {
        assert_eq!(mask(&json!({"a": {"value": "A", "selected": 0}})), EMPTY);
        assert_eq!(mask(&json!({"a": {"value": "A", "selected": 1}})), SET);
    }
}
