//! Module `auth` d'OPNsense (comptes, groupes, privilèges, clés d'API) : **lecture seule masquée**.
//!
//! Vérifié contre le source d'OPNsense 26.7.11 (`Auth/Api/*Controller.php`, modèles `Auth/User.xml`,
//! `Auth/ApiKey.xml`, `FieldTypes/ApiKeyField.php`) :
//! - `user/search` et `user/get` renvoient `otp_seed` (graine TOTP en clair), `otp_uri` (URI `otpauth://` qui la
//!   contient), `authorizedkeys` (clés SSH autorisées) ; `password` (`UpdateOnlyTextField`) et `apikeys`
//!   (`ApiKeyField`) sont toujours vides en lecture, masqués quand même ;
//! - `user/search_api_key` et `user_api_key/search` renvoient la clé d'API **entière** (`key`, moitié de
//!   l'identifiant d'authentification), `id` = base64 de la clé et, pour `user_api_key`, `uuid` = ce même base64 ;
//!   le secret n'est jamais renvoyé (haché, absent de `ApiKeyField::all`).
//!
//! Masquage : champs secrets → `<set>`/`<empty>` ; clé d'API → `prefix` (6 premiers caractères suivis de « … »),
//! `key`, `id` et `uuid` retirés ; toute chaîne au format d'un hachage crypt (`$2y$`, `$6$`, `$argon2…`) masquée.
//! Contrôle de sortie : la réponse masquée ne doit contenir aucune clé entière (ni son base64) lue dans la réponse
//! brute, sinon elle est refusée.
//!
//! **Écritures interdites** (create/update/delete, `add_api_key`, `new_otp_seed`, import CSV…) : un agent qui crée
//! un compte ou une clé d'API s'élève en privilèges hors de la confirmation humaine (la clé générée lui serait
//! renvoyée en clair, puis utilisable sans le MCP). Seules les lectures de [`READS`] sont ouvertes, par `api_get`
//! et `api_search` (pas de kind).
use serde_json::{Map, Value};

use super::redact::{SET, mask};
use crate::opnsense::ApiPath;

/// Lectures ouvertes du module `auth` (module, contrôleur, commande). Tout le reste du module reste exclu.
pub const READS: &[(&str, &str, &str)] = &[
    ("auth", "user", "search"),
    ("auth", "user", "get"),
    ("auth", "user", "search_api_key"),
    ("auth", "user_api_key", "search"),
    ("auth", "group", "search"),
    ("auth", "group", "get"),
    ("auth", "priv", "search"),
    ("auth", "priv", "get"),
    ("auth", "priv", "get_item"),
];

/// Contrôleurs dont la recherche porte sur des secrets (`otp_seed`, clé d'API) : `searchPhrase` et filtres
/// refusés, sinon une recherche par préfixe révélerait le secret caractère par caractère (`searchBase` cherche dans
/// tous les champs du modèle).
const NO_PHRASE: &[(&str, &str)] = &[("auth", "user"), ("auth", "user_api_key")];

/// Champs secrets des réponses du module (comparaison exacte, insensible à la casse).
pub const SECRET_FIELDS: &[&str] =
    &["password", "scrambled_password", "otp_seed", "otp_uri", "authorizedkeys", "apikeys", "secret"];

/// Caractères gardés d'une clé d'API (base64 de 60 octets aléatoires, 80 caractères) : 36 bits sur 480, de quoi
/// la reconnaître dans `apikey.txt`, rien d'exploitable (il faut aussi le secret).
pub const KEY_PREFIX_CHARS: usize = 6;

/// Préfixes des hachages crypt (bcrypt, SHA-512/256-crypt, argon2).
const HASH_PREFIXES: &[&str] = &["$2y$", "$2b$", "$2a$", "$6$", "$5$", "$1$", "$argon2"];

/// Lecture du module `auth` ouverte.
pub fn is_read(module: &str, controller: &str, command: &str) -> bool {
    READS.contains(&(module, controller, command))
}

/// Chemin du module `auth` (réponse à masquer par [`sanitize`]).
pub fn is_auth(path: &ApiPath) -> bool {
    path.module() == "auth"
}

/// Refus d'une phrase de recherche ou de filtres sur un contrôleur à secrets (voir [`NO_PHRASE`]).
pub fn phrase_refusal(module: &str, controller: &str) -> Option<String> {
    NO_PHRASE.contains(&(module, controller)).then(|| {
        format!(
            "{module}/{controller} : recherche par phrase ou filtre refusée (elle porterait aussi sur les graines OTP et les clés d'API et permettrait de les deviner) ; lire les pages et filtrer côté agent"
        )
    })
}

fn is_api_key_path(path: &ApiPath) -> bool {
    matches!((path.controller(), path.command()), ("user", "search_api_key") | ("user_api_key", _))
}

fn looks_like_hash(s: &str) -> bool {
    HASH_PREFIXES.iter().any(|p| s.starts_with(p))
}

/// Préfixe non exploitable d'une clé d'API.
pub fn key_prefix(key: &str) -> String {
    let p: String = key.chars().take(KEY_PREFIX_CHARS).collect();
    format!("{p}…")
}

/// Masque une réponse du module `auth` ; `Err` si une clé d'API entière subsiste après masquage (contrôle de
/// sortie, la réponse n'est alors pas renvoyée).
pub fn sanitize(path: &ApiPath, raw: &Value) -> Result<Value, String> {
    let api_keys = is_api_key_path(path);
    let mut leaked = Vec::new();
    if api_keys {
        collect_key_material(raw, &mut leaked);
    }
    let out = walk(raw, api_keys);
    let text = out.to_string();
    if leaked.iter().any(|k| text.contains(k.as_str())) {
        return Err(format!("{path} : réponse refusée, une clé d'API entière subsistait après masquage"));
    }
    Ok(out)
}

/// Clés d'API entières et leurs identifiants (`key`, `id`, `uuid` des lignes de clés) de la réponse brute.
fn collect_key_material(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(map) => {
            for (k, child) in map {
                if matches!(k.as_str(), "key" | "id" | "uuid")
                    && let Some(s) = child.as_str()
                    && s.len() > KEY_PREFIX_CHARS * 2
                {
                    out.push(s.to_owned());
                }
                collect_key_material(child, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|i| collect_key_material(i, out)),
        _ => {}
    }
}

fn walk(v: &Value, api_keys: bool) -> Value {
    match v {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, child) in map {
                let lower = k.to_ascii_lowercase();
                if SECRET_FIELDS.contains(&lower.as_str()) {
                    out.insert(k.clone(), Value::String(mask(child).into()));
                } else if api_keys && lower == "key" {
                    let prefix = child.as_str().map_or_else(|| mask(child).to_owned(), key_prefix);
                    out.insert("prefix".into(), Value::String(prefix));
                } else if api_keys && matches!(lower.as_str(), "id" | "uuid") {
                    // base64 de la clé entière : retiré
                } else {
                    out.insert(k.clone(), walk(child, api_keys));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(|i| walk(i, api_keys)).collect()),
        Value::String(s) if looks_like_hash(s) => Value::String(SET.into()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn p(s: &str) -> ApiPath {
        ApiPath::parse(s).unwrap()
    }

    #[test]
    fn user_secrets_are_masked() {
        let raw = json!({"user": {
            "name": "alice", "password": "", "otp_seed": "JBSWY3DPEHPK3PXP",
            "otp_uri": "otpauth://totp/alice@fw?secret=JBSWY3DPEHPK3PXP", "authorizedkeys": "ssh-ed25519 AAAAC3 alice",
            "apikeys": "", "comment": "$2y$10$abcdefghijklmnopqrstuv", "priv": "page-all"
        }});
        let out = sanitize(&p("auth/user/get/u"), &raw).unwrap();
        let u = &out["user"];
        assert_eq!(u["otp_seed"], "<set>");
        assert_eq!(u["otp_uri"], "<set>");
        assert_eq!(u["authorizedkeys"], "<set>");
        assert_eq!(u["password"], "<empty>");
        assert_eq!(u["comment"], "<set>", "hachage crypt masqué quel que soit le champ");
        assert_eq!(u["name"], "alice");
        assert!(!out.to_string().contains("JBSWY3DP"));
    }

    #[test]
    fn api_keys_keep_only_a_prefix() {
        let key = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NTY3";
        let id = "UVVKRFJFVkdSMGhKU2t0TVRVNVBVRkZTVTFSVlZsZFlXVnBo";
        let raw = json!({"rows": [{"username": "root", "key": key, "id": id, "uuid": id, "created": "1700000000", "secret": "x"}]});
        for path in ["auth/user/search_api_key", "auth/user_api_key/search"] {
            let out = sanitize(&p(path), &raw).unwrap();
            let row = &out["rows"][0];
            assert_eq!(row["prefix"], "QUJDRE…", "{path}");
            assert!(row.get("key").is_none() && row.get("id").is_none() && row.get("uuid").is_none(), "{path}");
            assert_eq!(row["secret"], "<set>");
            assert_eq!(row["username"], "root");
            let text = out.to_string();
            assert!(!text.contains(key) && !text.contains(id), "{path}");
        }
    }

    #[test]
    fn leaked_key_is_refused() {
        // clé recopiée dans un champ libre : le contrôle de sortie refuse la réponse
        let key = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNk";
        let raw = json!({"rows": [{"key": key, "descr": format!("copie {key}")}]});
        assert!(sanitize(&p("auth/user/search_api_key"), &raw).is_err());
    }

    #[test]
    fn phrase_is_refused_on_secret_bearing_controllers() {
        assert!(phrase_refusal("auth", "user").is_some());
        assert!(phrase_refusal("auth", "user_api_key").is_some());
        assert!(phrase_refusal("auth", "group").is_none());
        assert!(phrase_refusal("auth", "priv").is_none());
    }
}
