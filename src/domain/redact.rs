//! Masquage des secrets côté serveur (P2) : rien de sensible ne sort vers l'agent.
use std::borrow::Cow;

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
    "seed",
    "community",
    "bindpw",
    "otp",
    "hash",
    "hmac",
    "salt",
    "credential",
    // « KAS Authdata » (acme all-inkl), cookie d'authentification d'un service onion (Tor)
    "authdata",
    "auth_cookie",
    "authcookie",
];

/// Noms exacts considérés comme secrets.
/// `subscription` : clé d'abonnement de l'édition Business (`core/firmware/get`) ; `m_enc` et `m_auth` : clés de session
/// ESP/AH lues par `setkey -D` (`ipsec/sad/search`, tableaux de groupes hexadécimaux) ; `authurl` : lien de connexion de
/// `tailscale status`, qui suffit à rattacher le pare-feu au réseau de celui qui l'ouvre.
const SECRET_EXACT: &[&str] = &["cert", "pwd", "subscription", "m_enc", "m_auth", "authurl"];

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
    // gestion de clés WPA (wpa_key_mgmt : WPA-PSK, SAE…)
    "key_mgmt",
    "keymgmt",
];

/// Fragments de noms non secrets contenant un fragment secret (« hash », « private »…), retirés du nom avant toute
/// recherche : algorithme de hachage (Caddy), hachage de LAGG, option BGP « remove-private-AS ».
const NON_SECRET_FRAGMENTS: &[&str] = &["hash_algorithm", "hashalgorithm", "lagghash", "removeprivateas"];

/// Noms exacts non secrets malgré un fragment secret : membres privés d'un pont (`private` : liste d'interfaces).
const NON_SECRET_EXACT: &[&str] = &["private"];

/// Communautés BGP bien connues (RFC 1997, 7999, 8326…), valeurs publiques d'un champ `community`.
const BGP_WELL_KNOWN: &[&str] = &[
    "internet",
    "local-as",
    "no-advertise",
    "no-export",
    "no-peer",
    "graceful-shutdown",
    "blackhole",
    "accept-own",
    "additive",
    "none",
];

/// Clés de zone de limitation nginx (`limit_zone.key`) : variables nginx, pas des secrets.
const NGINX_ZONE_KEYS: &[&str] =
    &["binary_remote_addr", "remote_addr", "server_name", "host", "http_host", "request_uri", "uri", "remote_user"];

/// Suffixe secret (basicauthpass, smtp_pass…), hors exceptions.
const PASS_SUFFIX: &str = "pass";
/// Suffixe secret abrégé (`dns_netcup_pw` : « API Password »).
const PW_SUFFIX: &str = "_pw";
const PASS_ALLOWLIST: &[&str] = &["bypass", "compass"];

const PUBLIC_KEY_FRAGMENTS: &[&str] = &["pubkey", "public_key", "public-key", "publickey"];

/// Chemins dont la suite est un secret partagé : identifiant de webhook (`/api/webhook/<id>` de Home Assistant, n8n,
/// Discord `/api/webhooks/<id>/<jeton>`, Teams `/webhookb2/…`), Slack, jeton de bot Telegram, sujet ntfy.sh, lien de
/// connexion Tailscale. Comparaison insensible à la casse ; la suite du chemin est remplacée par `<set>` (un `*` final est gardé).
const WEBHOOK_MARKERS: &[&str] = &[
    "/webhook/",
    "/webhooks/",
    "/webhookb2/",
    "hooks.slack.com/services/",
    "api.telegram.org/bot",
    "ntfy.sh/",
    "login.tailscale.com/a/",
];

/// Paramètres de requête d'URL secrets en plus des noms reconnus par `is_secret_field` (`token`, `key`, `apikey`,
/// `secret`, `password`…).
const SECRET_QUERY_PARAMS: &[&str] = &["auth", "sig", "signature"];

/// « -----BEGIN » encodé en base64 (PEM ré-encodé, ex. certificats OPNsense), selon son décalage modulo 3 dans le texte
/// d'origine : la clé statique d'`openvpn --genkey` commence par 34 octets de commentaires.
const PEM_BASE64: &[&str] = &["LS0tLS1CRUdJTi", "0tLS0tQkVHSU4g", "tLS0tLUJFR0lOI"];

/// Suffixe des champs qui nomment un en-tête HTTP (HAProxy `http_request_set_header_name`, telegraf
/// `opentelemetry_header_name`) ; la valeur est dans les champs de même préfixe [`HEADER_VALUE_SUFFIXES`].
const HEADER_NAME_SUFFIX: &str = "header_name";
const HEADER_VALUE_SUFFIXES: &[&str] = &["header_content", "header_value", "header_regex"];
/// Même chose pour Caddy (`caddy.reverse_proxy.header`).
const CADDY_HEADER_NAME: &str = "HeaderType";
const CADDY_HEADER_VALUES: &[&str] = &["HeaderValue", "HeaderReplace"];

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
        if NON_SECRET_EXACT.contains(&n.as_str()) {
            return false;
        }
        let n = NON_SECRET_FRAGMENTS.iter().fold(n, |acc, a| acc.replace(a, "_"));
        if SECRET_EXACT.contains(&n.as_str()) || SECRET_FRAGMENTS.iter().any(|f| n.contains(f)) {
            return true;
        }
        if n.ends_with(PASS_SUFFIX) && !PASS_ALLOWLIST.iter().any(|a| n.ends_with(a)) {
            return true;
        }
        if n.ends_with(PW_SUFFIX) {
            return true;
        }
        let stripped = KEY_ALLOWLIST.iter().fold(n, |acc, a| acc.replace(a, "_"));
        stripped.contains(KEY_FRAGMENT)
    }

    /// Copie masquée d'une valeur JSON.
    pub fn redact(&self, value: &Value) -> Value {
        self.redact_with(value, &[])
    }

    /// Masquage en une seule passe : champ déclaré secret par le modèle (`extra`), sinon nom secret dont la valeur peut
    /// porter un secret, sinon descente (détection par contenu : PEM, clés base64).
    fn redact_with(&self, value: &Value, extra: &[String]) -> Value {
        match value {
            // liste d'options d'un select : les clés sont des valeurs possibles (`pass`, `key`…), pas des noms de champs
            Value::Object(map) if is_option_list(map) => {
                Value::Object(map.iter().map(|(k, v)| (k.clone(), self.redact_with(v, extra))).collect())
            }
            Value::Object(map) => {
                let headers = self.secret_header_values(map);
                let entry = |k: &str, v: &Value| match headers.iter().any(|h| h == k) {
                    true => Value::String(mask(v).into()),
                    false => self.redact_entry(k, v, extra),
                };
                Value::Object(map.iter().map(|(k, v)| (k.clone(), entry(k, v))).collect())
            }
            Value::Array(items) => Value::Array(items.iter().map(|v| self.redact_with(v, extra)).collect()),
            Value::String(s) if looks_like_key_material(s) => Value::String(SET.into()),
            Value::String(s) => match self.redact_urls(s) {
                Cow::Owned(masked) => Value::String(masked),
                Cow::Borrowed(_) => value.clone(),
            },
            other => other.clone(),
        }
    }

    fn redact_entry(&self, name: &str, v: &Value, extra: &[String]) -> Value {
        // Le modèle fait foi : son type de champ (mot de passe, texte libre…) a été vérifié par le générateur.
        if is_listed(name, extra) {
            return Value::String(mask(v).into());
        }
        let lower = name.to_ascii_lowercase();
        if self.is_secret_field(name) && !is_public_value(&lower, v) {
            return Value::String(mask(v).into());
        }
        if Self::is_public_key_field(&lower) {
            // Clé publique explicitement nommée : ne pas la confondre avec une clé privée (même format).
            return v.clone();
        }
        // Relation Caddy vers des en-têtes : le libellé affiché reprend le nom **et la valeur** de l'en-tête.
        if lower.trim_start_matches('%') == "header" {
            return self.redact_with(&self.mask_header_labels(v), extra);
        }
        self.redact_with(v, extra)
    }

    /// En-tête HTTP dont la valeur est un secret : `Authorization`, `Cookie`, `X-Auth-…` ou nom secret (`X-Api-Key`).
    fn is_secret_header(&self, name: &str) -> bool {
        let n = name.trim_start_matches(['+', '-', '?', '>']).to_ascii_lowercase();
        (n.contains("auth") && !n.contains("authenticate") && !n.contains("authority"))
            || n.contains("cookie")
            || self.is_secret_field(&n)
    }

    /// Champs de `map` qui portent la valeur d'un en-tête HTTP secret : le nom évocateur est la valeur d'un champ voisin
    /// (`HeaderType: Authorization`), pas la clé JSON. Une référence Caddy (`{http.auth.user.id}`) reste montrée.
    pub fn secret_header_values(&self, map: &Map<String, Value>) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (k, v) in map {
            let fields: Vec<String> = if k == CADDY_HEADER_NAME {
                CADDY_HEADER_VALUES.iter().map(|f| (*f).to_owned()).collect()
            } else if let Some(prefix) = k.strip_suffix(HEADER_NAME_SUFFIX) {
                HEADER_VALUE_SUFFIXES.iter().map(|s| format!("{prefix}{s}")).collect()
            } else {
                continue;
            };
            if v.as_str().is_some_and(|name| self.is_secret_header(name)) {
                out.extend(
                    fields
                        .into_iter()
                        .filter(|f| map.get(f).is_some_and(|v| !v.as_str().is_some_and(is_public_header_value))),
                );
            }
        }
        out
    }

    /// Libellés d'une relation vers des en-têtes Caddy (texte, ou liste d'options d'un select).
    fn mask_header_labels(&self, v: &Value) -> Value {
        match v {
            Value::String(s) => Value::String(self.mask_header_label(s)),
            Value::Object(options) if is_option_list(options) => {
                let mut options = options.clone();
                for label in options.values_mut().filter_map(|o| o.get_mut("value")) {
                    if let Some(s) = label.as_str() {
                        *label = Value::String(self.mask_header_label(s));
                    }
                }
                Value::Object(options)
            }
            other => other.clone(),
        }
    }

    /// `[header_up|header_down|header] <nom> <valeur> <description>`, plusieurs séparés par des virgules : tout ce qui
    /// suit le nom d'un en-tête secret est masqué (la valeur peut contenir des espaces et des virgules).
    fn mask_header_label(&self, label: &str) -> String {
        let mut name_expected = true;
        let mut end = 0;
        for word in label.split_inclusive(char::is_whitespace) {
            end += word.len();
            let word = word.trim_end();
            if word.is_empty() {
                continue;
            }
            // début d'un libellé : premier mot du texte, ou ce qui suit une virgule
            let name = word.rsplit_once(',').map(|(_, after)| after).or(name_expected.then_some(word));
            name_expected = matches!(name, Some("" | "header_up" | "header_down" | "header"));
            if name_expected {
                continue;
            }
            let value = label[end..].split_whitespace().next().unwrap_or_default();
            if name.is_some_and(|n| self.is_secret_header(n)) && !value.is_empty() && !is_public_header_value(value) {
                return format!("{} {SET}", label[..end].trim_end());
            }
        }
        label.to_owned()
    }

    /// Lignes de commande de processus (`diagnostics/activity/get_activity` : `top -a`) : valeur des options et des
    /// affectations au nom secret (`--auth-key=…`, `--token …`, `PASSWORD=…`), dans chaque texte de `value`.
    pub fn redact_command_lines(&self, value: &Value) -> Value {
        match value {
            Value::String(s) => Value::String(self.redact_command_line(s)),
            Value::Array(a) => Value::Array(a.iter().map(|i| self.redact_command_lines(i)).collect()),
            Value::Object(o) => {
                Value::Object(o.iter().map(|(k, i)| (k.clone(), self.redact_command_lines(i))).collect())
            }
            other => other.clone(),
        }
    }

    fn redact_command_line(&self, line: &str) -> String {
        let mut out = String::with_capacity(line.len());
        let mut value_expected = false;
        for part in line.split_inclusive(char::is_whitespace) {
            let word = part.trim_end();
            let blank = &part[word.len()..];
            if word.is_empty() {
                out.push_str(blank);
                continue;
            }
            let option = word.starts_with('-');
            let name = word.trim_start_matches('-');
            if std::mem::take(&mut value_expected) && !option {
                out.push_str(SET);
            } else if let Some((name, _)) =
                name.split_once('=').filter(|(n, v)| self.is_secret_field(n) && !v.is_empty())
            {
                out.push_str(&word[..word.len() - word.trim_start_matches('-').len()]);
                out.push_str(&format!("{name}={SET}"));
            } else {
                // `netbird up -k <clé>` : seule option courte d'un plugin qui porte une clé
                value_expected = option
                    && !name.contains('=')
                    && (self.is_secret_field(name) || (word == "-k" && line.contains("netbird")));
                out.push_str(word);
            }
            out.push_str(blank);
        }
        out
    }

    /// Comme [`Self::redact`], en masquant aussi les champs secrets connus d'un modèle (`extra` : noms, éventuellement
    /// pointés ; comparés au nom complet ou à son dernier segment).
    pub fn redact_fields(&self, value: &Value, extra: &[String]) -> Value {
        self.redact_with(value, extra)
    }

    /// Le champ est-il secret, par son nom ou parce que le modèle le déclare (`extra`) ?
    pub fn is_secret_field_in(&self, name: &str, extra: &[String]) -> bool {
        self.is_secret_field(name) || is_listed(name, extra)
    }

    /// Comme [`Self::redact`], après avoir retiré les blocs PEM de chaque texte (`openssl x509 -text` suivi du
    /// certificat : le texte utile est gardé, le bloc remplacé par `<set>` au lieu de masquer toute la valeur).
    pub fn redact_pem_text(&self, value: &Value) -> Value {
        fn strip(r: &Redactor, v: &Value) -> Value {
            match v {
                Value::String(s) => Value::String(r.redact_text(s)),
                Value::Array(a) => Value::Array(a.iter().map(|i| strip(r, i)).collect()),
                Value::Object(o) => Value::Object(o.iter().map(|(k, i)| (k.clone(), strip(r, i))).collect()),
                other => other.clone(),
            }
        }
        self.redact(&strip(self, value))
    }

    /// Réponse de l'outil `action` : secrets reconnaissables dans chaque texte (PEM, clés base64, URL ; avec
    /// `config_text`, lignes de configuration, voir [`Self::redact_config_text`]), puis masquage par nom complété des
    /// champs secrets déclarés par les modèles du module (`extra`), comme une lecture.
    pub fn redact_action_response(&self, value: &Value, extra: &[String], config_text: bool) -> Value {
        fn strip(r: &Redactor, v: &Value, config: bool) -> Value {
            match v {
                Value::String(s) if config => Value::String(r.redact_text(&r.redact_config_text(s))),
                Value::String(s) => Value::String(r.redact_text(s)),
                Value::Array(a) => Value::Array(a.iter().map(|i| strip(r, i, config)).collect()),
                Value::Object(o) => Value::Object(o.iter().map(|(k, i)| (k.clone(), strip(r, i, config))).collect()),
                other => other.clone(),
            }
        }
        self.redact_fields(&strip(self, value, config_text), extra)
    }

    /// Texte de configuration générée (running-config FRR…) : sur chaque ligne, tout ce qui suit le premier mot au nom
    /// secret (`password`, `authentication-key`, `message-digest-key`, `key-string`, `secret`…) devient `<set>`, de
    /// même la valeur d'un `nom=valeur` ou `nom:valeur` secret. Volontairement large : un mot anodin qui contient un
    /// fragment secret (« key chain », « send-community ») masque aussi la suite de sa ligne.
    pub fn redact_config_text(&self, text: &str) -> String {
        text.split_inclusive('\n').map(|line| self.redact_config_secret_line(line)).collect()
    }

    fn redact_config_secret_line(&self, line: &str) -> String {
        let body = line.trim_end_matches(['\n', '\r']);
        let eol = &line[body.len()..];
        let mut words = Vec::new();
        let mut start = None;
        for (i, c) in body.char_indices() {
            match (c.is_whitespace(), start) {
                (false, None) => start = Some(i),
                (true, Some(s)) => {
                    words.push((s, i));
                    start = None;
                }
                _ => {}
            }
        }
        if let Some(s) = start {
            words.push((s, body.len()));
        }
        let quotes = |c: char| matches!(c, '"' | '\'' | ',' | ';');
        for (n, &(s, e)) in words.iter().enumerate() {
            let word = &body[s..e];
            if let Some(sep) = word.find(['=', ':']) {
                let name = word[..sep].trim_matches(quotes);
                if !name.is_empty() && self.is_secret_field(name) {
                    return format!("{}{SET}{eol}", &body[..s + sep + 1]);
                }
            }
            if n + 1 < words.len() && self.is_secret_field(word.trim_matches(quotes)) {
                return format!("{} {SET}{eol}", &body[..e]);
            }
        }
        line.to_owned()
    }

    /// Masque le matériel cryptographique reconnaissable dans un texte libre (messages d'erreur OPNsense).
    /// Masque aussi les secrets portés par des URL ([`Self::redact_urls`]).
    pub fn redact_text(&self, text: &str) -> String {
        let text = redact_base64_tokens(&redact_pem_blocks(text));
        match self.redact_urls(&text) {
            Cow::Owned(masked) => masked,
            Cow::Borrowed(_) => text,
        }
    }

    /// Masque les secrets portés par des URL, où qu'elles soient dans le texte (valeur de champ, Caddyfile, message
    /// d'erreur, ligne de diff) : identifiants `user:pass@` (le mot de passe, ou tout l'userinfo sans « : »), valeur
    /// des paramètres de requête secrets (`token=`, `key=`, `apikey=`, `secret=`, `password=`, `auth=`…) et suite d'un
    /// chemin de webhook (`HandlePath` Caddy `/api/webhook/<id>` → `/api/webhook/<set>`). Masque aussi les identifiants
    /// d'un en-tête `Bearer …` ou `Basic …`. Idempotent ; le reste du texte est gardé tel quel.
    pub fn redact_urls<'a>(&self, text: &'a str) -> Cow<'a, str> {
        let mut out = Cow::Borrowed(text);
        if let Some(t) = mask_userinfo(&out) {
            out = Cow::Owned(t);
        }
        if let Some(t) = mask_webhook_paths(&out) {
            out = Cow::Owned(t);
        }
        if let Some(t) = self.mask_query_params(&out) {
            out = Cow::Owned(t);
        }
        if let Some(t) = mask_auth_schemes(&out) {
            out = Cow::Owned(t);
        }
        out
    }

    /// Valeur des paramètres de requête secrets (`?token=…`, `&key=…`, `&amp;apikey=…` dans du XML).
    fn mask_query_params(&self, text: &str) -> Option<String> {
        if !text.contains('=') {
            return None;
        }
        let mut out = String::new();
        let mut last = 0;
        let mut pos = 0;
        while let Some(i) = text[pos..].find(['?', '&']).map(|i| pos + i) {
            let mut name_start = i + 1;
            if text[i..].starts_with("&amp;") {
                name_start = i + "&amp;".len();
            }
            pos = name_start;
            let rest = &text[name_start..];
            let name_len =
                rest.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))).unwrap_or(rest.len());
            let name = &rest[..name_len];
            if name.is_empty() || !rest[name_len..].starts_with('=') {
                continue;
            }
            let value_start = name_start + name_len + 1;
            let value_len = text[value_start..].find(ends_query_value).unwrap_or(text.len() - value_start);
            let value = &text[value_start..value_start + value_len];
            pos = value_start + value_len;
            let secret = self.is_secret_field(name) || SECRET_QUERY_PARAMS.iter().any(|p| p.eq_ignore_ascii_case(name));
            if secret && !value.is_empty() && value != SET {
                out.push_str(&text[last..value_start]);
                out.push_str(SET);
                last = value_start + value_len;
            }
        }
        (last > 0).then(|| {
            out.push_str(&text[last..]);
            out
        })
    }

    /// Réponse d'un diff de config.xml (`core/backup/diff` : `{"items": [lignes]}`, échappées en HTML) : chaque ligne
    /// est décodée puis masquée par nom d'élément XML (`<password>…</password>` → `<password><set></password>`,
    /// y compris sur plusieurs lignes), puis par forme (PEM, clés base64). Le reste de la réponse est masqué normalement.
    /// `extra` : champs secrets déclarés par les modèles (voir [`Self::redact_config_diff_lines`]).
    pub fn redact_config_diff(&self, value: &Value, extra: &[String]) -> Value {
        let mut out = self.redact_fields(value, extra);
        if let Some(items) = value.get("items").and_then(Value::as_array)
            && let Some(o) = out.as_object_mut()
        {
            let lines = self
                .redact_config_diff_lines(items.iter().map(|l| l.as_str().unwrap_or_default()), extra)
                .into_iter()
                .map(Value::String)
                .collect();
            o.insert("items".into(), Value::Array(lines));
        }
        out
    }

    /// Lignes d'un diff unifié de config.xml (`core/backup/diff`), échappées en HTML par OPNsense ou non : chaque ligne
    /// est décodée, les blocs `<revision>…</revision>` (auteur de l'écriture, jeton d'API `user_apitoken` du compte :
    /// bruit et secret) sont retirés, puis la valeur de tout élément au nom secret (`is_secret_field`, fragments
    /// `token`, `password`, `psk`, `key`… : fail-closed, pas de liste de balises sûres) ou déclaré secret par un
    /// modèle (`extra`) devient `<set>`, y compris sur plusieurs lignes, puis le matériel cryptographique reconnaissable
    /// (PEM, clés base64) et les secrets d'URL partout. Un nouvel en-tête de bloc (`@@`) referme un bloc `<revision>`
    /// dont la fin est hors contexte ; un secret ouvert reste masqué jusqu'à sa fermeture.
    pub fn redact_config_diff_lines<'a>(
        &self,
        lines: impl IntoIterator<Item = &'a str>,
        extra: &[String],
    ) -> Vec<String> {
        let mut open: Option<String> = None;
        let mut in_revision = false;
        let mut out = Vec::new();
        for raw in lines {
            let line = unescape_html(raw);
            let header = line.starts_with("+++") || line.starts_with("---") || line.starts_with("@@");
            if header {
                in_revision = false;
            } else {
                let body = line.get(1..).filter(|_| line.starts_with(['+', '-', ' '])).unwrap_or(&line);
                let opens = body.contains("<revision>") || body.contains("<revision ");
                let closes = body.contains("</revision>");
                if in_revision || opens || closes {
                    // ligne du bloc (ou fin d'un bloc commencé hors contexte) : retirée
                    in_revision = (in_revision || opens) && !closes;
                    continue;
                }
            }
            out.push(self.redact_config_line(&line, &mut open, extra));
        }
        out
    }

    /// Masque une ligne de diff de config.xml ; `open` = élément secret ouvert sur une ligne précédente.
    fn redact_config_line(&self, line: &str, open: &mut Option<String>, extra: &[String]) -> String {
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
                    format!("{prefix}{SET}{}", self.redact_xml_body(&body[i..], open, extra))
                }
                None => format!("{prefix}{SET}"),
            };
        }
        format!("{prefix}{}", self.redact_xml_body(body, open, extra))
    }

    /// Remplace le contenu des éléments secrets d'un fragment XML ; un élément secret non fermé ouvre `open`.
    fn redact_xml_body(&self, body: &str, open: &mut Option<String>, extra: &[String]) -> String {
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
            if opening && (self.is_secret_field_in(name, extra) || is_secret_config_element(name, rest)) {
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

/// Éléments de config.xml masqués dans un diff en plus des noms secrets. Valeurs d'en-têtes HTTP : le nom de l'en-tête est
/// sur une autre ligne, parfois hors contexte, donc toujours masquées. `<tls>` : clé statique d'OpenVPN legacy, seulement
/// si du texte suit la balise (ailleurs, `tls` est un conteneur).
fn is_secret_config_element(name: &str, content: &str) -> bool {
    CADDY_HEADER_VALUES.contains(&name)
        || HEADER_VALUE_SUFFIXES.iter().any(|s| name.ends_with(s))
        || (name == "tls" && !content.trim_start().is_empty() && !content.trim_start().starts_with('<'))
}

/// Valeur d'en-tête sans secret : booléen, ou une seule référence Caddy (`{http.request.host}`).
fn is_public_header_value(v: &str) -> bool {
    let placeholder = v.strip_prefix('{').and_then(|r| r.strip_suffix('}')).is_some_and(|name| {
        !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '$'))
    });
    placeholder || v == "true" || v == "false"
}

/// Identifiants d'un en-tête `Authorization` cités dans un texte : `Bearer <jeton>` et `Basic <base64 de user:pass>`. Les
/// deux mots sont aussi de l'anglais courant : le jeton doit en avoir la forme (« Basic authentication » est gardé).
fn mask_auth_schemes(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let mut out = String::new();
    let mut last = 0;
    let mut pos = 0;
    while let Some((start, scheme)) =
        ["bearer", "basic"].iter().filter_map(|s| lower[pos..].find(s).map(|i| (pos + i, *s))).min_by_key(|(i, _)| *i)
    {
        pos = start + scheme.len();
        let rest = &text[pos..];
        let gap = rest.len() - rest.trim_start().len();
        if gap == 0 || text[..start].ends_with(|c: char| c.is_alphanumeric()) {
            continue;
        }
        let rest = &rest[gap..];
        let len =
            rest.find(|c: char| !(is_base64_char(c) || matches!(c, '-' | '.' | '_' | '~' | '='))).unwrap_or(rest.len());
        let token = &rest[..len];
        let secret = if scheme == "basic" {
            decode_base64(token).is_some_and(|b| b.contains(&b':') && std::str::from_utf8(&b).is_ok())
        } else {
            len >= 8
                && !token.starts_with("realm=")
                && (len >= 20
                    || token.chars().any(|c| c.is_ascii_digit())
                    || token.chars().skip(1).any(|c| c.is_ascii_uppercase()))
        };
        if secret {
            out.push_str(&text[last..pos + gap]);
            out.push_str(SET);
            last = pos + gap + len;
            pos = last;
        }
    }
    (last > 0).then(|| {
        out.push_str(&text[last..]);
        out
    })
}

/// Décode du base64 standard sur une ligne (padding facultatif) ; `None` si ce n'en est pas.
fn decode_base64(s: &str) -> Option<Vec<u8>> {
    let digits = s.trim_end_matches('=');
    if digits.is_empty() || digits.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(digits.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in digits.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// Fin de l'autorité d'une URL (`user:pass@hôte`). Plus étroite que [`ends_url_part`] : `, ; ( ) '` sont permis dans un mot
/// de passe (RFC 3986), s'y arrêter ferait manquer le `@`.
fn ends_authority(c: char) -> bool {
    c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '<' | '>' | '`' | '\\')
}

/// Fin d'une partie d'URL (chemin) dans un texte libre.
fn ends_url_part(c: char) -> bool {
    c.is_whitespace()
        || matches!(c, '?' | '#' | '"' | '\'' | '<' | '>' | '`' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '\\')
}

/// Fin de la valeur d'un paramètre de requête.
fn ends_query_value(c: char) -> bool {
    c.is_whitespace() || matches!(c, '&' | '#' | '"' | '\'' | '<' | '>' | '`')
}

/// Identifiants d'une URL (`scheme://user:pass@hôte` → `scheme://user:<set>@hôte`, `scheme://jeton@hôte` →
/// `scheme://<set>@hôte`).
fn mask_userinfo(text: &str) -> Option<String> {
    let mut out = String::new();
    let mut last = 0;
    let mut pos = 0;
    while let Some(i) = text[pos..].find("://").map(|i| pos + i) {
        let start = i + 3;
        let rest = &text[start..];
        let len = rest.find(ends_authority).unwrap_or(rest.len());
        // l'autorité lue peut déborder sur l'URL suivante (« http://a,http://u:p@b ») : reprendre dès son début
        pos = start;
        let Some(at) = rest[..len].rfind('@') else { continue };
        let userinfo = &rest[..at];
        let masked = match userinfo.split_once(':') {
            _ if userinfo.is_empty() => continue,
            Some((user, _)) => format!("{user}:{SET}"),
            None => SET.to_owned(),
        };
        out.push_str(&text[last..start]);
        out.push_str(&masked);
        last = start + at;
        pos = last;
    }
    (last > 0).then(|| {
        out.push_str(&text[last..]);
        out
    })
}

/// Suite d'un chemin de webhook (`WEBHOOK_MARKERS`) remplacée par `<set>`, `*` final gardé (`HandlePath` Caddy).
fn mask_webhook_paths(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let mut out = String::new();
    let mut last = 0;
    let mut pos = 0;
    while let Some((start, len)) =
        WEBHOOK_MARKERS.iter().filter_map(|m| lower[pos..].find(m).map(|i| (pos + i, m.len()))).min_by_key(|(i, _)| *i)
    {
        let seg_start = start + len;
        let rest = &text[seg_start..];
        let seg_len = rest.find(ends_url_part).unwrap_or(rest.len());
        pos = seg_start + seg_len;
        let secret = rest[..seg_len].trim_end_matches('*');
        if secret.is_empty() {
            continue;
        }
        out.push_str(&text[last..seg_start]);
        out.push_str(SET);
        last = seg_start + secret.len();
    }
    (last > 0).then(|| {
        out.push_str(&text[last..]);
        out
    })
}

fn is_listed(name: &str, extra: &[String]) -> bool {
    extra.iter().any(|f| f == name || f.rsplit('.').next() == Some(name))
}

/// Valeur d'un champ au nom secret qui ne peut pas porter de secret : nombre ou booléen (compteurs de statistiques,
/// `dnscrypt.cert` d'Unbound), objet de compteurs, liste d'options d'un select (valeurs fermées), communauté BGP,
/// variable nginx d'une zone de limitation, option `pass` d'une redirection de port. Le contenu reste soumis à la
/// détection par forme (PEM, clés base64).
fn is_public_value(name: &str, v: &Value) -> bool {
    match v {
        Value::Number(_) | Value::Bool(_) => true,
        Value::Object(o) => is_option_list(o) || (!o.is_empty() && is_counters(v)),
        Value::String(s) => {
            // compteur Unbound (`unbound/diagnostics/stats` : data.thread0.num.dnscrypt.cert = "0", valeurs en texte)
            (name == "cert" && !s.is_empty() && s.len() <= 20 && s.chars().all(|c| c.is_ascii_digit()))
                || (name.contains("community") && is_bgp_community(s))
                || (name == "key" && NGINX_ZONE_KEYS.contains(&s.strip_prefix('$').unwrap_or(s)))
                || (name == "pass" && s == "pass")
        }
        _ => false,
    }
}

/// Liste d'options d'un select OPNsense (`{"opt": {"value": …, "selected": 0|1}}`) : valeurs fermées.
fn is_option_list(o: &Map<String, Value>) -> bool {
    !o.is_empty() && o.values().all(|opt| opt.get("selected").is_some() && opt.get("value").is_some())
}

/// Arbre non vide de nombres et de booléens (statistiques).
fn is_counters(v: &Value) -> bool {
    match v {
        Value::Number(_) | Value::Bool(_) => true,
        Value::Object(o) => !o.is_empty() && o.values().all(is_counters),
        Value::Array(a) => !a.is_empty() && a.iter().all(is_counters),
        _ => false,
    }
}

/// Communautés BGP : `ASN:valeur` (standard), `ASN:a:b` (large) ou nom bien connu, séparées par espaces ou virgules.
fn is_bgp_community(s: &str) -> bool {
    let numeric = |t: &str| {
        let parts: Vec<&str> = t.split(':').collect();
        (2..=3).contains(&parts.len())
            && parts.iter().all(|p| !p.is_empty() && p.len() <= 10 && p.chars().all(|c| c.is_ascii_digit()))
    };
    let mut tokens = s.split(|c: char| c.is_whitespace() || c == ',').filter(|t| !t.is_empty()).peekable();
    tokens.peek().is_some() && tokens.all(|t| numeric(t) || BGP_WELL_KNOWN.iter().any(|w| w.eq_ignore_ascii_case(t)))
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
        // déjà masqué (relecture, double passage) : garder la distinction <set>/<empty>
        Value::String(s) if s == SET || s == EMPTY => return if s == SET { SET } else { EMPTY },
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
    if is_base64_pem(s) || is_base64_key32(s.trim()) {
        return true;
    }
    let Some(pos) = s.find("-----BEGIN ") else { return false };
    let header = s[pos..].lines().next().unwrap_or_default().to_ascii_uppercase();
    header.contains("KEY") || header.contains("CERTIFICATE")
}

fn is_base64_pem(s: &str) -> bool {
    PEM_BASE64.iter().any(|p| s.contains(p))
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
        if is_base64_key32(token) || is_base64_pem(token) {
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
    fn config_text_masks_the_rest_of_secret_lines() {
        let r = Redactor::default();
        let conf = "router bgp 65000\n neighbor 192.0.2.2 password S3cr3tBgp\n neighbor 192.0.2.2 remote-as 65001\r\n\
            interface igb1\n ip ospf message-digest-key 1 md5 Md5K3y\n ip ospf authentication-key Pl41nK3y\n\
            key chain kc\n  key-string Str1ngK3y\nsecret=AbcS3cr3t\nservice password-encryption";
        let out = r.redact_config_text(conf);
        for secret in ["S3cr3tBgp", "Md5K3y", "Pl41nK3y", "Str1ngK3y", "AbcS3cr3t"] {
            assert!(!out.contains(secret), "{secret} : {out}");
        }
        assert!(out.contains(" neighbor 192.0.2.2 password <set>\n"), "{out}");
        assert!(out.contains(" neighbor 192.0.2.2 remote-as 65001\r\n"), "{out}");
        assert!(out.contains("router bgp 65000\n") && out.contains("secret=<set>\n"), "{out}");
        // mot secret en fin de ligne : rien à masquer
        assert!(out.ends_with("service password-encryption"), "{out}");
    }

    #[test]
    fn action_response_is_redacted_like_a_read() {
        let r = Redactor::default();
        let v = json!({
            "status": "ok",
            "dns_namecheap_api": "abc123",
            "response": format!("psk={WG_KEY} ; neighbor 192.0.2.2 password S3cr3t"),
        });
        let out = r.redact_action_response(&v, &["dns_namecheap_api".to_owned()], false);
        assert_eq!(out["status"], "ok");
        assert_eq!(out["dns_namecheap_api"], SET);
        let text = out["response"].as_str().unwrap_or_default();
        assert!(!text.contains(WG_KEY) && text.contains("S3cr3t"), "texte libre : formes seules ({text})");
        let out = r.redact_action_response(&v, &[], true);
        assert!(!out["response"].as_str().unwrap_or_default().contains("S3cr3t"), "{out}");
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
    fn model_secret_keeps_set_and_empty() {
        // régression : un secret du modèle déjà masqué par son nom repassait de <empty> à <set>
        let r = Redactor::default();
        let extra = vec!["privkey".to_owned(), "psk".to_owned(), "tunnel.secret".to_owned()];
        let out = r.redact_fields(
            &json!({"privkey": "", "psk": "abc", "tunnel": {"secret": ""}, "other": {"secret": "x"}}),
            &extra,
        );
        assert_eq!(out, json!({"privkey": EMPTY, "psk": SET, "tunnel": {"secret": EMPTY}, "other": {"secret": SET}}));
        // double passage : la distinction est conservée
        assert_eq!(r.redact_fields(&out, &extra), out);
        assert_eq!(mask(&json!(SET)), SET);
        assert_eq!(mask(&json!(EMPTY)), EMPTY);
    }

    #[test]
    fn closed_or_numeric_values_under_secret_names_are_shown() {
        let r = Redactor::default();
        let input = json!({
            "dnscrypt": {"cert": 0, "cleartext": 12},
            "key": {"cache": {"count": 7}},
            "hash_algorithm": "sha256",
            "removeprivateas": "1",
            "community": "65000:100 65000:1:2, no-export",
            "limit_zone": {"key": "$binary_remote_addr"},
            "lagghash": "l2,l3,l4",
            "private": "lan,opt1",
            "certificate": "5f3a9c1e2b7d4",
            "wpa_key_mgmt": "WPA-PSK",
            "pass": "pass",
            "enabled_secret": true,
            "token_lifetime": 3600,
            "authkey": {"md5": {"value": "MD5", "selected": 1}, "none": {"value": "None", "selected": 0}}
        });
        assert_eq!(r.redact(&input), input);
        for f in ["hash_algorithm", "removeprivateas", "lagghash", "private", "certificate", "wpa_key_mgmt"] {
            assert!(!r.is_secret_field(f), "{f}");
        }
    }

    /// Non-régression : chaque secret réel déjà couvert reste masqué malgré les exceptions ci-dessus.
    #[test]
    fn real_secrets_stay_masked() {
        let r = Redactor::default();
        let pem = "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----";
        let cases = [
            ("psk", json!(WG_KEY)),
            ("privkey", json!("cHJpdg==")),
            ("privateKey", json!("x")),
            ("private_key", json!("x")),
            ("prv", json!("LS0tLS1CRUdJTiBQUklWQVRF")),
            ("password", json!("hunter2")),
            ("password", json!("1234")),
            ("password", json!(["a", "b"])),
            ("secret", json!({"value": "s3cr3t"})),
            ("api_key", json!("k")),
            ("apikey", json!("k")),
            ("key", json!("$ecret")),
            ("key", json!("s3cr3t")),
            ("Key", json!("0x1234")),
            ("pass", json!("hunter2")),
            ("smtp_pass", json!("pass")),
            ("community", json!("public")),
            ("community", json!("s3cret:community")),
            ("cert", json!("abc")),
            ("password_hash", json!("$2y$10$abc")),
            ("hash", json!("x")),
            ("otp_seed", json!("JBSWY3DPEHPK3PXP")),
            ("token", json!("t")),
            ("hmac", json!("h")),
            ("salt", json!("s")),
            ("passphrase", json!("p")),
            ("bindpw", json!("p")),
            ("authkey", json!("p")),
            ("tsig_key", json!("p")),
        ];
        for (name, value) in cases {
            let out = r.redact(&json!({ name: value.clone() }));
            assert_eq!(out[name], SET, "{name}: {value}");
        }
        // par contenu, quel que soit le nom (y compris sous un nom désormais public)
        for name in ["descr", "community", "private", "certificate", "hash_algorithm", "pass", "key"] {
            for value in [WG_KEY, pem, "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t"] {
                assert_eq!(r.redact(&json!({ name: value }))[name], SET, "{name}: {value}");
            }
        }
        // vides : <empty>
        assert_eq!(r.redact(&json!({"psk": ""}))["psk"], EMPTY);
        assert_eq!(r.redact(&json!({"password": null}))["password"], EMPTY);
    }

    /// `ipsec/sad/search` : `list_sad.py` range les clés de `setkey -D` dans `m_enc` et `m_auth` (tableaux).
    #[test]
    fn ipsec_session_keys_are_masked() {
        let r = Redactor::default();
        let row = json!({
            "src": "192.0.2.1", "satype": "esp", "spi": "c1a2b3c4", "alg_enc": "rijndael-cbc", "alg_auth": "hmac-sha2-256",
            "m_enc": ["0a1b2c3d", "4e5f6071"], "m_auth": ["99887766", "55443322"], "bytes_current": 42
        });
        let out = r.redact(&json!({"rows": [row], "total": 1}));
        assert_eq!((&out["rows"][0]["m_enc"], &out["rows"][0]["m_auth"]), (&json!(SET), &json!(SET)));
        assert_eq!((&out["rows"][0]["alg_enc"], &out["rows"][0]["spi"]), (&json!("rijndael-cbc"), &json!("c1a2b3c4")));
        assert!(!out.to_string().contains("0a1b2c3d") && !out.to_string().contains("99887766"), "{out}");
    }

    /// `tailscale status --json` : le lien de connexion rattache le pare-feu au réseau de celui qui l'ouvre.
    #[test]
    fn tailscale_login_link_is_masked() {
        let r = Redactor::default();
        let out = r.redact(&json!({"BackendState": "NeedsLogin", "AuthURL": "https://hs.example/register/abc"}));
        assert_eq!(out, json!({"BackendState": "NeedsLogin", "AuthURL": SET}));
        assert_eq!(r.redact(&json!({"AuthURL": ""}))["AuthURL"], EMPTY);
        assert_eq!(
            r.redact_text("To authenticate, visit: https://login.tailscale.com/a/1a2b3c4d5e"),
            "To authenticate, visit: https://login.tailscale.com/a/<set>"
        );
    }

    #[test]
    fn swanctl_secret_lines_are_masked() {
        let r = Redactor::default();
        let conf = "secrets {\n    ike-p1-0 {\n        id-0 = vpn.example\n        secret = 0sczNjcjN0\n    }\n    \
            eap-u1 {\n        id-0 = alice\n        secret = 0saHVudGVyMg==\n    }\n}\nconnections {\n    con1 {\n        \
            proposals = aes256-sha256-modp2048\n        remote {\n            auth = psk\n        }\n    }\n}\n";
        let out = r.redact_config_text(conf);
        assert!(!out.contains("0s"), "{out}");
        assert_eq!(out.matches("secret <set>\n").count(), 2, "{out}");
        for kept in ["id-0 = alice", "proposals = aes256-sha256-modp2048", "auth = psk"] {
            assert!(out.contains(kept), "{kept} : {out}");
        }
    }

    /// Clé statique `openvpn --genkey` ré-encodée : l'en-tête PEM ne tombe pas sur un multiple de 3 octets.
    #[test]
    fn base64_pem_is_recognized_at_any_offset() {
        let r = Redactor::default();
        // base64 de « #\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\n »
        let genkey = "IwojIDIwNDggYml0IE9wZW5WUE4gc3RhdGljIGtleQojCi0tLS0tQkVHSU4gT3BlblZQTiBTdGF0aWMga2V5IFYxLS0tLS0K";
        // base64 de « ab-----BEGIN PRIVATE KEY----- » et de « -----BEGIN PRIVATE KEY----- »
        for blob in [genkey, "YWItLS0tLUJFR0lOIFBSSVZBVEUgS0VZLS0tLS0=", "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t"] {
            assert_eq!(r.redact(&json!({ "x": blob }))["x"], SET, "{blob}");
            assert_eq!(r.redact_text(&format!("<x>{blob}</x>")), "<x><set></x>");
        }
        let out = r.redact_config_diff_lines(["+<tls>c3RhdGlj</tls>", "+<tls/>", "+<tls>", "+  <name>srv</name>"], &[]);
        assert_eq!(out, ["+<tls><set></tls>", "+<tls/>", "+<tls>", "+  <name>srv</name>"]);
    }

    #[test]
    fn secret_http_header_values_are_masked() {
        let r = Redactor::default();
        let header =
            |name: &str, value: &str| r.redact(&json!({"HeaderType": name, "HeaderValue": value, "HeaderReplace": ""}));
        for name in ["Authorization", "+X-Api-Key", "Cookie", "x-auth-request", "Proxy-Authorization"] {
            assert_eq!(header(name, "abc def")["HeaderValue"], SET, "{name}");
        }
        for (name, value) in [
            ("X-Forwarded-For", "{remote_host}"),
            ("Authorization", "{http.request.header.Authorization}"),
            ("Access-Control-Allow-Credentials", "true"),
            ("WWW-Authenticate", "Basic realm=lan"),
        ] {
            assert_eq!(header(name, value)["HeaderValue"], value, "{name}");
        }
        // HAProxy : même disposition, noms de champs préfixés
        let out = r.redact(&json!({
            "http_request_set_header_name": "X-Token", "http_request_set_header_content": "abc",
            "http_response_set_header_name": "X-Frame-Options", "http_response_set_header_content": "DENY"
        }));
        assert_eq!(out["http_request_set_header_content"], SET);
        assert_eq!(out["http_response_set_header_content"], "DENY");
        // libellé de la relation « header » d'un domaine ou d'un handler : nom, valeur, description
        let out = r.redact(&json!({
            "header": {
                "u1": {"value": "header_up X-Api-Key abc def api", "selected": 1},
                "u2": {"value": "X-Frame-Options DENY en-tête auth", "selected": 0}
            },
            "%header": "header_up X-Foo a b,header_up X-Api-Key abc"
        }));
        assert_eq!(out["header"]["u1"]["value"], "header_up X-Api-Key <set>");
        assert_eq!(out["header"]["u2"]["value"], "X-Frame-Options DENY en-tête auth");
        assert_eq!(out["%header"], "header_up X-Foo a b,header_up X-Api-Key <set>");
        // diff de config.xml : nom sur une autre ligne, valeur toujours masquée
        let out =
            r.redact_config_diff_lines(["+<HeaderType>X-Api-Key</HeaderType>", "+<HeaderValue>abc</HeaderValue>"], &[]);
        assert_eq!(out, ["+<HeaderType>X-Api-Key</HeaderType>", "+<HeaderValue><set></HeaderValue>"]);
    }

    #[test]
    fn authorization_schemes_are_masked_in_any_text() {
        let r = Redactor::default();
        for (text, expected) in [
            ("header_up Authorization \"Bearer abcDEF123\"", "header_up Authorization \"Bearer <set>\""),
            ("authorization: basic dXNlcjpwYXNz ok", "authorization: basic <set> ok"),
            ("Bearer eyJhbGciOi.J9.x et Basic dXNlcjpwYXNz", "Bearer <set> et Basic <set>"),
        ] {
            assert_eq!(r.redact_text(text), expected);
            assert_eq!(r.redact(&json!(text)), json!(expected));
            assert_eq!(r.redact_text(expected), expected, "idempotent");
        }
        for plain in [
            "Basic authentication",
            "Bearer authentication",
            "Basic realm=\"x\"",
            "basic settings",
            "forbearer 12345678",
        ] {
            assert_eq!(r.redact_text(plain), plain);
        }
    }

    #[test]
    fn url_passwords_with_sub_delimiters_are_masked() {
        let r = Redactor::default();
        for pass in ["pa;ss", "pa,ss", "p(a)ss", "pa'ss", "pa[ss", "pa@ss"] {
            assert_eq!(
                r.redact_text(&format!("url https://user:{pass}@hote/x")),
                "url https://user:<set>@hote/x",
                "{pass}"
            );
        }
        assert_eq!(r.redact_text("http://a.lan,http://u:p@b.lan/"), "http://a.lan,http://u:<set>@b.lan/");
        assert_eq!(r.redact_text("http://u:p@a,http://v:q@b"), "http://u:<set>@a,http://v:<set>@b");
        assert_eq!(r.redact_text("(voir http://a.lan/x), admin@b.lan"), "(voir http://a.lan/x), admin@b.lan");
    }

    #[test]
    fn secrets_in_process_arguments_are_masked() {
        let r = Redactor::default();
        for (line, expected) in [
            ("tailscale up --timeout=10s --auth-key=tskey-abc", "tailscale up --timeout=10s --auth-key=<set>"),
            ("agent --token abc --verbose", "agent --token <set> --verbose"),
            ("agent --password -v", "agent --password -v"),
            (
                "/usr/local/bin/netbird up -m https://nb.lan -k 1234-ABCD",
                "/usr/local/bin/netbird up -m https://nb.lan -k <set>",
            ),
            ("env DB_PASSWORD=abc run", "env DB_PASSWORD=<set> run"),
        ] {
            assert_eq!(r.redact_command_lines(&json!([{ "COMMAND": line }])), json!([{ "COMMAND": expected }]));
        }
        for plain in ["[intr{swi1: netisr 0}]", "/usr/local/sbin/lighttpd -f /var/etc/lighty.conf", "sh -k x"] {
            assert_eq!(r.redact_command_lines(&json!(plain)), json!(plain));
        }
    }

    #[test]
    fn select_options_are_set_or_empty() {
        assert_eq!(mask(&json!({"a": {"value": "A", "selected": 0}})), EMPTY);
        assert_eq!(mask(&json!({"a": {"value": "A", "selected": 1}})), SET);
    }

    /// Diff de config.xml tel qu'OPNsense le renvoie (échappé en HTML) : bloc `<revision>` retiré (jeton d'API du
    /// compte qui écrit), aucune valeur secrète en sortie, qu'elle soit reconnue par son nom, déclarée par un modèle
    /// (`extra`), multiligne ou dans un bloc `<revision>` dont le début est hors contexte.
    #[test]
    fn config_diff_drops_revision_blocks_and_never_leaks_secrets() {
        let r = Redactor::default();
        let raw = [
            "--- /conf/backup/config-100.xml",
            "+++ /conf/backup/config-200.xml",
            "@@ -2,7 +2,7 @@",
            "   <revision>",
            "-    <username>admin</username>",
            "+    <username>mcp</username>",
            "-    <user_apitoken>T0KENQUJDREVGR0hJSktMTU5PUA==</user_apitoken>",
            "+    <user_apitoken>NEWT0KENUVJTVFVWV1hZWg==</user_apitoken>",
            "-    <time>100</time>",
            "   </revision>",
            "@@ -40,12 +40,12 @@",
            "-      <password>hunter2</password>",
            "+      <password>s3cret</password>",
            "       <pre-shared-key>PSKVALUE1</pre-shared-key>",
            "+      <sharedkey>SHAREDV</sharedkey><authkey>AUTHV</authkey><apitoken>APIV</apitoken>",
            "+      <dns_namecheap_api>NAMECHEAPV</dns_namecheap_api>",
            "+      <prv>-----BEGIN PRIVATE KEY-----",
            "+MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
            "+-----END PRIVATE KEY-----</prv>",
            "       <descr>LAN & IoT</descr>",
            "@@ -80,4 +80,4 @@",
            "       <time>50</time>",
            "-      <user_apitoken>ORPHANTOKEN</user_apitoken>",
            "     </revision>",
            "-      <enabled>1</enabled>",
            "+      <enabled>0</enabled>",
        ]
        .map(|l| l.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;"));
        let extra = vec!["acmeclient.dns_namecheap_api".to_owned()];
        let out = r.redact_config_diff_lines(raw.iter().map(String::as_str), &extra);
        let all = out.join("\n");
        for secret in [
            "T0KENQUJDREVGR0hJSktMTU5PUA",
            "NEWT0KENUVJTVFVWV1hZWg",
            "hunter2",
            "s3cret",
            "PSKVALUE1",
            "SHAREDV",
            "AUTHV",
            "APIV",
            "NAMECHEAPV",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
            "ORPHANTOKEN",
        ] {
            assert!(!all.contains(secret), "{secret} : {all}");
        }
        assert!(!all.contains("revision>") && !all.contains("<username>"), "{all}");
        assert_eq!(out[3], "@@ -40,12 +40,12 @@");
        assert_eq!(out[6], "       <pre-shared-key><set></pre-shared-key>");
        assert!(out.contains(&"       <descr>LAN & IoT</descr>".to_owned()), "{all}");
        assert!(out.contains(&"-      <user_apitoken><set></user_apitoken>".to_owned()), "{all}");
        assert_eq!(out[out.len() - 2..], ["-      <enabled>1</enabled>", "+      <enabled>0</enabled>"]);
        // le champ déclaré par un modèle n'est masqué par son nom que grâce à `extra`
        let plain = r.redact_config_diff_lines(["+<dns_namecheap_api>NAMECHEAPV</dns_namecheap_api>"], &[]);
        assert!(plain[0].contains("NAMECHEAPV"));
        // bloc sur une seule ligne
        assert!(r.redact_config_diff_lines(["+<revision><user_apitoken>X</user_apitoken></revision>"], &[]).is_empty());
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
        let out = r.redact_config_diff(&resp, &[]);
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

    #[test]
    fn acme_dns_credentials_and_tor_cookie_are_masked() {
        let r = Redactor::default();
        // par le nom (sans le modèle)
        for name in ["dns_kas_authdata", "dns_netcup_pw", "auth_cookie"] {
            let out = r.redact(&json!({ name: "s3cr3t-value" }));
            assert_eq!(out[name], json!(SET), "{name}");
        }
        // « _api » n'est pas un suffixe secret (dns_ispconfig_api est une URL) : le modèle les déclare
        let extra = vec!["dns_namecheap_api".to_owned(), "dns_dnsexit_api".to_owned()];
        let out = r.redact_fields(&json!({"dns_namecheap_api": "k", "dns_dnsexit_api": "k"}), &extra);
        assert_eq!(out, json!({"dns_namecheap_api": SET, "dns_dnsexit_api": SET}));
        for (kind, field) in [
            ("acmeclient.validations.validation", "dns_namecheap_api"),
            ("acmeclient.validations.validation", "dns_dnsexit_api"),
            ("acmeclient.validations.validation", "dns_kas_authdata"),
            ("acmeclient.validations.validation", "dns_netcup_pw"),
            ("tor.general.hidservauth", "auth_cookie"),
        ] {
            assert!(
                crate::domain::kinds::KindId::of(kind).spec().secret_fields.iter().any(|f| f == field),
                "{kind}.{field}"
            );
        }
    }

    #[test]
    fn dnscrypt_counter_named_cert_is_not_a_secret() {
        let r = Redactor::default();
        let v = json!({"data": {"thread0": {"num": {"dnscrypt": {"cert": "0", "key": "1"}}}}});
        assert_eq!(r.redact(&v)["data"]["thread0"]["num"]["dnscrypt"]["cert"], json!("0"));
        // un vrai certificat reste masqué
        let pem = json!({"cert": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"});
        assert_ne!(r.redact(&pem)["cert"], pem["cert"]);
    }
    /// Audit homelab : `HandlePath` Caddy `/api/webhook/<id>` (secret partagé Home Assistant) renvoyé en clair, et
    /// URL à jeton (monit, dyndns, telegraf, ntfy, gotify, Discord, Slack…). Masqués dans les valeurs, le texte libre,
    /// les erreurs, les notifications et les diffs de config.xml.
    #[test]
    fn url_secrets_and_webhook_ids_are_masked_everywhere() {
        let r = Redactor::default();
        let hook = "a1B2c3D4e5F6g7H8-homeassistant";
        // valeurs JSON (get, search, api_get, api_search, réponses d'action)
        let out = r.redact(&json!({
            "HandlePath": format!("/api/webhook/{hook}*"),
            "path": format!("/api/webhook/{hook}"),
            "ha": format!("https://ha.lan:8123/api/webhook/{hook}?x=1"),
            "discord": "https://discord.com/api/webhooks/123456/AbCdEf-token",
            "slack": "https://hooks.slack.com/services/T000/B000/XXXXSECRET",
            "teams": "https://x.webhook.office.com/webhookb2/abc@def/IncomingWebhook/123/456",
            "telegram": "https://api.telegram.org/bot123456:ABC-DEF/sendMessage",
            "ntfy": "https://ntfy.sh/my-secret-topic",
            "gotify": "https://gotify.lan/message?token=AbCdEf123",
            "dyndns": "https://dyn.example/update?hostname=fw&apikey=K3Y&password=P4SS&auth=A",
            "telegraf": "http://user:hunter2@influx.lan:8086/write?db=x",
            "git": "https://ghp_tokentoken@github.com/o/r.git",
            "query": "https://ex.example/hook?sig=s1&signature=s2&secret=s3&key=s4&page=2&keyword=ok"
        }));
        assert_eq!(
            out,
            json!({
                "HandlePath": "/api/webhook/<set>*",
                "path": "/api/webhook/<set>",
                "ha": "https://ha.lan:8123/api/webhook/<set>?x=1",
                "discord": "https://discord.com/api/webhooks/<set>",
                "slack": "https://hooks.slack.com/services/<set>",
                "teams": "https://x.webhook.office.com/webhookb2/<set>",
                "telegram": "https://api.telegram.org/bot<set>",
                "ntfy": "https://ntfy.sh/<set>",
                "gotify": "https://gotify.lan/message?token=<set>",
                "dyndns": "https://dyn.example/update?hostname=fw&apikey=<set>&password=<set>&auth=<set>",
                "telegraf": "http://user:<set>@influx.lan:8086/write?db=x",
                "git": "https://<set>@github.com/o/r.git",
                "query": "https://ex.example/hook?sig=<set>&signature=<set>&secret=<set>&key=<set>&page=2&keyword=ok"
            })
        );
        // idempotent (relecture, double passage)
        assert_eq!(r.redact(&out), out);
        // texte libre : Caddyfile, erreurs, notifications
        let caddyfile = format!("handle_path /api/webhook/{hook}* {{\n\treverse_proxy 10.0.0.5:8123\n}}");
        assert_eq!(r.redact_text(&caddyfile), "handle_path /api/webhook/<set>* {\n\treverse_proxy 10.0.0.5:8123\n}");
        let err = r.redact_error(ApiError::Rejected {
            result: "failed".into(),
            validations: BTreeMap::from([(
                "handle.HandlePath".to_owned(),
                format!("/api/webhook/{hook} est déjà utilisé"),
            )]),
        });
        assert!(!err.to_json().to_string().contains(hook), "{}", err.to_json());
        assert!(
            !r.redact_error(ApiError::Http { status: 500, message: format!("GET /api/webhook/{hook}") })
                .to_string()
                .contains(hook)
        );
        let notice = format!("caddy.reverse_proxy.handle mis à jour : /api/webhook/{hook}");
        assert_eq!(r.redact_text(&notice), "caddy.reverse_proxy.handle mis à jour : /api/webhook/<set>");
        // diff de config.xml (échappé en HTML, `&amp;` entre paramètres)
        let diff = r.redact_config_diff(
            &json!({"items": [
                format!("+&lt;HandlePath&gt;/api/webhook/{hook}&lt;/HandlePath&gt;"),
                "-&lt;url&gt;https://x.example/?a=1&amp;amp;token=T0K&lt;/url&gt;",
            ]}),
            &[],
        );
        let text = diff.to_string();
        assert!(!text.contains(hook) && !text.contains("T0K"), "{text}");
        // textes anodins intacts
        for plain in [
            "/api/status",
            "https://opnsense.org/download?page=2&sort=asc",
            "ui/firewall/alias",
            "http://10.0.0.1:8080/",
            "contact@example.org",
            "/usr/local/etc/caddy/caddy.d/*.conf",
        ] {
            assert_eq!(r.redact(&json!(plain)), json!(plain), "{plain}");
            assert_eq!(r.redact_text(plain), plain);
        }
    }
}
