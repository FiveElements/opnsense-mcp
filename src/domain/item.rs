//! Lecture lisible des objets OPNsense et calcul de diff avant écriture (P4).
use serde::Serialize;
use serde_json::{Map, Value};

use super::redact::{EMPTY, Redactor, SET, mask};

/// Séparateur de liste d'un champ (`,` par défaut ; `\n` pour le contenu d'un alias de pare-feu).
pub type Separators<'a> = &'a dyn Fn(&str) -> &'a str;

fn comma(_: &str) -> &'static str {
    ","
}

/// Aplatit les champs « select » (`{opt: {value, selected}}`) en liste de clés sélectionnées séparées par des virgules,
/// dans l'ordre d'OPNsense : ordre enregistré pour un champ `AsList` ou `<Sorted>`, sinon ordre des options.
pub fn flatten(value: &Value) -> Value {
    flatten_with(value, &comma)
}

/// Comme [`flatten`], avec un séparateur propre à chaque champ (ex. `content` d'un alias : retour ligne), cherché sous
/// son nom pointé complet.
pub fn flatten_with(value: &Value, seps: Separators<'_>) -> Value {
    flatten_in(value, "", &|field, keys| keys.join(seps(field)))
}

/// Comme [`flatten_with`], pour comparer deux lectures : les clés choisies d'un champ dont l'ordre n'a pas de sens
/// (`ordered`) sont triées. OPNsense range alors les options par libellé : renommer un autre objet changerait l'ordre
/// des clés sans que la valeur change.
pub fn flatten_stable(value: &Value, seps: Separators<'_>, ordered: &dyn Fn(&str) -> bool) -> Value {
    flatten_in(value, "", &|field, mut keys| {
        if !ordered(field) {
            keys.sort();
        }
        keys.join(seps(field))
    })
}

fn flatten_in(value: &Value, field: &str, join: &dyn Fn(&str, Vec<String>) -> String) -> Value {
    match value {
        v if is_select(v) => Value::String(join(field, selected_keys(v))),
        Value::Object(map) => {
            let full = |k: &str| if field.is_empty() { k.to_owned() } else { format!("{field}.{k}") };
            Value::Object(map.iter().map(|(k, v)| (k.clone(), flatten_in(v, &full(k), join))).collect())
        }
        Value::Array(items) => Value::Array(items.iter().map(|v| flatten_in(v, field, join)).collect()),
        other => other.clone(),
    }
}

/// Select d'OPNsense : objet `{clé: {value, selected}}`, ou **liste** `[{value, selected}, …]` quand les clés sont
/// 0, 1, 2… (`json_encode` d'un tableau PHP séquentiel : version IPsec, verbosité OpenVPN…) ; la clé est alors l'index.
fn is_select(v: &Value) -> bool {
    let option = |v: &Value| v.as_object().is_some_and(|o| o.contains_key("selected"));
    match v {
        Value::Object(map) => !map.is_empty() && map.values().all(option),
        Value::Array(items) => !items.is_empty() && items.iter().all(option),
        _ => false,
    }
}

fn selected_keys(select: &Value) -> Vec<String> {
    let chosen = |v: &Value| v.get("selected").is_some_and(|s| s == 1 || s == true || s == "1");
    match select {
        Value::Object(map) => map.iter().filter(|(k, v)| chosen(v) && !k.is_empty()).map(|(k, _)| k.clone()).collect(),
        Value::Array(items) => {
            items.iter().enumerate().filter(|(_, v)| chosen(v)).map(|(i, _)| i.to_string()).collect()
        }
        _ => vec![],
    }
}

/// Retire récursivement les champs vides ("", null, [], {}) pour réduire le volume renvoyé à l'agent.
pub fn compact(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            Value::Object(map.iter().map(|(k, v)| (k.clone(), compact(v))).filter(|(_, v)| !is_empty(v)).collect())
        }
        Value::Array(items) => Value::Array(items.iter().map(compact).collect()),
        other => other.clone(),
    }
}

fn is_empty(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

/// Forme textuelle normalisée telle qu'OPNsense la stocke.
pub fn as_text(v: &Value) -> String {
    as_text_sep(v, ",")
}

/// Forme textuelle avec un séparateur de liste donné.
pub fn as_text_sep(v: &Value, sep: &str) -> String {
    match v {
        select if is_select(select) => selected_keys(select).join(sep),
        Value::Null => String::new(),
        Value::Bool(b) => if *b { "1" } else { "0" }.into(),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Array(items) => items.iter().map(|i| as_text_sep(i, sep)).collect::<Vec<_>>().join(sep),
        Value::Object(_) => {
            let mut flat = flatten(v);
            flat.sort_all_objects();
            flat.to_string()
        }
    }
}

/// Normalise un patch avant `add_*`/`set_*` : OPNsense n'accepte que des chaînes
/// (`(string)false` donne "" et un tableau fait échouer `BaseField::setNodes` en HTTP 500).
/// bool → "1"/"0", nombre → chaîne, null → "", tableau → chaîne jointe par le séparateur du champ,
/// select brut (`{opt: {selected}}`) → clés sélectionnées.
///
/// Conteneurs du modèle (`option_data` d'un sous-réseau Kea…) : un objet ordinaire ou un nom pointé
/// (`"option_data.routers"`) donnent un objet imbriqué, comme l'attend `setNodes` ; le séparateur d'une feuille est
/// cherché sous son nom pointé complet. Profondeur limitée à [`MAX_DEPTH`]. Champs parcourus et rendus dans l'ordre
/// alphabétique : le diff et la question à l'humain (liée à son accord MRTR) ne dépendent pas de l'ordre des clés reçues.
pub fn normalize_patch(patch: &Map<String, Value>, seps: Separators<'_>) -> Result<Map<String, Value>, String> {
    let mut out = Map::new();
    normalize_into(&mut out, patch, "", 0, seps)?;
    Ok(out)
}

/// Profondeur maximale des conteneurs d'un patch (`option_data.routers` = 2).
pub const MAX_DEPTH: usize = 4;

fn normalize_into(
    out: &mut Map<String, Value>,
    patch: &Map<String, Value>,
    prefix: &str,
    depth: usize,
    seps: Separators<'_>,
) -> Result<(), String> {
    let mut entries: Vec<(&String, &Value)> = patch.iter().collect();
    entries.sort_by_key(|(k, _)| *k);
    for (key, v) in entries {
        let full = format!("{prefix}{key}");
        let segments: Vec<&str> = key.split('.').collect();
        if segments.iter().any(|s| s.is_empty()) {
            return Err(format!("champ '{full}' : nom de champ invalide"));
        }
        if depth + segments.len() > MAX_DEPTH {
            return Err(format!("champ '{full}' : conteneurs trop imbriqués (au plus {MAX_DEPTH} niveaux)"));
        }
        let Some((last, parents)) = segments.split_last() else { continue };
        let mut target = &mut *out;
        for p in parents {
            target = target
                .entry((*p).to_owned())
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .ok_or_else(|| format!("champ '{full}' : '{p}' est déjà une valeur simple"))?;
        }
        match v {
            Value::Object(map) if !is_select(v) => {
                let child = target
                    .entry((*last).to_owned())
                    .or_insert_with(|| Value::Object(Map::new()))
                    .as_object_mut()
                    .ok_or_else(|| format!("champ '{full}' : donné deux fois"))?;
                normalize_into(child, map, &format!("{full}."), depth + segments.len(), seps)?;
            }
            leaf => {
                let text = leaf_text(&full, leaf, seps(&full))?;
                // `<set>` seul est retiré plus loin (secret recopié) ; au milieu d'une valeur, c'est une partie masquée
                // d'une lecture (identifiant de webhook, jeton d'URL) : l'écrire remplacerait le vrai secret.
                if text != SET && text.contains(SET) {
                    return Err(format!(
                        "champ '{full}' : contient « {SET} », partie masquée d'une lecture (identifiant de webhook, jeton ou mot de passe d'URL) ; renvoyer la valeur complète ou omettre le champ"
                    ));
                }
                if target.insert((*last).to_owned(), Value::String(text)).is_some() {
                    return Err(format!("champ '{full}' : donné deux fois"));
                }
            }
        }
    }
    Ok(())
}

/// Champs dont la valeur est multi-ligne par nature (PEM, clés statiques, contenus et options brutes) ; les champs
/// dont le séparateur de liste est le retour ligne le sont aussi.
const MULTILINE_FIELDS: &[&str] = &[
    "content",
    "crt_payload",
    "prv_payload",
    "csr_payload",
    "crt",
    "prv",
    "csr",
    "key",
    "publicKey",
    "privateKey",
    "customOptions",
    "ssl_customOptions",
];

/// Valeurs écrites par l'agent (patch normalisé) : refuse les caractères qui n'ont rien à faire dans une valeur de
/// configuration, contrôles (sauf tabulation, et retours ligne dans un champ multi-ligne) et caractères invisibles
/// ou bidirectionnels. OPNsense accepte sauts de ligne et caractères spéciaux par défaut (`TextField`) : un retour
/// ligne recopié dans un fichier de configuration généré y ajouterait une directive. `newline_sep(champ)` : le
/// séparateur de liste du champ est le retour ligne. Les pre-images rejouées par un rollback ne passent pas ici.
pub fn check_values(patch: &Map<String, Value>, newline_sep: &dyn Fn(&str) -> bool) -> Result<(), String> {
    let mut all = Vec::new();
    leaves(patch, "", &mut all);
    for (full, v) in all {
        let text = as_text(v);
        let last = full.rsplit('.').next().unwrap_or(&full);
        let multiline = newline_sep(&full) || MULTILINE_FIELDS.contains(&last);
        let bad = text.chars().find(|&c| {
            (c.is_control() && c != '\t' && !(multiline && (c == '\n' || c == '\r'))) || super::text::is_invisible(c)
        });
        if let Some(c) = bad {
            return Err(format!(
                "champ '{}' : caractère U+{:04X} refusé (contrôle, retour ligne hors champ multi-ligne, ou caractère invisible)",
                super::text::for_human(&full, 80),
                u32::from(c)
            ));
        }
    }
    Ok(())
}

fn leaf_text(field: &str, v: &Value, sep: &str) -> Result<String, String> {
    Ok(match v {
        select if is_select(select) => selected_keys(select).join(sep),
        Value::Array(items) => {
            if items.iter().any(|i| i.is_array() || i.is_object()) {
                return Err(format!("champ '{field}' : liste imbriquée non supportée, envoyer des valeurs simples"));
            }
            as_text_sep(v, sep)
        }
        scalar => as_text_sep(scalar, sep),
    })
}

/// Valeur d'un champ d'objet, nom pointé compris (`destination.port` → `{"destination": {"port": …}}`).
pub fn field<'a>(obj: &'a Value, name: &str) -> Option<&'a Value> {
    obj.get(name).or_else(|| if name.contains('.') { name.split('.').try_fold(obj, |v, seg| v.get(seg)) } else { None })
}

/// Retire du patch les valeurs « <set> » / « <empty> » recopiées d'une lecture masquée : les renvoyer
/// écraserait le vrai secret par ce texte. Renvoie les champs ignorés (noms pointés dans les conteneurs).
pub fn strip_masked(patch: &mut Map<String, Value>) -> Vec<String> {
    let mut dropped = Vec::new();
    strip_masked_in(patch, "", &mut dropped);
    dropped
}

fn strip_masked_in(map: &mut Map<String, Value>, prefix: &str, dropped: &mut Vec<String>) {
    map.retain(|k, v| {
        let full = format!("{prefix}{k}");
        if let Value::Object(child) = v {
            strip_masked_in(child, &format!("{full}."), dropped);
            return true;
        }
        let masked = v.as_str().is_some_and(|s| s == SET || s == EMPTY);
        if masked {
            dropped.push(full);
        }
        !masked
    });
}

/// Un objet d'un patch normalisé doit désigner un conteneur de l'objet courant (`get_*` brut) : sinon
/// `setNodes` d'OPNsense lève une exception (HTTP 500) au lieu d'une validation.
pub fn check_containers(current: &Value, patch: &Map<String, Value>) -> Result<(), String> {
    check_containers_in(current, patch, "")
}

fn check_containers_in(current: &Value, patch: &Map<String, Value>, prefix: &str) -> Result<(), String> {
    for (k, v) in patch {
        let Value::Object(child) = v else { continue };
        let full = format!("{prefix}{k}");
        match current.get(k) {
            Some(c @ Value::Object(_)) if !is_select(c) => check_containers_in(c, child, &format!("{full}."))?,
            _ => {
                return Err(format!(
                    "champ '{full}' : ce n'est pas un conteneur de ce type, envoyer une valeur simple"
                ));
            }
        }
    }
    Ok(())
}

/// Feuilles d'un patch (noms pointés dans les conteneurs ; un select brut est une feuille).
pub fn leaves<'a>(map: &'a Map<String, Value>, prefix: &str, out: &mut Vec<(String, &'a Value)>) {
    for (k, v) in map {
        let full = format!("{prefix}{k}");
        match v {
            Value::Object(m) if !is_select(v) => leaves(m, &format!("{full}."), out),
            _ => out.push((full, v)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FieldChange {
    pub field: String,
    pub before: Option<String>,
    pub after: String,
}

/// Différences entre l'objet actuel (forme `get_*`) et un patch partiel. Les secrets sont masqués.
pub fn diff(current: &Value, patch: &Map<String, Value>, redactor: &Redactor) -> Vec<FieldChange> {
    diff_with(current, patch, redactor, &comma)
}

/// Comme [`diff`], avec un séparateur de liste propre à chaque champ.
///
/// Un champ secret est toujours signalé comme modifié, même si la valeur est identique : sinon un
/// dry_run servirait d'oracle d'égalité pour deviner un secret.
pub fn diff_with(
    current: &Value,
    patch: &Map<String, Value>,
    redactor: &Redactor,
    seps: Separators<'_>,
) -> Vec<FieldChange> {
    diff_with_secrets(current, patch, redactor, seps, &[])
}

/// Comme [`diff_with`], avec les champs secrets déclarés par le modèle (`secret_fields` du kind).
pub fn diff_with_secrets(
    current: &Value,
    patch: &Map<String, Value>,
    redactor: &Redactor,
    seps: Separators<'_>,
    secret_fields: &[String],
) -> Vec<FieldChange> {
    let flat = flatten_with(current, seps);
    let shown = redactor.redact_fields(&flat, secret_fields);
    let mut changes = Vec::new();
    let mut fields = Vec::new();
    leaves(patch, "", &mut fields);
    // Valeur d'un en-tête HTTP secret (`HeaderValue` d'un `Authorization`) : reconnue par le champ voisin, dans l'état
    // courant ou après l'écriture (sinon changer aussi le nom ferait du dry_run un oracle).
    let mut item = flat.as_object().cloned().unwrap_or_default();
    let mut headers = redactor.secret_header_values(&item);
    item.extend(fields.iter().map(|(f, v)| (f.rsplit('.').next().unwrap_or(f).to_owned(), (*v).clone())));
    headers.extend(redactor.secret_header_values(&item));
    for (field, new_value) in fields {
        let sep = seps(&field);
        let leaf = field.rsplit('.').next().unwrap_or(&field);
        let secret = redactor.is_secret_field_in(&field, secret_fields)
            || redactor.is_secret_field_in(leaf, secret_fields)
            || headers.iter().any(|h| h == leaf);
        let old = self::field(&flat, &field);
        // Valeur dont une partie est masquée (URL à jeton, webhook) : toujours signalée, comme un secret, pour que le
        // dry_run ne serve pas d'oracle d'égalité.
        let hides_part = old.is_some_and(|v| redactor.redact(v) != *v) || redactor.redact(new_value) != *new_value;
        if !secret
            && !hides_part
            && old.map(|v| as_text_sep(v, sep)).as_deref() == Some(as_text_sep(new_value, sep).as_str())
        {
            continue;
        }
        let (before, after) = if secret {
            (old.map(|v| mask(v).to_owned()), format!("{} (modifié)", mask(new_value)))
        } else {
            // Affichage : valeurs passées par le masquage (secrets imbriqués, PEM sous un nom anodin).
            (self::field(&shown, &field).map(|v| as_text_sep(v, sep)), as_text_sep(&redactor.redact(new_value), sep))
        };
        changes.push(FieldChange { field, before, after });
    }
    changes
}

#[cfg(test)]
mod tests {
    use pretty_assertions::assert_eq;
    use serde_json::json;

    use super::*;

    fn current() -> Value {
        json!({
            "hostname": "tv",
            "description": "",
            "psk": "old",
            "subnet": {"u1": {"value": "10.0.3.0/24", "selected": 1}, "u2": {"value": "10.0.1.0/24", "selected": 0}},
            "enabled": "1"
        })
    }

    #[test]
    fn flatten_collapses_selects() {
        let flat = flatten(&current());
        assert_eq!(flat["subnet"], json!("u1"));
        assert_eq!(flat["hostname"], json!("tv"));
    }

    #[test]
    fn flatten_handles_multi_select_and_empty() {
        let v = json!({"a": {"x": {"value": "X", "selected": 1}, "y": {"value": "Y", "selected": 1}, "": {"value": "none", "selected": 0}}});
        assert_eq!(flatten(&v)["a"], json!("x,y"));
    }

    /// Clés 0, 1, 2… : `json_encode` rend une liste, dont l'index est la clé.
    #[test]
    fn select_sent_as_a_list_uses_the_index_as_key() {
        let version = json!([
            {"value": "IKEv1+IKEv2", "selected": 0}, {"value": "IKEv1", "selected": 0}, {"value": "IKEv2", "selected": 1}
        ]);
        let v = json!({"version": version, "tiers": [{"name": "a"}], "none": []});
        assert_eq!(flatten(&v), json!({"version": "2", "tiers": [{"name": "a"}], "none": []}));
        assert_eq!(as_text(&v["version"]), "2");
        let patch = normalize_patch(v.as_object().unwrap(), &comma);
        assert!(patch.is_err(), "une liste d'objets ordinaires reste refusée");
        let patch = normalize_patch(json!({"version": version}).as_object().unwrap(), &comma).unwrap();
        assert_eq!(patch["version"], "2");
        assert!(diff(&v, &patch, &Redactor::default()).is_empty());
        let nested = normalize_patch(json!({"version.x": "1"}).as_object().unwrap(), &comma).unwrap();
        assert!(check_containers(&v, &nested).is_err(), "un select n'est pas un conteneur");
    }

    #[test]
    fn selected_keys_keep_the_order_sent_by_opnsense() {
        let on = |v: &str| json!({"value": v, "selected": 1});
        let raw = r#"{"o": {"dns": {"9.9.9.9": {"selected": 1}, "1.1.1.1": {"selected": 1}}}, "set": {"b": {"selected": 1}, "a": {"selected": 1}}}"#;
        let v: Value = serde_json::from_str(raw).unwrap();
        assert_eq!(flatten(&v), json!({"o": {"dns": "9.9.9.9,1.1.1.1"}, "set": "b,a"}));
        // Pour comparer : seuls les champs déclarés ordonnés (nom pointé) gardent leur ordre.
        let stable = flatten_stable(&v, &comma, &|f| f == "o.dns");
        assert_eq!(stable, json!({"o": {"dns": "9.9.9.9,1.1.1.1"}, "set": "a,b"}));
        let patch = normalize_patch(json!({"set": {"z": on("z"), "a": on("a")}}).as_object().unwrap(), &comma).unwrap();
        assert_eq!(patch["set"], "z,a");
    }

    /// Même patch, clés dans un autre ordre : même corps, même diff (question liée à l'accord MRTR).
    #[test]
    fn patch_does_not_depend_on_key_order() {
        let read = |raw: &str| {
            let v: Value = serde_json::from_str(raw).unwrap();
            normalize_patch(v.as_object().unwrap(), &comma).unwrap()
        };
        let a = read(r#"{"name": "x", "c": {"z": 1, "b": 2}, "c.a": 3}"#);
        let b = read(r#"{"c.a": 3, "c": {"b": 2, "z": 1}, "name": "x"}"#);
        assert_eq!(serde_json::to_string(&a).unwrap(), serde_json::to_string(&b).unwrap());
        assert_eq!(diff(&json!({}), &a, &Redactor::default()), diff(&json!({}), &b, &Redactor::default()));
    }

    #[test]
    fn compact_drops_empty_fields_recursively() {
        let v = json!({"a": "", "b": null, "c": {"d": ""}, "e": 0, "f": false, "g": "x", "h": []});
        assert_eq!(compact(&v), json!({"e": 0, "f": false, "g": "x"}));
    }

    #[test]
    fn diff_only_reports_changes() {
        let patch = json!({"hostname": "tv", "description": "Salon", "enabled": true, "subnet": "u2"});
        let changes = diff(&current(), patch.as_object().unwrap(), &Redactor::default());
        assert_eq!(
            changes,
            vec![
                FieldChange { field: "description".into(), before: Some("".into()), after: "Salon".into() },
                FieldChange { field: "subnet".into(), before: Some("u1".into()), after: "u2".into() },
            ]
        );
    }

    #[test]
    fn dotted_fields_are_nested_and_diffed() {
        let patch = json!({"destination.port": "443", "destination.network": "wanip", "target": "10.0.0.5"});
        let nested = normalize_patch(patch.as_object().unwrap(), &comma).unwrap();
        assert_eq!(
            Value::Object(nested),
            json!({"destination": {"port": "443", "network": "wanip"}, "target": "10.0.0.5"})
        );
        assert!(
            normalize_patch(json!({"destination": "x", "destination.port": "1"}).as_object().unwrap(), &comma).is_err()
        );
        let current = json!({"destination": {"port": "80", "network": "wanip"}, "target": "10.0.0.5"});
        let changes = diff(&current, patch.as_object().unwrap(), &Redactor::default());
        assert_eq!(
            changes,
            vec![FieldChange { field: "destination.port".into(), before: Some("80".into()), after: "443".into() }]
        );
        assert_eq!(field(&current, "destination.network"), Some(&json!("wanip")));
        assert_eq!(field(&json!({"a.b": 1}), "a.b"), Some(&json!(1)), "nom pointé littéral d'abord");
    }

    #[test]
    fn diff_masks_secrets() {
        let patch = json!({"psk": "new-secret"});
        let changes = diff(&current(), patch.as_object().unwrap(), &Redactor::default());
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].before.as_deref(), Some("<set>"));
        assert!(!changes[0].after.contains("new-secret"));
    }

    /// Valeur d'un en-tête secret : masquée, et signalée même identique (pas d'oracle), y compris en renommant l'en-tête.
    #[test]
    fn diff_masks_secret_header_values() {
        let current = json!({"HeaderType": "X-Api-Key", "HeaderValue": "k3y"});
        for patch in [json!({"HeaderValue": "k3y"}), json!({"HeaderType": "X-Foo", "HeaderValue": "k3y"})] {
            let changes = diff(&current, patch.as_object().unwrap(), &Redactor::default());
            let value = changes.iter().find(|c| c.field == "HeaderValue").expect("toujours signalée");
            assert_eq!((value.before.as_deref(), value.after.as_str()), (Some("<set>"), "<set> (modifié)"));
        }
        let current = json!({"HeaderType": "X-Foo", "HeaderValue": "a"});
        let changes = diff(&current, json!({"HeaderValue": "b"}).as_object().unwrap(), &Redactor::default());
        assert_eq!((changes[0].before.as_deref(), changes[0].after.as_str()), (Some("a"), "b"));
    }

    #[test]
    fn diff_masks_pem_under_innocent_name() {
        let patch = json!({"description": "-----BEGIN PRIVATE KEY-----\nX\n-----END PRIVATE KEY-----"});
        let changes = diff(&current(), patch.as_object().unwrap(), &Redactor::default());
        assert_eq!(changes[0].after, "<set>");
    }

    #[test]
    fn diff_reports_unknown_fields() {
        let patch = json!({"nouveau": "x"});
        let changes = diff(&current(), patch.as_object().unwrap(), &Redactor::default());
        assert_eq!(changes[0].before, None);
    }

    fn alias_seps(field: &str) -> &'static str {
        if field == "content" { "\n" } else { "," }
    }

    #[test]
    fn flatten_uses_field_separator() {
        let v = json!({"content": {"10.0.0.1": {"value": "10.0.0.1", "selected": 1}, "10.0.0.2": {"value": "10.0.0.2", "selected": 1}}, "proto": {"a": {"selected": 1}, "b": {"selected": 1}}});
        let flat = flatten_with(&v, &alias_seps);
        assert_eq!(flat["content"], json!("10.0.0.1\n10.0.0.2"));
        assert_eq!(flat["proto"], json!("a,b"));
    }

    #[test]
    fn diff_alias_content_round_trip_is_no_change() {
        let v = json!({"content": {"a": {"value": "a", "selected": 1}, "b": {"value": "b", "selected": 1}}});
        let shown = flatten_with(&v, &alias_seps);
        let patch =
            normalize_patch(&json!({"content": shown["content"]}).as_object().unwrap().clone(), &alias_seps).unwrap();
        assert!(diff_with(&v, &patch, &Redactor::default(), &alias_seps).is_empty());
        let patch =
            normalize_patch(&json!({"content": ["a", "b", "c"]}).as_object().unwrap().clone(), &alias_seps).unwrap();
        assert_eq!(patch["content"], json!("a\nb\nc"));
        let changes = diff_with(&v, &patch, &Redactor::default(), &alias_seps);
        assert_eq!(changes[0].before.as_deref(), Some("a\nb"));
        assert_eq!(changes[0].after, "a\nb\nc");
    }

    #[test]
    fn normalize_patch_stringifies_scalars_and_lists() {
        let patch = json!({"enabled": true, "off": false, "port": 51820, "servers": ["u1", "u2"], "none": null, "s": "x",
            "sel": {"k1": {"value": "K1", "selected": 1}, "k2": {"value": "K2", "selected": 0}}});
        let n = normalize_patch(patch.as_object().unwrap(), &comma).unwrap();
        assert_eq!(
            Value::Object(n),
            json!({"enabled": "1", "off": "0", "port": "51820", "servers": "u1,u2", "none": "", "s": "x", "sel": "k1"})
        );
    }

    #[test]
    fn normalize_patch_nests_containers_and_rejects_nested_lists() {
        // conteneur du modèle (option_data d'un sous-réseau Kea) : objet ou nom pointé, même résultat
        let seps = |f: &str| if f == "c.pools" { "\n" } else { "," };
        let n = normalize_patch(
            json!({"c": {"routers": ["10.0.0.1", "10.0.0.2"], "on": true}, "c.pools": ["a", "b"]}).as_object().unwrap(),
            &seps,
        )
        .unwrap();
        assert_eq!(Value::Object(n), json!({"c": {"routers": "10.0.0.1,10.0.0.2", "on": "1", "pools": "a\nb"}}));
        assert!(normalize_patch(json!({"a.b": 1, "a": {"b": 2}}).as_object().unwrap(), &comma).is_err(), "doublon");
        assert!(normalize_patch(json!({"a": 1, "a.b": 2}).as_object().unwrap(), &comma).is_err(), "a est une feuille");
        assert!(normalize_patch(json!({"a..b": 1}).as_object().unwrap(), &comma).is_err());
        assert!(normalize_patch(json!({"a.b.c.d.e": 1}).as_object().unwrap(), &comma).is_err(), "profondeur");
        assert!(normalize_patch(json!({"a": [[1]]}).as_object().unwrap(), &comma).is_err());
        assert!(normalize_patch(json!({"a": {"b": [{"x": 1}]}}).as_object().unwrap(), &comma).is_err());
    }

    #[test]
    fn strip_masked_drops_placeholders() {
        let mut p = json!({"psk": "<set>", "privkey": "<empty>", "name": "x"}).as_object().unwrap().clone();
        let mut dropped = strip_masked(&mut p);
        dropped.sort();
        assert_eq!(dropped, vec!["privkey", "psk"]);
        assert_eq!(Value::Object(p), json!({"name": "x"}));
    }

    #[test]
    fn diff_secret_is_always_changed_no_equality_oracle() {
        let patch = json!({"psk": "old"});
        let changes = diff(&current(), patch.as_object().unwrap(), &Redactor::default());
        assert_eq!(changes.len(), 1, "même valeur : toujours « modifié »");
        assert_eq!(changes[0].before.as_deref(), Some("<set>"));
    }

    #[test]
    fn containers_must_exist_in_the_current_object() {
        let current = json!({"name": "x", "sel": {"a": {"value": "A", "selected": 1}}, "c": {"routers": ""}});
        let ok = normalize_patch(json!({"c.routers": "1.2.3.4"}).as_object().unwrap(), &comma).unwrap();
        assert!(check_containers(&current, &ok).is_ok());
        for bad in [json!({"name": {"x": 1}}), json!({"sel": {"x": 1}}), json!({"missing.x": 1})] {
            let p = normalize_patch(bad.as_object().unwrap(), &comma).unwrap();
            assert!(check_containers(&current, &p).is_err(), "{bad}");
        }
    }

    #[test]
    fn nested_containers_diff_and_strip() {
        let current = json!({"subnet": "10.0.0.0/24", "option_data": {"routers": "10.0.0.1", "domain_name": "lan"}});
        let patch = normalize_patch(
            json!({"option_data.routers": "10.0.0.254", "option_data": {"domain_name": "lan"}}).as_object().unwrap(),
            &comma,
        )
        .unwrap();
        let changes = diff(&current, &patch, &Redactor::default());
        assert_eq!(
            changes,
            vec![FieldChange {
                field: "option_data.routers".into(),
                before: Some("10.0.0.1".into()),
                after: "10.0.0.254".into()
            }]
        );
        let mut p = json!({"c": {"password": "<set>", "x": "1"}}).as_object().unwrap().clone();
        assert_eq!(strip_masked(&mut p), vec!["c.password".to_string()]);
        assert_eq!(Value::Object(p), json!({"c": {"x": "1"}}));
        // secret dans un conteneur : masqué et toujours signalé
        let secret = diff(
            &json!({"c": {"password": "s"}}),
            json!({"c": {"password": "s"}}).as_object().unwrap(),
            &Redactor::default(),
        );
        assert_eq!(secret.len(), 1);
        assert_eq!(secret[0].before.as_deref(), Some("<set>"));
        assert!(secret[0].after.ends_with("(modifié)"));
    }
}
