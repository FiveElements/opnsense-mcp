//! Lecture lisible des objets OPNsense et calcul de diff avant écriture (P4).
use serde::Serialize;
use serde_json::{Map, Value};

use super::redact::{EMPTY, Redactor, SET, mask};

/// Séparateur de liste d'un champ (`,` par défaut ; `\n` pour le contenu d'un alias de pare-feu).
pub type Separators<'a> = &'a dyn Fn(&str) -> &'static str;

fn comma(_: &str) -> &'static str {
    ","
}

/// Aplatit les champs « select » (`{opt: {value, selected}}`) en liste de clés sélectionnées séparées par des virgules.
pub fn flatten(value: &Value) -> Value {
    flatten_with(value, &comma)
}

/// Comme [`flatten`], avec un séparateur propre à chaque champ (ex. `content` d'un alias : retour ligne).
pub fn flatten_with(value: &Value, seps: Separators<'_>) -> Value {
    match value {
        Value::Object(map) if is_select(map) => Value::String(selected_keys(map).join(",")),
        Value::Object(map) => Value::Object(map.iter().map(|(k, v)| (k.clone(), flatten_field(k, v, seps))).collect()),
        Value::Array(items) => Value::Array(items.iter().map(|v| flatten_with(v, seps)).collect()),
        other => other.clone(),
    }
}

fn flatten_field(field: &str, value: &Value, seps: Separators<'_>) -> Value {
    match value {
        Value::Object(map) if is_select(map) => Value::String(selected_keys(map).join(seps(field))),
        other => flatten_with(other, seps),
    }
}

fn is_select(map: &Map<String, Value>) -> bool {
    !map.is_empty() && map.values().all(|v| v.as_object().is_some_and(|o| o.contains_key("selected")))
}

fn selected_keys(map: &Map<String, Value>) -> Vec<String> {
    map.iter()
        .filter(|(_, v)| v.get("selected").is_some_and(|s| s == 1 || s == true || s == "1"))
        .filter(|(k, _)| !k.is_empty())
        .map(|(k, _)| k.clone())
        .collect()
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
        Value::Null => String::new(),
        Value::Bool(b) => if *b { "1" } else { "0" }.into(),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Array(items) => items.iter().map(|i| as_text_sep(i, sep)).collect::<Vec<_>>().join(sep),
        Value::Object(_) => flatten(v).to_string(),
    }
}

/// Normalise un patch avant `add_*`/`set_*` : OPNsense n'accepte que des chaînes
/// (`(string)false` donne "" et un tableau fait échouer `BaseField::setNodes` en HTTP 500).
/// bool → "1"/"0", nombre → chaîne, null → "", tableau → chaîne jointe par le séparateur du champ,
/// select brut (`{opt: {selected}}`) → clés sélectionnées. Tout autre objet est refusé.
pub fn normalize_patch(patch: &Map<String, Value>, seps: Separators<'_>) -> Result<Map<String, Value>, String> {
    patch
        .iter()
        .map(|(field, v)| {
            let sep = seps(field);
            let text = match v {
                Value::Array(items) => {
                    if items.iter().any(|i| i.is_array() || i.is_object()) {
                        return Err(format!(
                            "champ '{field}' : liste imbriquée non supportée, envoyer des valeurs simples"
                        ));
                    }
                    as_text_sep(v, sep)
                }
                Value::Object(map) if is_select(map) => selected_keys(map).join(sep),
                Value::Object(_) => {
                    return Err(format!("champ '{field}' : objet non supporté, envoyer une chaîne"));
                }
                scalar => as_text_sep(scalar, sep),
            };
            Ok((field.clone(), Value::String(text)))
        })
        .collect()
}

/// Valeur d'un champ d'objet, nom pointé compris (`destination.port` → `{"destination": {"port": …}}`).
pub fn field<'a>(obj: &'a Value, name: &str) -> Option<&'a Value> {
    obj.get(name).or_else(|| if name.contains('.') { name.split('.').try_fold(obj, |v, seg| v.get(seg)) } else { None })
}

/// Corps d'écriture : les noms pointés (`destination.port`, champs imbriqués du NAT de destination) deviennent des
/// objets imbriqués, seule forme lue par `setNodes` d'OPNsense (un nom pointé y est ignoré sans erreur).
/// Refuse un champ donné à la fois seul et comme parent (`destination` et `destination.port`).
pub fn nest_dotted(patch: &Map<String, Value>) -> Result<Map<String, Value>, String> {
    let mut out = Map::new();
    for (name, value) in patch {
        let segs: Vec<&str> = name.split('.').collect();
        if segs.iter().any(|s| s.is_empty()) {
            return Err(format!("champ '{name}' : nom invalide"));
        }
        let (last, parents) = segs.split_last().unwrap_or((&"", &[]));
        let mut node = &mut out;
        for seg in parents {
            let child = node.entry((*seg).to_owned()).or_insert_with(|| Value::Object(Map::new()));
            node = child.as_object_mut().ok_or_else(|| format!("champ '{name}' : '{seg}' est aussi donné seul"))?;
        }
        if node.contains_key(*last) {
            return Err(format!("champ '{name}' donné deux fois (seul et imbriqué)"));
        }
        node.insert((*last).to_owned(), value.clone());
    }
    Ok(out)
}

/// Retire du patch les valeurs « <set> » / « <empty> » recopiées d'une lecture masquée : les renvoyer
/// écraserait le vrai secret par ce texte. Renvoie les champs ignorés.
pub fn strip_masked(patch: &mut Map<String, Value>) -> Vec<String> {
    let masked: Vec<String> = patch
        .iter()
        .filter(|(_, v)| v.as_str().is_some_and(|s| s == SET || s == EMPTY))
        .map(|(k, _)| k.clone())
        .collect();
    for k in &masked {
        patch.remove(k);
    }
    masked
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
    for (field, new_value) in patch {
        let sep = seps(field);
        let secret = redactor.is_secret_field_in(field, secret_fields);
        if !secret
            && self::field(&flat, field).map(|v| as_text_sep(v, sep)).as_deref()
                == Some(as_text_sep(new_value, sep).as_str())
        {
            continue;
        }
        let (before, after) = if secret {
            (self::field(&flat, field).map(|v| mask(v).to_owned()), format!("{} (modifié)", mask(new_value)))
        } else {
            // Affichage : valeurs passées par le masquage (secrets imbriqués, PEM sous un nom anodin).
            (self::field(&shown, field).map(|v| as_text_sep(v, sep)), as_text_sep(&redactor.redact(new_value), sep))
        };
        changes.push(FieldChange { field: field.clone(), before, after });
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
        let nested = nest_dotted(patch.as_object().unwrap()).unwrap();
        assert_eq!(
            Value::Object(nested),
            json!({"destination": {"port": "443", "network": "wanip"}, "target": "10.0.0.5"})
        );
        assert!(nest_dotted(json!({"destination": "x", "destination.port": "1"}).as_object().unwrap()).is_err());
        assert!(nest_dotted(json!({"destination.port": "1", "destination": "x"}).as_object().unwrap()).is_err());
        assert!(nest_dotted(json!({"a..b": "1"}).as_object().unwrap()).is_err());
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
    fn normalize_patch_rejects_objects_and_nested_lists() {
        assert!(normalize_patch(json!({"a": {"b": 1}}).as_object().unwrap(), &comma).is_err());
        assert!(normalize_patch(json!({"a": [[1]]}).as_object().unwrap(), &comma).is_err());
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
}
