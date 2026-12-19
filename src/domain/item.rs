//! Lecture lisible des objets OPNsense et calcul de diff avant écriture (P4).
use serde::Serialize;
use serde_json::{Map, Value};

use super::redact::{Redactor, mask};

/// Aplatit les champs « select » (`{opt: {value, selected}}`) en liste de clés sélectionnées séparées par des virgules.
pub fn flatten(value: &Value) -> Value {
    match value {
        Value::Object(map) if is_select(map) => Value::String(selected_keys(map).join(",")),
        Value::Object(map) => Value::Object(map.iter().map(|(k, v)| (k.clone(), flatten(v))).collect()),
        Value::Array(items) => Value::Array(items.iter().map(flatten).collect()),
        other => other.clone(),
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
    match v {
        Value::Null => String::new(),
        Value::Bool(b) => if *b { "1" } else { "0" }.into(),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Array(items) => items.iter().map(as_text).collect::<Vec<_>>().join(","),
        Value::Object(_) => flatten(v).to_string(),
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
    let flat = flatten(current);
    let shown = redactor.redact(&flat);
    let mut changes = Vec::new();
    for (field, new_value) in patch {
        if flat.get(field).map(as_text).as_deref() == Some(as_text(new_value).as_str()) {
            continue;
        }
        // Affichage : valeurs passées par le masquage (secrets imbriqués, PEM sous un nom anodin).
        let before = shown.get(field).map(as_text);
        let after = as_text(&redactor.redact(new_value));
        let (before, after) = if redactor.is_secret_field(field) {
            (flat.get(field).map(|v| mask(v).to_owned()), format!("{} (modifié)", mask(new_value)))
        } else {
            (before, after)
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
}
