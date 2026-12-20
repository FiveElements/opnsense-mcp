//! Empreinte canonique d'une collection gouvernée : contrôle de dérive entre la première écriture non
//! appliquée d'une cible et son `apply`.
//!
//! Une collection est lue **en entier**, par pages de 50 lignes (au-delà d'environ 64 Ko, OPNsense 26.7 sert
//! un corps chunked corrompu) ; une lecture incomplète (lignes ≠ `total`, ou `total` absent) est refusée :
//! une liste partielle ressemblerait à une suppression ou masquerait une modification.
//! Chaque ligne est mise en forme canonique (clés triées à toute profondeur, champs volatils retirés au
//! premier niveau seulement) puis hachée en SHA-256.
use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    app::ServiceError,
    domain::kinds::{CrudVerb, KindSpec},
    opnsense::{ApiPath, OpnsenseApi},
};

/// Lignes demandées par requête de recherche (bug chunked d'OPNsense au-delà d'environ 64 Ko).
pub const FETCH_CHUNK: u64 = 50;

/// Champ recalculé par OPNsense indépendamment de la configuration (compteurs pf, tailles de tables,
/// libellés d'affichage, colonnes de tri) : exclu de l'empreinte.
pub fn is_volatile(key: &str) -> bool {
    matches!(key, "current_items" | "last_updated" | "eval_match" | "eval_nomatch")
        || key.starts_with('%')
        || key.starts_with("sort_")
        || ["in_block_", "in_pass_", "out_block_", "out_pass_"].iter().any(|p| key.starts_with(p))
}

/// `total` d'une recherche, nombre ou chaîne selon les contrôleurs.
pub fn read_total(resp: &Value) -> Option<u64> {
    let t = resp.get("total")?;
    t.as_u64().or_else(|| t.as_str().and_then(|s| s.trim().parse().ok()))
}

/// Toutes les lignes d'une collection, par pages de [`FETCH_CHUNK`] ; refuse une lecture incomplète.
pub async fn fetch_collection(api: &dyn OpnsenseApi, spec: &'static KindSpec) -> Result<Vec<Value>, ServiceError> {
    if spec.singleton {
        return fetch_settings(api, spec).await;
    }
    // Sans commande de recherche, la collection ne peut pas être relue : pas d'empreinte possible.
    let path = spec.search_path().ok_or_else(|| ServiceError::IncompleteListing {
        kind: spec.id.as_str(),
        detail: "pas de commande de recherche : collection illisible".into(),
    })?;
    fetch_all(api, spec.id.as_str(), &path).await
}

/// Kind « settings » : une ligne par champ feuille pointé (`{"uuid": "general.enabled", "value": "1"}`), pour qu'une
/// modification extérieure d'un autre champ que les nôtres soit une dérive ; les collections du modèle ont leur
/// propre kind et leur propre empreinte.
async fn fetch_settings(api: &dyn OpnsenseApi, spec: &'static KindSpec) -> Result<Vec<Value>, ServiceError> {
    let unreadable = |detail: &str| ServiceError::IncompleteListing { kind: spec.id.as_str(), detail: detail.into() };
    let (Some(crud), Some(path)) = (spec.crud.as_ref(), spec.crud_path(CrudVerb::Get)) else {
        return Err(unreadable("réglages sans commande get"));
    };
    let resp = api.get(&path).await?;
    let model = resp.get(crud.body_key.as_str()).filter(|m| m.as_object().is_some_and(|o| !o.is_empty()));
    let model = model.ok_or_else(|| unreadable("réponse sans modèle"))?;
    let (fields, _) = crate::app::service::settings::split_settings(model, &|f| spec.separator(f));
    Ok(fields.into_iter().map(|(field, value)| json!({"uuid": field, "value": value})).collect())
}

pub(crate) async fn fetch_all(
    api: &dyn OpnsenseApi,
    kind: &'static str,
    path: &ApiPath,
) -> Result<Vec<Value>, ServiceError> {
    let incomplete = |detail: String| ServiceError::IncompleteListing { kind, detail };
    let mut rows: Vec<Value> = Vec::new();
    let mut total: Option<u64> = None;
    let mut page = 1u64;
    loop {
        let body = json!({"current": page, "rowCount": FETCH_CHUNK, "searchPhrase": "", "sort": {}});
        let resp = api.post_read(path, Some(&body)).await?;
        let page_total = read_total(&resp).ok_or_else(|| incomplete("total absent de la réponse".into()))?;
        if *total.get_or_insert(page_total) != page_total {
            return Err(incomplete("total modifié pendant la lecture".into()));
        }
        let chunk = resp.get("rows").and_then(Value::as_array).ok_or_else(|| incomplete("rows absent".into()))?;
        rows.extend(chunk.iter().cloned());
        let read = rows.len() as u64;
        if read >= page_total || (chunk.len() as u64) < FETCH_CHUNK {
            break;
        }
        page += 1;
    }
    let total = total.unwrap_or_default();
    if rows.len() as u64 != total {
        return Err(incomplete(format!("{} lignes lues sur {total} annoncées", rows.len())));
    }
    Ok(rows)
}

/// Forme canonique d'une ligne : clés triées partout, champs volatils retirés au premier niveau seulement
/// (plus bas, une clé est une option choisie par l'utilisateur et peut porter n'importe quel nom).
pub fn canonical(row: &Value) -> String {
    let mut out = String::new();
    match row {
        Value::Object(map) => {
            let filtered: BTreeMap<&String, &Value> = map.iter().filter(|(k, _)| !is_volatile(k)).collect();
            write_object(filtered.into_iter(), &mut out);
        }
        other => write_canonical(other, &mut out),
    }
    out
}

fn write_object<'a>(entries: impl Iterator<Item = (&'a String, &'a Value)>, out: &mut String) {
    out.push('{');
    for (i, (k, v)) in entries.enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&Value::String(k.clone()).to_string());
        out.push(':');
        write_canonical(v, out);
    }
    out.push('}');
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            write_object(sorted.into_iter(), out);
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        scalar => out.push_str(&scalar.to_string()),
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// Empreinte d'une collection à un instant : hachage par ligne (clé : uuid) et empreinte globale.
/// Seuls des hachages sont conservés, jamais le contenu (qui peut contenir des secrets).
#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    pub rows: BTreeMap<String, String>,
    pub fingerprint: String,
}

impl Snapshot {
    pub fn of(rows: &[Value]) -> Self {
        let mut map = BTreeMap::new();
        for row in rows {
            let hash = sha256_hex(canonical(row).as_bytes());
            let key = match row.get("uuid").and_then(Value::as_str) {
                Some(u) if !u.is_empty() => u.to_owned(),
                _ => format!("#{hash}"),
            };
            map.insert(key, hash);
        }
        Self { fingerprint: Self::global(&map), rows: map }
    }

    fn global(rows: &BTreeMap<String, String>) -> String {
        let all: String = rows.iter().map(|(k, h)| format!("{k}={h}\n")).collect();
        format!("sha256:{}", sha256_hex(all.as_bytes()))
    }

    /// Remplace la ligne `old` (si donnée) par `uuid` de hachage `hash` (objet restauré ou recréé par un
    /// rollback, état de départ retrouvé) et recalcule l'empreinte globale.
    pub fn replace_row(&mut self, old: Option<&str>, uuid: &str, hash: String) {
        if let Some(old) = old {
            self.rows.remove(old);
        }
        self.rows.insert(uuid.to_owned(), hash);
        self.fingerprint = Self::global(&self.rows);
    }
}

/// Ce que nos propres écritures non appliquées autorisent à avoir changé dans une collection.
#[derive(Debug, Clone, Default)]
pub struct Expectations {
    pub updated: BTreeSet<String>,
    pub created: BTreeSet<String>,
    pub deleted: BTreeSet<String>,
    /// Écritures d'issue inconnue : l'objet peut être présent ou non, modifié ou non.
    pub uncertain: BTreeSet<String>,
    /// Créations dont l'uuid n'a pas pu être établi (écriture indéterminée).
    pub unknown_creates: usize,
}

/// Écart constaté entre l'état attendu et l'état relu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DriftItem {
    pub kind: &'static str,
    pub uuid: String,
    pub change: &'static str,
}

/// Écarts entre la collection de départ, nos mutations, et la collection relue.
pub fn drift(kind: &'static str, baseline: &Snapshot, current: &Snapshot, exp: &Expectations) -> Vec<DriftItem> {
    let mut out = Vec::new();
    let mut push = |uuid: &str, change: &'static str| out.push(DriftItem { kind, uuid: uuid.to_owned(), change });
    for u in &exp.created {
        if !current.rows.contains_key(u) {
            push(u, "own_create_missing");
        }
    }
    for u in &exp.deleted {
        if current.rows.contains_key(u) {
            push(u, "own_delete_reappeared");
        }
    }
    for u in &exp.updated {
        if baseline.rows.contains_key(u)
            && !current.rows.contains_key(u)
            && !exp.deleted.contains(u)
            && !exp.uncertain.contains(u)
        {
            push(u, "own_update_removed");
        }
    }
    let ours = |u: &String| {
        exp.created.contains(u) || exp.deleted.contains(u) || exp.updated.contains(u) || exp.uncertain.contains(u)
    };
    let mut unknown_creates = exp.unknown_creates;
    for (u, hash) in &current.rows {
        if ours(u) {
            continue;
        }
        match baseline.rows.get(u) {
            Some(h) if h == hash => {}
            Some(_) => push(u, "modified"),
            None if unknown_creates > 0 => unknown_creates -= 1,
            None => push(u, "added"),
        }
    }
    for u in baseline.rows.keys() {
        if !ours(u) && !current.rows.contains_key(u) {
            push(u, "removed");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(rows: Value) -> Snapshot {
        Snapshot::of(rows.as_array().unwrap())
    }

    #[test]
    fn key_and_row_order_do_not_matter() {
        let a =
            snap(json!([{"uuid": "1", "name": "a", "content": {"x": {"selected": 1, "value": "x"}}}, {"uuid": "2"}]));
        let b =
            snap(json!([{"uuid": "2"}, {"content": {"x": {"value": "x", "selected": 1}}, "name": "a", "uuid": "1"}]));
        assert_eq!(a, b);
        assert!(a.fingerprint.starts_with("sha256:") && a.fingerprint.len() == 7 + 64);
    }

    #[test]
    fn volatile_fields_are_ignored_at_top_level_only() {
        let base = json!({"uuid": "1", "name": "a"});
        for (k, v) in [
            ("current_items", "12"),
            ("last_updated", "now"),
            ("eval_match", "3"),
            ("eval_nomatch", "4"),
            ("in_block_p", "1"),
            ("out_pass_b", "9"),
            ("%type", "Host(s)"),
            ("sort_order", "1"),
        ] {
            let mut ticked = base.clone();
            ticked[k] = json!(v);
            assert_eq!(canonical(&base), canonical(&ticked), "{k}");
        }
        let nested = json!({"uuid": "1", "name": "a", "content": {"current_items": 1}});
        let nested2 = json!({"uuid": "1", "name": "a", "content": {"current_items": 2}});
        assert_ne!(canonical(&nested), canonical(&nested2), "option imbriquée : configuration");
        let mut changed = base.clone();
        changed["enabled"] = json!("0");
        assert_ne!(canonical(&base), canonical(&changed));
    }

    #[test]
    fn drift_ignores_own_mutations_and_reports_others() {
        let baseline =
            snap(json!([{"uuid": "a", "v": 1}, {"uuid": "b", "v": 1}, {"uuid": "c", "v": 1}, {"uuid": "d", "v": 1}]));
        let exp = Expectations {
            updated: ["a".to_owned()].into(),
            created: ["n".to_owned()].into(),
            deleted: ["b".to_owned()].into(),
            ..Default::default()
        };
        let expected_now =
            snap(json!([{"uuid": "a", "v": 2}, {"uuid": "c", "v": 1}, {"uuid": "d", "v": 1}, {"uuid": "n", "v": 1}]));
        assert!(drift("k", &baseline, &expected_now, &exp).is_empty());
        let drifted =
            snap(json!([{"uuid": "a", "v": 2}, {"uuid": "b", "v": 1}, {"uuid": "c", "v": 9}, {"uuid": "x", "v": 1}]));
        let changes: Vec<(String, &str)> =
            drift("k", &baseline, &drifted, &exp).into_iter().map(|d| (d.uuid, d.change)).collect();
        assert_eq!(
            changes,
            vec![
                ("n".to_owned(), "own_create_missing"),
                ("b".to_owned(), "own_delete_reappeared"),
                ("c".to_owned(), "modified"),
                ("x".to_owned(), "added"),
                ("d".to_owned(), "removed"),
            ]
        );
    }

    #[test]
    fn replaced_row_is_the_snapshot_of_the_new_state() {
        let mut base = snap(json!([{"uuid": "a", "v": 1}, {"uuid": "b", "v": 2}]));
        let now = snap(json!([{"uuid": "a", "v": 1}, {"uuid": "n", "v": 2}]));
        base.replace_row(Some("b"), "n", now.rows["n"].clone());
        assert_eq!(base, now);
        assert!(drift("k", &base, &now, &Expectations::default()).is_empty());
    }

    #[test]
    fn unknown_create_absorbs_one_new_row() {
        let baseline = snap(json!([]));
        let now = snap(json!([{"uuid": "x"}]));
        let exp = Expectations { unknown_creates: 1, ..Default::default() };
        assert!(drift("k", &baseline, &now, &exp).is_empty());
        let two = snap(json!([{"uuid": "x"}, {"uuid": "y"}]));
        assert_eq!(drift("k", &baseline, &two, &exp).len(), 1);
    }
}
