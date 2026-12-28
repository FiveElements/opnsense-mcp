//! Image d'un objet juste après notre écriture : empreinte de chacune de ses valeurs enregistrées.
//!
//! La collection de départ ne dit rien d'un objet que nous avons modifié ou créé depuis : c'est à cette image qu'il est
//! comparé à l'apply et avant d'être défait, champ par champ. Seuls des hachages sont gardés : aucune valeur (ni
//! secret) de plus que celles de la pre-image.
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use super::{Mutation, Preimage, WriteAction, fingerprint};
use crate::{
    app::service::{batch::stored, settings::split_settings},
    domain::{item, kinds::KindSpec},
};

fn hash(v: &Value) -> String {
    fingerprint::sha256_hex(fingerprint::canonical(v, &|_| true).as_bytes())
}

/// `field` (nom pointé) est-il l'un de `names`, ou dans l'un de ces conteneurs ?
fn within(field: &str, names: &[&str]) -> bool {
    names.iter().any(|n| field.strip_prefix(n).is_some_and(|rest| rest.is_empty() || rest.starts_with('.')))
}

/// Empreinte de chaque champ feuille (nom pointé), hors champs volatils, colonnes d'état et champs déduits d'autres
/// objets.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Image(BTreeMap<String, String>);

impl Image {
    /// Image d'un objet brut (`get_*`), ou du modèle (ou d'une partie) d'un kind « settings ».
    pub(crate) fn of(spec: &KindSpec, raw: &Value) -> Self {
        if spec.singleton {
            let (fields, _) = split_settings(&spec.stable_values(raw), &|f| spec.separator(f));
            return Self(fields.iter().map(|(k, v)| (k.clone(), hash(v))).collect());
        }
        let values = stored(spec, raw);
        let mut fields = Vec::new();
        if let Value::Object(m) = &values {
            item::leaves(m, "", &mut fields);
        }
        let kept = |k: &str| {
            let top = k.split('.').next().unwrap_or(k);
            !fingerprint::is_volatile(top) && !spec.is_live_column(top) && spec.derived_field(top).is_none()
        };
        Self(fields.into_iter().filter(|(k, _)| kept(k)).map(|(k, v)| (k, hash(v))).collect())
    }

    /// Ne garde que les champs envoyés (réglages : l'empreinte de départ couvre déjà les autres).
    pub(crate) fn restrict(mut self, sent: &Map<String, Value>) -> Self {
        let mut names = Vec::new();
        item::leaves(sent, "", &mut names);
        self.0.retain(|k, _| names.iter().any(|(n, _)| n == k));
        self
    }

    /// Même valeur du champ dans les deux images (un champ absent vaut un champ vide).
    fn agrees(&self, other: &Image, field: &str) -> bool {
        let empty = hash(&Value::String(String::new()));
        self.0.get(field).unwrap_or(&empty) == other.0.get(field).unwrap_or(&empty)
    }

    /// Champs qui diffèrent, hors `skip` (et leurs sous-champs).
    pub(crate) fn differing(&self, other: &Image, skip: &[&str]) -> Vec<String> {
        let names: BTreeSet<&String> = self.0.keys().chain(other.0.keys()).collect();
        names.into_iter().filter(|f| !within(f, skip) && !self.agrees(other, f)).cloned().collect()
    }
}

/// Champs liés de `spec` qu'une de nos écritures dans un autre kind (`wrote`) a pu changer.
pub(crate) fn linked_by_us(spec: &KindSpec, wrote: &BTreeSet<&'static str>) -> Vec<&'static str> {
    spec.linked_fields().filter(|l| wrote.contains(l.written_by)).map(|l| l.field).collect()
}

/// Dernière écriture qui a laissé l'objet en place.
fn last_write<'a>(group: &[&'a Mutation]) -> Option<&'a Mutation> {
    group.iter().rev().find(|m| m.action != WriteAction::Delete).copied()
}

/// Image attendue d'un objet après les écritures `group` (ordre chronologique) : celle de la dernière qui l'a laissé
/// en place ; pour des réglages, la plus récente de chaque champ. `None` : issue incertaine ou objet non relu.
fn expected(group: &[&Mutation]) -> Option<Image> {
    if !group.first()?.spec.singleton {
        return last_write(group)?.image.clone();
    }
    let writes = group.iter().filter(|m| m.action != WriteAction::Delete);
    let mut all = Image::default();
    for m in writes {
        match (&m.image, m.sent.as_ref().map(Preimage::value)) {
            (Some(i), _) => all.0.extend(i.0.clone()),
            (None, Some(Value::Object(sent))) => {
                let mut names = Vec::new();
                item::leaves(sent, "", &mut names);
                all.0.retain(|k, _| !names.iter().any(|(n, _)| n == k));
            }
            _ => {}
        }
    }
    (!all.0.is_empty()).then_some(all)
}

/// Champs dont `now` n'a plus la valeur laissée par `group` ; `None` : pas d'image à comparer.
pub(crate) fn changed(group: &[&Mutation], now: &Value, skip: &[&str]) -> Option<Vec<String>> {
    let spec = group.first()?.spec;
    let expected = expected(group)?;
    let mut now = Image::of(spec, &last_write(group)?.as_written(now));
    if spec.singleton {
        now.0.retain(|k, _| expected.0.contains_key(k));
    }
    Some(expected.differing(&now, skip))
}

/// Champs changés par un tiers entre l'écriture précédente de l'objet (`before`) et l'objet lu juste avant la suivante.
pub(crate) fn changed_between(before: &[&Mutation], preimage: &Value, skip: &[&str]) -> Vec<String> {
    let Some(spec) = before.first().map(|m| m.spec) else { return vec![] };
    let Some(mut last) = expected(before) else { return vec![] };
    let Some(write) = last_write(before) else { return vec![] };
    let mut seen = Image::of(spec, &write.as_written(preimage));
    if spec.singleton {
        // Pre-image partielle : seuls les champs connus des deux côtés se comparent.
        last.0.retain(|k, _| seen.0.contains_key(k));
        seen.0.retain(|k, _| last.0.contains_key(k));
    }
    last.differing(&seen, skip)
}

/// Champs d'un tiers relevés entre deux de nos écritures ([`Mutation::foreign`]) et toujours en place dans `now`.
pub(crate) fn still_foreign(group: &[&Mutation], now: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for m in group.iter().filter(|m| !m.foreign.is_empty()) {
        let (now, then) = (Image::of(m.spec, now), m.preimage.as_ref().map(|p| Image::of(m.spec, p.value())));
        let kept = |f: &&String| then.as_ref().is_some_and(|t| t.agrees(&now, f)) && !out.contains(*f);
        let mut fields: Vec<String> = m.foreign.iter().filter(kept).cloned().collect();
        out.append(&mut fields);
    }
    out
}

/// Pose la valeur brute `v` au champ pointé `field` de `target` (`None` : champ retiré).
pub(crate) fn set_leaf(target: &mut Value, field: &str, v: Option<&Value>) {
    let mut parts: Vec<&str> = field.split('.').collect();
    let Some(last) = parts.pop() else { return };
    let mut at = target;
    for p in parts {
        let Some(o) = at.as_object_mut() else { return };
        at = o.entry(p.to_owned()).or_insert_with(|| Value::Object(Map::new()));
    }
    if let Some(o) = at.as_object_mut() {
        match v {
            Some(v) => o.insert(last.to_owned(), v.clone()),
            None => o.remove(last),
        };
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::domain::kinds::KindId;

    fn image(kind: &str, v: Value) -> Image {
        Image::of(KindId::of(kind).spec(), &v)
    }

    #[test]
    fn only_stored_values_are_compared() {
        let on = |v: &str, n: u8| json!({"value": v, "selected": n});
        // Options proposées, select vide, champ volatil et champ déduit : aucune différence.
        let a =
            image("unbound.host_override", json!({"rr": {"A": on("A", 1)}, "tags": [], "%rr": "x", "aliases": "a"}));
        let b =
            image("unbound.host_override", json!({"rr": {"A": on("A (IPv4)", 1), "B": on("B", 0)}, "aliases": "b"}));
        assert!(a.differing(&b, &[]).is_empty(), "{:?}", a.differing(&b, &[]));
        let c = image("kea.subnet", json!({"option_data": {"routers": "10.0.0.1", "ntp": ""}, "subnet": "x"}));
        let d = image("kea.subnet", json!({"option_data": {"routers": "10.0.0.2", "ntp": ""}, "subnet": "y"}));
        assert_eq!(c.differing(&d, &[]), ["option_data.routers", "subnet"]);
        assert_eq!(c.differing(&d, &["option_data"]), ["subnet"]);
        assert_eq!(c.differing(&d, &["option", "sub"]), ["option_data.routers", "subnet"], "noms entiers seulement");
    }

    #[test]
    fn an_image_holds_no_value() {
        assert!(!format!("{:?}", image("wireguard.client", json!({"psk": "TOPSECRET"}))).contains("TOPSECRET"));
    }

    #[test]
    fn leaves_are_set_inside_containers() {
        let mut v = json!({"a": "1", "c": {"x": "1"}});
        set_leaf(&mut v, "c.x", Some(&json!("2")));
        set_leaf(&mut v, "a", None);
        assert_eq!(v, json!({"c": {"x": "2"}}));
    }
}
