//! Rejeu des pre-images : suppression des objets créés, restauration de l'ancienne valeur, recréation des objets
//! supprimés (nouvel uuid attribué par OPNsense). Aucun `apply` n'est lancé ici : les écritures défaites n'avaient pas
//! été chargées (la relance d'un service arrêté par un apply refusé relève de l'appelant).
//!
//! Les mutations sont d'abord **regroupées par objet** ([`plan`]) : c'est l'effet net qui est défait, pas chaque
//! écriture. Un objet créé puis supprimé n'appelle aucune action ; un objet modifié puis supprimé est recréé avec sa
//! **première** pre-image ; plusieurs modifications d'un même objet restaurent la première pre-image. Un groupe dont
//! le rollback échoue laisse une mutation **résiduelle** qui décrit l'état réel (ex. parent déjà recréé, objets
//! rattachés restant à recréer) : un nouveau rollback reprend là où le précédent s'est arrêté, sans doublon.
use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use super::{
    CascadeChild, Mutation, Preimage, RollbackStatus, RollbackStep, WriteAction,
    verify::{Verified, WRITE_ONLY_UNVERIFIABLE, fetch_raw, verify_toggle, verify_update},
};
use crate::{
    domain::{
        item,
        kinds::{CrudVerb, KindSpec},
        redact::Redactor,
    },
    opnsense::{ApiError, ApiPath, OpnsenseApi},
};

/// Groupes de mutations (indices, ordre chronologique) portant sur un même objet, du dernier touché au premier :
/// ordre de rejeu. Une création d'uuid inconnu forme un groupe à elle seule.
pub(crate) fn plan(mutations: &[Mutation]) -> Vec<Vec<usize>> {
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut by_object: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for (i, m) in mutations.iter().enumerate() {
        match &m.uuid {
            Some(u) => {
                let key = (m.spec.id.as_str(), u.as_str());
                match by_object.get(&key) {
                    Some(&g) => groups[g].push(i),
                    None => {
                        by_object.insert(key, groups.len());
                        groups.push(vec![i]);
                    }
                }
            }
            None => groups.push(vec![i]),
        }
    }
    groups.sort_by_key(|g| std::cmp::Reverse(g.last().copied().unwrap_or_default()));
    groups
}

/// Issue du rollback d'un groupe : un pas (reporté sur chacune de ses mutations), les mutations qui restent à
/// défaire (vide si tout est défait) et les objets recréés sous un nouvel uuid.
pub(crate) struct Undo {
    pub step: RollbackStep,
    pub residual: Vec<Mutation>,
    pub renamed: Vec<Renamed>,
}

/// Objet supprimé puis recréé par le rollback (parent ou objet rattaché) : OPNsense lui a donné un nouvel uuid.
#[derive(Debug, Clone)]
pub(crate) struct Renamed {
    pub spec: &'static KindSpec,
    pub old: String,
    pub new: String,
}

fn ok(detail: Option<String>, new_uuid: Option<String>) -> Undo {
    Undo {
        step: RollbackStep { status: RollbackStatus::RolledBack, detail, new_uuid },
        residual: vec![],
        renamed: vec![],
    }
}

fn failed(detail: String, residual: Vec<Mutation>) -> Undo {
    Undo {
        step: RollbackStep { status: RollbackStatus::RollbackFailed, detail: Some(detail), new_uuid: None },
        residual,
        renamed: vec![],
    }
}

/// Suppression d'issue inconnue dont la relecture échoue : présence de l'objet inconnue.
const UNKNOWN_DELETE_UNREADABLE: &str = "suppression d'issue inconnue, objet impossible à relire : non recréé (doublon possible s'il existe encore) ; relancer le rollback";

fn path(spec: &'static KindSpec, verb: CrudVerb) -> Result<ApiPath, ApiError> {
    spec.crud_path(verb).ok_or_else(|| ApiError::InvalidPath(format!("{} est en lecture seule", spec.id)))
}

/// Corps d'écriture reconstruit depuis une pre-image : selects aplatis selon les séparateurs du type, puis chaque
/// feuille ramenée à une chaîne ([`form_values`]) ; uuid, champs d'affichage (`%…`) et champs déduits d'autres objets
/// retirés (le reflet `aliases` d'un override Unbound recréerait des alias que [`readd_children`] recrée aussi).
fn write_body(spec: &'static KindSpec, preimage: &Value, overrides: &[(&str, &str)]) -> Value {
    let seps = |f: &str| spec.separator(f);
    let mut flat = match item::flatten_with(preimage, &seps) {
        Value::Object(m) => form_values(&m, "", &seps),
        _ => Map::new(),
    };
    flat.remove("uuid");
    flat.retain(|k, _| !k.starts_with('%') && spec.derived_field(k).is_none());
    for (k, v) in overrides {
        flat.insert((*k).to_owned(), json!(v));
    }
    let key = spec.crud.as_ref().map_or("item", |c| c.body_key.as_str());
    json!({ key: flat })
}

/// Valeurs d'une pre-image aplatie telles qu'`add_*`/`set_*` les acceptent : des chaînes, dans des conteneurs.
///
/// `get_*` renvoie un select sans aucune option (catégories quand il n'en existe aucune, liste de choix vide…) sous
/// la forme `[]` ou `{}`, que [`item::flatten_with`] laisse tel quel ; renvoyé dans le corps, un tableau ou un objet à
/// la place d'une valeur simple fait échouer `BaseField::setNodes` en HTTP 500 : toute recréation ou restauration
/// d'un tel objet échouait. Tableau → valeurs jointes par le séparateur du champ, objet vide et null → "", booléen →
/// "1"/"0", nombre → chaîne ; un objet non vide est un conteneur du modèle (`option_data`…), parcouru.
fn form_values(map: &Map<String, Value>, prefix: &str, seps: item::Separators<'_>) -> Map<String, Value> {
    map.iter()
        .map(|(k, v)| {
            let full = format!("{prefix}{k}");
            let value = match v {
                Value::Object(m) if !m.is_empty() => Value::Object(form_values(m, &format!("{full}."), seps)),
                Value::Object(_) => Value::String(String::new()),
                Value::Array(items) => {
                    let sep = seps(&full);
                    let parts: Vec<String> =
                        items.iter().map(|i| item::as_text_sep(i, sep)).filter(|s| !s.is_empty()).collect();
                    Value::String(parts.join(sep))
                }
                other => Value::String(item::as_text(other)),
            };
            (k.clone(), value)
        })
        .collect()
}

/// Secrets en écriture seule ([`KindSpec::write_only_fields`]) écrits (valeur non vide) par les mises à jour du
/// groupe : la pre-image ne les contient jamais (relus vides) et une valeur vide renvoyée est ignorée par OPNsense ;
/// un rollback ne peut donc pas les restaurer.
fn lost_secrets(spec: &'static KindSpec, group: &[&Mutation]) -> Vec<&'static str> {
    spec.write_only_fields()
        .filter(|w| {
            group.iter().any(|m| {
                m.sent
                    .as_ref()
                    .and_then(|s| item::field(s.value(), w.field))
                    .is_some_and(|v| !item::as_text(v).is_empty())
            })
        })
        .map(|w| w.field)
        .collect()
}

/// Le groupe n'a écrit que des secrets en écriture seule : rien de restaurable.
fn only_secrets_sent(spec: &'static KindSpec, group: &[&Mutation]) -> bool {
    group.iter().all(|m| match (m.action, m.sent.as_ref().map(Preimage::value)) {
        (WriteAction::Update, Some(Value::Object(sent))) => {
            let mut leaves = Vec::new();
            item::leaves(sent, "", &mut leaves);
            leaves.iter().all(|(k, _)| spec.is_write_only(k))
        }
        _ => false,
    })
}

/// Secret non restauré : dit explicitement, jamais annoncé comme défait.
fn secrets_note(fields: &[&str]) -> String {
    format!(
        "secret(s) en écriture seule non restauré(s) ({}) : illisible(s) par l'API, à ressaisir à la main",
        fields.join(", ")
    )
}

/// Pre-image à restaurer d'un objet modifié plusieurs fois : la première (objet complet) ; pour un kind « settings »
/// (pre-images partielles, champs modifiés seulement), la plus ancienne valeur de chaque champ.
fn first_preimage(group: &[&Mutation]) -> Option<Value> {
    let spec = group.first()?.spec;
    if !spec.singleton {
        return group.iter().find_map(|m| m.preimage.as_ref().map(|p| p.value().clone()));
    }
    let mut merged: Map<String, Value> = Map::new();
    for m in group {
        if let Some(Value::Object(pre)) = m.preimage.as_ref().map(Preimage::value) {
            let mut leaves = Vec::new();
            item::leaves(pre, "", &mut leaves);
            for (k, v) in leaves {
                merged.entry(k).or_insert_with(|| v.clone());
            }
        }
    }
    item::normalize_patch(&merged, &|f| spec.separator(f)).ok().map(Value::Object)
}

/// Défait l'effet net d'un groupe de mutations sur un même objet (ordre chronologique).
pub(crate) async fn undo_group(api: &dyn OpnsenseApi, redactor: &Redactor, group: &[&Mutation]) -> Undo {
    let keep = || group.iter().map(|m| (*m).clone()).collect::<Vec<_>>();
    let err = |what: &str, e: ApiError, residual: Vec<Mutation>| {
        let unknown = if e.is_indeterminate() { " (issue inconnue)" } else { "" };
        failed(format!("{what} : {}{unknown}", redactor.redact_error(e)), residual)
    };
    let (Some(first), Some(last)) = (group.first(), group.last()) else {
        return ok(None, None);
    };
    let spec = first.spec;
    let Some(uuid) = first.uuid.clone() else {
        return failed(
            "création d'issue inconnue, uuid introuvable : vérifier la collection et supprimer à la main".into(),
            keep(),
        );
    };
    let all_certain = group.iter().all(|m| m.certain);
    match first.action {
        WriteAction::Create => {
            if last.action == WriteAction::Delete && all_certain {
                return ok(Some("créé puis supprimé par nous : rien à défaire".into()), None);
            }
            delete_created(api, spec, &uuid, keep(), &err).await
        }
        WriteAction::Update | WriteAction::Toggle => {
            let Some(pre) = first_preimage(group) else {
                return failed("pre-image absente : rien à rejouer".into(), keep());
            };
            // Pas de résidu pour un secret perdu : un nouveau rollback ne saurait pas mieux le restaurer.
            let lost = lost_secrets(spec, group);
            if last.action == WriteAction::Delete {
                // Supprimé (avec certitude, ou encore absent) : recréé depuis l'état d'avant la première modification.
                // Suppression d'issue inconnue et relecture en échec : l'objet est peut-être encore là, rien n'est
                // recréé (doublon) ; la mutation reste à défaire.
                let still_there = if last.certain {
                    false
                } else {
                    match fetch_raw(api, spec, &uuid).await {
                        Ok(found) => found.is_some(),
                        Err(e) => return err(UNKNOWN_DELETE_UNREADABLE, e, keep()),
                    }
                };
                if !still_there {
                    return recreate(api, redactor, spec, &uuid, &pre, last, keep()).await;
                }
            } else if !lost.is_empty() && only_secrets_sent(spec, group) {
                return failed(secrets_note(&lost), vec![]);
            } else if let Some(why) = changed_since(api, spec, &uuid, last).await {
                return failed(format!("non restauré : {why}"), keep());
            }
            let p = match path(spec, CrudVerb::Set).and_then(|p| if spec.singleton { Ok(p) } else { p.arg(&uuid) }) {
                Ok(p) => p,
                Err(e) => return err("restauration", e, keep()),
            };
            match api.post(&p, Some(&write_body(spec, &pre, &[]))).await {
                Ok(_) if lost.is_empty() => ok(None, None),
                Ok(_) => failed(format!("autres champs restaurés ; {}", secrets_note(&lost)), vec![]),
                Err(e) => err("restauration de l'ancienne valeur", e, keep()),
            }
        }
        WriteAction::Delete => {
            let Some(pre) = first.preimage.as_ref().map(|p| p.value().clone()) else {
                return failed("pre-image absente : rien à rejouer".into(), keep());
            };
            if first.recreated.is_none() && !first.certain {
                match fetch_raw(api, spec, &uuid).await {
                    Ok(Some(_)) => return ok(Some("objet jamais supprimé".into()), None),
                    Ok(None) => {}
                    // Présence inconnue : recréer pourrait dupliquer l'objet ; la mutation reste à défaire.
                    Err(e) => return err(UNKNOWN_DELETE_UNREADABLE, e, keep()),
                }
            }
            recreate(api, redactor, spec, &uuid, &pre, first, keep()).await
        }
    }
}

/// Un tiers a-t-il modifié l'objet depuis notre dernière écriture ? `Some(raison)` : ne pas l'écraser.
async fn changed_since(api: &dyn OpnsenseApi, spec: &'static KindSpec, uuid: &str, last: &Mutation) -> Option<String> {
    let pre = last.preimage.as_ref().map(Preimage::value)?;
    let verified = match last.action {
        WriteAction::Update => {
            let Some(Value::Object(sent)) = last.sent.as_ref().map(Preimage::value) else { return None };
            verify_update(api, spec, uuid, sent, pre).await
        }
        WriteAction::Toggle => verify_toggle(api, spec, uuid, last.enabled, pre).await,
        _ => return None,
    };
    match verified {
        // Nos valeurs sont en place (ou l'écriture n'a pas eu lieu) : restaurer ne perd rien. Seul un secret en écriture
        // seule envoyé : rien de relisible à comparer, les autres champs sont restaurés (secret signalé à part).
        Verified::Applied(_) | Verified::NotApplied => None,
        Verified::Unknown(detail) if detail == WRITE_ONLY_UNVERIFIABLE => None,
        Verified::Unknown(detail) => Some(format!(
            "l'objet a changé depuis notre écriture (modification d'un tiers ?) : {detail} ; vérifier et corriger à la main"
        )),
    }
}

async fn delete_created(
    api: &dyn OpnsenseApi,
    spec: &'static KindSpec,
    uuid: &str,
    keep: Vec<Mutation>,
    err: &impl Fn(&str, ApiError, Vec<Mutation>) -> Undo,
) -> Undo {
    let p = match path(spec, CrudVerb::Del).and_then(|p| p.arg(uuid)) {
        Ok(p) => p,
        Err(e) => return err("suppression de l'objet créé", e, keep),
    };
    match api.post(&p, None).await {
        Ok(resp) if resp.get("result").and_then(Value::as_str) == Some("not found") => {
            ok(Some("objet créé déjà absent".into()), None)
        }
        Ok(_) => ok(None, None),
        Err(e) => err("suppression de l'objet créé", e, keep),
    }
}

/// Recrée un objet supprimé (sauf s'il l'a déjà été : `recreated`) puis ses objets rattachés. En cas d'échec
/// partiel, la mutation résiduelle porte le nouvel uuid et les seuls objets rattachés restant à recréer.
async fn recreate(
    api: &dyn OpnsenseApi,
    redactor: &Redactor,
    spec: &'static KindSpec,
    old_uuid: &str,
    pre: &Value,
    delete: &Mutation,
    keep: Vec<Mutation>,
) -> Undo {
    let secrets: Vec<&'static str> = spec.write_only_fields().map(|w| w.field).collect();
    // Secret requis et en écriture seule : la recréation échouerait en validation à chaque essai. Aucun résidu (pas
    // d'échec en boucle) : la suppression reste dans config.xml, dit explicitement.
    if delete.recreated.is_none()
        && let Some(w) = spec.write_only_fields().find(|w| w.required)
    {
        return failed(
            format!(
                "non recréé : le secret {} est requis mais en écriture seule (illisible par l'API, absent de la pre-image) ; recréer l'objet à la main (GUI, valeurs dans la sauvegarde de référence), la suppression reste dans config.xml et n'est plus suivie par le rollback",
                w.field
            ),
            vec![],
        );
    }
    let new_uuid = match &delete.recreated {
        Some(n) => n.clone(),
        None => {
            let p = match path(spec, CrudVerb::Add) {
                Ok(p) => p,
                Err(e) => return failed(format!("recréation : {}", redactor.redact_error(e)), keep),
            };
            match api.post(&p, Some(&write_body(spec, pre, &[]))).await {
                Ok(resp) => match resp.get("uuid").and_then(Value::as_str) {
                    Some(u) => u.to_owned(),
                    None => return failed("objet recréé mais uuid non renvoyé".into(), keep),
                },
                Err(e) => {
                    let unknown = if e.is_indeterminate() { " (issue inconnue)" } else { "" };
                    return failed(
                        format!("recréation de l'objet supprimé : {}{unknown}", redactor.redact_error(e)),
                        keep,
                    );
                }
            }
        }
    };
    let (failures, remaining, mut renamed) = readd_children(api, redactor, &delete.cascade, &new_uuid).await;
    renamed.insert(0, Renamed { spec, old: old_uuid.to_owned(), new: new_uuid.clone() });
    let secret = if secrets.is_empty() { String::new() } else { format!(" ; {}", secrets_note(&secrets)) };
    if failures.is_empty() {
        let mut done = ok(Some(format!("recréé avec un nouvel uuid (ancien : {old_uuid}){secret}")), Some(new_uuid));
        if !secrets.is_empty() {
            // Objet recréé sans son secret : pas « défait ».
            done.step.status = RollbackStatus::RollbackFailed;
        }
        done.renamed = renamed;
        return done;
    }
    let mut residual = delete.clone();
    residual.action = WriteAction::Delete;
    residual.uuid = Some(old_uuid.to_owned());
    residual.preimage = Some(Preimage::new(pre.clone()));
    residual.certain = true;
    residual.recreated = Some(new_uuid.clone());
    residual.cascade = remaining;
    Undo {
        step: RollbackStep {
            status: RollbackStatus::RollbackFailed,
            detail: Some(format!("objet recréé, mais : {}{secret}", failures.join(" ; "))),
            new_uuid: Some(new_uuid),
        },
        residual: vec![residual],
        renamed,
    }
}

/// Recrée les objets rattachés ; renvoie les échecs, les objets restant à recréer et les nouveaux uuid connus.
async fn readd_children(
    api: &dyn OpnsenseApi,
    redactor: &Redactor,
    children: &[CascadeChild],
    parent: &str,
) -> (Vec<String>, Vec<CascadeChild>, Vec<Renamed>) {
    let mut failures = Vec::new();
    let mut remaining = Vec::new();
    let mut renamed = Vec::new();
    for c in children {
        let result = match path(c.spec, CrudVerb::Add) {
            Ok(p) => api.post(&p, Some(&write_body(c.spec, c.preimage.value(), &[(c.parent_field, parent)]))).await,
            Err(e) => Err(e),
        };
        match result {
            Ok(resp) => {
                if let Some(u) = resp.get("uuid").and_then(Value::as_str) {
                    renamed.push(Renamed { spec: c.spec, old: c.uuid.clone(), new: u.to_owned() });
                }
            }
            Err(e) => {
                failures.push(format!("{} {} non recréé ({})", c.spec.id, c.uuid, redactor.redact_error(e)));
                remaining.push(c.clone());
            }
        }
    }
    (failures, remaining, renamed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::kinds::KindId;

    fn m(action: WriteAction, uuid: &str) -> Mutation {
        Mutation::new(KindId::of("kea.reservation").spec(), action, Some(uuid.into()), true)
    }

    #[test]
    fn mutations_are_grouped_per_object_last_touched_first() {
        let ms = vec![
            m(WriteAction::Create, "a"),
            m(WriteAction::Update, "b"),
            m(WriteAction::Delete, "a"),
            Mutation::new(KindId::of("kea.reservation").spec(), WriteAction::Create, None, false),
            m(WriteAction::Delete, "b"),
        ];
        assert_eq!(plan(&ms), vec![vec![1, 4], vec![3], vec![0, 2]]);
    }

    #[test]
    fn replayed_body_omits_derived_fields_and_keeps_list_order() {
        let on = |v: &str| (v.to_owned(), json!({"value": v, "selected": 1}));
        let host = json!({"hostname": "x", "aliases": Map::from_iter([on("www.lan")])});
        assert_eq!(
            write_body(KindId::of("unbound.host_override").spec(), &host, &[]),
            json!({"host": {"hostname": "x"}})
        );
        let subnet = json!({"option_data": {"domain_name_servers": Map::from_iter([on("9.9.9.9"), on("1.1.1.1")])}});
        assert_eq!(
            write_body(KindId::of("kea.subnet").spec(), &subnet, &[]),
            json!({"subnet4": {"option_data": {"domain_name_servers": "9.9.9.9,1.1.1.1"}}})
        );
    }

    /// Corps rejoué : uniquement des chaînes (un tableau ou un objet vide donnait HTTP 500 à OPNsense), conteneurs
    /// conservés, uuid et champs d'affichage retirés.
    #[test]
    fn replayed_body_holds_only_strings() {
        let spec = KindId::of("firewall.alias").spec();
        let pre = json!({
            "uuid": "u1",
            "%type": "Host(s)",
            "name": "A",
            "enabled": true,
            "counters": null,
            "categories": [],
            "proto": {},
            "list": ["x", "", "y"],
            "port": 8080,
            "content": {"B": {"value": "B", "selected": 1}, "C": {"value": "C", "selected": 1}, "D": {"value": "D", "selected": 0}},
            "nested": {"inner": [], "sel": {"a": {"value": "a", "selected": "1"}}},
        });
        let body = write_body(spec, &pre, &[("name", "A2")]);
        let key = spec.crud.as_ref().unwrap().body_key.as_str();
        assert_eq!(
            body[key],
            json!({
                "name": "A2",
                "enabled": "1",
                "counters": "",
                "categories": "",
                "proto": "",
                "list": "x,y",
                "port": "8080",
                "content": "B\nC",
                "nested": {"inner": "", "sel": "a"},
            })
        );
    }
}
