//! Écritures d'issue inconnue : relire OPNsense pour savoir si l'écriture a eu lieu, avant tout rollback.
//! Aucun POST n'est jamais retenté automatiquement.
use std::{collections::BTreeSet, time::Duration};

use serde_json::{Map, Value};

use super::{Mutation, Preimage, WriteAction, fingerprint::fetch_collection, image};
use crate::{
    domain::{
        item,
        kinds::{CrudVerb, KindSpec, ToggleMode},
    },
    opnsense::{ApiError, OpnsenseApi},
};

/// Issue d'une écriture dont la réponse a été perdue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Verified {
    /// Elle a eu lieu (création : uuid attribué, si retrouvé).
    Applied(Option<String>),
    /// Elle n'a pas eu lieu.
    NotApplied,
    /// Impossible de conclure.
    Unknown(String),
}

/// Attentes entre les relectures d'une écriture dont la réponse est perdue : OPNsense peut encore la traiter (verrou de
/// `config.xml`, requête en file chez PHP).
#[cfg(not(test))]
const SETTLE_DELAYS: [Duration; 3] = [Duration::from_secs(1), Duration::from_secs(2), Duration::from_secs(3)];
#[cfg(test)]
const SETTLE_DELAYS: [Duration; 3] = [Duration::ZERO; 3];

/// Relit (`verify`) jusqu'à voir l'effet d'une écriture dont la réponse est perdue, quelques fois et quelques secondes au
/// plus. Un effet absent n'est jamais une preuve : la requête est partie et a pu être traitée après la dernière
/// relecture. Conclure « non enregistrée » invitait à un nouvel essai (doublon) et laissait l'écriture hors des
/// écritures en attente : chargée par l'apply suivant sans être montrée, ou prise pour une dérive.
pub(crate) async fn settle<Fut: Future<Output = Verified>>(verify: impl Fn() -> Fut) -> Verified {
    let mut seen = verify().await;
    for delay in SETTLE_DELAYS {
        match &seen {
            Verified::Applied(_) => return seen,
            Verified::Unknown(d) if d == WRITE_ONLY_UNVERIFIABLE => return seen,
            _ => {}
        }
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        seen = verify().await;
    }
    match seen {
        Verified::NotApplied => Verified::Unknown(format!(
            "aucun effet visible après {} relectures, mais OPNsense a pu traiter la requête après elles",
            SETTLE_DELAYS.len() + 1
        )),
        other => other,
    }
}

/// Objet brut (non masqué) par uuid ; `None` s'il n'existe pas.
pub(crate) async fn fetch_raw(
    api: &dyn OpnsenseApi,
    spec: &'static KindSpec,
    uuid: &str,
) -> Result<Option<Value>, ApiError> {
    let (Some(crud), Some(path)) = (spec.crud.as_ref(), spec.crud_path(CrudVerb::Get)) else {
        return Err(ApiError::InvalidPath(format!("{} est en lecture seule", spec.id)));
    };
    // Kind « settings » : get sans argument (uuid fictif).
    let path = if spec.singleton { path } else { path.arg(uuid)? };
    let resp = api.get(&path).await?;
    Ok(match resp.get(crud.body_key.as_str()) {
        Some(v @ Value::Object(m)) if !m.is_empty() => Some(v.clone()),
        _ => None,
    })
}

/// Égalité de valeurs du champ `field` telles qu'OPNsense les stocke ; l'ordre d'une liste ne compte que s'il a un sens
/// ([`KindSpec::is_ordered`]).
fn same(a: Option<&Value>, b: Option<&Value>, spec: &KindSpec, field: &str) -> bool {
    let sep = spec.separator(field);
    let norm = |v: Option<&Value>| -> Vec<String> {
        let text = v.map(|v| item::as_text_sep(v, sep)).unwrap_or_default();
        let mut parts: Vec<String> = text.split(sep).map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect();
        if !spec.is_ordered(field) {
            parts.sort();
        }
        parts
    };
    match (a, b) {
        (None, None) => true,
        (None, _) | (_, None) => false,
        _ => norm(a) == norm(b),
    }
}

/// Le champ relu a-t-il la valeur envoyée ? La casse ne compte pas (OPNsense met en minuscules adresses MAC et IPv6).
fn as_sent(now: Option<&Value>, sent: &Value, spec: &KindSpec, field: &str) -> bool {
    let sep = spec.separator(field);
    let lower = |v: &Value| Value::String(item::as_text_sep(v, sep).to_lowercase());
    same(now, Some(sent), spec, field) || same(now.map(lower).as_ref(), Some(&lower(sent)), spec, field)
}

/// Champs envoyés que l'objet relu ne porte pas avec la valeur envoyée (champs absents de la lecture et en écriture
/// seule mis à part).
pub(crate) fn not_as_sent(spec: &KindSpec, now: &Value, sent: &Map<String, Value>) -> Vec<String> {
    let now = item::flatten_with(now, &|f| spec.separator(f));
    let mut leaves = Vec::new();
    item::leaves(sent, "", &mut leaves);
    leaves.retain(|(k, v)| {
        let read = item::field(&now, k);
        !spec.is_write_only(k) && read.is_some() && !as_sent(read, v, spec, k)
    });
    leaves.into_iter().map(|(k, _)| k).collect()
}

async fn reread(api: &dyn OpnsenseApi, spec: &'static KindSpec, uuid: &str) -> Result<Value, Verified> {
    match fetch_raw(api, spec, uuid).await {
        Ok(Some(v)) => Ok(v),
        Ok(None) => Err(Verified::Unknown("objet introuvable à la relecture".into())),
        Err(e) => Err(Verified::Unknown(format!("relecture impossible ({e})"))),
    }
}

/// Seuls des champs en écriture seule ont été envoyés : rien de relisible ne dit si l'écriture a eu lieu.
pub(crate) const WRITE_ONLY_UNVERIFIABLE: &str =
    "seuls des secrets en écriture seule ont été envoyés : illisibles par l'API, l'écriture ne peut pas être vérifiée";

/// `set_*` : les champs envoyés ont-ils la valeur envoyée, ou encore celle d'avant ?
pub(crate) async fn verify_update(
    api: &dyn OpnsenseApi,
    spec: &'static KindSpec,
    uuid: &str,
    sent: &Map<String, Value>,
    preimage: &Value,
) -> Verified {
    match reread(api, spec, uuid).await {
        Ok(now) => update_outcome(spec, &now, sent, preimage),
        Err(v) => v,
    }
}

fn update_outcome(spec: &KindSpec, now: &Value, sent: &Map<String, Value>, preimage: &Value) -> Verified {
    let now = item::flatten_with(now, &|f| spec.separator(f));
    let before = item::flatten_with(preimage, &|f| spec.separator(f));
    // Feuilles envoyées (noms pointés dans les conteneurs : `option_data.routers`, `destination.port`), hors champs
    // en écriture seule : toujours relus vides, ils feraient conclure « non enregistrée » à tort.
    let mut leaves = Vec::new();
    item::leaves(sent, "", &mut leaves);
    let sent_any = !leaves.is_empty();
    leaves.retain(|(k, _)| !spec.is_write_only(k));
    if sent_any && leaves.is_empty() {
        return Verified::Unknown(WRITE_ONLY_UNVERIFIABLE.into());
    }
    if leaves.iter().all(|(k, v)| same(item::field(&now, k), Some(v), spec, k)) {
        Verified::Applied(None)
    } else if leaves.iter().all(|(k, _)| same(item::field(&now, k), item::field(&before, k), spec, k)) {
        Verified::NotApplied
    } else {
        Verified::Unknown("l'objet relu ne correspond ni à l'état d'avant ni à l'état demandé".into())
    }
}

/// `toggle_*` : l'état `enabled` relu est-il celui demandé (ou l'inverse de celui d'avant) ?
pub(crate) async fn verify_toggle(
    api: &dyn OpnsenseApi,
    spec: &'static KindSpec,
    uuid: &str,
    enabled: Option<bool>,
    preimage: &Value,
) -> Verified {
    match reread(api, spec, uuid).await {
        Ok(now) => toggle_outcome(spec, &now, enabled, preimage),
        Err(v) => v,
    }
}

fn toggle_outcome(spec: &KindSpec, now: &Value, enabled: Option<bool>, preimage: &Value) -> Verified {
    let now = item::flatten_with(now, &|f| spec.separator(f));
    let before = item::flatten_with(preimage, &|f| spec.separator(f));
    // État porté par « enabled », sinon par « disabled » (1 = désactivé : NAT de destination, passerelles). Toggle
    // inversé (firewall/d_nat) : « disabled » prime même si l'objet porte aussi un champ « enabled ».
    let inverted_mode =
        spec.crud.as_ref().and_then(|c| c.toggle.as_ref()).is_some_and(|t| t.mode == ToggleMode::Inverted);
    let state = |v: &Value| match (inverted_mode, v.get("disabled")) {
        (true, Some(d)) => spec.enabled_state(&serde_json::json!({ "disabled": d })),
        _ => spec.enabled_state(v),
    };
    let (Some(now), Some(before)) = (state(&now), state(&before)) else {
        return Verified::Unknown("champ enabled/disabled absent".into());
    };
    let applied = match enabled {
        Some(e) => now == e,
        None => now != before,
    };
    if applied { Verified::Applied(None) } else { Verified::NotApplied }
}

/// `del_*` : l'objet existe-t-il encore ?
///
/// Absent : suppression faite. Présent : **jamais** « non appliquée » : la requête est partie (réponse perdue,
/// connexion coupée pendant l'échange) et OPNsense a pu la traiter après notre relecture (verrou de `config.xml`
/// tenu par la suppression en cours, relecture servie par une autre connexion). Conclure « non supprimé » invitait à
/// un nouvel essai (`not_found`) et laissait la suppression hors des écritures en attente, que l'apply prenait ensuite
/// pour une dérive (`refused_stale`). L'écriture reste donc indéterminée : suivie comme telle (objet présent ou
/// absent, sans dérive) et vérifiée au rollback.
pub(crate) async fn verify_delete(api: &dyn OpnsenseApi, spec: &'static KindSpec, uuid: &str) -> Verified {
    match fetch_raw(api, spec, uuid).await {
        Ok(None) => Verified::Applied(None),
        Ok(Some(_)) => Verified::Unknown(
            "objet encore présent à la relecture, mais la suppression envoyée a pu être traitée après elle".into(),
        ),
        Err(e) => Verified::Unknown(format!("relecture impossible ({e})")),
    }
}

/// `add_*` : pas d'uuid connu. Compare la collection relue aux uuid connus juste avant l'écriture ; un nouvel objet
/// n'est pris pour le nôtre que si les champs envoyés présents dans sa lecture (`get`, sinon sa ligne de recherche, qui
/// montre parfois un libellé à la place de la valeur) ont nos valeurs (au moins un champ comparable) : un objet ajouté au même moment par un tiers (GUI) n'est jamais adopté, donc jamais supprimé
/// par un rollback.
pub(crate) async fn verify_create(
    api: &dyn OpnsenseApi,
    spec: &'static KindSpec,
    known: &BTreeSet<String>,
    sent: &Map<String, Value>,
) -> Verified {
    let rows = match fetch_collection(api, spec).await {
        Ok(rows) => rows,
        Err(e) => return Verified::Unknown(format!("relecture de la collection impossible ({e})")),
    };
    let fresh: Vec<&Value> =
        rows.iter().filter(|r| r.get("uuid").and_then(Value::as_str).is_some_and(|u| !known.contains(u))).collect();
    let uuid_of = |r: &Value| r.get("uuid").and_then(Value::as_str).map(str::to_owned);
    if fresh.is_empty() {
        return Verified::NotApplied;
    }
    let mut leaves = Vec::new();
    item::leaves(sent, "", &mut leaves);
    let ours = |r: &Value| {
        let flat = item::flatten_with(r, &|f| spec.separator(f));
        let comparable: Vec<&(String, &Value)> =
            leaves.iter().filter(|(k, _)| !spec.is_write_only(k) && item::field(&flat, k).is_some()).collect();
        !comparable.is_empty() && comparable.iter().all(|(k, v)| as_sent(item::field(&flat, k), v, spec, k))
    };
    let mut matching: Vec<Option<String>> = Vec::new();
    for r in &fresh {
        let uuid = uuid_of(r);
        let full = match &uuid {
            Some(u) if fresh.len() <= MAX_CANDIDATES => fetch_raw(api, spec, u).await.ok().flatten(),
            _ => None,
        };
        if ours(full.as_ref().unwrap_or(r)) {
            matching.push(uuid);
        }
    }
    match matching.as_slice() {
        [one] => Verified::Applied(one.clone()),
        [] => Verified::Unknown(format!(
            "{} nouvel(aux) objet(s) dont aucun ne porte les valeurs envoyées (ajout d'un tiers ?)",
            fresh.len()
        )),
        many => Verified::Unknown(format!("{} nouveaux objets, impossible d'identifier le nôtre", many.len())),
    }
}

/// Nouveaux objets lus un par un pour reconnaître le nôtre, au plus.
const MAX_CANDIDATES: usize = 10;

/// Un objet que nous avons écrit est-il encore tel que nous l'avons laissé ?
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Check {
    /// Oui, ou rien ne permet de le contrôler.
    Same,
    /// Changé depuis (champs).
    Changed(Vec<String>),
    /// Il n'existe plus.
    Missing,
    Unreadable(String),
}

/// Compare un objet à l'image laissée par nos écritures `group` (même objet, ordre chronologique), hors champs `skip`
/// (liés, changés par nos écritures dans un autre kind). Sans image (écriture incertaine, objet non relu) : seuls les
/// champs envoyés par la dernière écriture sont contrôlés, et une valeur d'avant y est admise (l'écriture a pu ne pas
/// avoir lieu). `between` : signaler aussi les champs changés par un tiers entre deux de nos écritures. `target` : état
/// que le rollback va rétablir ; un champ qui l'a déjà n'est pas une perte.
pub(crate) async fn check_object(
    api: &dyn OpnsenseApi,
    uuid: &str,
    group: &[&Mutation],
    skip: &[&str],
    between: bool,
    target: Option<&Value>,
) -> Check {
    let Some(last) = group.iter().rev().find(|m| m.action != WriteAction::Delete) else { return Check::Same };
    let spec = last.spec;
    if last.action == WriteAction::Create && last.image.is_none() {
        return Check::Same;
    }
    let now = match fetch_raw(api, spec, uuid).await {
        Ok(Some(v)) => v,
        Ok(None) => return Check::Missing,
        Err(e) => return Check::Unreadable(format!("relecture impossible ({e})")),
    };
    let mut fields = match image::changed(group, &now, skip) {
        Some(fields) => fields,
        None => match sent_changed(last, &now, skip) {
            Ok(fields) => fields,
            Err(why) => return Check::Unreadable(why),
        },
    };
    if between {
        for f in image::still_foreign(group, &now) {
            if !fields.contains(&f) {
                fields.push(f);
            }
        }
    }
    if let Some(target) = target {
        let flat = |v: &Value| item::flatten_with(v, &|f| spec.separator(f));
        let (now, target) = (flat(&now), flat(target));
        fields.retain(|f| !same(item::field(&now, f), item::field(&target, f), spec, f));
    }
    if fields.is_empty() { Check::Same } else { Check::Changed(fields) }
}

/// Contrôle sans image : champs envoyés qui n'ont ni notre valeur ni celle d'avant.
fn sent_changed(last: &Mutation, now: &Value, skip: &[&str]) -> Result<Vec<String>, String> {
    let spec = last.spec;
    let Some(pre) = last.preimage.as_ref().map(|p| last.as_written(p.value())) else { return Ok(vec![]) };
    let (now, pre) = (&last.as_written(now), &pre);
    let verified = match (last.action, last.sent.as_ref().map(Preimage::value)) {
        (WriteAction::Update, Some(Value::Object(sent))) => {
            let mut sent = sent.clone();
            sent.retain(|k, _| !skip.contains(&k.as_str()));
            match update_outcome(spec, now, &sent, pre) {
                Verified::Unknown(d) if d != WRITE_ONLY_UNVERIFIABLE => return Ok(not_as_sent(spec, now, &sent)),
                _ => return Ok(vec![]),
            }
        }
        (WriteAction::Toggle, _) => toggle_outcome(spec, now, last.enabled, pre),
        _ => return Ok(vec![]),
    };
    match verified {
        Verified::Unknown(why) => Err(why),
        _ => Ok(vec![]),
    }
}
