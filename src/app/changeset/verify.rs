//! Écritures d'issue inconnue : relire OPNsense pour savoir si l'écriture a eu lieu, avant tout rollback.
//! Aucun POST n'est jamais retenté automatiquement.
use std::collections::BTreeSet;

use serde_json::{Map, Value};

use super::fingerprint::fetch_collection;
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

async fn reread(api: &dyn OpnsenseApi, spec: &'static KindSpec, uuid: &str) -> Result<Value, Verified> {
    match fetch_raw(api, spec, uuid).await {
        Ok(Some(v)) => Ok(item::flatten_with(&v, &|f| spec.separator(f))),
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
    let now = match reread(api, spec, uuid).await {
        Ok(v) => v,
        Err(v) => return v,
    };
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
    let now = match reread(api, spec, uuid).await {
        Ok(v) => v,
        Err(v) => return v,
    };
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
/// n'est pris pour le nôtre que si les champs envoyés présents dans sa ligne de recherche ont nos valeurs (au moins
/// un champ comparable) : un objet ajouté au même moment par un tiers (GUI) n'est jamais adopté, donc jamais supprimé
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
    let mut leaves = Vec::new();
    item::leaves(sent, "", &mut leaves);
    let ours = |r: &Value| {
        let flat = item::flatten_with(r, &|f| spec.separator(f));
        let comparable: Vec<&(String, &Value)> =
            leaves.iter().filter(|(k, _)| !spec.is_write_only(k) && item::field(&flat, k).is_some()).collect();
        !comparable.is_empty() && comparable.iter().all(|(k, v)| same(item::field(&flat, k), Some(v), spec, k))
    };
    if fresh.is_empty() {
        return Verified::NotApplied;
    }
    let matching: Vec<&&Value> = fresh.iter().filter(|r| ours(r)).collect();
    match matching.as_slice() {
        [one] => Verified::Applied(uuid_of(one)),
        [] => Verified::Unknown(format!(
            "{} nouvel(aux) objet(s) dont aucun ne porte les valeurs envoyées (ajout d'un tiers ?)",
            fresh.len()
        )),
        many => Verified::Unknown(format!("{} nouveaux objets, impossible d'identifier le nôtre", many.len())),
    }
}
