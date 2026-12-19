//! Rejeu des pre-images en ordre inverse : suppression des objets créés, restauration de l'ancienne valeur,
//! recréation des objets supprimés (nouvel uuid attribué par OPNsense). Aucun `apply` n'est lancé : les
//! écritures défaites n'avaient pas été chargées.
use serde_json::{Map, Value, json};

use super::{CascadeChild, Mutation, RollbackStatus, RollbackStep, WriteAction, verify::fetch_raw};
use crate::{
    domain::{
        item,
        kinds::{CrudVerb, KindSpec},
        redact::Redactor,
    },
    opnsense::{ApiError, ApiPath, OpnsenseApi},
};

/// Défait `mutations` de la dernière à la première ; renvoie un pas par mutation, dans l'ordre d'origine.
pub(crate) async fn rollback_all(
    api: &dyn OpnsenseApi,
    redactor: &Redactor,
    mutations: &[Mutation],
) -> Vec<RollbackStep> {
    let mut steps = Vec::with_capacity(mutations.len());
    for m in mutations.iter().rev() {
        steps.push(rollback_one(api, redactor, m).await);
    }
    steps.reverse();
    steps
}

fn ok(detail: Option<String>, new_uuid: Option<String>) -> RollbackStep {
    RollbackStep { status: RollbackStatus::RolledBack, detail, new_uuid }
}

fn failed(detail: String) -> RollbackStep {
    RollbackStep { status: RollbackStatus::RollbackFailed, detail: Some(detail), new_uuid: None }
}

fn path(spec: &'static KindSpec, verb: CrudVerb) -> Result<ApiPath, ApiError> {
    spec.crud_path(verb).ok_or_else(|| ApiError::InvalidPath(format!("{} est en lecture seule", spec.id)))
}

/// Corps d'écriture reconstruit depuis une pre-image : selects aplatis selon les séparateurs du type.
fn write_body(spec: &'static KindSpec, preimage: &Value, overrides: &[(&str, &str)]) -> Value {
    let mut flat = match item::flatten_with(preimage, &|f| spec.separator(f)) {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    flat.remove("uuid");
    for (k, v) in overrides {
        flat.insert((*k).to_owned(), json!(v));
    }
    let key = spec.crud.as_ref().map_or("item", |c| c.body_key.as_str());
    json!({ key: flat })
}

async fn rollback_one(api: &dyn OpnsenseApi, redactor: &Redactor, m: &Mutation) -> RollbackStep {
    let err = |what: &str, e: ApiError| {
        let unknown = if e.is_indeterminate() { " (issue inconnue)" } else { "" };
        failed(format!("{what} : {}{unknown}", redactor.redact_error(e)))
    };
    match (m.action, &m.uuid, &m.preimage) {
        (WriteAction::Create, None, _) => {
            failed("création d'issue inconnue, uuid introuvable : vérifier la collection et supprimer à la main".into())
        }
        (WriteAction::Create, Some(uuid), _) => {
            let p = match path(m.spec, CrudVerb::Del).and_then(|p| p.arg(uuid)) {
                Ok(p) => p,
                Err(e) => return err("suppression de l'objet créé", e),
            };
            match api.post(&p, None).await {
                Ok(resp) if resp.get("result").and_then(Value::as_str) == Some("not found") => {
                    ok(Some("objet créé déjà absent".into()), None)
                }
                Ok(_) => ok(None, None),
                Err(e) => err("suppression de l'objet créé", e),
            }
        }
        (WriteAction::Update | WriteAction::Toggle, Some(uuid), Some(pre)) => {
            // Kind « settings » : set sans argument, pre-image limitée aux champs modifiés.
            let p = match path(m.spec, CrudVerb::Set).and_then(|p| if m.spec.singleton { Ok(p) } else { p.arg(uuid) }) {
                Ok(p) => p,
                Err(e) => return err("restauration", e),
            };
            match api.post(&p, Some(&write_body(m.spec, pre.value(), &[]))).await {
                Ok(_) => ok(None, None),
                Err(e) => err("restauration de l'ancienne valeur", e),
            }
        }
        (WriteAction::Delete, Some(uuid), Some(pre)) => {
            if !m.certain && matches!(fetch_raw(api, m.spec, uuid).await, Ok(Some(_))) {
                return ok(Some("objet jamais supprimé".into()), None);
            }
            let p = match path(m.spec, CrudVerb::Add) {
                Ok(p) => p,
                Err(e) => return err("recréation", e),
            };
            let new_uuid = match api.post(&p, Some(&write_body(m.spec, pre.value(), &[]))).await {
                Ok(resp) => resp.get("uuid").and_then(Value::as_str).map(str::to_owned),
                Err(e) => return err("recréation de l'objet supprimé", e),
            };
            let Some(new_uuid) = new_uuid else {
                return failed("objet recréé mais uuid non renvoyé".into());
            };
            let failures = readd_children(api, redactor, &m.cascade, &new_uuid).await;
            if failures.is_empty() {
                ok(Some(format!("recréé avec un nouvel uuid (ancien : {uuid})")), Some(new_uuid))
            } else {
                RollbackStep {
                    status: RollbackStatus::RollbackFailed,
                    detail: Some(format!("objet recréé, mais : {}", failures.join(" ; "))),
                    new_uuid: Some(new_uuid),
                }
            }
        }
        _ => failed("pre-image absente : rien à rejouer".into()),
    }
}

async fn readd_children(
    api: &dyn OpnsenseApi,
    redactor: &Redactor,
    children: &[CascadeChild],
    parent: &str,
) -> Vec<String> {
    let mut failures = Vec::new();
    for c in children {
        let result = match path(c.spec, CrudVerb::Add) {
            Ok(p) => api.post(&p, Some(&write_body(c.spec, c.preimage.value(), &[(c.parent_field, parent)]))).await,
            Err(e) => Err(e),
        };
        if let Err(e) = result {
            failures.push(format!("{} {} non recréé ({})", c.spec.id, c.uuid, redactor.redact_error(e)));
        }
    }
    failures
}
