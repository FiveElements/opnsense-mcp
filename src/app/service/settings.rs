//! Kinds « settings » : le modèle unique d'un contrôleur (`module/controller/get` et `set` hérités
//! d'ApiMutableModelControllerBase). Lecture en champs pointés (`general.enabled`), collections résumées (elles ont
//! leur propre kind) ; `update` sans uuid = set partiel : seuls les champs existants sont acceptés (`setNodes`
//! d'OPNsense créerait un élément de collection pour une clé inconnue), diff, confirmation de l'humain, sauvegarde.
use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use super::{OpnsenseService, WriteAction, WriteOp, WriteOutcome, crud_path, sanitize};
use crate::{
    app::{Confirmer, ServiceError},
    domain::{
        item::{self, Separators},
        kinds::{CrudVerb, KindSpec, SETTINGS_ROW},
    },
};

/// uuid OPNsense (clé d'un élément de collection).
fn is_uuid(s: &str) -> bool {
    let groups: Vec<&str> = s.split('-').collect();
    groups.len() == 5
        && groups.iter().zip([8, 4, 4, 4, 12]).all(|(g, n)| g.len() == n && g.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Sépare le modèle (selects aplatis) en champs feuilles pointés et collections (chemin → nombre d'éléments).
pub(crate) fn split_settings(model: &Value, seps: Separators<'_>) -> (Map<String, Value>, BTreeMap<String, usize>) {
    fn walk(prefix: &str, v: &Value, fields: &mut Map<String, Value>, collections: &mut BTreeMap<String, usize>) {
        match v {
            Value::Object(m) if !m.is_empty() && m.keys().all(|k| is_uuid(k)) => {
                collections.insert(prefix.to_owned(), m.len());
            }
            Value::Object(m) => {
                for (k, c) in m {
                    let path = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
                    walk(&path, c, fields, collections);
                }
            }
            // ArrayField vide (ou liste) : collection
            Value::Array(a) => {
                collections.insert(prefix.to_owned(), a.len());
            }
            scalar => {
                fields.insert(prefix.to_owned(), scalar.clone());
            }
        }
    }
    let flat = item::flatten_with(model, seps);
    let (mut fields, mut collections) = (Map::new(), BTreeMap::new());
    walk("", &flat, &mut fields, &mut collections);
    (fields, collections)
}

impl OpnsenseService {
    fn settings_no_uuid(spec: &KindSpec, uuid: &str) -> Result<(), ServiceError> {
        if uuid.is_empty() {
            Ok(())
        } else {
            Err(ServiceError::InvalidInput(format!("{} : réglages globaux (modèle unique), omettre uuid", spec.id)))
        }
    }

    async fn settings_model(&self, spec: &'static KindSpec) -> Result<Value, ServiceError> {
        let crud = spec.crud.as_ref().ok_or(ServiceError::ReadOnlyKind(spec.id.as_str()))?;
        let path = crud_path(spec, CrudVerb::Get)?;
        let resp = self.api.get(&path).await?;
        match resp.get(crud.body_key.as_str()) {
            Some(v @ Value::Object(m)) if !m.is_empty() => Ok(v.clone()),
            _ => Err(ServiceError::Unexpected(format!("{path} : réponse sans modèle « {} »", crud.body_key))),
        }
    }

    /// Réglages : champs pointés (selects aplatis, secrets masqués) et collections résumées.
    pub(super) async fn settings_get(
        &self,
        spec: &'static KindSpec,
        uuid: &str,
        raw: bool,
    ) -> Result<Value, ServiceError> {
        Self::settings_no_uuid(spec, uuid)?;
        let model = self.settings_model(spec).await?;
        let (fields, collections) = split_settings(&model, &|f| spec.separator(f));
        let fields = if raw {
            // forme brute (options des selects), sans le contenu des collections
            let mut m = model;
            for path in collections.keys() {
                remove_path(&mut m, path);
            }
            m
        } else {
            Value::Object(fields)
        };
        Ok(json!({
            "kind": spec.id,
            "fields": self.redactor.redact_fields(&fields, &spec.secret_fields),
            "collections": collections,
            "hint": format!(
                "update(kind=\"{}\", item={{\"<champ pointé>\": valeur}}) sans uuid ; les collections se gèrent par leur kind (list_kinds(module=\"{}\"))",
                spec.id, spec.module
            ),
        }))
    }

    /// Set partiel des réglages : diff, confirmation de l'humain (toujours), puis écriture par le changeset comme
    /// un update ordinaire (sauvegarde de référence, empreinte des champs, pre-image = anciennes valeurs des seuls
    /// champs modifiés, rejouée par un rollback ; relecture si la réponse est perdue).
    pub(super) async fn settings_update(
        &self,
        spec: &'static KindSpec,
        uuid: &str,
        patch: Map<String, Value>,
        dry_run: bool,
        confirmer: &dyn Confirmer,
    ) -> Result<WriteOutcome, ServiceError> {
        Self::settings_no_uuid(spec, uuid)?;
        let crud = spec.crud.as_ref().ok_or(ServiceError::ReadOnlyKind(spec.id.as_str()))?;
        let set = crud_path(spec, CrudVerb::Set)?;
        // Noms pointés imbriqués par normalize_patch : {"general": {"enabled": "1"}}.
        let (patch, ignored_fields) = Self::prepare_patch(spec, &patch)?;
        if patch.is_empty() && ignored_fields.is_empty() {
            return Err(ServiceError::InvalidInput("item vide".into()));
        }
        if !dry_run {
            self.ensure_writable(spec)?;
        }
        // Verrou avant la lecture : le diff confirmé et la pre-image sont ceux de l'état écrit.
        let _guard = if dry_run { None } else { Some(self.lock_writes(confirmer).await?) };
        let model = self.settings_model(spec).await?;
        let (fields, collections) = split_settings(&model, &|f| spec.separator(f));
        let mut leaves = Vec::new();
        item::leaves(&patch, "", &mut leaves);
        let unknown: Vec<String> =
            leaves.iter().filter(|(k, _)| !fields.contains_key(k.as_str())).map(|(k, _)| sanitize(k)).collect();
        if !unknown.is_empty() {
            let in_collection = unknown.iter().any(|k| collections.keys().any(|c| k.starts_with(c.as_str())));
            return Err(ServiceError::InvalidInput(format!(
                "{} : champ(s) inconnu(s) {} ; clés attendues : celles de get(kind=\"{}\").fields{}",
                spec.id,
                unknown.join(", "),
                spec.id,
                if in_collection { " (les collections se modifient par leur propre kind)" } else { "" }
            )));
        }
        let changes = self.diff(spec, &Value::Object(fields.clone()), &patch);
        let base = WriteOutcome {
            kind: spec.id.as_str(),
            action: "update",
            uuid: None,
            dry_run,
            changes,
            backup: None,
            reference_backup: None,
            ignored_fields,
            response: Value::Null,
            warnings: vec![],
            next_step: String::new(),
        };
        if base.changes.is_empty() {
            return Ok(WriteOutcome { next_step: "aucun changement".into(), ..base });
        }
        if dry_run {
            return Ok(WriteOutcome {
                next_step: "relancer avec dry_run=false : l'utilisateur devra confirmer".into(),
                ..base
            });
        }
        self.require_confirmation(
            confirmer,
            &format!(
                "Modifier les réglages {} ? {}.{}{}",
                spec.id,
                super::changes_line(&base.changes),
                Self::write_warning(spec),
                super::object_digest(spec, &Value::Object(fields.clone()))
            ),
        )
        .await?;
        // Réglages modifiés pendant la question (GUI, autre session) : le diff montré et la pre-image seraient faux.
        // Valeurs comparables : renommer un autre objet peut changer l'ordre d'affichage des options sans rien modifier.
        let stable = |m: &Value| split_settings(&spec.stable_values(m), &|f| spec.separator(f)).0;
        if stable(&self.settings_model(spec).await?) != stable(&model) {
            return Err(ServiceError::ConcurrentModification {
                kind: spec.id.as_str(),
                uuid: SETTINGS_ROW.into(),
                detail: "réglages modifiés pendant la confirmation".into(),
            });
        }
        // Pre-image : valeurs d'avant des seuls champs envoyés (un rollback ne réécrit rien d'autre).
        let before: Map<String, Value> =
            leaves.iter().filter_map(|(k, _)| fields.get(k.as_str()).map(|v| (k.clone(), v.clone()))).collect();
        let preimage = item::normalize_patch(&before, &|f| spec.separator(f)).map_err(ServiceError::InvalidInput)?;
        let op = WriteOp {
            spec,
            action: WriteAction::Update,
            uuid: Some(SETTINGS_ROW.into()),
            path: set,
            body: Some(json!({ crud.body_key.as_str(): patch.clone() })),
            sent: patch,
            enabled: None,
            preimage: Some(Value::Object(preimage)),
            cascade: vec![],
            shown: format!("modifier {} : {}", spec.id, super::loaded_changes(&base.changes)),
        };
        Self::ensure_not_cancelled(confirmer)?;
        let (backup, reference) = self.pre_write_unit(spec).await?;
        let done = self.commit_unit(op).await?;
        Ok(WriteOutcome {
            backup: Some(backup),
            reference_backup: reference,
            response: done.response,
            warnings: done.warnings,
            next_step: Self::next_step(spec),
            ..base
        })
    }
}

/// Retire `a.b.c` d'un objet JSON (collections exclues de la forme brute).
fn remove_path(v: &mut Value, path: &str) {
    let mut parts: Vec<&str> = path.split('.').collect();
    let Some(last) = parts.pop() else { return };
    let mut cur = v;
    for p in parts {
        match cur.get_mut(p) {
            Some(next) => cur = next,
            None => return,
        }
    }
    if let Some(o) = cur.as_object_mut() {
        o.remove(last);
    }
}

#[cfg(test)]
mod tests {
    use pretty_assertions::assert_eq;

    use super::*;

    fn comma(_: &str) -> &'static str {
        ","
    }

    #[test]
    fn split_flattens_selects_and_summarizes_collections() {
        let model = json!({
            "general": {"enabled": "1", "mode": {"a": {"value": "A", "selected": 1}, "b": {"value": "B", "selected": 0}}},
            "destinations": {"destination": {
                "3f0c6c1e-8a43-4f6b-9b1e-2d6a7c9e0f11": {"hostname": "h"},
                "9a1b2c3d-4e5f-4a6b-8c7d-0e1f2a3b4c5d": {"hostname": "i"}
            }},
            "files": {"file": []}
        });
        let (fields, collections) = split_settings(&model, &comma);
        assert_eq!(Value::Object(fields), json!({"general.enabled": "1", "general.mode": "a"}));
        assert_eq!(collections.get("destinations.destination"), Some(&2));
        assert_eq!(collections.get("files.file"), Some(&0));
    }
}
