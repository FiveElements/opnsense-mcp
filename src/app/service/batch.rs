//! Lot d'écritures confirmé une seule fois (outil `batch`).
//!
//! Une seule question liste les N opérations (avant → après, secrets masqués, valeurs en entier) et se termine par
//! l'empreinte salée du contenu exact (opérations, objets lus, objets rattachés) : en MRTR, un accord ne vaut que pour
//! ce lot et cet état (un objet modifié entre les deux tours change l'empreinte, donc la question). Les opérations
//! passent par les mêmes contrôles que les outils unitaires (`check_write` et champs d'exécution, règles automatiques
//! refusées, conteneurs, cascades lues avant la question, bascule à l'aveugle refusée), puis sont exécutées dans
//! l'ordre : sauvegarde avant la première écriture, relecture de chaque objet juste avant son écriture, et rollback
//! des seules écritures du lot si l'une échoue. Rien n'est appliqué : l'apply (anti-lockout compris) reste à part.
use std::collections::{BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::{
    FILTER_TARGET, OpnsenseService, WriteAction, WriteOp, cascade_value, content_digest, create_confirmed,
    critical_module, crud_path, enabled_state, keygen_request, loaded_changes, module_missing, sanitize, state_label,
    toggle_confirmed, toggle_verb, update_confirmed,
};
use crate::{
    app::{
        ApplyReport, ChangesetState, Confirmer, NoProgress, ProgressSink, ServiceError,
        changeset::{CascadeChild, image::linked_by_us},
        progress::Steps,
    },
    backup::BackupRecord,
    domain::{
        item::{self, FieldChange},
        kinds::{Apply, CrudVerb, KindId, KindSpec},
        text,
    },
};

/// Opérations au plus par lot.
pub const MAX_BATCH_OPS: usize = 50;
/// Taille maximale (caractères) de la question : au-delà, le lot est refusé (à scinder) plutôt que tronqué, car
/// l'humain doit voir toutes les valeurs.
pub const MAX_BATCH_MESSAGE: usize = 60_000;

/// Verbe d'une opération de lot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum BatchVerb {
    Create,
    Update,
    Delete,
    Toggle,
}

impl BatchVerb {
    fn as_str(self) -> &'static str {
        match self {
            BatchVerb::Create => "create",
            BatchVerb::Update => "update",
            BatchVerb::Delete => "delete",
            BatchVerb::Toggle => "toggle",
        }
    }
}

/// Une écriture du lot (mêmes champs que l'outil unitaire correspondant).
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchOp {
    /// create, update, delete ou toggle
    pub op: BatchVerb,
    /// Type d'objet modifiable (voir list_kinds) ; pas de kind « settings »
    pub kind: KindId,
    /// uuid de l'objet (update, delete, toggle)
    #[schemars(regex(pattern = r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"))]
    pub uuid: Option<String>,
    /// create : champs de l'objet ; update : champs modifiés (patch partiel). Noms pointés pour les conteneurs.
    pub item: Option<Map<String, Value>>,
    /// toggle : état cible (omis = bascule)
    pub enabled: Option<bool>,
}

/// Compte rendu d'une opération du lot.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct BatchItemOutcome {
    /// Rang de l'opération (à partir de 1).
    pub index: usize,
    pub kind: &'static str,
    pub action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    /// preview (dry_run), written ou unchanged.
    pub status: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<FieldChange>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ignored_fields: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Résultat de l'outil `batch`.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct BatchOutcome {
    /// preview (dry_run), written ou unchanged.
    pub status: &'static str,
    pub dry_run: bool,
    /// Cibles d'apply touchées par le lot.
    pub targets: Vec<String>,
    pub ops: Vec<BatchItemOutcome>,
    /// Empreinte du contenu exact montrée à l'humain (absente si aucune question).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup: Option<BackupRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference_backup: Option<BackupRecord>,
    pub next_step: String,
}

/// Opération lue et contrôlée, prête à écrire (ou sans effet).
struct Prepared {
    verb: BatchVerb,
    spec: &'static KindSpec,
    uuid: Option<String>,
    /// Objet lu avant la question (update, delete, toggle) : relu et comparé juste avant l'écriture.
    current: Option<Value>,
    /// delete : objets rattachés lus avant la question.
    cascade: Option<Value>,
    /// `None` : rien à écrire (déjà dans l'état demandé).
    op: Option<WriteOp>,
    changes: Vec<FieldChange>,
    ignored: Vec<String>,
    /// Ligne montrée à l'humain (valeurs masquées, en entier).
    line: String,
    /// L'outil unitaire demanderait une confirmation.
    confirm: bool,
    note: Option<String>,
}

impl Prepared {
    fn outcome(&self, index: usize, status: &'static str) -> BatchItemOutcome {
        BatchItemOutcome {
            index,
            kind: self.spec.id.as_str(),
            action: self.verb.as_str(),
            uuid: self.uuid.clone(),
            status,
            changes: self.changes.clone(),
            ignored_fields: self.ignored.clone(),
            note: self.note.clone(),
            warnings: vec![],
        }
    }

    /// Ce qui est lié par l'empreinte : opération exacte (corps envoyé, secrets compris), objet lu et rattachés.
    fn bound(&self) -> Value {
        json!({
            "op": self.verb.as_str(),
            "kind": self.spec.id.as_str(),
            "uuid": self.uuid,
            "path": self.op.as_ref().map(|o| o.path.to_string()),
            "sent": self.op.as_ref().map(|o| Value::Object(o.sent.clone())),
            "enabled": self.op.as_ref().and_then(|o| o.enabled),
            "current": self.current,
            "cascade": self.cascade,
        })
    }
}

/// Valeurs enregistrées d'un objet lu, pour le contrôle « modifié pendant la confirmation » : selects réduits aux
/// options choisies, select sans option (`[]`, `{}`) ramené à "".
///
/// `get_*` renvoie avec chaque select la liste de **toutes** les options possibles (pour un alias : tous les autres
/// alias). Supprimer l'alias A plus tôt dans le lot retirait A des options de l'alias B : la lecture brute de B
/// changeait sans que B change, et le lot échouait en `concurrent_modification`. Une modification réelle (valeur
/// d'un champ, option choisie, objet rattaché) change toujours ces valeurs : elle reste détectée.
/// L'ordre des options choisies ne compte que pour les listes ordonnées ([`KindSpec::stable_values`]).
pub(crate) fn stored(spec: &KindSpec, v: &Value) -> Value {
    fn empty_selects(v: Value) -> Value {
        match v {
            Value::Object(m) if m.is_empty() => Value::String(String::new()),
            Value::Array(a) if a.is_empty() => Value::String(String::new()),
            Value::Object(m) => Value::Object(m.into_iter().map(|(k, v)| (k, empty_selects(v))).collect()),
            Value::Array(a) => Value::Array(a.into_iter().map(empty_selects).collect()),
            other => other,
        }
    }
    empty_selects(spec.stable_values(v))
}

/// [`stored`] de chaque objet rattaché d'une `cascade_value`.
pub(super) fn stored_cascade(cascade: &Value) -> Value {
    let child = |c: &Value| {
        let spec = c["kind"].as_str().and_then(KindId::parse).map(KindId::spec);
        json!({"uuid": c["uuid"], "kind": c["kind"], "pre": spec.map(|s| stored(s, &c["pre"]))})
    };
    Value::Array(cascade.as_array().into_iter().flatten().map(child).collect())
}

/// Changements montrés en entier (aucune limite de champs ni de longueur : la taille de la question est bornée à
/// part) ; valeurs déjà masquées par le diff.
pub(super) fn full_changes(changes: &[FieldChange]) -> String {
    let q = |s: &str| format!("«{}»", text::for_human(s, usize::MAX));
    changes
        .iter()
        .map(|c| match &c.before {
            Some(b) => format!("{} : {} → {}", text::for_human(&c.field, 80), q(b), q(&c.after)),
            None => format!("{}={}", text::for_human(&c.field, 80), q(&c.after)),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn invalid(index: usize, msg: impl std::fmt::Display) -> ServiceError {
    ServiceError::InvalidInput(format!("opération {index} : {msg}"))
}

/// Contexte d'un échec de lot : opération en cause, cibles touchées, écritures enregistrées, écritures en attente
/// d'avant le lot par cible.
struct Failure<'a> {
    index: usize,
    total: usize,
    touched: &'a [String],
    recorded: &'a [usize],
    from: &'a HashMap<String, usize>,
}

/// Cibles d'apply du lot et type dont l'apply les charge toutes : une seule cible, ou le pare-feu
/// (`firewall/filter/apply`) et une cible dont l'apply recharge pf (alias, groupes…), chargée avec lui.
fn batch_targets(ops: &[BatchOp]) -> Result<(Vec<String>, &'static KindSpec), ServiceError> {
    let mut targets: Vec<(String, &'static KindSpec)> = Vec::new();
    for op in ops {
        let spec = op.kind.spec();
        let t = OpnsenseService::target(spec);
        if !targets.iter().any(|(x, _)| *x == t) {
            targets.push((t, spec));
        }
    }
    let names: Vec<String> = targets.iter().map(|(t, _)| t.clone()).collect();
    match targets.as_slice() {
        [(_, spec)] => Ok((names, spec)),
        [a, b] if a.0 == FILTER_TARGET || b.0 == FILTER_TARGET => {
            let other = if a.0 == FILTER_TARGET { b } else { a };
            if other.1.reloads_filter() { Ok((names, other.1)) } else { Err(mixed(&names)) }
        }
        _ => Err(mixed(&names)),
    }
}

fn mixed(names: &[String]) -> ServiceError {
    ServiceError::InvalidInput(format!(
        "un lot porte sur une seule cible d'apply (ou sur le pare-feu et un module dont l'apply le recharge, ex. alias + règles) ; cibles demandées : {} : faire un lot par cible",
        names.join(", ")
    ))
}

impl OpnsenseService {
    /// Lot d'écritures confirmé une fois (voir le module).
    pub async fn batch(
        &self,
        ops: Vec<BatchOp>,
        dry_run: bool,
        confirmer: &dyn Confirmer,
    ) -> Result<BatchOutcome, ServiceError> {
        self.batch_observed(ops, dry_run, confirmer, &NoProgress).await
    }

    /// Comme [`Self::batch`], avec une étape de progression par écriture faite.
    pub async fn batch_observed(
        &self,
        ops: Vec<BatchOp>,
        dry_run: bool,
        confirmer: &dyn Confirmer,
        progress: &dyn ProgressSink,
    ) -> Result<BatchOutcome, ServiceError> {
        if ops.is_empty() || ops.len() > MAX_BATCH_OPS {
            return Err(ServiceError::InvalidInput(format!(
                "un lot compte de 1 à {MAX_BATCH_OPS} opérations (reçu {})",
                ops.len()
            )));
        }
        let (targets, apply_spec) = batch_targets(&ops)?;
        let mut seen = BTreeSet::new();
        for (i, op) in ops.iter().enumerate() {
            let spec = op.kind.spec();
            if spec.singleton {
                return Err(invalid(i + 1, format!("{} est un kind « settings » : utiliser update hors lot", spec.id)));
            }
            if let Some(u) = &op.uuid
                && !seen.insert((spec.id.as_str(), u.clone()))
            {
                return Err(invalid(i + 1, format!("{} {} figure deux fois dans le lot", spec.id, sanitize(u))));
            }
            if !dry_run {
                self.ensure_writable(spec)?;
            }
        }
        // Verrou avant les lectures : l'état lu (diff, pre-images, cascades) est celui qui sera écrit.
        let _guard = if dry_run { None } else { Some(self.lock_writes(confirmer).await?) };
        let mut prepared = Vec::with_capacity(ops.len());
        // Objets supprimés par les opérations déjà lues : un parent supprimé ensuite ne les a plus comme rattachés.
        let mut deleted: BTreeSet<(&str, String)> = BTreeSet::new();
        for (i, op) in ops.iter().enumerate() {
            let p = self.prepare_batch_op(i + 1, op, &deleted).await?;
            if let (BatchVerb::Delete, Some(u)) = (p.verb, &p.uuid) {
                deleted.insert((p.spec.id.as_str(), u.clone()));
            }
            prepared.push(p);
        }
        let total = prepared.len();
        let writes = prepared.iter().filter(|p| p.op.is_some()).count();
        if dry_run || writes == 0 {
            let status = if dry_run { "preview" } else { "unchanged" };
            return Ok(BatchOutcome {
                status,
                dry_run,
                targets,
                ops: prepared.iter().enumerate().map(|(i, p)| p.outcome(i + 1, status)).collect(),
                fingerprint: None,
                backup: None,
                reference_backup: None,
                next_step: if writes == 0 {
                    "aucun changement".into()
                } else {
                    "relancer avec dry_run=false : une seule confirmation de l'utilisateur pour tout le lot".into()
                },
            });
        }
        let digest =
            content_digest(&prepared.iter().map(Prepared::bound).collect::<Vec<_>>().iter().collect::<Vec<_>>());
        let mut fingerprint = None;
        if prepared.iter().any(|p| p.confirm && p.op.is_some()) {
            let message = Self::batch_message(&prepared, &targets, &digest);
            if message.chars().count() > MAX_BATCH_MESSAGE {
                return Err(ServiceError::InvalidInput(format!(
                    "lot trop long pour être montré en entier à l'utilisateur ({} caractères, {MAX_BATCH_MESSAGE} au plus) : le scinder",
                    message.chars().count()
                )));
            }
            self.require_confirmation(confirmer, &message).await?;
            fingerprint = Some(digest);
        }
        Self::ensure_not_cancelled(confirmer)?;
        // Écritures déjà en attente par cible : un échec ne défait que celles du lot.
        let from: HashMap<String, usize> = targets
            .iter()
            .map(|t| (t.clone(), self.changesets(|m| m.get(t).map_or(0, |c| c.mutations.len()))))
            .collect();
        let mut saved: Option<(BackupRecord, BackupRecord)> = None;
        let mut steps = Steps::new(progress, u32::try_from(writes).unwrap_or(u32::MAX));
        let mut results = Vec::with_capacity(total);
        let mut touched: Vec<String> = Vec::new();
        // Écritures enregistrées (réussies ou d'issue inconnue), dans l'ordre : rang de l'opération.
        let mut recorded: Vec<usize> = Vec::new();
        // Objets écrits par le lot : un parent supprimé ensuite peut les avoir comme rattachés.
        let mut written: BTreeSet<(&'static str, String)> = BTreeSet::new();
        for (i, mut p) in prepared.into_iter().enumerate() {
            let index = i + 1;
            let mut item = p.outcome(index, "unchanged");
            let Some(mut op) = p.op.take() else {
                results.push(item);
                continue;
            };
            let spec = p.spec;
            let step = async {
                if p.verb == BatchVerb::Delete && !written.is_empty() && !spec.cascades.is_empty() {
                    self.refresh_cascade(&mut p, &mut op, &written).await?;
                }
                let wrote: BTreeSet<&'static str> = written.iter().map(|(k, _)| *k).collect();
                self.recheck_batch_op(&p, &linked_by_us(spec, &wrote)).await?;
                match &saved {
                    None => {
                        let pair = self.pre_write(spec).await.map_err(|e| module_missing(spec, e))?;
                        saved = Some(pair);
                    }
                    Some((backup, _)) => {
                        self.open_changeset(spec, backup).await.map_err(|e| module_missing(spec, e))?;
                    }
                }
                Ok::<(), ServiceError>(())
            }
            .await;
            let target = Self::target(spec);
            let done = match step {
                Ok(()) => {
                    touched.retain(|t| *t != target);
                    touched.push(target.clone());
                    let count = || self.changesets(|m| m.get(&target).map_or(0, |c| c.mutations.len()));
                    let before = count();
                    let done = self.commit(op).await.map_err(|e| module_missing(spec, e));
                    if count() > before {
                        recorded.push(index);
                    }
                    done
                }
                Err(e) => Err(e),
            };
            match done {
                Ok(c) => {
                    item.status = "written";
                    if p.verb == BatchVerb::Create {
                        item.uuid = c.uuid;
                    }
                    if let Some(u) = &item.uuid {
                        written.insert((spec.id.as_str(), u.clone()));
                    }
                    item.warnings = c.warnings;
                    results.push(item);
                    steps.step(&format!("opération {index}/{total} écrite")).await;
                }
                Err(e) => {
                    let ctx = Failure { index, total, touched: &touched, recorded: &recorded, from: &from };
                    return Err(self.batch_failed(ctx, e, saved.as_ref()).await);
                }
            }
        }
        // Type sans apply : écritures déjà actives, rien ne reste en attente.
        self.settle_immediate(apply_spec, from.get(&Self::target(apply_spec)).copied().unwrap_or(0)).await;
        let (backup, reference) = saved.map_or((None, None), |(b, r)| (Some(b), Some(r)));
        let next_step = match apply_spec.apply {
            Apply::None => "aucune application nécessaire".into(),
            _ => format!(
                "{writes} écriture(s) enregistrée(s) mais pas encore actives : appeler une seule fois apply(kind=\"{}\") (confirmation à part ; contrôle anti-lockout si le pare-feu est rechargé)",
                apply_spec.id
            ),
        };
        Ok(BatchOutcome {
            status: "written",
            dry_run: false,
            targets,
            ops: results,
            fingerprint,
            backup,
            reference_backup: reference,
            next_step,
        })
    }

    /// Question unique : toutes les opérations, dans l'ordre, valeurs en entier (masquées), puis l'empreinte.
    fn batch_message(prepared: &[Prepared], targets: &[String], digest: &str) -> String {
        let writes = prepared.iter().filter(|p| p.op.is_some()).count();
        let critical = prepared.iter().any(|p| p.op.is_some() && (p.spec.critical_writes || critical_module(p.spec)));
        let mut message = format!(
            "Exécuter ce lot de {writes} écriture(s) ({}) ? Exécutées dans l'ordre ci-dessous, jamais réordonnées ; si l'une échoue, celles du lot déjà faites sont défaites (ordre inverse). Rien n'est actif avant apply (confirmé à part).{}",
            targets.join(" + "),
            if critical {
                " OPÉRATION SENSIBLE : une fois appliquée, une erreur peut couper le réseau ou l'accès d'administration."
            } else {
                ""
            }
        );
        for (i, p) in prepared.iter().enumerate() {
            let skipped = if p.op.is_none() { " — inchangé, ignoré" } else { "" };
            message.push_str(&format!("\n{}. {}{skipped}", i + 1, p.line));
        }
        message.push_str(&format!("\nEmpreinte : {digest}."));
        message
    }

    /// Lit et contrôle une opération sans rien écrire (mêmes contrôles que l'outil unitaire).
    /// `deleted` : objets (kind, uuid) que des opérations précédentes du lot suppriment.
    async fn prepare_batch_op(
        &self,
        index: usize,
        op: &BatchOp,
        deleted: &BTreeSet<(&str, String)>,
    ) -> Result<Prepared, ServiceError> {
        let spec = op.kind.spec();
        spec.crud.as_ref().ok_or(ServiceError::ReadOnlyKind(spec.id.as_str()))?;
        let need_uuid =
            || op.uuid.clone().ok_or_else(|| invalid(index, format!("uuid requis pour {}", op.op.as_str())));
        let need_item =
            || op.item.as_ref().ok_or_else(|| invalid(index, format!("item requis pour {}", op.op.as_str())));
        let no_generate = |patch: &Map<String, Value>| match keygen_request(spec, patch)? {
            Some(_) => {
                Err(invalid(index, "« <generate> » hors lot : utiliser create ou update seul (une clé par appel)"))
            }
            None => Ok(()),
        };
        let base = |op: Option<WriteOp>, uuid: Option<String>| Prepared {
            verb: BatchVerb::Create,
            spec,
            uuid,
            current: None,
            cascade: None,
            op,
            changes: vec![],
            ignored: vec![],
            line: String::new(),
            confirm: false,
            note: None,
        };
        match op.op {
            BatchVerb::Create => {
                if op.uuid.is_some() || op.enabled.is_some() {
                    return Err(invalid(index, "create n'accepte ni uuid ni enabled"));
                }
                let (w, changes, ignored) = Self::prepare_create(spec, need_item()?, &self.redactor)?;
                no_generate(&w.sent)?;
                let line = format!("créer {} : {}.{}", spec.id, full_changes(&changes), spec.exec_notice(&w.sent));
                let confirm = create_confirmed(spec);
                Ok(Prepared { changes, ignored, line, confirm, ..base(Some(w), None) })
            }
            BatchVerb::Update => {
                if op.enabled.is_some() {
                    return Err(invalid(index, "update n'accepte pas enabled (utiliser toggle)"));
                }
                let uuid = need_uuid()?;
                let (patch, ignored) = Self::prepare_patch(spec, need_item()?)?;
                no_generate(&patch)?;
                let current = self.fetch_writable(spec, &uuid).await.map_err(|e| module_missing(spec, e))?;
                item::check_containers(&current, &patch).map_err(|e| invalid(index, e))?;
                let changes = self.diff(spec, &current, &patch);
                let summary = self.summary(spec, &current);
                let head = format!("modifier {} {} ({summary})", spec.id, sanitize(&uuid));
                let confirm = update_confirmed(spec, &changes);
                let mut w = None;
                let mut note = None;
                let line = if changes.is_empty() {
                    note = Some("aucun changement".into());
                    head
                } else {
                    let notice = spec.exec_notice(&patch);
                    let mut prepared = Self::prepare_update(op.kind, &uuid, patch, &current)?;
                    prepared.shown = format!("modifier {} {} : {}", spec.id, sanitize(&uuid), loaded_changes(&changes));
                    w = Some(prepared);
                    format!("{head} : {}.{notice}", full_changes(&changes))
                };
                Ok(Prepared {
                    verb: BatchVerb::Update,
                    current: Some(current),
                    changes,
                    ignored,
                    line,
                    confirm,
                    note,
                    ..base(w, Some(uuid))
                })
            }
            BatchVerb::Delete => {
                if op.item.is_some() || op.enabled.is_some() {
                    return Err(invalid(index, "delete n'accepte ni item ni enabled"));
                }
                let uuid = need_uuid()?;
                let path = crud_path(spec, CrudVerb::Del)?.arg(&uuid)?;
                let current = self.fetch_writable(spec, &uuid).await.map_err(|e| module_missing(spec, e))?;
                let mut cascade = self
                    .cascade_children(op.kind, &uuid)
                    .await
                    .ok_or_else(|| invalid(index, "objets rattachés (suppression en cascade) illisibles : refus"))?;
                cascade.retain(|c| !deleted.contains(&(c.spec.id.as_str(), c.uuid.clone())));
                let summary = self.summary(spec, &current);
                let children = if cascade.is_empty() {
                    String::new()
                } else {
                    format!(
                        " ; ATTENTION : {} objet(s) rattaché(s) supprimé(s) avec lui : {}",
                        cascade.len(),
                        cascade
                            .iter()
                            .map(|c| format!(
                                "{} {} ({})",
                                c.spec.id,
                                sanitize(&c.uuid),
                                self.summary(c.spec, c.preimage.value())
                            ))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                };
                let line = format!(
                    "supprimer {} {} ({summary}){children}{}",
                    spec.id,
                    sanitize(&uuid),
                    super::write_only_note(spec)
                );
                let shown = format!(
                    "supprimer {} {} ({summary}){}",
                    spec.id,
                    sanitize(&uuid),
                    if cascade.is_empty() {
                        String::new()
                    } else {
                        format!(" et {} objet(s) rattaché(s)", cascade.len())
                    }
                );
                let snapshot = cascade_value(&cascade);
                let w = WriteOp {
                    spec,
                    action: WriteAction::Delete,
                    uuid: Some(uuid.clone()),
                    path,
                    body: None,
                    sent: Map::new(),
                    enabled: None,
                    preimage: Some(current.clone()),
                    cascade,
                    shown,
                };
                Ok(Prepared {
                    verb: BatchVerb::Delete,
                    current: Some(current),
                    cascade: Some(snapshot),
                    line,
                    confirm: true,
                    ..base(Some(w), Some(uuid))
                })
            }
            BatchVerb::Toggle => {
                if op.item.is_some() {
                    return Err(invalid(index, "toggle n'accepte pas item"));
                }
                let uuid = need_uuid()?;
                Self::toggle_path(spec, &uuid, None)?;
                let current = self.fetch_writable(spec, &uuid).await.map_err(|e| module_missing(spec, e))?;
                let before = enabled_state(spec, &current);
                let needed = Self::flip_needed(spec, &current, op.enabled)?;
                let summary = self.summary(spec, &current);
                let verb = toggle_verb(op.enabled).to_lowercase();
                let unchanged = !needed || matches!((op.enabled, before), (Some(want), Some(now)) if want == now);
                if unchanged {
                    return Ok(Prepared {
                        verb: BatchVerb::Toggle,
                        current: Some(current),
                        line: format!("{verb} {} {} ({summary})", spec.id, sanitize(&uuid)),
                        note: Some(format!("aucun changement : déjà {}", state_label(before.or(op.enabled)))),
                        ..base(None, Some(uuid))
                    });
                }
                let path = Self::toggle_path(spec, &uuid, op.enabled)?;
                let after = op.enabled.or(before.map(|b| !b));
                let change = format!("{} → {}", state_label(before), state_label(after));
                let line = format!("{verb} {} {} ({summary}) : {change}", spec.id, sanitize(&uuid));
                let w = WriteOp {
                    spec,
                    action: WriteAction::Toggle,
                    uuid: Some(uuid.clone()),
                    path,
                    body: None,
                    sent: Map::new(),
                    enabled: after,
                    preimage: Some(current.clone()),
                    cascade: vec![],
                    shown: line.clone(),
                };
                Ok(Prepared {
                    verb: BatchVerb::Toggle,
                    current: Some(current),
                    line,
                    confirm: toggle_confirmed(spec, after),
                    ..base(Some(w), Some(uuid))
                })
            }
        }
    }

    /// Suppression d'un parent dont le lot a déjà écrit des objets rattachés (alias supprimé ou modifié, puis son
    /// override) : la cascade lue avant la question ne vaut plus pour eux. Elle est relue ; les rattachés que le lot n'a
    /// pas touchés doivent être ceux montrés à l'humain. Un rattaché supprimé par sa propre opération n'est plus dans la
    /// cascade : le rollback ne le recrée qu'une fois.
    async fn refresh_cascade(
        &self,
        p: &mut Prepared,
        op: &mut WriteOp,
        written: &BTreeSet<(&'static str, String)>,
    ) -> Result<(), ServiceError> {
        let spec = p.spec;
        let uuid = p.uuid.clone().unwrap_or_default();
        let changed = |detail: &str| ServiceError::ConcurrentModification {
            kind: spec.id.as_str(),
            uuid: sanitize(&uuid),
            detail: detail.into(),
        };
        let kind = KindId::parse(spec.id.as_str()).ok_or_else(|| changed("type inconnu"))?;
        let now = self.cascade_children(kind, &uuid).await.ok_or_else(|| changed("objets rattachés illisibles"))?;
        let untouched = |all: &[CascadeChild]| {
            let ours = |c: &&CascadeChild| !written.contains(&(c.spec.id.as_str(), c.uuid.clone()));
            stored_cascade(&cascade_value(&all.iter().filter(ours).cloned().collect::<Vec<_>>()))
        };
        if untouched(&now) != untouched(&op.cascade) {
            return Err(changed("objets rattachés modifiés"));
        }
        p.cascade = Some(cascade_value(&now));
        op.cascade = now;
        Ok(())
    }

    /// Juste avant d'écrire : l'objet (et ses rattachés) doit être celui montré à l'humain.
    /// `skip` : champs liés changés par des opérations précédentes du lot.
    async fn recheck_batch_op(&self, p: &Prepared, skip: &[&str]) -> Result<(), ServiceError> {
        let (Some(uuid), Some(current)) = (&p.uuid, &p.current) else { return Ok(()) };
        // Suppression sans objets rattachés lus : aucun n'est attendu (côté refus).
        let none = Value::Array(vec![]);
        let cascade = (p.verb == BatchVerb::Delete).then(|| p.cascade.as_ref().unwrap_or(&none));
        self.recheck_confirmed(p.spec, uuid, current, cascade, skip).await.map(|_| ())
    }

    /// Échec d'une opération : défait les écritures du lot, objets dans l'ordre inverse de leur écriture, toutes cibles
    /// confondues. Le message dit exactement ce qui a été fait,
    /// défait et laissé en place ; `mutations[]` est rendu dans l'ordre d'exécution, chaque écriture portant le rang
    /// de son opération (`index`).
    async fn batch_failed(
        &self,
        ctx: Failure<'_>,
        error: ServiceError,
        saved: Option<&(BackupRecord, BackupRecord)>,
    ) -> ServiceError {
        let Failure { index, total, touched, recorded, from } = ctx;
        // Le message d'origine est recopié dans l'erreur du lot : masqué ici (la couche MCP ne masque que les erreurs
        // d'API et les erreurs inattendues de premier niveau).
        let error = match error {
            ServiceError::Api(api) => ServiceError::Api(self.redactor.redact_error(api)),
            ServiceError::Unexpected(m) => ServiceError::Unexpected(self.redactor.redact_text(&m)),
            other => other,
        };
        let mut report = ApplyReport::default();
        let targets: Vec<(String, usize)> =
            touched.iter().map(|t| (t.clone(), from.get(t).copied().unwrap_or(0))).collect();
        let state = self.rollback_targets(&targets, &mut report, ChangesetState::Partial).await;
        // Écritures du lot rendues dans l'ordre d'exécution : k-ième écriture ↔ k-ième opération enregistrée.
        for (m, rank) in report.mutations.iter_mut().zip(recorded) {
            m.index = Some(*rank);
        }
        report.pending_targets = self.pending_targets("");
        // « rien n'a été modifié » d'une modification concurrente ne vaut que pour l'opération refusée, pas pour le lot.
        let message = match &error {
            ServiceError::ConcurrentModification { kind, uuid, detail } => format!(
                "{kind} {uuid} a changé depuis la confirmation ({detail}) : cette opération n'a pas été exécutée"
            ),
            other => other.to_string(),
        };
        let api = match &error {
            ServiceError::Api(_) => Some(error.to_json()),
            _ => None,
        };
        // Référence : celle des changesets encore ouverts (écritures antérieures au lot), sinon la sauvegarde du lot.
        let reference = touched
            .iter()
            .find_map(|t| self.changesets(|m| m.get(t).map(|c| c.reference.file.clone())))
            .or_else(|| saved.map(|(_, r)| r.file.clone()));
        ServiceError::BatchFailed {
            index,
            total,
            message,
            cause: error.code(),
            api: api.map(Box::new),
            reference,
            state,
            report: Box::new(report),
        }
    }
}
