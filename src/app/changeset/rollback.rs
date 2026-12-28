//! Rejeu des pre-images : suppression des objets créés, restauration de l'ancienne valeur, recréation des objets
//! supprimés (nouvel uuid attribué par OPNsense). Aucun `apply` n'est lancé ici : les écritures défaites n'avaient pas
//! été chargées (la relance d'un service arrêté par un apply refusé relève de l'appelant).
//!
//! Les mutations sont d'abord **regroupées par objet** ([`plan`]) : c'est l'effet net qui est défait, pas chaque
//! écriture. Un objet créé puis supprimé n'appelle aucune action ; un objet modifié puis supprimé est recréé avec sa
//! **première** pre-image ; plusieurs modifications d'un même objet restaurent la première pre-image. Un groupe dont
//! le rollback échoue laisse une mutation **résiduelle** qui décrit l'état réel (ex. parent déjà recréé, objets
//! rattachés restant à recréer) : un nouveau rollback reprend là où le précédent s'est arrêté, sans doublon.
//!
//! Un objet recréé change d'uuid : les pre-images qui restent à rejouer suivent ([`Mutation::follow`]), sinon OPNsense
//! refuserait à chaque essai un objet qui en référence un autre disparu.
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use super::{
    CascadeChild, Mutation, Preimage, RollbackStatus, RollbackStep, WriteAction,
    fingerprint::fetch_collection,
    image::{linked_by_us, set_leaf},
    verify::{Check, Verified, check_object, fetch_raw, settle, verify_create, verify_delete, verify_update},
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
/// ordre de rejeu. Un objet créé compte à sa création, quoi que nous lui ayons fait ensuite : tout ce qui a pu le
/// référencer est venu après et se défait avant. Une création d'uuid inconnu forme un groupe à elle seule.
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
    let rank = |g: &Vec<usize>| match g.first() {
        Some(&i) if mutations[i].action == WriteAction::Create => i,
        _ => g.last().copied().unwrap_or_default(),
    };
    groups.sort_by_key(|g| std::cmp::Reverse(rank(g)));
    groups
}

/// Ce qu'un rollback sait de l'ensemble de nos écritures.
pub(crate) struct UndoContext<'a> {
    pub api: &'a dyn OpnsenseApi,
    pub redactor: &'a Redactor,
    /// Kinds que nous avons écrits ([`super::Changeset::wrote`]).
    pub wrote: &'a BTreeSet<&'static str>,
    /// uuid de nos autres objets : jamais pris pour une création dont la réponse s'est perdue.
    pub ours: &'a BTreeSet<String>,
}

impl UndoContext<'_> {
    fn known(&self, before: &BTreeSet<String>) -> BTreeSet<String> {
        before.union(self.ours).cloned().collect()
    }
}

/// Issue du rollback d'un groupe : un pas (reporté sur chacune de ses mutations), les mutations qui restent à
/// défaire (vide si tout est défait) et les objets recréés sous un nouvel uuid.
pub(crate) struct Undo {
    pub step: RollbackStep,
    pub residual: Vec<Mutation>,
    pub renamed: Vec<Renamed>,
    /// Refus certain d'OPNsense, rien n'a été fait : défaire d'autres objets peut lever l'obstacle (objet encore
    /// référencé, référence pas encore recréée).
    pub retry: bool,
}

/// Objet supprimé puis recréé par le rollback (parent ou objet rattaché) : OPNsense lui a donné un nouvel uuid.
#[derive(Debug, Clone)]
pub(crate) struct Renamed {
    pub spec: &'static KindSpec,
    pub old: String,
    pub new: String,
}

/// Remplace les uuid d'objets recréés dans une valeur brute : options de select (clés) et listes d'uuid. Une valeur
/// n'est touchée que si l'un de ses éléments est exactement l'ancien uuid.
fn translate(v: &mut Value, renamed: &[Renamed]) {
    let new_of = |s: &str| renamed.iter().find(|r| r.old == s).map(|r| r.new.clone());
    match v {
        Value::Object(map) => {
            if map.keys().any(|k| new_of(k).is_some()) {
                *map = std::mem::take(map).into_iter().map(|(k, v)| (new_of(&k).unwrap_or(k), v)).collect();
            }
            map.values_mut().for_each(|c| translate(c, renamed));
        }
        Value::Array(items) => items.iter_mut().for_each(|c| translate(c, renamed)),
        Value::String(s) => {
            for sep in [',', '\n'] {
                if s.split(sep).any(|p| new_of(p).is_some()) {
                    let parts: Vec<String> = s.split(sep).map(|p| new_of(p).unwrap_or_else(|| p.to_owned())).collect();
                    *s = parts.join(&sep.to_string());
                }
            }
        }
        _ => {}
    }
}

impl Mutation {
    /// Objet relu, uuid d'avant les recréations remis : comparable à l'image et aux champs envoyés de cette écriture
    /// (l'objet a pu être recréé avec des références traduites).
    pub(crate) fn as_written(&self, now: &Value) -> Value {
        let mut now = now.clone();
        for r in self.renames.iter().rev() {
            translate(&mut now, &[Renamed { spec: r.spec, old: r.new.clone(), new: r.old.clone() }]);
        }
        now
    }

    /// Des objets ont été recréés sous un nouvel uuid : les pre-images suivent, et l'écriture elle-même si elle portait
    /// sur l'un d'eux (alias modifié, puis supprimé avec son parent et recréé avec lui). Un résidu (`recreated`) garde
    /// l'ancien uuid, qu'il décrit. Une création ou recréation d'issue inconnue ne sera pas cherchée parmi ces objets.
    pub(crate) fn follow(&mut self, renamed: &[Renamed]) {
        let sets = self.known.iter_mut().chain(self.attempted.iter_mut());
        for before in sets.chain(self.cascade.iter_mut().filter_map(|c| c.attempted.as_mut())) {
            before.extend(renamed.iter().map(|r| r.new.clone()));
        }
        if self.recreated.is_none()
            && let Some(r) = renamed.iter().find(|r| r.spec.id == self.spec.id && self.uuid.as_ref() == Some(&r.old))
        {
            self.uuid = Some(r.new.clone());
        }
        self.renames.extend(renamed.iter().cloned());
        for pre in self.preimage.iter_mut().chain(self.cascade.iter_mut().map(|c| &mut c.preimage)) {
            translate(&mut pre.0, renamed);
        }
    }
}

fn ok(detail: Option<String>, new_uuid: Option<String>) -> Undo {
    Undo {
        step: RollbackStep { status: RollbackStatus::RolledBack, detail, new_uuid },
        residual: vec![],
        renamed: vec![],
        retry: false,
    }
}

fn failed(detail: String, residual: Vec<Mutation>) -> Undo {
    Undo {
        step: RollbackStep { status: RollbackStatus::RollbackFailed, detail: Some(detail), new_uuid: None },
        residual,
        renamed: vec![],
        retry: false,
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
/// (pre-images partielles, champs modifiés seulement), la plus ancienne valeur de chaque champ. Un champ changé par un
/// tiers entre deux de nos écritures ([`Mutation::foreign`]) garde la valeur du tiers.
fn first_preimage(group: &[&Mutation]) -> Option<Value> {
    let spec = group.first()?.spec;
    if !spec.singleton {
        let (at, first) =
            group.iter().enumerate().find_map(|(i, m)| m.preimage.as_ref().map(|p| (i, p.value().clone())))?;
        let mut out = first;
        for m in group.iter().skip(at + 1) {
            let Some(pre) = m.preimage.as_ref().map(Preimage::value) else { continue };
            for f in &m.foreign {
                set_leaf(&mut out, f, item::field(pre, f));
            }
        }
        return Some(out);
    }
    let mut merged: Map<String, Value> = Map::new();
    for m in group {
        if let Some(Value::Object(pre)) = m.preimage.as_ref().map(Preimage::value) {
            let mut leaves = Vec::new();
            item::leaves(pre, "", &mut leaves);
            for (k, v) in leaves {
                if m.foreign.contains(&k) {
                    merged.insert(k, v.clone());
                } else {
                    merged.entry(k).or_insert_with(|| v.clone());
                }
            }
        }
    }
    item::normalize_patch(&merged, &|f| spec.separator(f)).ok().map(Value::Object)
}

/// Valeurs d'un tiers relevées entre deux de nos écritures et gardées par la restauration.
fn kept_note(group: &[&Mutation]) -> Option<String> {
    let mut fields: Vec<&str> = group.iter().skip(1).flat_map(|m| m.foreign.iter().map(String::as_str)).collect();
    fields.sort_unstable();
    fields.dedup();
    (!fields.is_empty())
        .then(|| format!("valeur(s) changée(s) par un tiers entre nos écritures, gardée(s) : {}", fields.join(", ")))
}

/// Ajoute une précision au détail d'un pas.
fn with_note(mut undo: Undo, note: Option<String>) -> Undo {
    if let Some(note) = note {
        undo.step.detail = Some(match undo.step.detail.take() {
            Some(d) => format!("{d} ; {note}"),
            None => note,
        });
    }
    undo
}

fn changed_note(fields: &[String]) -> String {
    format!(
        "l'objet a changé depuis notre écriture (modification d'un tiers, ou effet d'une autre écriture comme le renommage d'un alias ?) : champ(s) {}",
        fields.join(", ")
    )
}

/// Défait l'effet net d'un groupe de mutations sur un même objet (ordre chronologique).
pub(crate) async fn undo_group(ctx: &UndoContext<'_>, group: &[&Mutation]) -> Undo {
    let (api, redactor) = (ctx.api, ctx.redactor);
    let keep = || group.iter().map(|m| (*m).clone()).collect::<Vec<_>>();
    let err = |what: &str, e: ApiError, residual: Vec<Mutation>| {
        let retry = is_refusal(&e);
        let unknown = if e.is_indeterminate() { " (issue inconnue)" } else { "" };
        Undo { retry, ..failed(format!("{what} : {}{unknown}", redactor.redact_error(e)), residual) }
    };
    let (Some(first), Some(last)) = (group.first(), group.last()) else {
        return ok(None, None);
    };
    let spec = first.spec;
    let Some(uuid) = first.uuid.clone() else {
        return undo_unknown_create(ctx, first, keep(), &err).await;
    };
    let all_certain = group.iter().all(|m| m.certain);
    let skip = linked_by_us(spec, ctx.wrote);
    match first.action {
        WriteAction::Create => {
            if last.action == WriteAction::Delete && all_certain {
                return ok(Some("créé puis supprimé par nous : rien à défaire".into()), None);
            }
            match check_object(api, &uuid, group, &skip, true, None).await {
                Check::Same => delete_created(api, spec, &uuid, keep(), &err).await,
                Check::Missing => ok(Some("objet créé déjà absent".into()), None),
                Check::Changed(fields) => failed(
                    format!(
                        "non supprimé : {} ; le supprimer explicitement (delete) s'il ne sert à personne",
                        changed_note(&fields)
                    ),
                    keep(),
                ),
                Check::Unreadable(why) => failed(format!("non supprimé : {why} ; relancer le rollback"), keep()),
            }
        }
        WriteAction::Update | WriteAction::Toggle => {
            let Some(pre) = first_preimage(group) else {
                return failed("pre-image absente : rien à rejouer".into(), keep());
            };
            let note = kept_note(group);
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
                    return with_note(recreate(ctx, spec, &uuid, &pre, last, keep()).await, note);
                }
            } else if !lost.is_empty() && only_secrets_sent(spec, group) {
                return failed(secrets_note(&lost), vec![]);
            }
            match check_object(api, &uuid, group, &skip, false, Some(&pre)).await {
                Check::Same => {}
                Check::Missing => return failed("non restauré : objet introuvable".into(), keep()),
                Check::Changed(fields) => {
                    return failed(
                        format!("non restauré : {} ; vérifier et corriger à la main", changed_note(&fields)),
                        keep(),
                    );
                }
                Check::Unreadable(why) => {
                    return failed(format!("non restauré : {why} ; relancer le rollback"), keep());
                }
            }
            let p = match path(spec, CrudVerb::Set).and_then(|p| if spec.singleton { Ok(p) } else { p.arg(&uuid) }) {
                Ok(p) => p,
                Err(e) => return err("restauration", e, keep()),
            };
            let body = write_body(spec, &pre, &[]);
            let done = match api.post(&p, Some(&body)).await {
                Ok(_) => Ok(()),
                // Réponse perdue : l'état visé est-il en place ?
                Err(e) if e.is_indeterminate() => {
                    let wanted = sent_of(spec, &body);
                    match settle(|| verify_update(api, spec, &uuid, &wanted, &Value::Null)).await {
                        Verified::Applied(_) => Ok(()),
                        _ => Err(e),
                    }
                }
                Err(e) => Err(e),
            };
            match done {
                Ok(()) if lost.is_empty() => ok(note, None),
                Ok(()) => with_note(failed(format!("autres champs restaurés ; {}", secrets_note(&lost)), vec![]), note),
                Err(e) => err("restauration de l'ancienne valeur", e, keep()),
            }
        }
        WriteAction::Delete => {
            let Some(pre) = first.preimage.as_ref().map(|p| p.value().clone()) else {
                return failed("pre-image absente : rien à rejouer".into(), keep());
            };
            // Une recréation déjà tentée (`attempted`) prouve que l'objet d'origine avait disparu.
            if first.recreated.is_none() && first.attempted.is_none() && !first.certain {
                match fetch_raw(api, spec, &uuid).await {
                    Ok(Some(_)) => return ok(Some("objet jamais supprimé".into()), None),
                    Ok(None) => {}
                    // Présence inconnue : recréer pourrait dupliquer l'objet ; la mutation reste à défaire.
                    Err(e) => return err(UNKNOWN_DELETE_UNREADABLE, e, keep()),
                }
            }
            recreate(ctx, spec, &uuid, &pre, first, keep()).await
        }
    }
}

/// Refus certain d'OPNsense (validation, objet référencé) : rien n'a été fait.
fn is_refusal(e: &ApiError) -> bool {
    matches!(e, ApiError::Rejected { .. } | ApiError::Http { .. }) && !e.is_indeterminate()
}

/// Champs d'un corps d'écriture.
fn sent_of(spec: &KindSpec, body: &Value) -> Map<String, Value> {
    let key = spec.crud.as_ref().map_or("item", |c| c.body_key.as_str());
    body.get(key).and_then(Value::as_object).cloned().unwrap_or_default()
}

/// Création d'issue inconnue : l'objet a pu apparaître depuis. Retrouvé (nos valeurs, absent avant l'envoi) : supprimé ;
/// toujours absent : rien à défaire ; impossible à identifier : laissé à l'humain.
async fn undo_unknown_create(
    ctx: &UndoContext<'_>,
    create: &Mutation,
    keep: Vec<Mutation>,
    err: &impl Fn(&str, ApiError, Vec<Mutation>) -> Undo,
) -> Undo {
    let by_hand = "vérifier la collection et supprimer à la main";
    let (Some(known), Some(Value::Object(sent))) = (&create.known, create.sent.as_ref().map(Preimage::value)) else {
        return failed(format!("création d'issue inconnue, uuid introuvable : {by_hand}"), keep);
    };
    match verify_create(ctx.api, create.spec, &ctx.known(known), sent).await {
        Verified::Applied(Some(u)) => delete_created(ctx.api, create.spec, &u, keep, err).await,
        Verified::NotApplied => {
            ok(Some("création d'issue inconnue, toujours absente de la collection : rien à défaire".into()), None)
        }
        Verified::Applied(None) => failed(format!("création d'issue inconnue, uuid introuvable : {by_hand}"), keep),
        Verified::Unknown(why) => {
            failed(format!("création d'issue inconnue, objet non identifié ({why}) : {by_hand}"), keep)
        }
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
        Err(e) if e.is_indeterminate() => match settle(|| verify_delete(api, spec, uuid)).await {
            Verified::Applied(_) => ok(Some("réponse perdue, suppression confirmée par relecture".into()), None),
            _ => err("suppression de l'objet créé", e, keep),
        },
        Err(e) => err("suppression de l'objet créé", e, keep),
    }
}

/// Recréation en échec.
struct AddError {
    detail: String,
    /// Issue inconnue : uuid présents avant l'envoi.
    attempted: Option<BTreeSet<String>>,
    retry: bool,
}

/// `add_*` d'une pre-image, au plus une fois : si une recréation précédente a perdu sa réponse (`attempted`), ou si
/// celle-ci la perd, l'objet est cherché parmi les nouveaux avant toute autre création.
async fn add_once(
    ctx: &UndoContext<'_>,
    spec: &'static KindSpec,
    body: &Value,
    attempted: Option<&BTreeSet<String>>,
) -> Result<String, AddError> {
    let api = ctx.api;
    let stop = |detail: String, attempted: Option<BTreeSet<String>>| AddError { detail, attempted, retry: false };
    let sent = sent_of(spec, body);
    if let Some(before) = attempted {
        match verify_create(api, spec, &ctx.known(before), &sent).await {
            Verified::Applied(Some(u)) => return Ok(u),
            Verified::NotApplied => {}
            Verified::Applied(None) => {
                return Err(stop("recréation précédente faite, uuid introuvable".into(), Some(before.clone())));
            }
            Verified::Unknown(why) => {
                return Err(stop(
                    format!("recréation précédente d'issue inconnue, non relancée (doublon possible) : {why}"),
                    Some(before.clone()),
                ));
            }
        }
    }
    // Sans la liste des objets présents, une réponse perdue ne pourrait plus être vérifiée : rien n'est envoyé.
    let before: BTreeSet<String> = match fetch_collection(api, spec).await {
        Ok(rows) => rows.iter().filter_map(|r| r.get("uuid").and_then(Value::as_str)).map(str::to_owned).collect(),
        Err(e) => {
            let why = ctx.redactor.redact_text(&e.to_string());
            return Err(stop(format!("collection illisible, rien n'est envoyé ({why})"), attempted.cloned()));
        }
    };
    let p = path(spec, CrudVerb::Add).map_err(|e| stop(ctx.redactor.redact_error(e).to_string(), None))?;
    let lost = match api.post(&p, Some(body)).await {
        Ok(resp) => match resp.get("uuid").and_then(Value::as_str) {
            Some(u) => return Ok(u.to_owned()),
            None => "uuid non renvoyé".to_owned(),
        },
        Err(e) if e.is_indeterminate() => format!("{} (issue inconnue)", ctx.redactor.redact_error(e)),
        Err(e) => {
            let retry = is_refusal(&e);
            return Err(AddError { detail: ctx.redactor.redact_error(e).to_string(), attempted: None, retry });
        }
    };
    let known = ctx.known(&before);
    match settle(|| verify_create(api, spec, &known, &sent)).await {
        Verified::Applied(Some(u)) => Ok(u),
        _ => Err(stop(lost, Some(before))),
    }
}

/// Recrée un objet supprimé (sauf s'il l'a déjà été : `recreated`) puis ses objets rattachés. En cas d'échec
/// partiel, la mutation résiduelle porte le nouvel uuid et les seuls objets rattachés restant à recréer.
async fn recreate(
    ctx: &UndoContext<'_>,
    spec: &'static KindSpec,
    old_uuid: &str,
    pre: &Value,
    delete: &Mutation,
    mut keep: Vec<Mutation>,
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
        None => match add_once(ctx, spec, &write_body(spec, pre, &[]), delete.attempted.as_ref()).await {
            Ok(u) => u,
            Err(e) => {
                if let Some(d) = keep.last_mut() {
                    d.attempted = e.attempted;
                }
                return Undo {
                    retry: e.retry,
                    ..failed(format!("recréation de l'objet supprimé : {}", e.detail), keep)
                };
            }
        },
    };
    let (failures, remaining, mut renamed) = readd_children(ctx, &delete.cascade, &new_uuid).await;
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
    residual.attempted = None;
    residual.cascade = remaining;
    let detail = format!("objet recréé, mais : {}{secret}", failures.join(" ; "));
    let mut undo = failed(detail, vec![residual]);
    undo.step.new_uuid = Some(new_uuid);
    undo.renamed = renamed;
    undo
}

/// Recrée les objets rattachés ; renvoie les échecs, les objets restant à recréer et les nouveaux uuid connus.
async fn readd_children(
    ctx: &UndoContext<'_>,
    children: &[CascadeChild],
    parent: &str,
) -> (Vec<String>, Vec<CascadeChild>, Vec<Renamed>) {
    let mut failures = Vec::new();
    let mut remaining = Vec::new();
    let mut renamed: Vec<Renamed> = Vec::new();
    for c in children {
        // Deux rattachés identiques ne se confondent pas : ceux déjà recréés sont à nous.
        let ours = ctx.ours.iter().cloned().chain(renamed.iter().map(|r| r.new.clone())).collect();
        let ctx = UndoContext { ours: &ours, ..*ctx };
        let body = write_body(c.spec, c.preimage.value(), &[(c.parent_field, parent)]);
        match add_once(&ctx, c.spec, &body, c.attempted.as_ref()).await {
            Ok(new) => renamed.push(Renamed { spec: c.spec, old: c.uuid.clone(), new }),
            Err(e) => {
                failures.push(format!("{} {} non recréé ({})", c.spec.id, c.uuid, e.detail));
                remaining.push(CascadeChild { attempted: e.attempted, ..c.clone() });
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

    /// Créer S, créer R qui le référence, puis modifier S : R est supprimé avant S.
    #[test]
    fn created_objects_are_undone_in_reverse_order_of_creation() {
        let ms = vec![
            m(WriteAction::Create, "s"),
            m(WriteAction::Create, "r"),
            m(WriteAction::Update, "x"),
            m(WriteAction::Update, "s"),
        ];
        assert_eq!(plan(&ms), vec![vec![2], vec![1], vec![0, 3]]);
    }

    /// Un uuid n'est remplacé que comme élément entier : clé d'un select, valeur ou élément d'une liste.
    #[test]
    fn recreated_uuids_are_followed_in_remaining_preimages() {
        let spec = KindId::of("kea.reservation").spec();
        let mut mu = m(WriteAction::Delete, "r");
        mu.preimage = Some(Preimage::new(json!({
            "subnet": {"other": {"value": "a", "selected": 0}, "old": {"value": "b", "selected": 1}},
            "list": "x,old", "lines": "old\ny", "description": "voir old", "name": "older",
        })));
        mu.follow(&[Renamed { spec, old: "old".into(), new: "new".into() }]);
        assert_eq!(
            mu.preimage.as_ref().unwrap().value(),
            &json!({
                "subnet": {"other": {"value": "a", "selected": 0}, "new": {"value": "b", "selected": 1}},
                "list": "x,new", "lines": "new\ny", "description": "voir old", "name": "older",
            })
        );
        assert_eq!(mu.uuid.as_deref(), Some("r"), "écriture d'un autre objet");
        mu.follow(&[Renamed { spec, old: "r".into(), new: "r2".into() }]);
        assert_eq!(mu.uuid.as_deref(), Some("r2"));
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
