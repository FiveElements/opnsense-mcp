//! Sûreté transactionnelle des écritures (inspirée de `mechubsec/rustopnsmcp`, MIT).
//!
//! OPNsense n'a ni configuration candidate ni point de retour : `add/set/del_*` écrivent `config.xml`
//! immédiatement, seul `apply` (reconfigure) charge le résultat dans le service. Un *changeset* regroupe les
//! écritures non appliquées d'une **cible d'apply** (ex. `kea/service/reconfigure`, partagé par
//! `kea.subnet` et `kea.reservation`) :
//! - la **sauvegarde de référence** (avant la première écriture, protégée de la rotation, avec sa révision
//!   OPNsense) ;
//! - l'**empreinte** de chaque collection touchée, prise avant sa première écriture ([`fingerprint`]) :
//!   à l'apply, la collection relue doit être celle de départ modifiée par nos seules mutations ;
//! - les **pre-images** : objet complet (brut, non masqué, en mémoire seulement, jamais journalisé) avant
//!   chaque update/delete, uuid créé après chaque create ; en cas d'échec, elles sont rejouées en ordre
//!   inverse ([`rollback`]) ;
//! - l'**image** de chaque objet relu juste après notre écriture ([`image`]) : un objet que nous avons touché puis
//!   qu'un tiers a changé est une dérive à l'apply, et n'est ni restauré ni supprimé par un rollback.
//!
//! Limite : une modification faite dans la GUI, enregistrée mais non appliquée **avant** notre première
//! écriture, fait partie de l'état de départ et sera chargée par l'apply ; elle est seulement signalée quand
//! l'historique des révisions montre une révision récente d'un autre compte que celui du MCP.
pub mod fingerprint;
pub(crate) mod image;
pub mod revisions;
mod rollback;
mod verify;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use serde::Serialize;
use serde_json::Value;

pub use fingerprint::{DriftItem, Snapshot};
pub(crate) use image::Image;
pub use revisions::ConfigDiff;
pub(crate) use rollback::{Renamed, UndoContext, plan, undo_group};
pub(crate) use verify::{
    Check, Verified, check_object, fetch_raw, not_as_sent, settle, verify_create, verify_delete, verify_toggle,
    verify_update,
};

use crate::{
    backup::{BackupRecord, ConfigRevision},
    domain::{kinds::KindSpec, overrides::LINKED_FIELDS},
};
use fingerprint::Expectations;

/// Objet complet tel qu'OPNsense le renvoyait avant notre écriture. Contient des secrets en clair : gardé en
/// mémoire seulement, jamais sérialisé ni journalisé (`Debug` masqué).
#[derive(Clone)]
pub(crate) struct Preimage(Value);

impl Preimage {
    pub(crate) fn new(v: Value) -> Self {
        Self(v)
    }
    pub(crate) fn value(&self) -> &Value {
        &self.0
    }
}

impl fmt::Debug for Preimage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Preimage(<masquée>)")
    }
}

/// Action d'écriture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteAction {
    Create,
    Update,
    Delete,
    Toggle,
}

impl WriteAction {
    pub fn as_str(self) -> &'static str {
        match self {
            WriteAction::Create => "create",
            WriteAction::Update => "update",
            WriteAction::Delete => "delete",
            WriteAction::Toggle => "toggle",
        }
    }
}

/// Objet supprimé en cascade avec son parent (ex. alias d'une surcharge d'hôte Unbound) : recréé après le
/// parent lors d'un rollback, rattaché au nouvel uuid du parent.
#[derive(Debug, Clone)]
pub(crate) struct CascadeChild {
    pub spec: &'static KindSpec,
    pub uuid: String,
    pub preimage: Preimage,
    pub parent_field: &'static str,
    /// Recréation envoyée dont la réponse a été perdue : uuid présents juste avant ([`Mutation::attempted`]).
    pub attempted: Option<BTreeSet<String>>,
}

/// Écriture enregistrée (réussie, ou d'issue inconnue) d'un changeset.
#[derive(Debug, Clone)]
pub(crate) struct Mutation {
    pub spec: &'static KindSpec,
    pub action: WriteAction,
    /// uuid visé, ou créé ; `None` pour une création d'issue inconnue.
    pub uuid: Option<String>,
    pub preimage: Option<Preimage>,
    pub cascade: Vec<CascadeChild>,
    /// `false` : écriture indéterminée (réponse perdue, relecture non concluante).
    pub certain: bool,
    /// Champs envoyés (update) : un rollback vérifie que l'objet porte encore nos valeurs avant de restaurer
    /// (sinon un tiers l'a modifié depuis). Peut contenir un secret : jamais sérialisé ni journalisé.
    pub sent: Option<Preimage>,
    /// toggle : état demandé (`None` = bascule).
    pub enabled: Option<bool>,
    /// Résumé masqué et neutralisé montré à l'humain (question d'apply, rollback).
    pub shown: String,
    /// delete : parent déjà recréé sous ce nouvel uuid par un rollback précédent ; seuls les objets rattachés de
    /// `cascade` restent à recréer (rollback idempotent).
    pub recreated: Option<String>,
    /// Rang de l'écriture dans le processus, toutes cibles confondues : ordre d'un rollback qui en couvre plusieurs.
    pub seq: u64,
    /// Valeurs enregistrées relues juste après l'écriture ; `None` : issue incertaine, suppression ou objet non relu
    /// (seuls les champs envoyés sont alors contrôlés).
    pub image: Option<Image>,
    /// Champs changés par un tiers entre notre écriture précédente de cet objet et celle-ci (valeurs dans `preimage`).
    pub foreign: Vec<String>,
    /// Ce que la relecture après écriture n'a pas pu établir (montré à l'humain avec l'écriture).
    pub unverified: Option<String>,
    /// Création d'issue inconnue : uuid présents juste avant l'envoi, pour la retrouver au rollback.
    pub known: Option<BTreeSet<String>>,
    /// delete : recréation envoyée par un rollback, réponse perdue et objet non retrouvé ; uuid présents juste avant.
    /// Le rollback suivant cherche l'objet avant d'en créer un second.
    pub attempted: Option<BTreeSet<String>>,
    /// Objets recréés sous un nouvel uuid depuis cette écriture ([`Self::follow`]).
    pub renames: Vec<Renamed>,
}

impl Mutation {
    pub(crate) fn new(spec: &'static KindSpec, action: WriteAction, uuid: Option<String>, certain: bool) -> Self {
        Self {
            spec,
            action,
            uuid,
            preimage: None,
            cascade: vec![],
            certain,
            sent: None,
            enabled: None,
            shown: String::new(),
            recreated: None,
            seq: 0,
            image: None,
            foreign: vec![],
            unverified: None,
            known: None,
            attempted: None,
            renames: vec![],
        }
    }
}

/// Écritures non appliquées d'une cible d'apply.
#[derive(Debug)]
pub(crate) struct Changeset {
    pub reference: BackupRecord,
    pub baselines: BTreeMap<&'static str, (&'static KindSpec, Snapshot)>,
    pub mutations: Vec<Mutation>,
    pub warnings: Vec<String>,
    /// Kinds écrits depuis l'ouverture, y compris par des écritures défaites depuis (elles ont pu changer les champs
    /// liés d'autres objets, voir `LINKED_FIELDS`).
    pub wrote: BTreeSet<&'static str>,
}

impl Changeset {
    pub(crate) fn new(reference: BackupRecord) -> Self {
        Self {
            reference,
            baselines: BTreeMap::new(),
            mutations: Vec::new(),
            warnings: Vec::new(),
            wrote: BTreeSet::new(),
        }
    }

    /// Ce que nos mutations autorisent à avoir changé dans la collection d'un type.
    pub(crate) fn expectations(&self, kind: &str) -> Expectations {
        let linked_writes = LINKED_FIELDS.iter().any(|l| l.kind == kind && self.wrote.contains(l.written_by));
        let mut exp = Expectations { linked_writes, ..Default::default() };
        for m in &self.mutations {
            for c in m.cascade.iter().filter(|c| c.spec.id == kind) {
                exp.deleted.insert(c.uuid.clone());
            }
            if m.spec.id != kind {
                continue;
            }
            match (m.action, &m.uuid) {
                // Réglages : l'empreinte a une ligne par champ ; nos champs sont ceux de la pre-image partielle.
                (WriteAction::Update, _) if m.spec.singleton => {
                    if let Some(Value::Object(pre)) = m.preimage.as_ref().map(Preimage::value) {
                        let mut fields = Vec::new();
                        crate::domain::item::leaves(pre, "", &mut fields);
                        exp.updated.extend(fields.into_iter().map(|(f, _)| f));
                    }
                }
                (WriteAction::Create | WriteAction::Delete, Some(u)) if !m.certain => {
                    exp.uncertain.insert(u.clone());
                }
                (WriteAction::Create, Some(u)) => {
                    exp.created.insert(u.clone());
                }
                (WriteAction::Create, None) => exp.unknown_creates += 1,
                (WriteAction::Update | WriteAction::Toggle, Some(u)) => {
                    exp.updated.insert(u.clone());
                }
                (WriteAction::Delete, Some(u)) => {
                    exp.deleted.insert(u.clone());
                    // Parent déjà recréé par un rollback partiel : le nouvel objet est le nôtre.
                    if let Some(n) = &m.recreated {
                        exp.created.insert(n.clone());
                    }
                }
                _ => {}
            }
        }
        // Créé puis supprimé par nous : ni l'un ni l'autre n'est attendu.
        let both: Vec<String> = exp.created.intersection(&exp.deleted).cloned().collect();
        for u in both {
            exp.created.remove(&u);
        }
        exp
    }

    pub(crate) fn kinds(&self) -> Vec<&'static str> {
        let mut kinds: Vec<&'static str> = self.mutations.iter().map(|m| m.spec.id.as_str()).collect();
        kinds.sort_unstable();
        kinds.dedup();
        kinds
    }

    pub(crate) fn report_mutations(&self) -> Vec<MutationReport> {
        self.mutations
            .iter()
            .map(|m| MutationReport {
                index: None,
                kind: m.spec.id.as_str(),
                action: m.action,
                uuid: m.uuid.clone(),
                status: if m.certain { MutationStatus::Succeeded } else { MutationStatus::Indeterminate },
                error: None,
                rollback: None,
            })
            .collect()
    }
}

/// État final d'un apply ou d'un lot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangesetState {
    /// Toutes les écritures sont faites et l'apply a réussi.
    Applied,
    /// Une écriture du lot a échoué : les précédentes ont été défaites (rollback complet) ; rien n'a été appliqué.
    Partial,
    /// Un rollback a échoué : `config.xml` est dans un état intermédiaire (voir la sauvegarde de référence).
    PartialRollbackFailed,
    /// L'apply a été refusé par OPNsense : les écritures ont été défaites, rien n'a été chargé.
    NotLoaded,
    /// La configuration a changé hors de ce processus depuis la première écriture : rien n'a été fait.
    RefusedStale,
    /// La réponse de l'apply a été perdue : il a pu avoir lieu. Rien n'est défait ni relancé.
    Indeterminate,
    /// Pare-feu rechargé mais API injoignable ensuite.
    ApiUnreachable,
    /// L'apply refusé a pu arrêter le service (reconfigure : arrêt, puis échec) et sa relance après le rollback a
    /// échoué (ou n'a pas été tentée) : le service est peut-être arrêté.
    ServiceMaybeStopped,
}

impl ChangesetState {
    pub fn as_str(self) -> &'static str {
        match self {
            ChangesetState::Applied => "applied",
            ChangesetState::Partial => "partial",
            ChangesetState::PartialRollbackFailed => "partial_rollback_failed",
            ChangesetState::NotLoaded => "not_loaded",
            ChangesetState::RefusedStale => "refused_stale",
            ChangesetState::Indeterminate => "indeterminate",
            ChangesetState::ApiUnreachable => "api_unreachable",
            ChangesetState::ServiceMaybeStopped => "service_maybe_stopped",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MutationStatus {
    Succeeded,
    Failed,
    NotAttempted,
    Indeterminate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackStatus {
    RolledBack,
    RollbackFailed,
}

/// Résultat du rejeu d'une pre-image.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RollbackStep {
    pub status: RollbackStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Objet supprimé puis recréé : OPNsense attribue un nouvel uuid.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_uuid: Option<String>,
}

/// Une mutation dans le compte rendu (sans aucune valeur d'objet).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MutationReport {
    /// Lot : rang de l'opération qui a fait cette écriture.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
    pub kind: &'static str,
    pub action: WriteAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    pub status: MutationStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rollback: Option<RollbackStep>,
}

/// Autre cible d'apply avec des écritures non appliquées.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PendingTarget {
    pub target: String,
    pub kinds: Vec<&'static str>,
    pub writes: usize,
    pub reference_backup: String,
}

/// Empreinte d'une collection gouvernée : au départ et relue.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FingerprintReport {
    pub kind: &'static str,
    pub baseline: String,
    pub current: String,
}

/// Compte rendu transactionnel d'un apply (succès ou échec) ou d'un lot.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ApplyReport {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub mutations: Vec<MutationReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub drift: Vec<DriftItem>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fingerprints: Vec<FingerprintReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pending_targets: Vec<PendingTarget>,
    /// Autres cibles dont les écritures en attente sont chargées par cet apply (rechargement de tout pf : règles,
    /// NAT, groupes et alias du pare-feu, quel que soit le module qui le déclenche).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub loaded_targets: Vec<PendingTarget>,
    /// Révisions enregistrées par un autre compte que celui du MCP depuis la sauvegarde de référence.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub foreign_revisions: Vec<ConfigRevision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_diff: Option<ConfigDiff>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl ApplyReport {
    pub fn is_empty(&self) -> bool {
        *self == ApplyReport::default()
    }
}

/// État d'arrivée après un rollback : `ok` si tout est défait, sinon `partial_rollback_failed`.
pub(crate) fn state_after_rollback(steps: &[RollbackStep], ok: ChangesetState) -> ChangesetState {
    if steps.iter().all(|s| s.status == RollbackStatus::RolledBack) {
        ok
    } else {
        ChangesetState::PartialRollbackFailed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preimage_never_shows_its_content() {
        let p = Preimage::new(serde_json::json!({"psk": "TOPSECRET"}));
        assert_eq!(format!("{p:?}"), "Preimage(<masquée>)");
        let mut m = Mutation::new(
            crate::domain::kinds::KindId::of("wireguard.client").spec(),
            WriteAction::Update,
            Some("u".into()),
            true,
        );
        m.preimage = Some(p);
        m.sent = Some(Preimage::new(serde_json::json!({"psk": "NEWSECRET"})));
        assert!(!format!("{m:?}").contains("TOPSECRET") && !format!("{m:?}").contains("NEWSECRET"));
        assert_eq!(
            serde_json::to_value(MutationReport {
                index: None,
                kind: "k",
                action: WriteAction::Toggle,
                uuid: None,
                status: MutationStatus::NotAttempted,
                error: None,
                rollback: None,
            })
            .unwrap(),
            serde_json::json!({"kind": "k", "action": "toggle", "status": "not_attempted"})
        );
    }
}
