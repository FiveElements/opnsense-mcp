//! Observation des opérations longues (progression, événements notables), indépendante du protocole MCP.
//!
//! La couche `app` signale ses étapes à un [`ProgressSink`] ; l'adaptateur MCP le traduit en
//! `notifications/progress` et `notifications/message`. Les messages ne contiennent ni secret ni contenu de
//! `config.xml` (noms de types, chemins d'API, noms de fichiers de sauvegarde) ; l'adaptateur les repasse
//! malgré tout par le `Redactor` avant envoi.
use async_trait::async_trait;

/// Gravité d'un événement (sous-ensemble des niveaux syslog utilisés par l'application).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EventLevel {
    /// Étape normale (sauvegarde prise, sonde…).
    Info,
    /// Changement significatif (configuration appliquée, objet supprimé).
    Notice,
    /// Situation anormale mais non bloquante (API injoignable après rechargement…).
    Warning,
    /// Échec de l'opération.
    Error,
}

/// Reçoit la progression et les événements notables d'une opération. Toutes les méthodes ont une
/// implémentation vide : un observateur n'implémente que ce qui l'intéresse.
#[async_trait]
pub trait ProgressSink: Send + Sync {
    /// `done` étapes sur `total` sont terminées (`done` croît strictement d'un appel à l'autre).
    async fn progress(&self, _done: u32, _total: u32, _message: &str) {}

    /// Événement notable de l'opération en cours.
    async fn event(&self, _level: EventLevel, _message: &str) {}
}

/// Observateur par défaut : ignore tout.
pub struct NoProgress;

impl ProgressSink for NoProgress {}

/// Compteur d'étapes d'une opération : garantit une progression croissante et bornée par `total`.
pub(crate) struct Steps<'a> {
    sink: &'a dyn ProgressSink,
    done: u32,
    total: u32,
}

impl<'a> Steps<'a> {
    pub(crate) fn new(sink: &'a dyn ProgressSink, total: u32) -> Self {
        Self { sink, done: 0, total }
    }

    /// Termine une étape.
    pub(crate) async fn step(&mut self, message: &str) {
        self.done = (self.done + 1).min(self.total);
        self.sink.progress(self.done, self.total, message).await;
    }

    /// Termine l'opération (saute les étapes devenues inutiles, ex. sondes restantes).
    pub(crate) async fn finish(&mut self, message: &str) {
        if self.done < self.total {
            self.done = self.total;
            self.sink.progress(self.done, self.total, message).await;
        }
    }

    pub(crate) async fn event(&self, level: EventLevel, message: &str) {
        self.sink.event(level, message).await;
    }
}
