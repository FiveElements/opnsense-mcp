//! Progression et journal MCP d'une requête : `notifications/progress` (si le client a fourni un
//! `progressToken`) et `notifications/message` (si le client a demandé un niveau de journal).
//!
//! Niveau effectif : `_meta.io.modelcontextprotocol/logLevel` de la requête (2026-07-28), sinon le niveau
//! fixé pour la session par `logging/setLevel` (≤ 2025-11-25). Sans l'un ni l'autre : aucun message
//! (la spécification 2026-07-28 l'interdit, et c'est un choix prudent pour les versions antérieures).
//! Tout texte passe par le [`Redactor`] avant envoi.
// Le journal MCP est déprécié par SEP-2577 (2026-07-28) mais reste dans la spécification ; rmcp marque
// donc ses types comme dépréciés.
#![allow(deprecated)]

use async_trait::async_trait;
use rmcp::{
    Peer, RoleServer,
    model::{LoggingLevel, LoggingMessageNotificationParam, ProgressNotificationParam, ProgressToken},
};
use serde_json::json;

use crate::{
    app::{EventLevel, ProgressSink},
    domain::redact::Redactor,
};

/// Nom du journal dans les `notifications/message`.
pub const LOGGER: &str = "opnsense-mcp";

/// Rang syslog (0 = debug … 7 = emergency) ; `LoggingLevel` n'est pas ordonné dans rmcp.
pub fn rank(level: LoggingLevel) -> u8 {
    match level {
        LoggingLevel::Debug => 0,
        LoggingLevel::Info => 1,
        LoggingLevel::Notice => 2,
        LoggingLevel::Warning => 3,
        LoggingLevel::Error => 4,
        LoggingLevel::Critical => 5,
        LoggingLevel::Alert => 6,
        LoggingLevel::Emergency => 7,
    }
}

pub fn to_logging(level: EventLevel) -> LoggingLevel {
    match level {
        EventLevel::Info => LoggingLevel::Info,
        EventLevel::Notice => LoggingLevel::Notice,
        EventLevel::Warning => LoggingLevel::Warning,
        EventLevel::Error => LoggingLevel::Error,
    }
}

/// Observateur d'une requête MCP.
pub struct McpProgress {
    peer: Peer<RoleServer>,
    token: Option<ProgressToken>,
    level: Option<LoggingLevel>,
    redactor: Redactor,
}

impl McpProgress {
    pub fn new(
        peer: Peer<RoleServer>,
        token: Option<ProgressToken>,
        level: Option<LoggingLevel>,
        redactor: Redactor,
    ) -> Self {
        Self { peer, token, level, redactor }
    }

    /// Le message de niveau `level` doit-il être envoyé ?
    pub fn wants(&self, level: LoggingLevel) -> bool {
        self.level.is_some_and(|min| rank(level) >= rank(min))
    }
}

#[async_trait]
impl ProgressSink for McpProgress {
    async fn progress(&self, done: u32, total: u32, message: &str) {
        let Some(token) = &self.token else { return };
        let param = ProgressNotificationParam::new(token.clone(), f64::from(done))
            .with_total(f64::from(total))
            .with_message(self.redactor.redact_text(message));
        if let Err(e) = self.peer.notify_progress(param).await {
            tracing::debug!(error = %e, "notification de progression non envoyée");
        }
    }

    async fn event(&self, level: EventLevel, message: &str) {
        let level = to_logging(level);
        if !self.wants(level) {
            return;
        }
        let param =
            LoggingMessageNotificationParam::new(level, json!(self.redactor.redact_text(message))).with_logger(LOGGER);
        if let Err(e) = self.peer.notify_logging_message(param).await {
            tracing::debug!(error = %e, "notification de journal non envoyée");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_are_ordered_like_syslog() {
        let all = [
            LoggingLevel::Debug,
            LoggingLevel::Info,
            LoggingLevel::Notice,
            LoggingLevel::Warning,
            LoggingLevel::Error,
            LoggingLevel::Critical,
            LoggingLevel::Alert,
            LoggingLevel::Emergency,
        ];
        assert!(all.windows(2).all(|w| rank(w[0]) < rank(w[1])));
        assert_eq!(to_logging(EventLevel::Warning), LoggingLevel::Warning);
        assert!(EventLevel::Info < EventLevel::Error);
    }
}
