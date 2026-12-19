//! Notifications et événements MCP : progression, journal, abonnements aux resources.
//!
//! - [`notify`] : `notifications/progress` et `notifications/message` d'une requête (apply, suppression…).
//! - [`watch`] : sonde périodique des resources observables (OPNsense n'émet aucun événement).
//! - Ici : branchement sur le protocole — `resources/subscribe`/`unsubscribe` et `logging/setLevel`
//!   (sessions ≤ 2025-11-25), `subscriptions/listen` (2026-07-28), et état propre à chaque session.
pub mod notify;
pub mod watch;

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use async_trait::async_trait;
use rmcp::{
    ErrorData as McpError, Peer, RoleServer,
    model::{JsonObject, ResourceUpdatedNotificationParam, ServerCapabilities, SubscriptionFilter},
    service::{RequestContext, SubscriptionContext, SubscriptionSink},
};
use serde_json::{Value, json};

pub use self::notify::McpProgress;
use self::watch::{Snapshot, UpdateSink, WatchGuard, Watcher};
use super::{OpnsenseMcp, resources};
use crate::{app::OpnsenseService, domain::redact::Redactor};

#[allow(deprecated)]
type LogLevel = rmcp::model::LoggingLevel;

/// Lecture des resources observables via la couche applicative (contenu déjà masqué).
struct ServiceSnapshot(Arc<OpnsenseService>);

#[async_trait]
impl Snapshot for ServiceSnapshot {
    async fn snapshot(&self, uri: &str) -> Result<Value, String> {
        match resources::read(&self.0, uri).await {
            Some(r) => r.map_err(|e| e.to_string()),
            None => Err(format!("resource inconnue {uri}")),
        }
    }
}

/// État propre à une session MCP : niveau de journal et abonnements `resources/subscribe`.
/// Libéré avec la session : ses abonnements sont alors retirés (et les sondes devenues inutiles arrêtées).
#[derive(Default)]
struct Session {
    log_level: Mutex<Option<LogLevel>>,
    subscriptions: Mutex<HashMap<String, WatchGuard>>,
}

/// Événements d'un serveur : registre des sondes (partagé entre sessions) et état de session.
#[derive(Clone)]
pub(crate) struct Events {
    watcher: Watcher,
    source: Arc<dyn Snapshot>,
    session: Arc<Session>,
    redactor: Redactor,
}

impl Events {
    pub(crate) fn new(svc: Arc<OpnsenseService>) -> Self {
        let redactor = Redactor::new(svc.policy().redact_pubkeys);
        let source: Arc<dyn Snapshot> = Arc::new(ServiceSnapshot(svc));
        Self { watcher: Watcher::new(source.clone(), watch::DEFAULT_POLL), source, session: Arc::default(), redactor }
    }

    fn with_interval(self, interval: Duration) -> Self {
        Self { watcher: Watcher::new(self.source.clone(), interval), ..self }
    }

    fn for_session(&self) -> Self {
        Self { session: Arc::default(), ..self.clone() }
    }

    fn session_level(&self) -> Option<LogLevel> {
        *self.session.log_level.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn subscriptions(&self) -> std::sync::MutexGuard<'_, HashMap<String, WatchGuard>> {
        self.session.subscriptions.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// `resources/updated` vers une session ≤ 2025-11-25.
struct PeerSink(Peer<RoleServer>);

#[async_trait]
impl UpdateSink for PeerSink {
    async fn updated(&self, uri: &str) -> bool {
        !self.0.is_transport_closed()
            && self.0.notify_resource_updated(ResourceUpdatedNotificationParam::new(uri)).await.is_ok()
    }
}

/// `resources/updated` sur le flux d'un `subscriptions/listen` (2026-07-28).
struct ListenSink(SubscriptionSink);

#[async_trait]
impl UpdateSink for ListenSink {
    async fn updated(&self, uri: &str) -> bool {
        self.0.notify_resource_updated(uri).await.is_ok()
    }
}

fn not_watchable(uri: &str) -> McpError {
    McpError::invalid_params(
        "resource non observable (abonnement possible : opnsense://status/wireguard, opnsense://kea/leases, opnsense://status/services)",
        Some(json!({ "uri": uri, "watchable": watch::WATCHABLE })),
    )
}

/// Capacités liées aux événements : abonnement aux resources et journal MCP. `listChanged` n'est pas
/// déclaré : les listes d'outils, de prompts et de resources sont fixes.
#[allow(deprecated)]
pub(crate) fn capabilities(mut caps: ServerCapabilities) -> ServerCapabilities {
    if let Some(r) = caps.resources.as_mut() {
        r.subscribe = Some(true);
    }
    caps.logging = Some(JsonObject::new());
    caps
}

impl OpnsenseMcp {
    /// Intervalle des sondes d'abonnement (30 s par défaut ; la configuration impose au moins 10 s).
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.events = self.events.with_interval(interval);
        self
    }

    /// Intervalle effectif des sondes d'abonnement.
    pub fn poll_interval(&self) -> Duration {
        self.events.watcher.interval()
    }

    /// Instance pour une nouvelle session (HTTP) : registre des sondes partagé, état de session neuf.
    pub fn for_session(&self) -> Self {
        let mut session = self.clone();
        session.events = self.events.for_session();
        session
    }

    /// Observateur de progression et de journal pour la requête en cours.
    pub(crate) fn observer(&self, ctx: &RequestContext<RoleServer>) -> McpProgress {
        let level = ctx.meta.log_level().or_else(|| self.events.session_level());
        McpProgress::new(ctx.peer.clone(), ctx.meta.get_progress_token(), level, self.events.redactor)
    }

    /// `resources/subscribe` (≤ 2025-11-25). Idempotent.
    pub(crate) fn subscribe_resource(&self, uri: &str, peer: Peer<RoleServer>) -> Result<(), McpError> {
        let mut subs = self.events.subscriptions();
        if subs.contains_key(uri) {
            return Ok(());
        }
        let guard = self.events.watcher.subscribe(uri, Arc::new(PeerSink(peer))).ok_or_else(|| not_watchable(uri))?;
        subs.insert(uri.to_owned(), guard);
        tracing::debug!(%uri, "abonnement resources/subscribe");
        Ok(())
    }

    /// `resources/unsubscribe` (≤ 2025-11-25). Idempotent.
    pub(crate) fn unsubscribe_resource(&self, uri: &str) -> Result<(), McpError> {
        if !watch::is_watchable(uri) {
            return Err(not_watchable(uri));
        }
        // Libérer le garde retire l'abonné (et arrête la sonde s'il était le dernier).
        drop(self.events.subscriptions().remove(uri));
        Ok(())
    }

    /// `logging/setLevel` (≤ 2025-11-25) : niveau minimal des `notifications/message` de la session.
    pub(crate) fn set_log_level(&self, level: LogLevel) {
        *self.events.session.log_level.lock().unwrap_or_else(PoisonError::into_inner) = Some(level);
    }

    /// Filtre accepté pour `subscriptions/listen` : seules les resources observables ; jamais de `listChanged`
    /// (listes fixes).
    pub(crate) fn accepted_filter(requested: &SubscriptionFilter) -> SubscriptionFilter {
        let uris: Vec<String> =
            requested.resource_subscriptions.iter().flatten().filter(|u| watch::is_watchable(u)).cloned().collect();
        SubscriptionFilter::builder().resource_subscriptions(uris).build()
    }

    /// `subscriptions/listen` (2026-07-28) : sonde les resources acceptées jusqu'à l'annulation de la requête
    /// (ou la fin de la session).
    pub(crate) async fn listen_resources(&self, ctx: SubscriptionContext) -> Result<(), McpError> {
        let uris = ctx.accepted().resource_subscriptions.clone().unwrap_or_default();
        let sink = ctx.sink().clone();
        let guards: Vec<WatchGuard> =
            uris.iter().filter_map(|u| self.events.watcher.subscribe(u, Arc::new(ListenSink(sink.clone())))).collect();
        tracing::debug!(count = guards.len(), "abonnement subscriptions/listen");
        ctx.cancelled().await;
        drop(guards);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(deprecated)]
    fn sessions_share_pollers_but_not_log_level() {
        use crate::{app::ServicePolicy, backup::memory::MemoryBackupStore, opnsense::fake::FakeApi};
        let svc = OpnsenseService::new(
            Arc::new(FakeApi::new()),
            Arc::new(MemoryBackupStore::default()),
            ServicePolicy { allow_writes: false, redact_pubkeys: false },
        );
        let server = OpnsenseMcp::new(Arc::new(svc), false).with_poll_interval(Duration::from_secs(10));
        let (a, b) = (server.for_session(), server.for_session());
        a.set_log_level(LogLevel::Debug);
        assert_eq!(a.events.session_level(), Some(LogLevel::Debug));
        assert_eq!(b.events.session_level(), None, "niveau propre à la session");
        assert!(
            Arc::ptr_eq(&a.events.watcher.inner_for_tests(), &b.events.watcher.inner_for_tests()),
            "sondes partagées"
        );
        assert_eq!(b.poll_interval(), Duration::from_secs(10));
    }

    #[test]
    fn listen_filter_keeps_only_watchable_resources() {
        let requested = SubscriptionFilter::builder()
            .tools_list_changed()
            .resources_list_changed()
            .resource_subscriptions(["opnsense://kea/leases", "opnsense://kinds", "file:///etc/passwd"])
            .build();
        let accepted = OpnsenseMcp::accepted_filter(&requested);
        assert_eq!(accepted.resource_subscriptions, Some(vec!["opnsense://kea/leases".to_owned()]));
        assert_eq!(accepted.tools_list_changed, None, "listes fixes : pas de listChanged");
        assert_eq!(accepted.resources_list_changed, None);
    }

    #[test]
    #[allow(deprecated)]
    fn capabilities_declare_subscribe_and_logging_only() {
        let caps =
            capabilities(ServerCapabilities::builder().enable_tools().enable_resources().enable_prompts().build());
        let r = caps.resources.as_ref().unwrap_or_else(|| unreachable!());
        assert_eq!(r.subscribe, Some(true));
        assert_eq!(r.list_changed, None);
        assert!(caps.logging.is_some());
        assert_eq!(caps.tools.and_then(|t| t.list_changed), None);
    }
}
