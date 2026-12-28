//! Sonde périodique des resources observables : OPNsense n'émet aucun événement, on compare donc
//! l'empreinte du contenu (déjà masqué) d'une lecture à l'autre.
//!
//! - Une sonde par URI, partagée par tous les abonnés (toutes sessions confondues), lancée au premier
//!   abonné et arrêtée (`CancellationToken`) au départ du dernier : aucune requête sans abonné.
//! - Première lecture = référence (pas de notification) ; ensuite une notification par changement.
//! - En cas d'erreur : retour arrière exponentiel (intervalle × 2^n, plafonné), sans notification.
//! - Un abonné dont la session est fermée est retiré à la première notification qui échoue.
use std::{
    collections::HashMap,
    hash::{DefaultHasher, Hash, Hasher},
    sync::{
        Arc, Mutex, PoisonError, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::domain::redact::Redactor;

/// Intervalle de sonde par défaut.
pub const DEFAULT_POLL: Duration = Duration::from_secs(30);
/// Plafond du retour arrière après des erreurs successives.
const MAX_BACKOFF: Duration = Duration::from_secs(15 * 60);

/// Resources dont les changements sont notifiés.
pub const WATCHABLE: &[&str] = &["opnsense://status/wireguard", "opnsense://kea/leases", "opnsense://status/services"];

/// Champs qui changent à chaque lecture sans changement d'état utile : exclus de l'empreinte.
/// - WireGuard : compteurs d'octets, et âge du dernier handshake, calculé par OPNsense à chaque lecture
///   (`time() - latest-handshake`) ; un nouveau handshake et un changement de `peer-status` restent notifiés ;
/// - Kea : renouvellement d'un bail existant (seuls un nouveau bail, une expiration ou un changement
///   d'adresse/nom/état sont notifiés).
const VOLATILE_KEYS: &[&str] =
    &["transfer-rx", "transfer-tx", "transfer_rx", "transfer_tx", "latest-handshake-age", "expire", "cltt"];

pub fn is_watchable(uri: &str) -> bool {
    WATCHABLE.contains(&uri)
}

/// Lecture d'une resource (contenu déjà masqué).
#[async_trait]
pub trait Snapshot: Send + Sync {
    async fn snapshot(&self, uri: &str) -> Result<Value, String>;
}

/// Destinataire des notifications de changement.
#[async_trait]
pub trait UpdateSink: Send + Sync {
    /// Signale la mise à jour de `uri` ; `false` si l'abonné a disparu (session fermée) et doit être retiré.
    async fn updated(&self, uri: &str) -> bool;
}

struct Topic {
    subscribers: HashMap<u64, Arc<dyn UpdateSink>>,
    poller: CancellationToken,
}

struct Inner {
    source: Arc<dyn Snapshot>,
    interval: Duration,
    root: CancellationToken,
    topics: Mutex<HashMap<String, Topic>>,
    next_id: AtomicU64,
}

impl Inner {
    fn topics(&self) -> std::sync::MutexGuard<'_, HashMap<String, Topic>> {
        self.topics.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Retire un abonné ; arrête la sonde de l'URI s'il était le dernier.
    fn remove(&self, uri: &str, id: u64) {
        let mut topics = self.topics();
        if let Some(topic) = topics.get_mut(uri) {
            topic.subscribers.remove(&id);
            if topic.subscribers.is_empty() {
                topic.poller.cancel();
                topics.remove(uri);
            }
        }
    }

    fn subscribers(&self, uri: &str) -> Vec<(u64, Arc<dyn UpdateSink>)> {
        self.topics()
            .get(uri)
            .map(|t| t.subscribers.iter().map(|(id, s)| (*id, s.clone())).collect())
            .unwrap_or_default()
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.root.cancel();
    }
}

/// Registre des abonnements et des sondes (clonable, partagé entre sessions).
#[derive(Clone)]
pub struct Watcher {
    inner: Arc<Inner>,
}

/// Abonnement actif ; le libérer désabonne (et arrête la sonde s'il était le dernier).
pub struct WatchGuard {
    inner: Weak<Inner>,
    uri: String,
    id: u64,
}

impl Drop for WatchGuard {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.upgrade() {
            inner.remove(&self.uri, self.id);
        }
    }
}

impl Watcher {
    pub fn new(source: Arc<dyn Snapshot>, interval: Duration) -> Self {
        Self {
            inner: Arc::new(Inner {
                source,
                interval,
                root: CancellationToken::new(),
                topics: Mutex::new(HashMap::new()),
                next_id: AtomicU64::new(1),
            }),
        }
    }

    pub fn interval(&self) -> Duration {
        self.inner.interval
    }

    /// Abonne `sink` aux changements de `uri` ; `None` si l'URI n'est pas observable.
    /// Doit être appelé dans un runtime tokio (la première souscription lance la sonde).
    pub fn subscribe(&self, uri: &str, sink: Arc<dyn UpdateSink>) -> Option<WatchGuard> {
        if !is_watchable(uri) {
            return None;
        }
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let mut topics = self.inner.topics();
        match topics.get_mut(uri) {
            Some(topic) => {
                topic.subscribers.insert(id, sink);
            }
            None => {
                let poller = self.inner.root.child_token();
                topics
                    .insert(uri.to_owned(), Topic { subscribers: HashMap::from([(id, sink)]), poller: poller.clone() });
                tokio::spawn(poll(Arc::downgrade(&self.inner), uri.to_owned(), poller));
            }
        }
        Some(WatchGuard { inner: Arc::downgrade(&self.inner), uri: uri.to_owned(), id })
    }

    #[cfg(test)]
    pub(crate) fn inner_for_tests(&self) -> Arc<impl Sized> {
        self.inner.clone()
    }

    /// Nombre de sondes actives (une par URI ayant au moins un abonné).
    #[cfg(test)]
    pub fn active_pollers(&self) -> usize {
        self.inner.topics().len()
    }
}

/// Délai avant la prochaine lecture après `failures` erreurs consécutives.
fn next_delay(interval: Duration, failures: u32) -> Duration {
    if failures == 0 {
        return interval;
    }
    let factor = 1u32 << failures.min(16);
    interval.saturating_mul(factor).min(MAX_BACKOFF.max(interval))
}

/// Empreinte du contenu, sans les champs volatils.
pub fn fingerprint(value: &Value) -> u64 {
    fn strip(v: &Value) -> Value {
        match v {
            Value::Object(m) => Value::Object(
                m.iter()
                    .filter(|(k, _)| !VOLATILE_KEYS.contains(&k.as_str()))
                    .map(|(k, v)| (k.clone(), strip(v)))
                    .collect(),
            ),
            Value::Array(a) => Value::Array(a.iter().map(strip).collect()),
            other => other.clone(),
        }
    }
    let mut h = DefaultHasher::new();
    // Clés triées : l'ordre des champs reçus n'est pas un changement.
    let mut stable = strip(value);
    stable.sort_all_objects();
    stable.to_string().hash(&mut h);
    h.finish()
}

async fn poll(inner: Weak<Inner>, uri: String, ct: CancellationToken) {
    let Some((source, interval)) = inner.upgrade().map(|i| (i.source.clone(), i.interval)) else { return };
    let redactor = Redactor::default();
    let mut last: Option<u64> = None;
    let mut failures: u32 = 0;
    tracing::debug!(%uri, ?interval, "sonde démarrée");
    loop {
        let read = tokio::select! {
            () = ct.cancelled() => break,
            r = source.snapshot(&uri) => r,
        };
        match read {
            Ok(value) => {
                failures = 0;
                let fp = fingerprint(&value);
                if last.is_some_and(|l| l != fp) {
                    notify_all(&inner, &uri).await;
                }
                last = Some(fp);
            }
            Err(e) => {
                failures = failures.saturating_add(1);
                tracing::debug!(%uri, failures, error = %redactor.redact_text(&e), "sonde en échec");
            }
        }
        let delay = next_delay(interval, failures);
        tokio::select! {
            () = ct.cancelled() => break,
            () = tokio::time::sleep(delay) => {}
        }
    }
    tracing::debug!(%uri, "sonde arrêtée");
}

async fn notify_all(inner: &Weak<Inner>, uri: &str) {
    let Some(subscribers) = inner.upgrade().map(|i| i.subscribers(uri)) else { return };
    for (id, sink) in subscribers {
        if !sink.updated(uri).await
            && let Some(i) = inner.upgrade()
        {
            i.remove(uri, id);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use std::sync::atomic::AtomicUsize;

    use serde_json::json;

    use super::*;

    /// Source programmable : renvoie la valeur courante, ou une erreur.
    struct Source {
        value: Mutex<Result<Value, String>>,
        reads: AtomicUsize,
    }

    impl Source {
        fn set(&self, v: Result<Value, String>) {
            *self.value.lock().unwrap() = v;
        }
        fn reads(&self) -> usize {
            self.reads.load(Ordering::SeqCst)
        }
    }

    impl Default for Source {
        fn default() -> Self {
            Self { value: Mutex::new(Ok(Value::Null)), reads: AtomicUsize::new(0) }
        }
    }

    #[async_trait]
    impl Snapshot for Source {
        async fn snapshot(&self, _uri: &str) -> Result<Value, String> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.value.lock().unwrap().clone()
        }
    }

    #[derive(Default)]
    struct Recorder {
        seen: Mutex<Vec<String>>,
        gone: std::sync::atomic::AtomicBool,
    }

    #[async_trait]
    impl UpdateSink for Recorder {
        async fn updated(&self, uri: &str) -> bool {
            self.seen.lock().unwrap().push(uri.to_owned());
            !self.gone.load(Ordering::SeqCst)
        }
    }

    const URI: &str = "opnsense://status/services";
    const STEP: Duration = Duration::from_secs(30);

    async fn tick() {
        // Laisse la sonde lire puis se rendormir (temps virtuel).
        tokio::time::sleep(STEP).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
    }

    #[test]
    fn fingerprint_ignores_counters_and_key_order() {
        let a = json!({"peers": [{"name": "p", "latest-handshake": 1, "transfer-rx": 10}]});
        let b = json!({"peers": [{"transfer-rx": 99, "latest-handshake": 1, "name": "p"}]});
        let c = json!({"peers": [{"name": "p", "latest-handshake": 2, "transfer-rx": 10}]});
        assert_eq!(fingerprint(&a), fingerprint(&b));
        assert_ne!(fingerprint(&a), fingerprint(&c), "un nouveau handshake est un changement");
        let lease = json!({"rows": [{"address": "10.0.0.2", "expire": 1}]});
        let renewed = json!({"rows": [{"address": "10.0.0.2", "expire": 2}]});
        assert_eq!(fingerprint(&lease), fingerprint(&renewed), "renouvellement ignoré");
    }

    /// Champs ajoutés par `Wireguard/Api/ServiceController::showAction` (26.7.11) : l'âge change à chaque sonde.
    #[test]
    fn wireguard_handshake_age_is_not_a_change() {
        let peer = |handshake: u64, age: u64, status: &str| {
            json!({"peers": [{"type": "peer", "if": "wg0", "name": "p", "latest-handshake": handshake,
                "latest-handshake-age": age, "latest-handshake-epoch": "2026-01-01 00:00:00", "peer-status": status}]})
        };
        let first = fingerprint(&peer(1_767_225_600, 12, "online"));
        assert_eq!(first, fingerprint(&peer(1_767_225_600, 42, "online")), "seul l'âge a changé");
        assert_ne!(first, fingerprint(&peer(1_767_225_600, 312, "stale")), "pair devenu inactif");
        assert_ne!(first, fingerprint(&peer(1_767_225_720, 5, "online")), "nouveau handshake");
    }

    #[test]
    fn backoff_is_exponential_and_capped() {
        assert_eq!(next_delay(STEP, 0), STEP);
        assert_eq!(next_delay(STEP, 1), STEP * 2);
        assert_eq!(next_delay(STEP, 3), STEP * 8);
        assert_eq!(next_delay(STEP, 30), MAX_BACKOFF);
        let long = Duration::from_secs(3600);
        assert_eq!(next_delay(long, 5), long, "jamais plus court que l'intervalle");
    }

    #[test]
    fn only_known_resources_are_watchable() {
        assert!(is_watchable("opnsense://kea/leases"));
        assert!(!is_watchable("opnsense://kinds"));
        assert!(!is_watchable("opnsense://status/system"));
    }

    #[tokio::test(start_paused = true)]
    async fn polls_only_while_subscribed_and_notifies_changes() {
        let source = Arc::new(Source::default());
        source.set(Ok(json!({"services": [{"name": "unbound", "running": true}]})));
        let watcher = Watcher::new(source.clone(), STEP);
        tick().await;
        assert_eq!(source.reads(), 0, "aucune sonde sans abonné");

        let rec = Arc::new(Recorder::default());
        let guard = watcher.subscribe(URI, rec.clone()).unwrap();
        assert_eq!(watcher.active_pollers(), 1);
        tick().await;
        assert!(rec.seen.lock().unwrap().is_empty(), "première lecture = référence");
        source.set(Ok(json!({"services": [{"name": "unbound", "running": false}]})));
        tick().await;
        assert_eq!(*rec.seen.lock().unwrap(), vec![URI.to_owned()]);
        tick().await;
        assert_eq!(rec.seen.lock().unwrap().len(), 1, "pas de changement, pas de notification");

        drop(guard);
        assert_eq!(watcher.active_pollers(), 0);
        let reads = source.reads();
        tick().await;
        tick().await;
        assert_eq!(source.reads(), reads, "sonde arrêtée au départ du dernier abonné");
    }

    #[tokio::test(start_paused = true)]
    async fn one_poller_per_uri_shared_by_subscribers() {
        let source = Arc::new(Source::default());
        let watcher = Watcher::new(source.clone(), STEP);
        let (a, b) = (Arc::new(Recorder::default()), Arc::new(Recorder::default()));
        let ga = watcher.subscribe(URI, a.clone()).unwrap();
        let _gb = watcher.subscribe(URI, b.clone()).unwrap();
        assert_eq!(watcher.active_pollers(), 1);
        tick().await;
        source.set(Ok(json!({"x": 1})));
        tick().await;
        assert_eq!(a.seen.lock().unwrap().len(), 1);
        assert_eq!(b.seen.lock().unwrap().len(), 1);
        drop(ga);
        assert_eq!(watcher.active_pollers(), 1, "b reste abonné");
        assert!(watcher.subscribe("opnsense://kinds", a).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn errors_back_off_without_notifying() {
        let source = Arc::new(Source::default());
        source.set(Err("connexion refusée".into()));
        let watcher = Watcher::new(source.clone(), STEP);
        let rec = Arc::new(Recorder::default());
        let _g = watcher.subscribe(URI, rec.clone()).unwrap();
        // Lectures attendues à t=0, 60 s (×2), 180 s (×4), 420 s (×8) : 4 en 7 minutes au lieu de 15.
        for _ in 0..15 {
            tick().await;
        }
        assert_eq!(source.reads(), 4, "retour arrière exponentiel");
        assert!(rec.seen.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn closed_sessions_are_dropped_and_stop_the_poller() {
        let source = Arc::new(Source::default());
        let watcher = Watcher::new(source.clone(), STEP);
        let rec = Arc::new(Recorder::default());
        rec.gone.store(true, Ordering::SeqCst);
        let _g = watcher.subscribe(URI, rec.clone()).unwrap();
        tick().await;
        source.set(Ok(json!({"x": 2})));
        tick().await;
        assert_eq!(rec.seen.lock().unwrap().len(), 1);
        assert_eq!(watcher.active_pollers(), 0, "abonné disparu retiré, sonde arrêtée");
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_watcher_cancels_pollers() {
        let source = Arc::new(Source::default());
        let watcher = Watcher::new(source.clone(), STEP);
        let g = watcher.subscribe(URI, Arc::new(Recorder::default())).unwrap();
        tick().await;
        drop(watcher);
        let reads = source.reads();
        tick().await;
        tick().await;
        assert_eq!(source.reads(), reads, "fin de session : sondes arrêtées");
        drop(g);
    }
}
