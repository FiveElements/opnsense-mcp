//! Cycle de vie du serveur : opérations en cours (arrêt propre) et rattachement des tâches à leur session.
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use rmcp::{RoleServer, service::RequestContext};
use tokio::sync::Notify;

/// Compteur des appels d'outils qui peuvent écrire (écriture, apply, rollback, action, service) en cours d'exécution.
///
/// rmcp exécute chaque requête dans une tâche tokio détachée et ne l'attend que quelques secondes quand le transport se
/// ferme (5 s à la fin de stdin, 2 s sur un signal ; pas du tout pour une tâche SEP-2663) : sans ce compteur, la fin de
/// `main` détruirait le runtime au milieu d'un apply ou d'un rollback. L'arrêt attend qu'il revienne à zéro (voir
/// [`super::OpnsenseMcp::drain`]).
#[derive(Debug, Default)]
pub struct InFlight {
    count: AtomicUsize,
    idle: Notify,
}

/// Garde d'un appel en cours : décrémente le compteur à sa libération, même en cas de panique ou d'abandon.
#[derive(Debug)]
pub struct InFlightGuard(Arc<InFlight>);

impl InFlight {
    pub fn enter(self: &Arc<Self>) -> InFlightGuard {
        self.count.fetch_add(1, Ordering::SeqCst);
        InFlightGuard(self.clone())
    }

    pub fn count(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }

    /// Attend que plus aucun appel ne soit en cours, ou que `timeout` soit écoulé (`false`).
    pub async fn wait_idle(&self, timeout: Duration) -> bool {
        tokio::time::timeout(timeout, async {
            loop {
                let notified = self.idle.notified();
                if self.count() == 0 {
                    return;
                }
                notified.await;
            }
        })
        .await
        .is_ok()
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.0.count.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

/// Session (en-tête `Mcp-Session-Id` du transport HTTP) qui porte la requête ; `None` en stdio et en HTTP sans
/// session (2026-07-28), où le seul principal est le jeton porteur.
pub fn session_of(ctx: &RequestContext<RoleServer>) -> Option<String> {
    ctx.extensions
        .get::<axum::http::request::Parts>()
        .and_then(|p| p.headers.get("mcp-session-id"))
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// Propriétaire d'une nouvelle tâche, ou `None` si la requête ne peut pas en créer : en HTTP sans session
/// (2026-07-28), rien ne distingue deux clients porteurs du même jeton, et une tâche (confirmation comprise) serait
/// pilotable par chacun d'eux. L'opération s'exécute alors directement (confirmation MRTR dans la même requête).
/// `Some(None)` : transport sans HTTP (stdio), un seul pair ; `Some(Some(id))` : session HTTP créatrice.
pub fn task_owner(ctx: &RequestContext<RoleServer>) -> Option<Option<String>> {
    owner_from(ctx.extensions.get::<axum::http::request::Parts>())
}

fn owner_from(parts: Option<&axum::http::request::Parts>) -> Option<Option<String>> {
    match parts {
        None => Some(None),
        Some(p) => p.headers.get("mcp-session-id").and_then(|v| v.to_str().ok()).map(|s| Some(s.to_owned())),
    }
}

/// Propriétaire de chaque tâche (voir [`task_owner`]) : `tasks/get`, `tasks/update` (réponse à la confirmation)
/// et `tasks/cancel` ne sont acceptés que depuis la session qui l'a créée (sans session : depuis le seul pair stdio).
#[derive(Debug, Default, Clone)]
pub struct TaskOwners(Arc<Mutex<HashMap<String, Option<String>>>>);

impl TaskOwners {
    /// Enregistre le propriétaire ; `alive` élague les tâches que le gestionnaire ne connaît plus.
    pub fn record(&self, task_id: &str, owner: Option<String>, alive: impl Fn(&str) -> bool) {
        let mut owners = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        owners.retain(|id, _| alive(id));
        owners.insert(task_id.to_owned(), owner);
    }

    /// Tâches enregistrées (l'arrêt les annule, voir [`super::OpnsenseMcp::drain`]).
    pub fn task_ids(&self) -> Vec<String> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).keys().cloned().collect()
    }

    /// La session `requester` peut-elle agir sur la tâche ? Une tâche sans entrée est inconnue du gestionnaire, qui
    /// le dira lui-même.
    pub fn allows(&self, task_id: &str, requester: Option<&str>) -> bool {
        let owners = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        owners.get(task_id).is_none_or(|owner| owner.as_deref() == requester)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn wait_idle_waits_for_every_guard() {
        let inflight = Arc::new(InFlight::default());
        assert!(inflight.wait_idle(Duration::from_millis(10)).await, "rien en cours");
        let a = inflight.enter();
        let b = inflight.enter();
        assert!(!inflight.wait_idle(Duration::from_millis(20)).await, "délai écoulé");
        drop(a);
        let waiter = {
            let inflight = inflight.clone();
            tokio::spawn(async move { inflight.wait_idle(Duration::from_secs(5)).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiter.is_finished(), "un appel reste en cours");
        drop(b);
        assert!(waiter.await.unwrap());
        assert_eq!(inflight.count(), 0);
    }

    fn parts(session: Option<&str>) -> axum::http::request::Parts {
        let mut req = axum::http::Request::builder().uri("/mcp");
        if let Some(s) = session {
            req = req.header("Mcp-Session-Id", s);
        }
        req.body(()).unwrap().into_parts().0
    }

    #[test]
    fn task_owner_depends_on_the_transport() {
        assert_eq!(owner_from(None), Some(None), "stdio : un seul pair");
        assert_eq!(owner_from(Some(&parts(Some("A")))), Some(Some("A".into())), "session HTTP");
        assert_eq!(owner_from(Some(&parts(None))), None, "HTTP sans session : pas de tâche");
    }

    #[test]
    fn tasks_are_bound_to_their_session() {
        let owners = TaskOwners::default();
        owners.record("t1", Some("A".into()), |_| true);
        owners.record("t2", None, |_| true);
        assert!(owners.allows("t1", Some("A")));
        assert!(!owners.allows("t1", Some("B")), "autre session");
        assert!(!owners.allows("t1", None), "requête hors session");
        assert!(owners.allows("t2", None), "pair stdio");
        assert!(!owners.allows("t2", Some("B")), "tâche du pair stdio refusée à une session");
        assert!(owners.allows("t9", Some("B")), "inconnue : le gestionnaire répond");
        // Tâche oubliée par le gestionnaire : l'entrée est élaguée.
        owners.record("t3", Some("C".into()), |id| id != "t1");
        assert!(owners.allows("t1", Some("B")));
    }
}
