//! Extension Tasks (SEP-2663, `io.modelcontextprotocol/tasks`) pour les opérations longues.
//!
//! Quand le client déclare l'extension, `apply` (rechargement + sonde de l'API pour le pare-feu, sauvegarde préalable),
//! `service_control`, `action` et `batch` (hors dry_run) ne bloquent plus l'appel : le serveur répond `CreateTaskResult`, le client suit la tâche par
//! `tasks/get` (et reçoit au mieux des `notifications/tasks`), puis lit le résultat final.
//!
//! La confirmation humaine se fait **dans** la tâche : statut `input_required` avec une élicitation « confirm »,
//! réponse par `tasks/update`. Un `tasks/cancel` reçu avant le premier effet (attente du verrou d'écriture, question,
//! ou juste après l'accord), avec ou sans confirmation à demander, vaut refus et la tâche finit `cancelled` ; une fois le premier effet produit, l'opération va à son terme (on
//! n'interrompt pas un rechargement ni un rollback à mi-chemin). L'opération tourne dans sa propre tâche tokio : ni
//! l'expiration de la tâche MCP (TTL) ni son abandon par le gestionnaire ne l'interrompent en section critique.
use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use rmcp::{
    Peer, RoleServer,
    model::{
        CallToolResult, CreateTaskResult, ServerNotification, TaskStatusNotification, TaskStatusNotificationParams,
    },
    task_manager::{TaskContext, TaskExit, TaskManager, TaskOptions},
};

use super::mrtr::{CONFIRMATION_TTL, confirmation_request, decision};
use crate::app::{Confirmation, Confirmer};

/// Durée de rétention d'une tâche (et délai maximal avant qu'une tâche non terminée soit déclarée en échec).
const TASK_TTL_MS: u64 = 10 * 60 * 1000;
/// Intervalle de sondage suggéré au client.
const POLL_INTERVAL_MS: u64 = 500;
/// Intervalle d'observation de l'état pour les notifications.
const WATCH_INTERVAL: Duration = Duration::from_millis(100);

/// Opération d'outil exécutée en tâche, avec le confirmeur à utiliser.
pub type TaskOperation =
    Box<dyn FnOnce(Arc<dyn Confirmer>) -> Pin<Box<dyn Future<Output = CallToolResult> + Send>> + Send>;

/// Réponse aux demandes de confirmation d'une tâche.
#[derive(Clone, Copy)]
enum Mode {
    /// Question à l'humain (`input_required` → `tasks/update`).
    Ask,
    /// Confirmations désactivées par l'utilisateur (`OPNSENSE_SKIP_CONFIRMATION`).
    Skip,
    /// Client sans élicitation : aucune confirmation possible, l'opération qui en demande une est refusée.
    NoElicitation,
}

/// Confirmeur d'une tâche, relié à son annulation dans tous les modes : une opération sans question (update ordinaire,
/// confirmations désactivées) s'annule aussi tant qu'elle n'a rien fait.
pub struct TaskConfirmer {
    ctx: TaskContext,
    mode: Mode,
    seq: AtomicUsize,
    cancelled: Arc<AtomicBool>,
}

impl TaskConfirmer {
    fn new(ctx: TaskContext, skip_confirmation: bool, can_elicit: bool, cancelled: Arc<AtomicBool>) -> Self {
        let mode = match (skip_confirmation, can_elicit) {
            (true, _) => Mode::Skip,
            (false, true) => Mode::Ask,
            (false, false) => Mode::NoElicitation,
        };
        Self { ctx, mode, seq: AtomicUsize::new(0), cancelled }
    }
}

#[async_trait]
impl Confirmer for TaskConfirmer {
    async fn confirm(&self, message: &str) -> Confirmation {
        if self.ctx.is_cancel_requested() {
            self.cancelled.store(true, Ordering::SeqCst);
            return Confirmation::Declined;
        }
        match self.mode {
            Mode::Ask => {}
            Mode::Skip => return Confirmation::Approved,
            Mode::NoElicitation => {
                return Confirmation::Unavailable("le client MCP ne déclare pas l'élicitation".into());
            }
        }
        let request = match confirmation_request(message) {
            Ok(r) => r,
            Err(e) => return Confirmation::Unavailable(format!("formulaire de confirmation invalide ({e})")),
        };
        // Clés uniques sur la vie de la tâche (exigence SEP-2663).
        let key = format!("confirm-{}", self.seq.fetch_add(1, Ordering::SeqCst));
        self.ctx.set_status_message("en attente de la confirmation de l'utilisateur");
        let answer = tokio::time::timeout(CONFIRMATION_TTL, self.ctx.request_input(key, request)).await;
        self.ctx.set_status_message("en cours");
        match answer {
            Ok(Ok(response)) => decision(Some(&response)),
            Ok(Err(_)) => {
                self.cancelled.store(true, Ordering::SeqCst);
                Confirmation::Declined
            }
            Err(_) => Confirmation::TimedOut { secs: CONFIRMATION_TTL.as_secs() },
        }
    }

    fn is_cancelled(&self) -> bool {
        let cancelled = self.ctx.is_cancel_requested();
        if cancelled {
            self.cancelled.store(true, Ordering::SeqCst);
        }
        cancelled
    }
}

/// Lance `op` en tâche et renvoie la réponse `CreateTaskResult`.
pub fn spawn(
    tasks: &TaskManager,
    peer: Peer<RoleServer>,
    skip_confirmation: bool,
    can_elicit: bool,
    label: &str,
    op: TaskOperation,
) -> CreateTaskResult {
    let options = TaskOptions::new()
        .with_ttl_ms(TASK_TTL_MS)
        .with_poll_interval_ms(POLL_INTERVAL_MS)
        .with_status_message(format!("{label} : démarrage"));
    let task = tasks.spawn(options, move |ctx| {
        let cancelled = Arc::new(AtomicBool::new(false));
        let confirmer = Arc::new(TaskConfirmer::new(ctx, skip_confirmation, can_elicit, cancelled.clone()));
        let fut = detached(op(confirmer));
        Box::pin(async move {
            let result = fut.await;
            if cancelled.load(Ordering::SeqCst) { Err(TaskExit::Cancelled) } else { Ok(result) }
        })
    });
    watch(tasks.clone(), peer, task.task_id.clone());
    CreateTaskResult::new(task)
}

/// Exécute `fut` dans sa propre tâche tokio : si le futur renvoyé est abandonné (TTL de la tâche MCP dépassé,
/// `sweep_expired` de rmcp), l'opération continue jusqu'à son terme (apply, sonde, rollback) au lieu d'être coupée
/// entre deux écritures. Son résultat est alors perdu, mais le changeset et le verrou d'écriture restent cohérents.
/// Un panic de l'opération est rendu en erreur générique (`interrupted`, `indeterminate`) : son message n'est que
/// journalisé.
fn detached(
    fut: Pin<Box<dyn Future<Output = CallToolResult> + Send>>,
) -> impl Future<Output = CallToolResult> + Send + 'static {
    let handle = tokio::spawn(fut);
    async move {
        match handle.await {
            Ok(result) => result,
            Err(e) => {
                tracing::error!(error = %e, "opération en tâche interrompue : erreur générique renvoyée au client");
                super::mrtr::tool_result::<serde_json::Value>(Err(crate::app::ServiceError::Interrupted))
            }
        }
    }
}

/// Notifie (au mieux) chaque changement de statut de la tâche : `notifications/tasks`.
///
/// rmcp 3.16 ne route pas ces notifications par `subscriptions/listen` (pas de filtre par tâche) : sur une session
/// (stdio, HTTP avec session) elles partent sur le flux du pair ; sans session (HTTP 2026-07-28), l'envoi échoue et le
/// client se contente de `tasks/get`. Le statut initial (`working`) n'est pas notifié : il est dans `CreateTaskResult`.
fn watch(tasks: TaskManager, peer: Peer<RoleServer>, task_id: String) {
    tokio::spawn(async move {
        let mut last = None;
        loop {
            let Ok(task) = tasks.get_task(&task_id) else { break };
            let status = task.status();
            let terminal = status.is_terminal();
            if last.is_some_and(|l| l != status) || (last.is_none() && status != rmcp::model::TaskStatus::Working) {
                let params = TaskStatusNotificationParams::from(task);
                let notification = ServerNotification::TaskStatusNotification(TaskStatusNotification::new(params));
                if peer.send_notification(notification).await.is_err() {
                    break;
                }
            }
            last = Some(status);
            if terminal {
                break;
            }
            tokio::time::sleep(WATCH_INTERVAL).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// L'abandon du futur de la tâche (TTL) n'interrompt pas l'opération en cours.
    #[tokio::test]
    async fn dropping_the_task_future_does_not_abort_the_operation() {
        let done = Arc::new(AtomicBool::new(false));
        let flag = done.clone();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let fut = detached(Box::pin(async move {
            let _ = started_tx.send(());
            tokio::time::sleep(Duration::from_millis(50)).await;
            flag.store(true, Ordering::SeqCst);
            CallToolResult::success(vec![])
        }));
        let outer = tokio::spawn(fut);
        started_rx.await.unwrap();
        outer.abort();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(done.load(Ordering::SeqCst), "l'opération a été coupée par l'abandon de la tâche");
    }

    /// `tasks/cancel` atteint l'opération même quand aucune question ne sera posée (confirmations désactivées, client sans
    /// élicitation) : l'attente du verrou s'arrête et la tâche finit `cancelled`.
    #[tokio::test]
    async fn cancelling_a_task_reaches_the_operation_without_any_question() {
        for (skip, can_elicit) in [(true, false), (true, true), (false, false)] {
            let tasks = TaskManager::new();
            let (tx, rx) = tokio::sync::oneshot::channel();
            let task = tasks.spawn(TaskOptions::new(), move |ctx| {
                let flag = Arc::new(AtomicBool::new(false));
                let confirmer = TaskConfirmer::new(ctx, skip, can_elicit, flag.clone());
                Box::pin(async move {
                    let before = confirmer.confirm("question").await;
                    confirmer.cancelled().await;
                    let after = confirmer.confirm("question").await;
                    let _ = tx.send((before, after, flag.load(Ordering::SeqCst)));
                    if flag.load(Ordering::SeqCst) {
                        Err(TaskExit::Cancelled)
                    } else {
                        Ok(CallToolResult::success(vec![]))
                    }
                })
            });
            tokio::time::sleep(Duration::from_millis(50)).await;
            tasks.cancel_task(&task.task_id).unwrap();
            let (before, after, cancelled) = tokio::time::timeout(Duration::from_secs(5), rx).await.unwrap().unwrap();
            assert_eq!(before == Confirmation::Approved, skip);
            assert_eq!(after, Confirmation::Declined);
            assert!(cancelled, "la tâche doit finir `cancelled`");
        }
    }

    /// Un panic dans l'opération est rendu en erreur d'outil, sans arrêter le serveur.
    #[tokio::test]
    async fn a_panicking_operation_ends_as_an_interrupted_tool_error() {
        let result = detached(Box::pin(async { panic!("panne simulée") })).await;
        assert_eq!(result.is_error, Some(true));
        let text = serde_json::to_string(&result).unwrap_or_default();
        assert!(text.contains("opération interrompue"), "{text}");
        assert!(!text.contains("panne simulée"), "message du panic transmis : {text}");
        let v = result.structured_content.unwrap_or_default();
        assert_eq!(
            (v["code"].clone(), v["indeterminate"].clone()),
            (serde_json::json!("interrupted"), serde_json::json!(true))
        );
    }

    /// Le profil release garde l'unwind : avec panic = "abort", le cas précédent tuerait le processus.
    #[test]
    fn release_profile_does_not_abort_on_panic() {
        let manifest = include_str!("../../Cargo.toml");
        let release = manifest.split("[profile.release]").nth(1).unwrap_or_default();
        let release = release.split("\n[").next().unwrap_or_default();
        assert!(!release.lines().any(|l| l.trim_start().starts_with("panic")), "{release}");
    }
}
