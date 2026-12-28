use std::time::Duration;

use async_trait::async_trait;

/// Délai de réponse de l'humain à une confirmation (élicitation directe, tâche) et durée de validité d'une demande
/// MRTR. Le verrou d'écriture, tenu pendant une question directe, s'attend plus longtemps (voir `LOCK_WAIT` du
/// service) : une écriture en attente n'échoue jamais en `busy` alors que la question qui la bloque court encore.
pub const CONFIRMATION_TTL: Duration = Duration::from_secs(120);

/// Intervalle d'observation de l'annulation pendant l'attente du verrou d'écriture.
const CANCEL_POLL: Duration = Duration::from_millis(100);

/// Réponse de l'utilisateur à une demande de confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confirmation {
    Approved,
    Declined,
    /// Le client ne sait pas demander (pas d'élicitation) ou la demande a échoué.
    Unavailable(String),
    /// Question posée, mais pas de réponse de l'humain dans le délai (`secs` secondes) : rien n'est fait.
    TimedOut {
        secs: u64,
    },
    /// La question est transmise à l'humain hors de cet appel (ex. MCP 2026-07-28 : résultat « input required ») :
    /// l'opération s'arrête **sans aucun effet** et sera rejouée avec la réponse. Un rejeu ne vaut accord que si
    /// l'adaptateur peut prouver que l'humain a approuvé exactement ce message.
    Deferred,
}

/// Demande une confirmation explicite **à l'utilisateur humain** (jamais à l'agent).
///
/// Contrat côté service : toute confirmation est demandée **avant** le moindre effet de bord (sauvegarde,
/// écriture, rechargement), de sorte qu'une réponse `Deferred` puisse interrompre l'opération sans rien laisser derrière.
#[async_trait]
pub trait Confirmer: Send + Sync {
    async fn confirm(&self, message: &str) -> Confirmation;

    /// La requête MCP qui porte l'opération a été annulée (`notifications/cancelled`, `tasks/cancel`) : vérifié avant
    /// d'attendre le verrou d'écriture, après l'accord et juste avant le premier effet ; une opération annulée ne fait
    /// rien.
    fn is_cancelled(&self) -> bool {
        false
    }

    /// Se termine quand [`Self::is_cancelled`] devient vrai (jamais sinon) : mis en concurrence avec l'attente du
    /// verrou d'écriture.
    async fn cancelled(&self) {
        while !self.is_cancelled() {
            tokio::time::sleep(CANCEL_POLL).await;
        }
    }
}

/// Confirmation désactivée par configuration utilisateur (`--skip-confirmation`).
pub struct AlwaysApprove;

#[async_trait]
impl Confirmer for AlwaysApprove {
    async fn confirm(&self, _message: &str) -> Confirmation {
        Confirmation::Approved
    }
}
