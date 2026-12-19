use async_trait::async_trait;

/// Réponse de l'utilisateur à une demande de confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confirmation {
    Approved,
    Declined,
    /// Le client ne sait pas demander (pas d'élicitation) ou n'a pas répondu à temps.
    Unavailable(String),
}

/// Demande une confirmation explicite **à l'utilisateur humain** (jamais à l'agent).
#[async_trait]
pub trait Confirmer: Send + Sync {
    async fn confirm(&self, message: &str) -> Confirmation;
}

/// Confirmation désactivée par configuration utilisateur (`--skip-confirmation`).
pub struct AlwaysApprove;

#[async_trait]
impl Confirmer for AlwaysApprove {
    async fn confirm(&self, _message: &str) -> Confirmation {
        Confirmation::Approved
    }
}
