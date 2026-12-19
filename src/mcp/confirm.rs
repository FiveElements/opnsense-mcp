use std::time::Duration;

use async_trait::async_trait;
use rmcp::{Peer, RoleServer, elicit_safe, schemars, service::ElicitationError};
use serde::Deserialize;

use crate::app::{Confirmation, Confirmer};

/// Formulaire d'élicitation présenté à l'utilisateur.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[schemars(description = "Confirmation explicite de l'utilisateur")]
pub struct ConfirmForm {
    /// Cocher pour autoriser l'action décrite.
    pub confirm: bool,
}
elicit_safe!(ConfirmForm);

/// Confirmation demandée à l'humain via l'élicitation MCP. Une réponse d'agent ne peut pas s'y substituer.
pub struct PeerConfirmer {
    peer: Peer<RoleServer>,
    timeout: Duration,
}

impl PeerConfirmer {
    /// Délai maximal d'attente de la réponse de l'utilisateur.
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(45);

    pub fn new(peer: Peer<RoleServer>) -> Self {
        Self { peer, timeout: Self::DEFAULT_TIMEOUT }
    }
}

#[async_trait]
impl Confirmer for PeerConfirmer {
    async fn confirm(&self, message: &str) -> Confirmation {
        match self.peer.elicit_with_timeout::<ConfirmForm>(message, Some(self.timeout)).await {
            Ok(Some(ConfirmForm { confirm: true })) => Confirmation::Approved,
            Ok(_) | Err(ElicitationError::UserDeclined) | Err(ElicitationError::UserCancelled) => {
                Confirmation::Declined
            }
            Err(ElicitationError::CapabilityNotSupported) => {
                Confirmation::Unavailable("le client MCP ne supporte pas l'élicitation".into())
            }
            Err(e) => Confirmation::Unavailable(e.to_string()),
        }
    }
}
