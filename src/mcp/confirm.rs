use std::time::Duration;

use async_trait::async_trait;
use rmcp::{
    Peer, RoleServer,
    model::{ElicitRequestParams, ElicitationSchema},
    service::ElicitationMode,
};
use serde_json::Value;

use crate::app::{Confirmation, Confirmer};

/// Formulaire de confirmation : **aucun champ**. Le bouton « Accepter » du client vaut accord, « Refuser » ou
/// « Annuler » valent refus. Un champ booléen requis s'affichait comme un champ texte « not set » et un Accept sans
/// le remplir était lu comme un refus, d'où une question reposée en boucle.
pub fn confirmation_schema() -> ElicitationSchema {
    ElicitationSchema::new(Default::default())
        .with_title("Confirmation")
        .with_description("Accepter pour autoriser l'opération décrite, Refuser ou Annuler pour l'abandonner.")
}

/// Lit une réponse d'élicitation (`ElicitResult`, élicitation directe, MRTR ou tâche) : `accept` vaut accord,
/// `decline`, `cancel` ou toute autre réponse valent refus. Seule exception : un client qui renverrait encore
/// explicitement `confirm: false` (ancien formulaire) refuse.
pub fn decision(response: Option<&Value>) -> Confirmation {
    let Some(r) = response else { return Confirmation::Declined };
    let accepted = r.get("action").and_then(Value::as_str) == Some("accept");
    let refused_field = r.get("content").and_then(|c| c.get("confirm")).is_some_and(|c| c != &Value::Bool(true));
    if accepted && !refused_field { Confirmation::Approved } else { Confirmation::Declined }
}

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
        if !self.peer.supported_elicitation_modes().contains(&ElicitationMode::Form) {
            return Confirmation::Unavailable("le client MCP ne supporte pas l'élicitation".into());
        }
        let params = ElicitRequestParams::FormElicitationParams {
            meta: None,
            message: message.to_owned(),
            requested_schema: confirmation_schema(),
        };
        match self.peer.create_elicitation_with_timeout(params, Some(self.timeout)).await {
            Ok(result) => decision(serde_json::to_value(&result).ok().as_ref()),
            Err(e) => Confirmation::Unavailable(e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// Accept sans contenu (formulaire sans champ) vaut accord : jamais de question reposée en boucle.
    #[test]
    fn accept_alone_approves_and_decline_or_cancel_refuse() {
        for ok in [
            json!({"action": "accept"}),
            json!({"action": "accept", "content": {}}),
            json!({"action": "accept", "content": {"confirm": true}}),
        ] {
            assert_eq!(decision(Some(&ok)), Confirmation::Approved, "{ok}");
        }
        for no in [
            json!({"action": "accept", "content": {"confirm": false}}),
            json!({"action": "accept", "content": {"confirm": "false"}}),
            json!({"action": "decline"}),
            json!({"action": "decline", "content": {"confirm": true}}),
            json!({"action": "cancel"}),
            json!({"action": "ACCEPT"}),
            json!("accept"),
            json!({}),
        ] {
            assert_eq!(decision(Some(&no)), Confirmation::Declined, "{no}");
        }
        assert_eq!(decision(None), Confirmation::Declined);
    }

    #[test]
    fn the_form_has_no_field_to_fill() {
        let v = serde_json::to_value(confirmation_schema()).unwrap_or_default();
        assert_eq!(v["type"], "object");
        assert_eq!(v["properties"], json!({}), "{v}");
        assert!(v.get("required").is_none(), "{v}");
    }
}
