//! Confirmations humaines en MCP 2026-07-28 : MRTR (SEP-2322, « multi round-trip request »).
//!
//! En 2026-07-28, le serveur ne peut plus envoyer de requête d'élicitation au client. Une opération à confirmer
//! répond donc `InputRequiredResult` (une élicitation « confirm » + un `requestState`) ; le client fait répondre
//! l'humain puis **rejoue** l'appel avec `inputResponses` et le `requestState` reçu.
//!
//! Le `requestState` revient du client : il n'est jamais cru sur parole. Il est
//! - **signé** (HMAC-SHA256, `RequestStateCodec` de rmcp) avec une clé aléatoire tirée au démarrage du processus ;
//! - **lié à l'opération exacte** par données associées (non stockées dans le jeton) : nom de l'outil, arguments
//!   canoniques (kind, uuid, action, patch…) et message montré à l'humain (qui résume l'objet visé) ;
//! - **à durée de vie courte** ([`CONFIRMATION_TTL`]) ;
//! - **à usage unique** : le nonce qu'il porte est consommé au premier rejeu.
//!
//! Un jeton absent, expiré, falsifié, déjà utilisé ou émis pour une autre opération ne vaut jamais accord : la question
//! est simplement reposée à l'humain. La couche `app` ignore tout de ce mécanisme : elle reçoit
//! `Confirmation::Deferred` et s'arrête avant tout effet de bord.
use std::{
    collections::HashMap,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

use async_trait::async_trait;
use rmcp::{
    ErrorData as McpError, RoleServer,
    handler::server::{common::FromContextPart, tool::ToolCallContext},
    model::{
        CallToolResponse, CallToolResult, ElicitRequest, ElicitRequestParams, InputRequest, InputRequests,
        InputRequiredResult, InputResponses, ProtocolVersion, RequestStateCodec, RequestStateError, SealOptions,
    },
    service::RequestContext,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use super::confirm::decision;
use super::{PeerConfirmer, confirm::confirmation_schema};
use crate::app::{Confirmation, Confirmer, ServiceError, confirm::AlwaysApprove};

/// Durée de validité d'une demande de confirmation MRTR (et délai de réponse d'une confirmation dans une tâche).
pub use crate::app::confirm::CONFIRMATION_TTL;
/// Clé de la demande d'élicitation dans `inputRequests` / `inputResponses`.
pub const INPUT_KEY: &str = "confirm";
/// Séparation de domaine des données associées (version du format comprise).
const DOMAIN: &[u8] = b"opnsense-mcp/confirm/v1";

/// Contenu signé du `requestState` : seulement un nonce, tout le reste est lié par données associées.
#[derive(Serialize, Deserialize)]
struct Sealed {
    n: String,
}

/// Pourquoi un `requestState` rejoué est refusé : journalisé, et expliqué à l'humain en tête de la question reposée.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Délai de validité dépassé (accord donné trop tard).
    Expired,
    /// Falsifié, malformé ou émis pour une autre opération (arguments ou question différents).
    Invalid,
    /// Déjà utilisé.
    Replayed,
}

impl Refusal {
    fn of(e: &RequestStateError) -> Self {
        if matches!(e, RequestStateError::Expired) { Refusal::Expired } else { Refusal::Invalid }
    }

    /// Explication placée avant la question reposée : l'humain sait pourquoi on lui redemande son accord.
    fn notice(&self) -> String {
        match self {
            Refusal::Expired => format!(
                "Votre accord précédent est arrivé après le délai de {} s : rien n'a été exécuté, la question est reposée. ",
                CONFIRMATION_TTL.as_secs()
            ),
            Refusal::Invalid => "Votre réponse précédente ne correspond plus à cette question (la situation ou l'opération a changé depuis) : rien n'a été exécuté, relire la question. ".into(),
            Refusal::Replayed => "Cet accord a déjà servi une fois : rien de plus n'a été exécuté, la question est reposée. ".into(),
        }
    }
}

/// Clé de signature du processus et registre des accords déjà consommés (partagés par toutes les sessions).
pub struct ConfirmationLedger {
    codec: RequestStateCodec,
    redeemed: Mutex<HashMap<String, Instant>>,
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).expect("source d'aléa du système indisponible");
    bytes
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl Default for ConfirmationLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl ConfirmationLedger {
    /// Clé aléatoire de 256 bits tirée au démarrage : un `requestState` ne survit pas à un redémarrage.
    pub fn new() -> Self {
        Self::with_key(random_bytes::<32>().to_vec())
    }

    fn with_key(key: Vec<u8>) -> Self {
        let codec = RequestStateCodec::try_new(key).expect("clé de 32 octets");
        Self { codec, redeemed: Mutex::new(HashMap::new()) }
    }

    /// Émet un `requestState` lié à `binding`, valable [`CONFIRMATION_TTL`].
    pub fn issue(&self, binding: &[u8]) -> String {
        let sealed = Sealed { n: hex(&random_bytes::<16>()) };
        let options = SealOptions::new().associated_data(binding).ttl(CONFIRMATION_TTL);
        self.codec.seal_json_with(&sealed, &options).expect("sérialisation d'un nonce")
    }

    /// Vérifie un `requestState` rejoué pour `binding` et consomme son nonce (usage unique).
    pub fn redeem(&self, state: &str, binding: &[u8]) -> Result<(), Refusal> {
        let sealed: Sealed = self.codec.open_json_with(state, binding).map_err(|e| {
            tracing::debug!(error = %e, "requestState de confirmation refusé");
            Refusal::of(&e)
        })?;
        let now = Instant::now();
        let mut redeemed = self.redeemed.lock().unwrap_or_else(PoisonError::into_inner);
        // Un nonce n'a plus à être retenu une fois son jeton expiré : celui-ci ne s'ouvre plus.
        redeemed.retain(|_, expiry| *expiry > now);
        if redeemed.insert(sealed.n, now + CONFIRMATION_TTL).is_some() {
            return Err(Refusal::Replayed);
        }
        Ok(())
    }
}

/// Données associées : outil, arguments canoniques et message exact montrés à l'humain.
fn binding(tool: &str, args: &str, message: &str) -> Vec<u8> {
    [DOMAIN, tool.as_bytes(), args.as_bytes(), message.as_bytes()].join(&0u8)
}

/// JSON canonique (clés triées, sans espace) : deux rejeux des mêmes arguments donnent les mêmes octets.
pub fn canonical_json(v: &Value) -> String {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let fields: Vec<String> =
                keys.into_iter().map(|k| format!("{}:{}", Value::String(k.clone()), canonical_json(&map[k]))).collect();
            format!("{{{}}}", fields.join(","))
        }
        Value::Array(items) => format!("[{}]", items.iter().map(canonical_json).collect::<Vec<_>>().join(",")),
        other => other.to_string(),
    }
}

/// Demande d'élicitation « confirm » (formulaire sans champ : Accepter = accord) pour `message`.
pub fn confirmation_request(message: &str) -> Result<InputRequest, String> {
    Ok(InputRequest::Elicitation(ElicitRequest::new(ElicitRequestParams::FormElicitationParams {
        meta: None,
        message: message.to_owned(),
        requested_schema: confirmation_schema(),
    })))
}

/// Contexte MRTR d'un appel d'outil, extrait avant les arguments typés (dont il garde une copie canonique).
///
/// Doit être déclaré **avant** `Parameters<…>` dans la signature de l'outil : `Parameters` consomme les arguments.
pub struct ToolRound {
    pub ctx: RequestContext<RoleServer>,
    tool: String,
    args: String,
    request_state: Option<String>,
    input_responses: Option<InputResponses>,
}

impl<S> FromContextPart<ToolCallContext<'_, S>> for ToolRound {
    fn from_context_part(c: &mut ToolCallContext<'_, S>) -> Result<Self, McpError> {
        let args = Value::Object(c.arguments.clone().unwrap_or_default());
        Ok(Self {
            ctx: c.request_context.clone(),
            tool: c.name.to_string(),
            args: canonical_json(&args),
            request_state: c.request_state.take(),
            input_responses: c.input_responses.take(),
        })
    }
}

impl ToolRound {
    /// Version négociée pour cette requête (celle de son `_meta` en 2026-07-28, sinon celle de la session).
    pub fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.ctx.protocol_version()
    }

    /// MCP 2026-07-28 ou plus récent : plus de requêtes serveur → client, confirmations par MRTR.
    pub fn uses_mrtr(&self) -> bool {
        self.protocol_version().is_some_and(|v| v.as_str() >= ProtocolVersion::V_2026_07_28.as_str())
    }

    /// Le client déclare l'extension Tasks (SEP-2663).
    pub fn supports_tasks(&self) -> bool {
        self.ctx.client_capabilities().is_some_and(|c| c.supports_tasks())
    }

    /// Le client déclare l'élicitation en mode formulaire (seul mode utilisé pour les confirmations).
    pub fn supports_elicitation(&self) -> bool {
        self.ctx.client_capabilities().is_some_and(|c| declares_form_elicitation(&c))
    }
}

/// Le client sait afficher un formulaire d'élicitation : `elicitation: {}` (forme 2025-06-18, formulaire implicite) ou
/// `elicitation: { form: {} }`. Un client qui ne déclare que `{ url: {} }` ne sait pas l'afficher : la confirmation est
/// alors impossible (`confirmation_unavailable`), jamais une question qu'il rejouerait sans fin.
pub fn declares_form_elicitation(c: &rmcp::model::ClientCapabilities) -> bool {
    c.elicitation.as_ref().is_some_and(|e| e.supports_form())
}

/// Confirmeur MRTR : rejoue l'accord signé s'il correspond exactement à la question posée, sinon diffère la question.
pub struct MrtrConfirmer<'a> {
    ledger: &'a ConfirmationLedger,
    tool: &'a str,
    args: &'a str,
    request_state: Option<&'a str>,
    input_responses: Option<&'a InputResponses>,
    /// Le jeton rejoué ne peut servir qu'à la première question de l'appel.
    replay_used: AtomicBool,
    pending: Mutex<Option<InputRequiredResult>>,
    /// Annulation de la requête MCP (`notifications/cancelled`).
    cancel: tokio_util::sync::CancellationToken,
}

impl MrtrConfirmer<'_> {
    fn take_pending(&self) -> Option<InputRequiredResult> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

#[async_trait]
impl Confirmer for MrtrConfirmer<'_> {
    async fn confirm(&self, message: &str) -> Confirmation {
        let bound = binding(self.tool, self.args, message);
        let mut notice = String::new();
        if let (Some(state), Some(responses)) = (self.request_state, self.input_responses)
            && !self.replay_used.swap(true, Ordering::SeqCst)
        {
            match self.ledger.redeem(state, &bound) {
                Ok(()) => return decision(responses.get(INPUT_KEY)),
                // warn : un jeton falsifié, expiré, rejoué ou lié à une autre question est une tentative à signaler.
                Err(refusal) => {
                    tracing::warn!(
                        tool = self.tool,
                        ?refusal,
                        "requestState de confirmation refusé : nouvelle question"
                    );
                    notice = refusal.notice();
                }
            }
        }
        // Le nouveau jeton reste lié au message de l'opération seul : l'explication ne change pas l'accord demandé.
        let request = match confirmation_request(&format!("{notice}{message}")) {
            Ok(r) => r,
            Err(e) => return Confirmation::Unavailable(format!("formulaire de confirmation invalide ({e})")),
        };
        let state = self.ledger.issue(&bound);
        let requests = InputRequests::from([(INPUT_KEY.to_owned(), request)]);
        *self.pending.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(InputRequiredResult::new(Some(requests), Some(state)));
        Confirmation::Deferred
    }

    fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }
}

/// Confirmeur direct (élicitation, confirmation désactivée) rattaché à l'annulation de la requête MCP.
struct Cancellable<'a> {
    inner: Box<dyn Confirmer + 'a>,
    cancel: tokio_util::sync::CancellationToken,
}

#[async_trait]
impl Confirmer for Cancellable<'_> {
    /// La question est mise en concurrence avec l'annulation de la requête : un client qui abandonne l'appel
    /// (`notifications/cancelled`) libère aussitôt le verrou d'écriture tenu pendant la question, au lieu de le garder
    /// jusqu'à la fin du délai de réponse. L'attente abandonnée retire la demande d'élicitation ; le service conclut
    /// `cancelled` (`is_cancelled`), rien n'est fait.
    async fn confirm(&self, message: &str) -> Confirmation {
        if self.cancel.is_cancelled() {
            return Confirmation::Declined;
        }
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Confirmation::Declined,
            answer = self.inner.confirm(message) => answer,
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled() || self.inner.is_cancelled()
    }
}

/// Confirmation impossible (raison fixe).
struct Unavailable(&'static str);

#[async_trait]
impl Confirmer for Unavailable {
    async fn confirm(&self, _message: &str) -> Confirmation {
        Confirmation::Unavailable(self.0.into())
    }
}

/// Choix du mécanisme de confirmation d'un appel, puis mise en forme de sa réponse.
pub enum Gate<'a> {
    /// MCP 2026-07-28 : MRTR.
    Mrtr(Box<MrtrConfirmer<'a>>),
    /// Élicitation classique (2025-06-18 / 2025-11-25), confirmation désactivée par l'utilisateur, ou impossibilité.
    Direct(Box<dyn Confirmer + 'a>),
}

impl<'a> Gate<'a> {
    pub fn new(ledger: &'a ConfirmationLedger, skip_confirmation: bool, round: &'a ToolRound) -> Self {
        let cancel = round.ctx.ct.clone();
        let direct =
            |inner: Box<dyn Confirmer + 'a>| Gate::Direct(Box::new(Cancellable { inner, cancel: cancel.clone() }));
        if skip_confirmation {
            direct(Box::new(AlwaysApprove))
        } else if !round.uses_mrtr() {
            direct(Box::new(PeerConfirmer::new(round.ctx.peer.clone())))
        } else if !round.supports_elicitation() {
            direct(Box::new(Unavailable("le client MCP ne déclare pas l'élicitation")))
        } else {
            Gate::Mrtr(Box::new(MrtrConfirmer {
                ledger,
                tool: &round.tool,
                args: &round.args,
                request_state: round.request_state.as_deref(),
                input_responses: round.input_responses.as_ref(),
                replay_used: AtomicBool::new(false),
                pending: Mutex::new(None),
                cancel,
            }))
        }
    }

    pub fn confirmer(&self) -> &dyn Confirmer {
        match self {
            Gate::Mrtr(c) => c.as_ref(),
            Gate::Direct(c) => c.as_ref(),
        }
    }

    /// Résultat final, ou `InputRequiredResult` si l'opération attend la réponse de l'humain.
    pub fn respond<T: Serialize>(&self, result: Result<T, ServiceError>) -> Result<CallToolResponse, McpError> {
        if let (Err(ServiceError::ConfirmationPending), Gate::Mrtr(c)) = (&result, self)
            && let Some(pending) = c.take_pending()
        {
            return Ok(pending.into());
        }
        super::server::respond(result).map(CallToolResponse::from)
    }
}

/// Résultat d'outil même en cas d'échec de sérialisation (pour les tâches, qui n'ont pas d'erreur de protocole).
pub fn tool_result<T: Serialize>(result: Result<T, ServiceError>) -> CallToolResult {
    super::server::respond(result)
        .unwrap_or_else(|e| CallToolResult::error(vec![rmcp::model::ContentBlock::text(e.message)]))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::json;

    use super::*;

    #[test]
    fn canonical_json_sorts_keys_recursively() {
        let a = json!({"b": 1, "a": {"y": [1, {"d": 2, "c": 3}], "x": "é\"q"}});
        assert_eq!(canonical_json(&a), r#"{"a":{"x":"é\"q","y":[1,{"c":3,"d":2}]},"b":1}"#);
        let reordered: Value =
            serde_json::from_str(r#"{"a": {"x": "é\"q", "y": [1, {"c": 3, "d": 2}]}, "b": 1}"#).unwrap_or_default();
        assert_eq!(canonical_json(&a), canonical_json(&reordered));
    }

    #[test]
    fn a_state_is_bound_signed_and_single_use() {
        let ledger = ConfirmationLedger::new();
        let bound = binding("delete", r#"{"kind":"kea.reservation","uuid":"u1"}"#, "Supprimer u1 ?");
        let state = ledger.issue(&bound);
        // Autre opération, autres arguments, autre message : refusé.
        for other in [
            binding("toggle", r#"{"kind":"kea.reservation","uuid":"u1"}"#, "Supprimer u1 ?"),
            binding("delete", r#"{"kind":"kea.reservation","uuid":"u2"}"#, "Supprimer u1 ?"),
            binding("delete", r#"{"kind":"kea.reservation","uuid":"u1"}"#, "Supprimer u1 ? (modifié)"),
        ] {
            assert_eq!(ledger.redeem(&state, &other), Err(Refusal::Invalid));
        }
        // Jeton altéré.
        let mut forged = state.clone();
        forged.push('A');
        assert_eq!(ledger.redeem(&forged, &bound), Err(Refusal::Invalid));
        // Autre processus (autre clé).
        assert_eq!(ConfirmationLedger::new().redeem(&state, &bound), Err(Refusal::Invalid));
        // Une seule fois.
        assert_eq!(ledger.redeem(&state, &bound), Ok(()));
        assert_eq!(ledger.redeem(&state, &bound), Err(Refusal::Replayed));
    }

    #[test]
    fn only_form_elicitation_allows_a_confirmation() {
        let caps = |v: Value| serde_json::from_value::<rmcp::model::ClientCapabilities>(v).unwrap_or_default();
        assert!(!declares_form_elicitation(&caps(json!({}))));
        assert!(declares_form_elicitation(&caps(json!({"elicitation": {}}))));
        assert!(declares_form_elicitation(&caps(json!({"elicitation": {"form": {}}}))));
        assert!(declares_form_elicitation(&caps(json!({"elicitation": {"form": {}, "url": {}}}))));
        assert!(!declares_form_elicitation(&caps(json!({"elicitation": {"url": {}}}))));
    }

    /// Question sans réponse : seule l'annulation peut la terminer.
    struct Silent;

    #[async_trait]
    impl Confirmer for Silent {
        async fn confirm(&self, _message: &str) -> Confirmation {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn a_cancelled_request_stops_waiting_for_the_human() {
        let cancel = tokio_util::sync::CancellationToken::new();
        let gate = Cancellable { inner: Box::new(Silent), cancel: cancel.clone() };
        let trigger = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            trigger.cancel();
        });
        let answer = tokio::time::timeout(Duration::from_secs(5), gate.confirm("Supprimer ?")).await;
        assert_eq!(answer, Ok(Confirmation::Declined), "attente interrompue par l'annulation");
        assert!(gate.is_cancelled());
        // Déjà annulée : la question n'est même pas posée.
        assert_eq!(gate.confirm("Supprimer ?").await, Confirmation::Declined);
    }

    #[test]
    fn an_expired_state_is_told_apart_and_explained() {
        assert_eq!(Refusal::of(&RequestStateError::Expired), Refusal::Expired);
        assert!(Refusal::Expired.notice().contains("120 s"));
        for r in [Refusal::Expired, Refusal::Invalid, Refusal::Replayed] {
            assert!(r.notice().contains("rien"), "{r:?}");
        }
    }

    /// Accord refusé (autre question) : la question reposée dit pourquoi, et son nouveau jeton vaut pour la question.
    #[tokio::test]
    async fn a_refused_state_asks_again_with_an_explanation() {
        let ledger = ConfirmationLedger::new();
        let stale = ledger.issue(&binding("delete", "{}", "Supprimer u1 (ancienne version) ?"));
        let responses = InputResponses::from([(INPUT_KEY.to_owned(), serde_json::json!({"action": "accept"}))]);
        let confirmer = MrtrConfirmer {
            ledger: &ledger,
            tool: "delete",
            args: "{}",
            request_state: Some(&stale),
            input_responses: Some(&responses),
            replay_used: AtomicBool::new(false),
            pending: Mutex::new(None),
            cancel: tokio_util::sync::CancellationToken::new(),
        };
        assert!(matches!(confirmer.confirm("Supprimer u1 ?").await, Confirmation::Deferred));
        let pending = confirmer.take_pending().unwrap_or_else(|| panic!("question attendue"));
        let v = serde_json::to_value(&pending).unwrap_or_default();
        let text = v.to_string();
        assert!(text.contains("ne correspond plus") && text.contains("Supprimer u1 ?"), "{text}");
        let state = v["requestState"].as_str().unwrap_or_default().to_owned();
        assert_eq!(ledger.redeem(&state, &binding("delete", "{}", "Supprimer u1 ?")), Ok(()));
    }

    #[test]
    fn separator_prevents_field_shifting() {
        assert_ne!(binding("ab", "c", "d"), binding("a", "bc", "d"));
    }

    #[test]
    fn confirmation_request_is_a_form_without_fields() {
        let InputRequest::Elicitation(req) = confirmation_request("Supprimer ?").unwrap_or_else(|e| panic!("{e}"))
        else {
            panic!("élicitation attendue")
        };
        let v = serde_json::to_value(&req).unwrap_or_default();
        assert_eq!(v["method"], "elicitation/create");
        assert_eq!(v["params"]["message"], "Supprimer ?");
        assert_eq!(v["params"]["requestedSchema"]["properties"], json!({}), "{v}");
        assert!(v["params"]["requestedSchema"].get("required").is_none(), "{v}");
    }
}
