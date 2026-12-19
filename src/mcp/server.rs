use std::sync::Arc;

use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler,
    handler::server::{
        router::{prompt::PromptRouter, tool::ToolRouter},
        wrapper::Parameters,
    },
    model::*,
    prompt, prompt_handler, prompt_router, schemars,
    service::RequestContext,
    tool, tool_handler, tool_router,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{PeerConfirmer, prompts, resources};
use crate::{
    app::{Confirmer, OpnsenseService, RuleScope, SearchOptions, ServiceAction, ServiceError, confirm::AlwaysApprove},
    domain::{catalog::Catalog, kinds::KindId, redact::Redactor},
};

// ---------- paramètres des outils ----------

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct SearchArgs {
    /// Type d'objet
    pub kind: KindId,
    /// Filtre texte (searchPhrase OPNsense)
    pub phrase: Option<String>,
    /// Page (1 par défaut)
    pub page: Option<u64>,
    /// Lignes par page (50 par défaut, 500 max)
    pub rows: Option<u64>,
    /// Garde les champs vides (omis par défaut)
    #[serde(default)]
    pub full: bool,
    /// firewall.rule : user (défaut), automatic (règles générées, lecture seule) ou all
    pub scope: Option<RuleScope>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct GetArgs {
    pub kind: KindId,
    pub uuid: String,
    /// Renvoie la forme brute OPNsense (options de select détaillées)
    #[serde(default)]
    pub raw: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct CreateArgs {
    pub kind: KindId,
    /// Champs de l'objet (sans l'enveloppe, ex. {"hostname": "tv", "hw_address": "..."}). Selects : clés séparées par des virgules.
    pub item: JsonObject,
    /// Montre ce qui serait créé sans rien écrire
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct UpdateArgs {
    pub kind: KindId,
    pub uuid: String,
    /// Champs à modifier uniquement (patch partiel)
    pub item: JsonObject,
    /// Calcule le diff sans rien écrire
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct UuidArgs {
    pub kind: KindId,
    pub uuid: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ToggleArgs {
    pub kind: KindId,
    pub uuid: String,
    /// État cible ; omis = bascule
    pub enabled: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct KindArgs {
    pub kind: KindId,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ServiceControlArgs {
    /// Nom du service (champ name de service_status ; « openvpn/1 » accepté)
    pub name: String,
    /// Instance éventuelle (champ instance de service_status)
    pub instance: Option<String>,
    pub action: ServiceAction,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct FindEndpointsArgs {
    /// Module exact (ex. kea, firewall, unbound)
    pub module: Option<String>,
    /// Mot-clé contenu dans le chemin
    pub query: Option<String>,
    /// Nombre maximal de résultats (100 par défaut)
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ApiGetArgs {
    /// Chemin module/controller/command[/args], ex. "routes/gateway/status"
    pub path: String,
}

#[derive(Serialize)]
struct EndpointView<'a> {
    verb: &'a str,
    path: String,
    params: &'a str,
}

// ---------- serveur ----------

/// Serveur MCP OPNsense.
#[derive(Clone)]
pub struct OpnsenseMcp {
    svc: Arc<OpnsenseService>,
    skip_confirmation: bool,
    tool_router: ToolRouter<Self>,
    prompt_router: PromptRouter<Self>,
}

/// Masque le matériel secret des messages d'erreur OPNsense (journal et réponse à l'agent).
fn scrub(e: ServiceError) -> ServiceError {
    let r = Redactor::default();
    match e {
        ServiceError::Api(api) => ServiceError::Api(r.redact_error(api)),
        ServiceError::Unexpected(m) => ServiceError::Unexpected(r.redact_text(&m)),
        other => other,
    }
}

fn respond<T: Serialize>(result: Result<T, ServiceError>) -> Result<CallToolResult, McpError> {
    Ok(match result {
        Ok(v) => CallToolResult::structured(
            serde_json::to_value(v).map_err(|e| McpError::internal_error(e.to_string(), None))?,
        ),
        Err(e) => {
            let e = scrub(e);
            tracing::info!(error = %e, "opération refusée ou en échec");
            CallToolResult::structured_error(e.to_json())
        }
    })
}

#[tool_router]
impl OpnsenseMcp {
    pub fn new(svc: Arc<OpnsenseService>, skip_confirmation: bool) -> Self {
        Self { svc, skip_confirmation, tool_router: Self::tool_router(), prompt_router: Self::prompt_router() }
    }

    fn confirmer(&self, ctx: &RequestContext<RoleServer>) -> Box<dyn Confirmer> {
        if self.skip_confirmation { Box::new(AlwaysApprove) } else { Box::new(PeerConfirmer::new(ctx.peer.clone())) }
    }

    #[tool(
        description = "Liste les types d'objets gérables (kind) : Kea, Unbound, WireGuard, alias et règles de pare-feu, services.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    async fn list_kinds(&self) -> Result<CallToolResult, McpError> {
        respond::<Value>(Ok(resources::kinds_overview()))
    }

    #[tool(
        description = "Recherche paginée d'objets d'un type (search_* OPNsense). Renvoie les lignes avec leur uuid ; secrets masqués.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    async fn search(&self, Parameters(a): Parameters<SearchArgs>) -> Result<CallToolResult, McpError> {
        let opts = SearchOptions {
            phrase: a.phrase,
            page: a.page,
            rows: a.rows,
            full: a.full,
            scope: a.scope.unwrap_or_default(),
        };
        respond(self.svc.search(a.kind, &opts).await)
    }

    #[tool(
        description = "Lit un objet par uuid. Les selects sont aplatis (clés sélectionnées) sauf raw=true ; secrets masqués.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    async fn get(&self, Parameters(a): Parameters<GetArgs>) -> Result<CallToolResult, McpError> {
        respond(self.svc.get(a.kind, &a.uuid, a.raw).await)
    }

    #[tool(
        description = "Crée un objet. Sauvegarde automatique de la configuration avant écriture. dry_run=true pour prévisualiser. Les modifications ne sont actives qu'après apply.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn create(&self, Parameters(a): Parameters<CreateArgs>) -> Result<CallToolResult, McpError> {
        respond(self.svc.create(a.kind, a.item, a.dry_run).await)
    }

    #[tool(
        description = "Modifie les champs donnés d'un objet (patch partiel) et renvoie le diff. dry_run=true pour seulement voir le diff. Sauvegarde automatique avant écriture ; actif après apply.",
        annotations(read_only_hint = false, destructive_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    async fn update(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(a): Parameters<UpdateArgs>,
    ) -> Result<CallToolResult, McpError> {
        let confirmer = self.confirmer(&ctx);
        respond(self.svc.update(a.kind, &a.uuid, a.item, a.dry_run, confirmer.as_ref()).await)
    }

    #[tool(
        description = "Supprime un objet après confirmation explicite de l'utilisateur (élicitation). Sauvegarde automatique avant suppression.",
        annotations(read_only_hint = false, destructive_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    async fn delete(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(a): Parameters<UuidArgs>,
    ) -> Result<CallToolResult, McpError> {
        let confirmer = self.confirmer(&ctx);
        respond(self.svc.delete(a.kind, &a.uuid, confirmer.as_ref()).await)
    }

    #[tool(
        description = "Active, désactive (enabled) ou bascule un objet. Désactiver ou basculer demande une confirmation utilisateur. Actif après apply.",
        annotations(read_only_hint = false, destructive_hint = true, idempotent_hint = false, open_world_hint = false)
    )]
    async fn toggle(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(a): Parameters<ToggleArgs>,
    ) -> Result<CallToolResult, McpError> {
        let confirmer = self.confirmer(&ctx);
        respond(self.svc.toggle(a.kind, &a.uuid, a.enabled, confirmer.as_ref()).await)
    }

    #[tool(
        description = "Applique les modifications en attente d'un type (reconfigure du service). Pour firewall.rule : confirmation utilisateur, sauvegarde, rechargement puis vérification que l'API répond (pas de rollback automatique sur OPNsense 26.x). Unbound et pare-feu demandent une confirmation.",
        annotations(read_only_hint = false, destructive_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    async fn apply(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(a): Parameters<KindArgs>,
    ) -> Result<CallToolResult, McpError> {
        let confirmer = self.confirmer(&ctx);
        respond(self.svc.apply(a.kind, confirmer.as_ref()).await)
    }

    #[tool(
        description = "État des services (running) sans secrets.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    async fn service_status(&self) -> Result<CallToolResult, McpError> {
        respond(self.svc.services().await)
    }

    #[tool(
        description = "Démarre, arrête ou redémarre un service. stop/restart demandent une confirmation utilisateur.",
        annotations(read_only_hint = false, destructive_hint = true, idempotent_hint = false, open_world_hint = false)
    )]
    async fn service_control(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(a): Parameters<ServiceControlArgs>,
    ) -> Result<CallToolResult, McpError> {
        let confirmer = self.confirmer(&ctx);
        respond(self.svc.service_control(&a.name, a.instance.as_deref(), a.action, confirmer.as_ref()).await)
    }

    #[tool(
        description = "Pairs WireGuard : dernier handshake, endpoint, transferts. Clés privées et PSK masquées.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    async fn wireguard_status(&self) -> Result<CallToolResult, McpError> {
        respond(self.svc.wireguard_status().await)
    }

    #[tool(
        description = "État système OPNsense (core/system/status).",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    async fn system_status(&self) -> Result<CallToolResult, McpError> {
        respond(self.svc.system_status().await)
    }

    #[tool(
        description = "Cherche dans le catalogue des ~2500 endpoints de l'API OPNsense (core + plugins) pour trouver un chemin utilisable avec api_get.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    async fn find_endpoints(&self, Parameters(a): Parameters<FindEndpointsArgs>) -> Result<CallToolResult, McpError> {
        let hits: Vec<EndpointView> = Catalog::embedded()
            .find(a.module.as_deref(), a.query.as_deref(), a.limit.unwrap_or(100).min(500))
            .into_iter()
            .map(|e| EndpointView { verb: &e.verb, path: e.path(), params: &e.params })
            .collect();
        respond::<Value>(Ok(json!({ "count": hits.len(), "endpoints": hits })))
    }

    #[tool(
        description = "Lecture générique (GET) d'un endpoint du catalogue jugé sans effet de bord (get*/search*/list*/status*/show*…). Sauvegardes et générateurs de clés exclus ; secrets masqués.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    async fn api_get(&self, Parameters(a): Parameters<ApiGetArgs>) -> Result<CallToolResult, McpError> {
        respond(self.svc.api_get(&a.path).await)
    }
}

#[prompt_router]
impl OpnsenseMcp {
    /// Déclarer un appareil : bail → réservation hors pool (+ alias IoT éventuel)
    #[prompt(name = "add-device")]
    async fn add_device(
        &self,
        Parameters(a): Parameters<prompts::AddDeviceArgs>,
    ) -> Result<Vec<PromptMessage>, McpError> {
        Ok(vec![PromptMessage::new_text(Role::User, prompts::add_device(&a))])
    }

    /// Publier un service interne : surcharge DNS Unbound vers une IP réservée
    #[prompt(name = "publish-service")]
    async fn publish_service(
        &self,
        Parameters(a): Parameters<prompts::PublishServiceArgs>,
    ) -> Result<Vec<PromptMessage>, McpError> {
        Ok(vec![PromptMessage::new_text(Role::User, prompts::publish_service(&a))])
    }

    /// Ajouter un pair WireGuard avec PSK et keepalive 25, sans stocker de clé privée
    #[prompt(name = "wireguard-peer")]
    async fn wireguard_peer(
        &self,
        Parameters(a): Parameters<prompts::WireguardPeerArgs>,
    ) -> Result<Vec<PromptMessage>, McpError> {
        Ok(vec![PromptMessage::new_text(Role::User, prompts::wireguard_peer(&a))])
    }

    /// Faire tourner le PSK d'un pair WireGuard
    #[prompt(name = "rotate-psk")]
    async fn rotate_psk(
        &self,
        Parameters(a): Parameters<prompts::RotatePskArgs>,
    ) -> Result<Vec<PromptMessage>, McpError> {
        Ok(vec![PromptMessage::new_text(Role::User, prompts::rotate_psk(&a))])
    }
}

const INSTRUCTIONS: &str = "Administration d'OPNsense. Flux type : search(kind) → get(kind, uuid) → create/update (dry_run d'abord) → apply(kind). \
Les écritures ne sont actives qu'après apply ; une sauvegarde de configuration est prise localement avant chaque écriture. \
Les secrets sont masqués (<set>/<empty>) et ne peuvent pas être révélés. Les suppressions, l'apply du pare-feu et d'Unbound, \
et l'arrêt de services demandent une confirmation à l'utilisateur humain. En cas d'échec, les validations OPNsense sont renvoyées champ par champ.";

#[tool_handler(router = self.tool_router)]
#[prompt_handler(router = self.prompt_router)]
impl ServerHandler for OpnsenseMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().enable_resources().enable_prompts().build())
            .with_server_info(Implementation::new(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION")))
            // L'élicitation classique (requête serveur → client) n'existe plus en 2026-07-28 (MRTR).
            .with_protocol_version(ProtocolVersion::V_2025_11_25)
            .with_instructions(INSTRUCTIONS.to_string())
    }

    /// L'élicitation classique (requête serveur → client) n'existe plus en 2026-07-28 (MRTR) : on plafonne à 2025-11-25.
    fn supported_protocol_versions(&self) -> std::borrow::Cow<'static, [ProtocolVersion]> {
        std::borrow::Cow::Borrowed(ProtocolVersion::known_up_to(&ProtocolVersion::V_2025_11_25))
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _ctx: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        Ok(ListResourcesResult {
            resources: resources::RESOURCES
                .iter()
                .map(|r| {
                    Resource::new(r.uri, r.name).with_description(r.description).with_mime_type("application/json")
                })
                .collect(),
            ..Default::default()
        })
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _ctx: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        let uri = request.uri.clone();
        match resources::read(&self.svc, &uri).await {
            None => Err(McpError::resource_not_found("resource inconnue", Some(json!({ "uri": uri })))),
            Some(Err(e)) => {
                let e = scrub(e);
                Err(McpError::internal_error(e.to_string(), Some(e.to_json())))
            }
            Some(Ok(v)) => {
                let text = serde_json::to_string(&v).map_err(|e| McpError::internal_error(e.to_string(), None))?;
                Ok(ReadResourceResult::new(vec![ResourceContents::text(text, uri).with_mime_type("application/json")])
                    .into())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::opnsense::ApiError;

    #[test]
    fn errors_are_scrubbed_before_logging_and_reply() {
        let key = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
        let validations = BTreeMap::from([("client.psk".to_string(), format!("{key} invalide"))]);
        let err = ServiceError::Api(ApiError::Rejected { result: "failed".into(), validations });
        let out = respond::<Value>(Err(err)).unwrap();
        let text = serde_json::to_string(&out).unwrap();
        assert!(!text.contains(key), "{text}");
        assert!(text.contains("<set> invalide"), "{text}");
    }
}
