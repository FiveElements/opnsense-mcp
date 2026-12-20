//! Bout en bout (client rmcp ⇄ serveur en duplex ⇄ faux OPNsense) : confirmation par le seul bouton Accepter,
//! lot d'écritures confirmé une fois, rollback d'un lot, MRTR d'un lot dont un objet change, skills et leurs replis.
#![allow(clippy::unwrap_used)]
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use opnsense_mcp::{
    app::{OpnsenseService, ServicePolicy},
    backup::FsBackupStore,
    config::SecretString,
    mcp::OpnsenseMcp,
    opnsense::{HttpClient, HttpClientOptions},
};
use rmcp::{
    ClientLifecycleMode, ClientServiceExt, ServiceExt,
    model::{
        CallToolRequestParams, CallToolResponse, ClientCapabilities, ElicitRequestParams, ElicitResult,
        ElicitationAction, GetPromptRequestParams, GetSkillRequestParams, InputRequiredResult, InputResponses,
        ProtocolVersion, ReadResourceRequestParams, ResourceContents, SkillResources,
    },
};
use serde_json::{Value, json};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path, path_regex},
};

const R1: &str = "3f0c6c1e-8a43-4f6b-9b1e-2d6a7c9e0f11";
const R2: &str = "9a1b2c3d-4e5f-4a6b-8c7d-0e1f2a3b4c5d";

async fn setup() -> (MockServer, OpnsenseMcp, tempfile::TempDir) {
    let opn = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex(r"^/api/[^/]+/[^/]+/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"rows": [], "total": 0})))
        .with_priority(10)
        .mount(&opn)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/core/backup/backups/this"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": []})))
        .with_priority(10)
        .mount(&opn)
        .await;
    Mock::given(path("/api/core/backup/download/this"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<?xml version=\"1.0\"?><opnsense></opnsense>"))
        .mount(&opn)
        .await;
    for (uuid, host) in [(R1, "tv"), (R2, "nas")] {
        Mock::given(path(format!("/api/kea/dhcpv4/get_reservation/{uuid}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"reservation": {"hostname": host}})))
            .mount(&opn)
            .await;
    }
    let client = HttpClient::new(HttpClientOptions {
        base_url: opn.uri(),
        api_key: SecretString::new("k"),
        api_secret: SecretString::new("s"),
        ca_cert: None,
        cert_sha256: None,
        insecure: false,
        timeout: Duration::from_secs(5),
    })
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let svc = OpnsenseService::new(
        Arc::new(client),
        Arc::new(FsBackupStore::new(dir.path(), 5)),
        ServicePolicy { allow_writes: true, redact_pubkeys: false },
    );
    (opn, OpnsenseMcp::new(Arc::new(svc), false), dir)
}

/// Suppression d'une réservation : `expect` appels attendus, réponse donnée.
async fn mount_delete(opn: &MockServer, uuid: &str, expect: u64, body: Value) {
    Mock::given(method("POST"))
        .and(path(format!("/api/kea/dhcpv4/del_reservation/{uuid}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .expect(expect)
        .mount(opn)
        .await;
}

fn args(v: Value) -> rmcp::model::JsonObject {
    v.as_object().unwrap().clone()
}

fn delete_call(uuid: &str) -> CallToolRequestParams {
    CallToolRequestParams::new("delete").with_arguments(args(json!({"kind": "kea.reservation", "uuid": uuid})))
}

fn batch_call() -> CallToolRequestParams {
    CallToolRequestParams::new("batch").with_arguments(args(json!({"ops": [
        {"op": "delete", "kind": "kea.reservation", "uuid": R1},
        {"op": "delete", "kind": "kea.reservation", "uuid": R2},
    ]})))
}

/// Humain simulé : répond toujours `action` (et `content` s'il y en a), note les questions et les schémas.
#[derive(Clone)]
struct Human {
    action: ElicitationAction,
    content: Option<Value>,
    asked: Arc<AtomicUsize>,
    messages: Arc<Mutex<Vec<String>>>,
    schemas: Arc<Mutex<Vec<Value>>>,
}

impl Human {
    fn new(action: ElicitationAction) -> Self {
        Self { action, content: None, asked: Arc::default(), messages: Arc::default(), schemas: Arc::default() }
    }
}

impl rmcp::ClientHandler for Human {
    fn get_info(&self) -> rmcp::model::ClientConfig {
        let mut caps = ClientCapabilities::default();
        caps.elicitation = Some(Default::default());
        rmcp::model::ClientConfig::new(caps, rmcp::model::Implementation::new("humain", "1"))
    }

    async fn create_elicitation(
        &self,
        request: ElicitRequestParams,
        _ctx: rmcp::service::RequestContext<rmcp::RoleClient>,
    ) -> Result<ElicitResult, rmcp::ErrorData> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let ElicitRequestParams::FormElicitationParams { message, requested_schema, .. } = request else {
            panic!("formulaire attendu")
        };
        self.messages.lock().unwrap().push(message);
        self.schemas.lock().unwrap().push(serde_json::to_value(&requested_schema).unwrap());
        let mut result = ElicitResult::new(self.action.clone());
        if let Some(c) = &self.content {
            result = result.with_content(c.clone());
        }
        Ok(result)
    }
}

async fn connect(server: OpnsenseMcp, human: Human) -> rmcp::service::RunningService<rmcp::RoleClient, Human> {
    let (a, b) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        let running = server.serve(a).await.unwrap();
        let _ = running.waiting().await;
    });
    human.serve(b).await.unwrap()
}

async fn connect_2026(server: OpnsenseMcp, human: Human) -> rmcp::service::RunningService<rmcp::RoleClient, Human> {
    let (a, b) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        let running = server.serve(a).await.unwrap();
        let _ = running.waiting().await;
    });
    let lifecycle = ClientLifecycleMode::Discover { preferred_versions: vec![ProtocolVersion::V_2026_07_28] };
    human.serve_with_lifecycle(b, lifecycle).await.unwrap()
}

fn input_required(response: CallToolResponse) -> InputRequiredResult {
    match response {
        CallToolResponse::InputRequired(r) => r,
        other => panic!("input_required attendu : {other:?}"),
    }
}

/// Accepter sans rien remplir : réponse MRTR `accept` sans contenu.
fn accept() -> InputResponses {
    InputResponses::from([("confirm".to_owned(), json!({"action": "accept"}))])
}

// ---------- confirmation : Accepter vaut accord ----------

#[tokio::test]
async fn elicitation_accept_without_any_field_approves_once() {
    let (opn, server, _dir) = setup().await;
    mount_delete(&opn, R1, 1, json!({"result": "deleted"})).await;
    let human = Human::new(ElicitationAction::Accept);
    let (asked, schemas) = (human.asked.clone(), human.schemas.clone());
    let client = connect(server, human).await;
    let res = client.call_tool(delete_call(R1)).await.unwrap();
    assert_ne!(res.is_error, Some(true), "{res:?}");
    assert_eq!(asked.load(Ordering::SeqCst), 1, "une seule question, jamais reposée");
    // Formulaire sans champ : rien à cocher, le bouton Accepter suffit.
    let schema = schemas.lock().unwrap()[0].clone();
    assert_eq!(schema["properties"], json!({}), "{schema}");
    assert!(schema.get("required").is_none(), "{schema}");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn elicitation_decline_or_cancel_writes_nothing() {
    for action in [ElicitationAction::Decline, ElicitationAction::Cancel] {
        let (opn, server, dir) = setup().await;
        mount_delete(&opn, R1, 0, json!({"result": "deleted"})).await;
        let human = Human::new(action);
        let asked = human.asked.clone();
        let client = connect(server, human).await;
        let res = client.call_tool(delete_call(R1)).await.unwrap();
        assert_eq!(res.is_error, Some(true));
        assert!(res.structured_content.unwrap()["error"].as_str().unwrap().contains("pas confirmé"));
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0, "aucune sauvegarde");
        client.cancel().await.unwrap();
    }
}

#[tokio::test]
async fn mrtr_accept_without_content_approves_without_looping() {
    let (opn, server, _dir) = setup().await;
    mount_delete(&opn, R1, 1, json!({"result": "deleted"})).await;
    let human = Human::new(ElicitationAction::Accept);
    let asked = human.asked.clone();
    let client = connect_2026(server, human).await;
    let res = client.call_tool(delete_call(R1)).await.unwrap();
    assert_ne!(res.is_error, Some(true), "{res:?}");
    assert_eq!(asked.load(Ordering::SeqCst), 1, "un seul tour de question");
    client.cancel().await.unwrap();
}

// ---------- lot ----------

#[tokio::test]
async fn batch_is_confirmed_once_then_executed() {
    let (opn, server, _dir) = setup().await;
    mount_delete(&opn, R1, 1, json!({"result": "deleted"})).await;
    mount_delete(&opn, R2, 1, json!({"result": "deleted"})).await;
    let human = Human::new(ElicitationAction::Accept);
    let (asked, messages) = (human.asked.clone(), human.messages.clone());
    let client = connect(server, human).await;
    let res = client.call_tool(batch_call()).await.unwrap();
    assert_ne!(res.is_error, Some(true), "{res:?}");
    assert_eq!(asked.load(Ordering::SeqCst), 1, "une question pour deux suppressions");
    let message = messages.lock().unwrap()[0].clone();
    assert!(message.contains(&format!("1. supprimer kea.dhcpv4.reservation {R1} (hostname=tv)")), "{message}");
    assert!(message.contains(&format!("2. supprimer kea.dhcpv4.reservation {R2} (hostname=nas)")), "{message}");
    let s = res.structured_content.unwrap();
    assert_eq!(s["status"], "written");
    assert!(message.contains(s["fingerprint"].as_str().unwrap()), "empreinte montrée : {message}");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn batch_failure_in_the_middle_rolls_back_what_it_wrote() {
    let (opn, server, _dir) = setup().await;
    mount_delete(&opn, R1, 1, json!({"result": "deleted"})).await;
    mount_delete(&opn, R2, 1, json!({"result": "failed", "validations": {"reservation.hostname": "en cours d'usage"}}))
        .await;
    // Rollback : R1 recréé depuis sa pre-image.
    Mock::given(method("POST"))
        .and(path("/api/kea/dhcpv4/add_reservation"))
        .and(wiremock::matchers::body_partial_json(json!({"reservation": {"hostname": "tv"}})))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"result": "saved", "uuid": "11111111-2222-3333-4444-555555555555"})),
        )
        .expect(1)
        .mount(&opn)
        .await;
    let client = connect(server, Human::new(ElicitationAction::Accept)).await;
    let res = client.call_tool(batch_call()).await.unwrap();
    assert_eq!(res.is_error, Some(true), "{res:?}");
    let s = res.structured_content.unwrap();
    assert_eq!(s["code"], "batch_failed", "{s}");
    assert_eq!(s["failed_index"], 2);
    assert_eq!(s["status"], "partial", "rollback complet : {s}");
    assert_eq!(s["validations"]["reservation.hostname"], "en cours d'usage", "validations OPNsense transmises");
    assert_eq!(s["mutations"][0]["rollback"]["status"], "rolled_back", "{s}");
    assert_eq!(s["mutations"][0]["rollback"]["new_uuid"], "11111111-2222-3333-4444-555555555555");
    client.cancel().await.unwrap();
}

/// MRTR : un objet du lot change entre les deux tours → l'accord donné ne vaut plus (nouvelle question), rien n'est
/// supprimé ; l'accord donné pour le nouvel état passe.
#[tokio::test]
async fn mrtr_batch_approval_is_void_when_an_object_changes_between_rounds() {
    let (opn, server, _dir) = setup().await;
    mount_delete(&opn, R1, 1, json!({"result": "deleted"})).await;
    mount_delete(&opn, R2, 1, json!({"result": "deleted"})).await;
    let client = connect_2026(server, Human::new(ElicitationAction::Accept)).await;
    let first = input_required(client.call_tool_once(batch_call()).await.unwrap());
    let message = |r: &InputRequiredResult| {
        serde_json::to_value(&r.input_requests.as_ref().unwrap()["confirm"]).unwrap()["params"]["message"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert!(message(&first).contains("hostname=nas"));
    // Modification d'un tiers pendant que l'humain lit la question.
    Mock::given(path(format!("/api/kea/dhcpv4/get_reservation/{R2}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"reservation": {"hostname": "nas-gui"}})))
        .with_priority(1)
        .mount(&opn)
        .await;
    let stale = batch_call().with_input_responses(accept()).with_request_state(first.request_state.clone().unwrap());
    let second = input_required(client.call_tool_once(stale).await.unwrap());
    assert!(message(&second).contains("hostname=nas-gui"), "nouvelle question sur le nouvel état");
    assert_ne!(message(&first), message(&second));
    let ok = batch_call().with_input_responses(accept()).with_request_state(second.request_state.unwrap());
    match client.call_tool_once(ok).await.unwrap() {
        CallToolResponse::Complete(r) => assert_ne!(r.is_error, Some(true), "{r:?}"),
        other => panic!("résultat attendu : {other:?}"),
    }
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn batch_arguments_are_checked_as_tool_errors() {
    let (_opn, server, _dir) = setup().await;
    let client = connect(server, Human::new(ElicitationAction::Accept)).await;
    for bad in [
        json!({"ops": []}),
        json!({"ops": [{"op": "delete", "kind": "kea.reservation", "uuid": "../x"}]}),
        json!({"ops": [{"op": "drop", "kind": "kea.reservation", "uuid": R1}]}),
        json!({"ops": [{"op": "delete", "kind": "kea.reservation", "uuid": R1, "extra": 1}]}),
    ] {
        let res =
            client.call_tool(CallToolRequestParams::new("batch").with_arguments(args(bad.clone()))).await.unwrap();
        assert_eq!(res.is_error, Some(true), "{bad} : {res:?}");
    }
    client.cancel().await.unwrap();
}

// ---------- skills ----------

const SKILLS: [&str; 4] = ["dns-dhcp-host", "firewall-change", "port-forward", "wireguard-peer"];

#[tokio::test]
async fn skills_are_listed_and_fetched_with_a_verifiable_manifest() {
    let (_opn, server, _dir) = setup().await;
    let client = connect(server, Human::new(ElicitationAction::Accept)).await;
    assert!(client.peer_info().unwrap().capabilities.supports_skills(), "extension skills annoncée");
    let skills = client.list_all_skills().await.unwrap();
    let names: Vec<&str> = skills.iter().map(|s| s.name()).collect();
    assert_eq!(names, SKILLS);
    for name in SKILLS {
        let uri = format!("skill://{name}/SKILL.md");
        let got = client.get_skill(GetSkillRequestParams::new(uri.clone())).await.unwrap();
        assert_eq!(got.skill.uri, uri);
        assert!(!got.skill.frontmatter.description.is_empty());
        let SkillResources::Files(files) = &got.skill.resources else { panic!("manifeste attendu") };
        let read = client.read_resource(ReadResourceRequestParams::new(uri.clone())).await.unwrap();
        let ResourceContents::TextResourceContents { text, mime_type, .. } = &read.contents[0] else {
            panic!("{read:?}")
        };
        assert_eq!(mime_type.as_deref(), Some("text/markdown"));
        files[0].verify(text.as_bytes()).unwrap();
        assert!(text.starts_with(&format!("---\nname: {name}\n")), "{text}");
    }
    assert!(client.get_skill(GetSkillRequestParams::new("skill://inconnu/SKILL.md")).await.is_err());
    // Pointeur d'une ligne dans les instructions ; aucune description d'outil ne recopie les skills.
    let instructions = client.peer_info().unwrap().instructions.clone().unwrap_or_default();
    assert!(instructions.contains("firewall-change, port-forward, dns-dhcp-host, wireguard-peer"), "{instructions}");
    for tool in client.list_all_tools().await.unwrap() {
        assert!(!tool.description.as_deref().unwrap_or_default().contains("skill"), "{}", tool.name);
    }
    client.cancel().await.unwrap();
}

/// Client sans l'extension : les mêmes guides restent accessibles en resources et en prompts.
#[tokio::test]
async fn skills_fall_back_to_resources_and_prompts() {
    let (_opn, server, _dir) = setup().await;
    let client = connect(server, Human::new(ElicitationAction::Accept)).await;
    let resources = client.list_all_resources().await.unwrap();
    for name in SKILLS {
        let uri = format!("skill://{name}/SKILL.md");
        assert!(resources.iter().any(|r| r.uri == uri), "{uri} absente des resources");
        let prompt = client
            .get_prompt(GetPromptRequestParams::new(name).with_arguments(args(json!({"request": "demande"}))))
            .await
            .unwrap();
        let text = serde_json::to_string(&prompt.messages).unwrap();
        assert!(text.contains("Demande de l'utilisateur : demande") && !text.contains("name: "), "{text}");
    }
    // Prompt sans argument : aucune clé obligatoire.
    let bare = client.get_prompt(GetPromptRequestParams::new("firewall-change")).await.unwrap();
    assert!(serde_json::to_string(&bare.messages).unwrap().contains("anti-lockout"));
    let prompts = client.list_all_prompts().await.unwrap();
    for p in prompts.iter().filter(|p| SKILLS.contains(&p.name.as_str())) {
        assert!(p.arguments.iter().flatten().all(|a| a.required != Some(true)), "{}", p.name);
    }
    for gone in ["open-port", "dns-override", "publish-service"] {
        assert!(!prompts.iter().any(|p| p.name == gone), "doublon retiré : {gone}");
    }
    client.cancel().await.unwrap();
}
