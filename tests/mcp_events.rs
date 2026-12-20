//! Bout en bout des notifications : progression, journal MCP, abonnements aux resources
//! (resources/subscribe et subscriptions/listen) — client rmcp ⇄ serveur (duplex) ⇄ faux OPNsense (wiremock).
#![allow(clippy::unwrap_used, deprecated)]
use std::{
    sync::{Arc, Mutex},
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
    ClientHandler, ClientServiceExt, RoleClient, ServiceExt,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ClientCapabilities, ClientConfig, ElicitRequestParams,
        ElicitResult, ElicitationAction, GetTaskParams, InputResponses, LoggingLevel, LoggingMessageNotificationParam,
        ProgressNotificationParam, ProtocolVersion, RequestParamsMeta, ResourceUpdatedNotificationParam,
        ServerNotification, SetLevelRequestParams, SubscribeRequestParams, SubscriptionFilter, TaskPayload, TaskStatus,
        UnsubscribeRequestParams, UpdateTaskParams,
    },
    service::{NotificationContext, RequestContext, RunningService},
};
use serde_json::{Value, json};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path, path_regex},
};

const POLL: Duration = Duration::from_millis(50);
const UUID: &str = "3f0c6c1e-8a43-4f6b-9b1e-2d6a7c9e0f11";
const SERVICES: &str = "opnsense://status/services";
const XML: &str = "<?xml version=\"1.0\"?><opnsense><secret>TOPSECRET</secret></opnsense>";

/// Réponses par défaut (priorité basse) : collections vides pour les empreintes de départ, historique de
/// révisions vide.
async fn mount_defaults(opn: &MockServer) {
    Mock::given(method("POST"))
        .and(path_regex(r"^/api/[^/]+/[^/]+/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"rows": [], "total": 0})))
        .with_priority(10)
        .mount(opn)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/core/backup/backups/this"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": []})))
        .with_priority(10)
        .mount(opn)
        .await;
}

async fn setup(allow_writes: bool) -> (MockServer, OpnsenseMcp, tempfile::TempDir) {
    let opn = MockServer::start().await;
    mount_defaults(&opn).await;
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
        ServicePolicy { allow_writes, redact_pubkeys: false },
    );
    (opn, OpnsenseMcp::new(Arc::new(svc), false).with_poll_interval(POLL), dir)
}

/// Client qui confirme (simule l'humain) et enregistre les notifications reçues.
#[derive(Clone, Default)]
struct Observer {
    progress: Arc<Mutex<Vec<ProgressNotificationParam>>>,
    logs: Arc<Mutex<Vec<LoggingMessageNotificationParam>>>,
    updates: Arc<Mutex<Vec<String>>>,
    /// Déclare l'extension Tasks (SEP-2663).
    tasks: bool,
}

impl ClientHandler for Observer {
    fn get_info(&self) -> ClientConfig {
        let mut info = ClientConfig::default();
        info.capabilities.elicitation = Some(Default::default());
        if self.tasks {
            info.capabilities.extensions = ClientCapabilities::builder().enable_tasks().build().extensions;
        }
        info
    }

    async fn create_elicitation(
        &self,
        _request: ElicitRequestParams,
        _ctx: RequestContext<RoleClient>,
    ) -> Result<ElicitResult, rmcp::ErrorData> {
        Ok(ElicitResult::new(ElicitationAction::Accept).with_content(json!({"confirm": true})))
    }

    async fn on_progress(&self, params: ProgressNotificationParam, _ctx: NotificationContext<RoleClient>) {
        self.progress.lock().unwrap().push(params);
    }

    async fn on_logging_message(&self, params: LoggingMessageNotificationParam, _ctx: NotificationContext<RoleClient>) {
        self.logs.lock().unwrap().push(params);
    }

    async fn on_resource_updated(
        &self,
        params: ResourceUpdatedNotificationParam,
        _ctx: NotificationContext<RoleClient>,
    ) {
        self.updates.lock().unwrap().push(params.uri);
    }
}

async fn connect(server: OpnsenseMcp, observer: Observer) -> RunningService<RoleClient, Observer> {
    let (a, b) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let running = server.serve(a).await.unwrap();
        let _ = running.waiting().await;
    });
    observer.serve(b).await.unwrap()
}

async fn mount_firewall(opn: &MockServer) {
    Mock::given(path("/api/core/backup/download/this"))
        .respond_with(ResponseTemplate::new(200).set_body_string(XML))
        .mount(opn)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/firewall/filter/apply"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "OK\n"})))
        .mount(opn)
        .await;
    Mock::given(path("/api/core/system/status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"metadata": {}})))
        .mount(opn)
        .await;
}

fn apply_firewall() -> CallToolRequestParams {
    CallToolRequestParams::new("apply").with_arguments(json!({"kind": "firewall.rule"}).as_object().unwrap().clone())
}

fn services(running: bool) -> Value {
    json!({"rows": [{"id": "unbound", "name": "unbound", "description": "DNS", "running": if running { 1 } else { 0 }}], "total": 1})
}

/// Mock de core/service/search : `first` pour les `n` premières lectures, puis `then`.
async fn mount_services(opn: &MockServer, first: Value, n: u64, then: Value) {
    Mock::given(path("/api/core/service/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(first))
        .up_to_n_times(n)
        .with_priority(1)
        .mount(opn)
        .await;
    Mock::given(path("/api/core/service/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(then))
        .with_priority(2)
        .mount(opn)
        .await;
}

async fn service_reads(opn: &MockServer) -> usize {
    opn.received_requests().await.unwrap().iter().filter(|r| r.url.path() == "/api/core/service/search").count()
}

/// La sonde s'arrête : le nombre de lectures finit par ne plus bouger (attente sur l'état, pas sur une durée fixe,
/// pour ne pas dépendre de la charge des runners).
async fn assert_polling_stops(opn: &MockServer, msg: &str) {
    for _ in 0..40 {
        let before = service_reads(opn).await;
        tokio::time::sleep(POLL * 6).await;
        if service_reads(opn).await == before {
            return;
        }
    }
    panic!("{msg}");
}

/// Attend la première lecture de la sonde (attente sur l'état, comme [`assert_polling_stops`]).
async fn wait_for_reads(opn: &MockServer) {
    for _ in 0..200 {
        if service_reads(opn).await >= 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("aucune lecture de la sonde après l'abonnement");
}

async fn wait_for(mut done: impl FnMut() -> bool) {
    for _ in 0..200 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("délai dépassé");
}

#[tokio::test]
async fn capabilities_advertise_subscribe_and_logging_without_list_changed() {
    let (_opn, server, _dir) = setup(false).await;
    let client = connect(server, Observer::default()).await;
    let caps = &client.peer_info().unwrap().capabilities;
    let resources = caps.resources.as_ref().unwrap();
    assert_eq!(resources.subscribe, Some(true));
    assert_eq!(resources.list_changed, None, "liste fixe");
    assert!(caps.logging.is_some());
    assert_eq!(caps.tools.as_ref().unwrap().list_changed, None);
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn firewall_apply_streams_progress_and_respects_log_level() {
    let (opn, server, _dir) = setup(true).await;
    mount_firewall(&opn).await;
    let observer = Observer::default();
    let client = connect(server, observer.clone()).await;

    // Sans logging/setLevel : progression, mais aucun message de journal.
    let res = client.call_tool(apply_firewall()).await.unwrap();
    assert_ne!(res.is_error, Some(true), "{res:?}");
    let progress = observer.progress.lock().unwrap().clone();
    assert!(progress.len() >= 4, "{progress:?}");
    assert!(progress.windows(2).all(|w| w[0].progress < w[1].progress), "croissante");
    let last = progress.last().unwrap();
    assert_eq!(Some(last.progress), last.total, "terminée");
    assert!(progress.iter().any(|p| p.message.as_deref().unwrap_or_default().contains("sauvegarde")));
    assert!(observer.logs.lock().unwrap().is_empty(), "journal muet sans setLevel");

    // setLevel(notice) : seuls notice et au-delà.
    client.set_level(SetLevelRequestParams::new(LoggingLevel::Notice)).await.unwrap();
    client.call_tool(apply_firewall()).await.unwrap();
    let logs = observer.logs.lock().unwrap().clone();
    assert_eq!(logs.len(), 1, "{logs:?}");
    assert_eq!(logs[0].level, LoggingLevel::Notice);
    assert_eq!(logs[0].logger.as_deref(), Some("opnsense-mcp"));

    // setLevel(info) : la sauvegarde est aussi journalisée, sans contenu de config.xml.
    client.set_level(SetLevelRequestParams::new(LoggingLevel::Info)).await.unwrap();
    client.call_tool(apply_firewall()).await.unwrap();
    let logs = observer.logs.lock().unwrap().clone();
    assert_eq!(logs.len(), 3, "{logs:?}");
    assert_eq!(logs[1].level, LoggingLevel::Info);
    let all = format!("{logs:?}{:?}", observer.progress.lock().unwrap());
    assert!(!all.contains("TOPSECRET") && !all.contains("<opnsense"), "{all}");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn delete_streams_progress() {
    let (opn, server, _dir) = setup(true).await;
    Mock::given(path("/api/core/backup/download/this"))
        .respond_with(ResponseTemplate::new(200).set_body_string(XML))
        .mount(&opn)
        .await;
    Mock::given(path(format!("/api/kea/dhcpv4/get_reservation/{UUID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"reservation": {"hostname": "tv"}})))
        .mount(&opn)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/api/kea/dhcpv4/del_reservation/{UUID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"result": "deleted"})))
        .expect(1)
        .mount(&opn)
        .await;
    let observer = Observer::default();
    let client = connect(server, observer.clone()).await;
    let res = client
        .call_tool(
            CallToolRequestParams::new("delete")
                .with_arguments(json!({"kind": "kea.reservation", "uuid": UUID}).as_object().unwrap().clone()),
        )
        .await
        .unwrap();
    assert_ne!(res.is_error, Some(true), "{res:?}");
    let steps: Vec<(f64, Option<f64>)> =
        observer.progress.lock().unwrap().iter().map(|p| (p.progress, p.total)).collect();
    assert_eq!(steps, vec![(1.0, Some(4.0)), (2.0, Some(4.0)), (3.0, Some(4.0)), (4.0, Some(4.0))]);
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn resources_subscribe_notifies_changes_then_stops_polling() {
    let (opn, server, _dir) = setup(false).await;
    mount_services(&opn, services(true), 2, services(false)).await;
    let observer = Observer::default();
    let client = connect(server, observer.clone()).await;

    tokio::time::sleep(POLL * 4).await;
    assert_eq!(service_reads(&opn).await, 0, "aucune sonde sans abonné");

    client.subscribe(SubscribeRequestParams::new(SERVICES)).await.unwrap();
    client.subscribe(SubscribeRequestParams::new(SERVICES)).await.unwrap(); // idempotent
    let updates = observer.updates.clone();
    wait_for(|| !updates.lock().unwrap().is_empty()).await;
    tokio::time::sleep(POLL * 4).await;
    assert_eq!(*observer.updates.lock().unwrap(), vec![SERVICES.to_owned()], "une notification par changement");

    client.unsubscribe(UnsubscribeRequestParams::new(SERVICES)).await.unwrap();
    assert_polling_stops(&opn, "sonde arrêtée après le dernier désabonnement").await;
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn session_end_stops_polling() {
    let (opn, server, _dir) = setup(false).await;
    mount_services(&opn, services(true), 1, services(true)).await;
    let client = connect(server, Observer::default()).await;
    client.subscribe(SubscribeRequestParams::new(SERVICES)).await.unwrap();
    wait_for_reads(&opn).await;
    client.cancel().await.unwrap();
    assert_polling_stops(&opn, "fin de session : plus de sonde").await;
}

#[tokio::test]
async fn non_watchable_resources_are_refused() {
    let (_opn, server, _dir) = setup(false).await;
    let client = connect(server, Observer::default()).await;
    for uri in ["opnsense://kinds", "opnsense://status/system", "file:///etc/passwd"] {
        assert!(client.subscribe(SubscribeRequestParams::new(uri)).await.is_err(), "{uri}");
    }
    client.cancel().await.unwrap();
}

/// `subscriptions/listen` dans le cycle sans initialize (discover), négocié à `version`.
async fn listen_streams_resource_updates(version: ProtocolVersion) {
    let (opn, server, _dir) = setup(false).await;
    mount_services(&opn, services(true), 2, services(false)).await;
    let (a, b) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let running = server.serve(a).await.unwrap();
        let _ = running.waiting().await;
    });
    // Cycle de vie sans initialize (discover) : subscriptions/listen au lieu de resources/subscribe.
    let client =
        ().serve_with_lifecycle(b, rmcp::ClientLifecycleMode::Discover { preferred_versions: vec![version.clone()] })
            .await
            .unwrap();
    assert_eq!(client.peer_info().unwrap().protocol_version, version);
    let mut subscription = client
        .listen(
            SubscriptionFilter::builder()
                .tools_list_changed()
                .resource_subscriptions([SERVICES, "opnsense://kinds"])
                .build(),
        )
        .await
        .unwrap();
    assert_eq!(
        subscription.acknowledged(),
        &SubscriptionFilter::builder().resource_subscription(SERVICES).build(),
        "seule la resource observable est acceptée, pas de listChanged"
    );
    let n = tokio::time::timeout(Duration::from_secs(5), subscription.next()).await.unwrap().unwrap().unwrap();
    let ServerNotification::ResourceUpdatedNotification(update) = n else { panic!("{n:?}") };
    assert_eq!(update.params.uri, SERVICES);

    subscription.cancel().await.unwrap();
    assert_polling_stops(&opn, "annulation de listen : sonde arrêtée").await;
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn subscriptions_listen_streams_resource_updates_2025_11_25() {
    listen_streams_resource_updates(ProtocolVersion::V_2025_11_25).await;
}

/// Le serveur annonce désormais 2026-07-28 : `subscriptions/listen` y est joignable.
#[tokio::test]
async fn subscriptions_listen_streams_resource_updates_2026_07_28() {
    listen_streams_resource_updates(ProtocolVersion::V_2026_07_28).await;
}

async fn connect_2026(server: OpnsenseMcp, observer: Observer) -> RunningService<RoleClient, Observer> {
    let (a, b) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let running = server.serve(a).await.unwrap();
        let _ = running.waiting().await;
    });
    let lifecycle = rmcp::ClientLifecycleMode::Discover { preferred_versions: vec![ProtocolVersion::V_2026_07_28] };
    observer.serve_with_lifecycle(b, lifecycle).await.unwrap()
}

fn with_log_level(mut params: CallToolRequestParams, level: LoggingLevel) -> CallToolRequestParams {
    params.meta_or_default().set_log_level(level);
    params
}

fn assert_complete(progress: &[ProgressNotificationParam]) {
    assert!(progress.len() >= 4, "{progress:?}");
    assert!(progress.windows(2).all(|w| w[0].progress < w[1].progress), "croissante : {progress:?}");
    let last = progress.last().unwrap();
    assert_eq!(Some(last.progress), last.total, "terminée");
}

/// 2026-07-28 : confirmation MRTR (deux tours) et progression ; niveau de journal porté par le `_meta` de la requête.
#[tokio::test]
async fn mrtr_apply_streams_progress_and_uses_per_request_log_level() {
    let (opn, server, _dir) = setup(true).await;
    mount_firewall(&opn).await;
    let observer = Observer::default();
    let client = connect_2026(server, observer.clone()).await;
    assert_eq!(client.peer_info().unwrap().protocol_version, ProtocolVersion::V_2026_07_28);

    // Sans logLevel dans _meta : progression, aucun message de journal.
    let res = client.call_tool(apply_firewall()).await.unwrap();
    assert_ne!(res.is_error, Some(true), "{res:?}");
    assert_complete(&observer.progress.lock().unwrap());
    assert!(observer.logs.lock().unwrap().is_empty(), "journal muet sans logLevel");

    // logLevel=info dans _meta : sauvegarde (info) puis application (notice).
    observer.progress.lock().unwrap().clear();
    let res = client.call_tool(with_log_level(apply_firewall(), LoggingLevel::Info)).await.unwrap();
    assert_ne!(res.is_error, Some(true), "{res:?}");
    assert_complete(&observer.progress.lock().unwrap());
    let levels: Vec<LoggingLevel> = observer.logs.lock().unwrap().iter().map(|l| l.level).collect();
    assert_eq!(levels, vec![LoggingLevel::Info, LoggingLevel::Notice]);
    let all = format!("{:?}{:?}", observer.logs.lock().unwrap(), observer.progress.lock().unwrap());
    assert!(!all.contains("TOPSECRET") && !all.contains("<opnsense"), "{all}");
    client.cancel().await.unwrap();
}

/// `apply` exécuté en tâche (SEP-2663) : la progression et le journal suivent le `progressToken` de l'appel d'origine.
#[tokio::test]
async fn apply_as_task_still_streams_progress_and_logs() {
    let (opn, server, _dir) = setup(true).await;
    mount_firewall(&opn).await;
    let observer = Observer { tasks: true, ..Observer::default() };
    let client = connect_2026(server, observer.clone()).await;
    let response = client.call_tool_once(with_log_level(apply_firewall(), LoggingLevel::Notice)).await.unwrap();
    let CallToolResponse::Task(created) = response else { panic!("tâche attendue : {response:?}") };
    let id = created.task.task_id.clone();
    let mut confirmed = false;
    let mut done = None;
    for _ in 0..250 {
        let task = client.peer().get_task(GetTaskParams::new(id.clone())).await.unwrap().task;
        if task.status() == TaskStatus::InputRequired && !confirmed {
            let ok = json!({"action": "accept", "content": {"confirm": true}});
            let responses = InputResponses::from([("confirm-0".to_owned(), ok)]);
            client.peer().update_task(UpdateTaskParams::new(id.clone(), responses)).await.unwrap();
            confirmed = true;
        }
        if task.status().is_terminal() {
            done = Some(task);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let done = done.expect("tâche terminée");
    let TaskPayload::Completed { result } = done.payload else { panic!("{done:?}") };
    let result: CallToolResult = serde_json::from_value(Value::Object(result)).unwrap();
    assert_eq!(result.structured_content.unwrap()["status"], "applied");
    // Notifications envoyées pendant la tâche : attendre qu'elles soient toutes arrivées.
    let (logs, progress) = (observer.logs.clone(), observer.progress.clone());
    wait_for(|| {
        let finished = progress.lock().unwrap().last().is_some_and(|p| Some(p.progress) == p.total);
        finished && !logs.lock().unwrap().is_empty()
    })
    .await;
    assert_complete(&observer.progress.lock().unwrap());
    let levels: Vec<LoggingLevel> = observer.logs.lock().unwrap().iter().map(|l| l.level).collect();
    assert_eq!(levels, vec![LoggingLevel::Notice]);
    client.cancel().await.unwrap();
}
