//! Bout en bout du binaire en transport stdio (transport par défaut des clients MCP), sur tous les OS livrés dont
//! Windows : `initialize`, `tools/list` puis un outil de lecture servi par un faux OPNsense (wiremock, boucle locale).
//! Fermer stdin arrête le serveur, après la fin des écritures commencées. Aussi : refus de démarrer en HTTP hors boucle
//! locale.
#![allow(clippy::unwrap_used)]

use std::{
    io::{BufRead, BufReader, Read, Write},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc,
    time::Duration,
};

use serde_json::{Value, json};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path, path_regex},
};

/// Arrête le serveur même si une assertion échoue.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Client JSON-RPC ligne à ligne sur les flux du processus ; réponses lues par un fil dédié (délai borné).
struct Rpc {
    stdin: ChildStdin,
    lines: mpsc::Receiver<String>,
}

impl Rpc {
    fn send(&mut self, msg: &Value) {
        writeln!(self.stdin, "{msg}").unwrap();
        self.stdin.flush().unwrap();
    }

    /// Réponse à la requête `id` (les notifications intercalées sont ignorées).
    fn response(&self, id: u64) -> Value {
        loop {
            let line = self.lines.recv_timeout(Duration::from_secs(30)).expect("réponse attendue sur stdout");
            let msg: Value =
                serde_json::from_str(&line).unwrap_or_else(|e| panic!("stdout hors protocole ({e}) : {line}"));
            if msg["id"] == id {
                return msg;
            }
        }
    }
}

/// Binaire à lancer dans un environnement vide, réglé pour un faux OPNsense à l'adresse `url`.
fn command(url: &str, dir: &tempfile::TempDir) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_opnsense-mcp"));
    cmd.env_clear();
    // Windows : sans SystemRoot, l'initialisation de Winsock échoue. Racines TLS : la sandbox Nix n'a pas /etc/ssl,
    // seulement SSL_CERT_FILE (cacert) ; sans elles le client HTTP ne se construit pas, même vers http://127.0.0.1.
    // USERNAME : la restriction du répertoire de sauvegarde (icacls) reconnaît le compte courant par ce nom.
    // LLVM_PROFILE_FILE : couverture du binaire (cargo llvm-cov), sinon main.rs y figure à 0 %.
    for keep in [
        "SystemRoot",
        "SYSTEMROOT",
        "USERNAME",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "NIX_SSL_CERT_FILE",
        "LLVM_PROFILE_FILE",
    ] {
        if let Some(v) = std::env::var_os(keep) {
            cmd.env(keep, v);
        }
    }
    cmd.env("OPNSENSE_URL", url)
        .env("OPNSENSE_API_KEY", "k")
        .env("OPNSENSE_API_SECRET", "s")
        .env("OPNSENSE_BACKUP_DIR", dir.path().join("backups"));
    cmd
}

/// Lance le serveur stdio et fait la poignée de main MCP.
fn start(mut cmd: Command) -> (KillOnDrop, Rpc) {
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().unwrap();
    let (stdin, stdout) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
    let server = KillOnDrop(child);
    let (tx, lines) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                return;
            }
        }
    });
    let mut io = Rpc { stdin, lines };
    io.send(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}));
    let init = io.response(1);
    assert_eq!(init["result"]["serverInfo"]["name"], "opnsense-mcp", "{init}");
    io.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    (server, io)
}

/// Attend la fin du processus, en échec au-delà de 30 s.
async fn wait_exit(server: &mut KillOnDrop, msg: &str) -> std::process::ExitStatus {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = server.0.try_wait().unwrap() {
            return status;
        }
        assert!(std::time::Instant::now() < deadline, "{msg}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_mcp_over_stdio() {
    let opn = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/routes/gateway/status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [], "status": "ok"})))
        .mount(&opn)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let (mut server, mut io) = start(command(&opn.uri(), &dir));

    io.send(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}));
    let tools = io.response(2);
    let names: Vec<&str> =
        tools["result"]["tools"].as_array().unwrap().iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"api_get") && names.contains(&"search"), "{names:?}");

    io.send(&json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
        "name": "api_get", "arguments": {"path": "routes/gateway/status"}}}));
    let call = io.response(3);
    assert_ne!(call["result"]["isError"], true, "{call}");
    assert_eq!(call["result"]["structuredContent"]["status"], "ok", "{call}");
    assert_eq!(opn.received_requests().await.unwrap().len(), 1, "un seul appel à OPNsense");

    // Fin de stdin : le serveur s'arrête de lui-même.
    drop(io);
    wait_exit(&mut server, "le serveur doit s'arrêter à la fermeture de stdin").await;
}

/// Suppressions reçues par le faux OPNsense, dans l'ordre.
async fn deletions(opn: &MockServer) -> Vec<String> {
    let requests = opn.received_requests().await.unwrap_or_default();
    requests.iter().map(|r| r.url.path().to_owned()).filter(|p| p.contains("del_reservation")).collect()
}

/// Le client ferme stdin au milieu d'un lot (Claude Code quitté) : le processus termine le lot avant de s'arrêter, il
/// n'est pas coupé entre deux écritures.
#[tokio::test(flavor = "multi_thread")]
async fn closing_stdin_lets_a_started_batch_finish() {
    const FIRST: &str = "3f0c6c1e-8a43-4f6b-9b1e-2d6a7c9e0f11";
    const SECOND: &str = "9a1b2c3d-4e5f-4a6b-8c7d-0e1f2a3b4c5d";
    let opn = MockServer::start().await;
    for (verb, pattern, body) in [
        ("POST", "/search", json!({"rows": [], "total": 0})),
        ("GET", "/core/backup/backups/this$", json!({"items": []})),
        ("GET", "/get_reservation/", json!({"reservation": {"hostname": "tv"}})),
        ("POST", "/del_reservation/", json!({"result": "deleted"})),
    ] {
        Mock::given(method(verb))
            .and(path_regex(pattern))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&opn)
            .await;
    }
    Mock::given(path("/api/core/backup/download/this"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<?xml version=\"1.0\"?><opnsense></opnsense>"))
        .mount(&opn)
        .await;
    // Première suppression lente : stdin est fermé pendant qu'OPNsense la traite. Plus de 5 s, le temps que rmcp accorde
    // aux réponses en cours à la fermeture du transport : au-delà, seul `drain` retient la fin du processus.
    Mock::given(path(format!("/api/kea/dhcpv4/del_reservation/{FIRST}")))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"result": "deleted"})).set_delay(Duration::from_secs(7)),
        )
        .with_priority(1)
        .mount(&opn)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let mut cmd = command(&opn.uri(), &dir);
    cmd.env("OPNSENSE_ALLOW_WRITES", "true").env("OPNSENSE_SKIP_CONFIRMATION", "true");
    let (mut server, mut io) = start(cmd);
    io.send(
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "batch", "arguments": {"ops": [
        {"op": "delete", "kind": "kea.reservation", "uuid": FIRST},
        {"op": "delete", "kind": "kea.reservation", "uuid": SECOND}]}}}),
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while deletions(&opn).await.is_empty() {
        assert!(
            std::time::Instant::now() < deadline,
            "première suppression jamais envoyée : {:?}",
            io.lines.try_iter().collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(io);
    let status = wait_exit(&mut server, "le serveur doit s'arrêter une fois le lot terminé").await;
    assert!(status.success(), "{status}");
    let sent = deletions(&opn).await;
    assert!(sent.len() == 2 && sent[1].ends_with(SECOND), "lot coupé par l'arrêt : {sent:?}");
}

/// En HTTP, le binaire refuse de démarrer sur une adresse autre que 127.0.0.1 ou ::1, même avec un jeton valide.
#[tokio::test(flavor = "multi_thread")]
async fn http_refuses_to_listen_outside_the_loopback() {
    let dir = tempfile::tempdir().unwrap();
    // 127.0.0.2 d'abord : si la garde manquait, le test échouerait sans rien ouvrir au réseau.
    for bind in ["127.0.0.2:0", "0.0.0.0:0", "[::]:0"] {
        let mut cmd = command("http://127.0.0.1:9", &dir);
        cmd.env("MCP_TRANSPORT", "http").env("MCP_HTTP_TOKEN", "0123456789abcdef".repeat(3)).env("MCP_BIND", bind);
        let child = cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
        let mut server = KillOnDrop(child);
        let status = wait_exit(&mut server, &format!("{bind} : le serveur écoute au lieu de refuser")).await;
        let mut stderr = String::new();
        server.0.stderr.take().unwrap().read_to_string(&mut stderr).unwrap();
        assert!(!status.success(), "{bind} : {stderr}");
        assert!(stderr.contains(&format!("adresse {bind} refusée")), "{bind} : {stderr}");
    }
}
