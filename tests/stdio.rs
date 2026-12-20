//! Bout en bout du binaire en transport stdio (transport par défaut des clients MCP), sur tous les OS livrés dont
//! Windows : `initialize`, `tools/list` puis un outil de lecture servi par un faux OPNsense (wiremock, boucle locale).
//! Fermer stdin arrête le serveur.
#![allow(clippy::unwrap_used)]

use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc,
    time::Duration,
};

use serde_json::{Value, json};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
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

#[tokio::test(flavor = "multi_thread")]
async fn serves_mcp_over_stdio() {
    let opn = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/routes/gateway/status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [], "status": "ok"})))
        .mount(&opn)
        .await;
    let dir = tempfile::tempdir().unwrap();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_opnsense-mcp"));
    cmd.env_clear();
    // Windows : sans SystemRoot, l'initialisation de Winsock échoue. Racines TLS : la sandbox Nix n'a pas /etc/ssl,
    // seulement SSL_CERT_FILE (cacert) ; sans elles le client HTTP ne se construit pas, même vers http://127.0.0.1.
    for keep in ["SystemRoot", "SYSTEMROOT", "SSL_CERT_FILE", "SSL_CERT_DIR", "NIX_SSL_CERT_FILE"] {
        if let Some(v) = std::env::var_os(keep) {
            cmd.env(keep, v);
        }
    }
    let mut child = cmd
        .env("OPNSENSE_URL", opn.uri())
        .env("OPNSENSE_API_KEY", "k")
        .env("OPNSENSE_API_SECRET", "s")
        .env("OPNSENSE_BACKUP_DIR", dir.path().join("backups"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let (stdin, stdout) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
    let mut server = KillOnDrop(child);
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
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while server.0.try_wait().unwrap().is_none() {
        assert!(std::time::Instant::now() < deadline, "le serveur doit s'arrêter à la fermeture de stdin");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
