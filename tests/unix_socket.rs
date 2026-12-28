//! Bout en bout du binaire tel que lancé par systemd : écoute sur socket Unix (mode 0660, jeton exigé), clé API et
//! jeton lus dans `$CREDENTIALS_DIRECTORY`, notification `READY=1` sur `NOTIFY_SOCKET`. Aucun appel à OPNsense : le
//! démarrage n'en fait pas (adresse réservée à la documentation). SIGTERM arrête proprement le serveur.
#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use std::{
    io::{Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixDatagram, UnixStream},
    },
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef";
const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#;

/// Arrête le serveur même si une assertion échoue.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Credential tel que systemd le dépose : lecture seule.
fn write_credential(path: &Path, content: &str) {
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400)).unwrap();
}

/// Envoie `POST /mcp` sur le socket et renvoie la ligne d'état HTTP.
fn status_line(socket: &Path, token: Option<&str>) -> String {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
    write!(
        stream,
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         Accept: application/json, text/event-stream\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n{INITIALIZE}",
        INITIALIZE.len()
    )
    .unwrap();
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while !line.ends_with(b"\r\n") && stream.read(&mut byte).unwrap() == 1 {
        line.push(byte[0]);
    }
    String::from_utf8_lossy(&line).trim_end().to_owned()
}

#[test]
fn serves_mcp_on_a_unix_socket_with_systemd_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let creds = dir.path().join("credentials");
    std::fs::create_dir(&creds).unwrap();
    write_credential(&creds.join("apikey"), "key=k\nsecret=s\n");
    write_credential(&creds.join("http-token"), &format!("{TOKEN}\n"));
    let socket = dir.path().join("mcp.sock");
    let notify = dir.path().join("notify.sock");
    let ready = UnixDatagram::bind(&notify).unwrap();
    ready.set_read_timeout(Some(Duration::from_secs(60))).unwrap();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_opnsense-mcp"));
    cmd.env_clear();
    // Couverture du binaire (cargo llvm-cov) : écrite à l'arrêt propre.
    if let Some(v) = std::env::var_os("LLVM_PROFILE_FILE") {
        cmd.env("LLVM_PROFILE_FILE", v);
    }
    let child = cmd
        .env("OPNSENSE_URL", "https://192.0.2.1")
        // Épinglage : aucun magasin de certificats système requis (sandbox de build).
        .env("OPNSENSE_CERT_SHA256", "AA".repeat(32))
        .env("OPNSENSE_BACKUP_DIR", dir.path().join("backups"))
        .env("MCP_TRANSPORT", "http")
        .env("MCP_HTTP_UNIX_SOCKET", &socket)
        .env("CREDENTIALS_DIRECTORY", &creds)
        .env("NOTIFY_SOCKET", &notify)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut server = KillOnDrop(child);

    // READY=1 n'est envoyé qu'une fois le socket ouvert.
    let mut buf = [0u8; 64];
    let n = ready.recv(&mut buf).expect("READY=1 attendu sur NOTIFY_SOCKET");
    assert_eq!(&buf[..n], b"READY=1");
    let mode = std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o660, "propriétaire et groupe seulement");

    // Le jeton reste exigé sur le socket.
    let missing = status_line(&socket, None);
    assert!(missing.ends_with(" 401 Unauthorized"), "{missing}");
    let wrong = status_line(&socket, Some(&"u".repeat(48)));
    assert!(wrong.ends_with(" 401 Unauthorized"), "{wrong}");
    let ok = status_line(&socket, Some(TOKEN));
    assert!(ok.ends_with(" 200 OK"), "{ok}");

    // Arrêt par systemd (SIGTERM, envoyé par le shell : le dépôt est sans `unsafe`) : code 0, socket retiré.
    let pid = server.0.id().to_string();
    assert!(Command::new("sh").args(["-c", "kill -TERM \"$1\"", "sh", &pid]).status().unwrap().success());
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = server.0.try_wait().unwrap() {
            break status;
        }
        assert!(std::time::Instant::now() < deadline, "le serveur doit s'arrêter sur SIGTERM");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(status.success(), "{status}");
    assert!(!socket.exists(), "socket retiré à l'arrêt");
}
