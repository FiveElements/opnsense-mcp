//! Intégration systemd minimale, sans dépendance : répertoire des credentials (`LoadCredential=`) et notification
//! de disponibilité (`sd_notify`, `Type=notify`). Sans systemd (variables absentes), rien ne change.
use std::{
    ffi::{OsStr, OsString},
    io,
    path::{Path, PathBuf},
};

/// Variable posée par systemd quand l'unité charge des credentials (`LoadCredential=`, `SetCredential=`).
pub const CREDENTIALS_DIRECTORY: &str = "CREDENTIALS_DIRECTORY";
/// Credential de la clé API (format `apikey.txt` d'OPNsense), repli de `OPNSENSE_API_KEY_FILE`.
pub const CREDENTIAL_API_KEY: &str = "apikey";
/// Credential du jeton Bearer du transport HTTP, repli de `MCP_HTTP_TOKEN_FILE`.
pub const CREDENTIAL_HTTP_TOKEN: &str = "http-token";
/// Credential du CA PEM d'OPNsense, repli de `OPNSENSE_CA_CERT`.
pub const CREDENTIAL_CA_CERT: &str = "ca.pem";

/// Répertoire des credentials de l'unité (`$CREDENTIALS_DIRECTORY`), s'il est défini et absolu.
pub fn credentials_dir() -> Option<PathBuf> {
    credentials_dir_from(std::env::var_os(CREDENTIALS_DIRECTORY))
}

fn credentials_dir_from(value: Option<OsString>) -> Option<PathBuf> {
    value.map(PathBuf::from).filter(|p| p.is_absolute())
}

/// Chemin du credential `name` dans `dir`, s'il existe.
pub fn credential(dir: Option<&Path>, name: &str) -> Option<PathBuf> {
    dir.map(|d| d.join(name)).filter(|p| p.is_file())
}

/// Vrai si `path` est dans le répertoire des credentials : géré par systemd (lecture seule, accessible au seul compte
/// du service et à root). Ses fichiers sont en 0400 mais, quand le système de fichiers le permet, systemd y ajoute une
/// ACL de lecture pour le compte du service : le masque ACL apparaît alors dans les bits « groupe » (mode 0440). Le
/// contrôle « lisible par d'autres comptes » ne s'y applique donc pas.
///
/// Comparaison sur les chemins canonisés : `Path::starts_with` est lexical, un `..` (`$CREDENTIALS_DIRECTORY/../..`)
/// ou un lien symbolique ferait sinon sauter le contrôle de mode pour un fichier situé ailleurs. Chemin introuvable :
/// faux (le contrôle s'applique).
pub fn is_in_credentials_dir(path: &Path, dir: Option<&Path>) -> bool {
    let Some(dir) = dir else { return false };
    match (std::fs::canonicalize(path), std::fs::canonicalize(dir)) {
        (Ok(path), Ok(dir)) => path.starts_with(dir),
        _ => false,
    }
}

/// Signale à systemd que le service est prêt (`READY=1`) si `NOTIFY_SOCKET` est défini (`Type=notify`). Renvoie
/// `Ok(false)` sans systemd.
pub fn notify_ready() -> io::Result<bool> {
    notify_to(std::env::var_os("NOTIFY_SOCKET").as_deref(), "READY=1")
}

/// Envoie `message` au socket de notification `socket` (chemin, ou `@nom` abstrait sous Linux).
pub fn notify_to(socket: Option<&OsStr>, message: &str) -> io::Result<bool> {
    let Some(socket) = socket.filter(|s| !s.is_empty()) else {
        return Ok(false);
    };
    send_datagram(socket, message.as_bytes())?;
    Ok(true)
}

#[cfg(unix)]
fn send_datagram(socket: &OsStr, message: &[u8]) -> io::Result<()> {
    use std::os::unix::{ffi::OsStrExt, net::UnixDatagram};
    let sock = UnixDatagram::unbound()?;
    let sent = match socket.as_bytes().strip_prefix(b"@") {
        Some(name) => send_abstract(&sock, name, message)?,
        None => sock.send_to(message, Path::new(socket))?,
    };
    if sent == message.len() { Ok(()) } else { Err(io::Error::other("notification systemd tronquée")) }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn send_abstract(sock: &std::os::unix::net::UnixDatagram, name: &[u8], message: &[u8]) -> io::Result<usize> {
    #[cfg(target_os = "android")]
    use std::os::android::net::SocketAddrExt;
    #[cfg(target_os = "linux")]
    use std::os::linux::net::SocketAddrExt;
    let addr = std::os::unix::net::SocketAddr::from_abstract_name(name)?;
    sock.send_to_addr(message, &addr)
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
fn send_abstract(_: &std::os::unix::net::UnixDatagram, _: &[u8], _: &[u8]) -> io::Result<usize> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "socket abstrait non pris en charge sur ce système"))
}

#[cfg(not(unix))]
fn send_datagram(_: &OsStr, _: &[u8]) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "NOTIFY_SOCKET n'est pris en charge que sous Unix"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_dir_must_be_absolute() {
        assert_eq!(credentials_dir_from(None), None);
        assert_eq!(credentials_dir_from(Some("relatif/creds".into())), None);
        let abs = if cfg!(windows) { "C:/run/credentials/x" } else { "/run/credentials/x" };
        assert_eq!(credentials_dir_from(Some(abs.into())), Some(PathBuf::from(abs)));
    }

    #[test]
    fn credential_lookup_and_membership() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(CREDENTIAL_API_KEY), "key=a\nsecret=b\n").unwrap();
        assert_eq!(credential(Some(dir.path()), CREDENTIAL_API_KEY), Some(dir.path().join(CREDENTIAL_API_KEY)));
        assert_eq!(credential(Some(dir.path()), CREDENTIAL_HTTP_TOKEN), None, "absent");
        assert_eq!(credential(None, CREDENTIAL_API_KEY), None, "sans systemd");
        let inside = dir.path().join(CREDENTIAL_API_KEY);
        assert!(is_in_credentials_dir(&inside, Some(dir.path())));
        assert!(!is_in_credentials_dir(Path::new("/etc/apikey"), Some(dir.path())));
        assert!(!is_in_credentials_dir(&inside, None));
    }

    #[test]
    fn dot_dot_does_not_escape_the_credentials_dir() {
        let root = tempfile::tempdir().unwrap();
        let creds = root.path().join("creds");
        std::fs::create_dir(&creds).unwrap();
        std::fs::write(root.path().join("apikey.txt"), "key=a\nsecret=b\n").unwrap();
        // lexicalement sous le répertoire des credentials, en réalité à côté
        let escaped = creds.join("..").join("apikey.txt");
        assert!(escaped.starts_with(&creds), "prémisse : comparaison lexicale trompée");
        assert!(!is_in_credentials_dir(&escaped, Some(&creds)));
        assert!(!is_in_credentials_dir(&creds.join("absent"), Some(&creds)), "introuvable : contrôle appliqué");
    }

    #[cfg(unix)]
    #[test]
    fn symlink_out_of_the_credentials_dir_is_not_a_credential() {
        let root = tempfile::tempdir().unwrap();
        let creds = root.path().join("creds");
        std::fs::create_dir(&creds).unwrap();
        let outside = root.path().join("apikey.txt");
        std::fs::write(&outside, "key=a\nsecret=b\n").unwrap();
        let link = creds.join(CREDENTIAL_API_KEY);
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        assert!(!is_in_credentials_dir(&link, Some(&creds)));
    }

    #[test]
    fn notify_without_socket_is_a_no_op() {
        assert!(!notify_to(None, "READY=1").unwrap());
        assert!(!notify_to(Some(OsStr::new("")), "READY=1").unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn notify_sends_ready_to_the_socket() {
        use std::os::unix::net::UnixDatagram;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify.sock");
        let receiver = UnixDatagram::bind(&path).unwrap();
        assert!(notify_to(Some(path.as_os_str()), "READY=1").unwrap());
        let mut buf = [0u8; 64];
        let n = receiver.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
        let missing = dir.path().join("absent.sock");
        assert!(notify_to(Some(missing.as_os_str()), "READY=1").is_err(), "erreur remontée, pas de panique");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn notify_supports_abstract_sockets() {
        use std::os::{linux::net::SocketAddrExt, unix::net::UnixDatagram};
        let name = format!("opnsense-mcp-test-{}", std::process::id());
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let receiver = UnixDatagram::bind_addr(&addr).unwrap();
        assert!(notify_to(Some(OsStr::new(&format!("@{name}"))), "READY=1").unwrap());
        let mut buf = [0u8; 64];
        let n = receiver.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
    }
}
