//! Écoute du transport HTTP sur un socket Unix : l'accès est contrôlé par le système de fichiers (propriétaire et
//! groupe du socket, mode 0660) en plus du jeton porteur, ce que le port TCP en boucle locale ne permet pas (tout compte
//! local peut s'y connecter).
#[cfg(unix)]
use std::{io, path::Path};

/// Mode du socket : propriétaire et groupe (comptes clients ajoutés au groupe), personne d'autre.
#[cfg(unix)]
pub const SOCKET_MODE: u32 = 0o660;

/// Ouvre le socket Unix `path` (chemin absolu) en mode [`SOCKET_MODE`]. Un socket resté d'une exécution précédente
/// est remplacé ; un socket encore servi par un autre processus, ou un fichier d'un autre type, est refusé. À appeler
/// dans le runtime tokio.
#[cfg(unix)]
pub fn bind_unix(path: &Path) -> io::Result<tokio::net::UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("MCP_HTTP_UNIX_SOCKET doit être un chemin absolu (reçu {})", path.display()),
        ));
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => {
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("{} est déjà servi par un autre processus", path.display()),
                ));
            }
            std::fs::remove_file(path)?;
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} existe et n'est pas un socket", path.display()),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = tokio::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(SOCKET_MODE))?;
    Ok(listener)
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[tokio::test]
    async fn socket_is_group_accessible_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mcp.sock");
        let _listener = bind_unix(&path).unwrap();
        assert_eq!(mode(&path), SOCKET_MODE);
    }

    #[tokio::test]
    async fn stale_socket_is_replaced_but_live_one_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mcp.sock");
        let live = std::os::unix::net::UnixListener::bind(&path).unwrap();
        assert_eq!(bind_unix(&path).unwrap_err().kind(), io::ErrorKind::AddrInUse, "instance déjà active");
        drop(live); // le fichier reste : socket orphelin d'une exécution précédente
        assert!(path.exists());
        let _listener = bind_unix(&path).unwrap();
        assert_eq!(mode(&path), SOCKET_MODE);
    }

    #[tokio::test]
    async fn other_files_and_relative_paths_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.xml");
        std::fs::write(&file, "x").unwrap();
        assert_eq!(bind_unix(&file).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "x", "fichier intact");
        assert_eq!(bind_unix(Path::new("mcp.sock")).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }
}
