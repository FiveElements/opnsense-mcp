//! Écoute du transport HTTP sur un socket Unix : l'accès est contrôlé par le système de fichiers (propriétaire et
//! groupe du socket, mode 0660) en plus du jeton porteur, ce que le port TCP en boucle locale ne permet pas (tout compte
//! local peut s'y connecter).
#[cfg(unix)]
use std::{
    io,
    path::{Path, PathBuf},
};

/// Mode du socket : propriétaire et groupe (comptes clients ajoutés au groupe), personne d'autre.
#[cfg(unix)]
pub const SOCKET_MODE: u32 = 0o660;

/// Taille de `sun_path` (zéro final compris) : 108 octets sous Linux, 104 sous macOS et les BSD.
#[cfg(unix)]
const SUN_PATH_LEN: usize = if cfg!(any(target_os = "linux", target_os = "android")) { 108 } else { 104 };

/// Préfixe du répertoire privé où le socket est créé avant d'être renommé (voir [`bind_unix`]).
#[cfg(unix)]
const STAGING_PREFIX: &str = ".mcp-";

/// Ouvre le socket Unix `path` (chemin absolu) en mode [`SOCKET_MODE`]. Un socket resté d'une exécution précédente
/// est remplacé ; un socket encore servi par un autre processus, ou un fichier d'un autre type, est refusé. À appeler
/// dans le runtime tokio.
///
/// Aucune fenêtre d'accès : `bind` crée le socket avec le mode du umask, que [`SOCKET_MODE`] ne corrige qu'ensuite.
/// Le socket est donc créé dans un répertoire temporaire privé (0700) à côté de `path`, mis en [`SOCKET_MODE`], puis
/// renommé (atomique, même système de fichiers) : aucun autre compte ne peut s'y connecter avant le bon mode.
#[cfg(unix)]
pub fn bind_unix(path: &Path) -> io::Result<tokio::net::UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("MCP_HTTP_UNIX_SOCKET doit être un chemin absolu (reçu {})", path.display()),
        ));
    }
    let Some(parent) = path.parent().filter(|_| path.file_name().is_some()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("MCP_HTTP_UNIX_SOCKET doit nommer un fichier (reçu {})", path.display()),
        ));
    };
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => {
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("{} est déjà servi par un autre processus", path.display()),
                ));
            }
            // Socket orphelin : remplacé par le renommage ci-dessous.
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
    let staging = Staging::create(parent)?;
    let temporary = staging.0.join("s");
    // Le chemin final (celui des clients) et le chemin temporaire doivent tous deux tenir dans `sun_path`.
    let extra = temporary.as_os_str().len().saturating_sub(path.as_os_str().len());
    if path.as_os_str().len() + extra >= SUN_PATH_LEN {
        let room = (SUN_PATH_LEN - 1).saturating_sub(extra);
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "MCP_HTTP_UNIX_SOCKET trop long ({} octets) : {room} au plus, le socket étant d'abord créé dans un \
                 répertoire privé voisin",
                path.as_os_str().len()
            ),
        ));
    }
    let listener = tokio::net::UnixListener::bind(&temporary)?;
    std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(SOCKET_MODE))?;
    std::fs::rename(&temporary, path)?;
    Ok(listener)
}

/// Répertoire temporaire privé (0700) où le socket est créé ; supprimé à la libération, socket compris en cas d'échec.
#[cfg(unix)]
struct Staging(PathBuf);

#[cfg(unix)]
impl Staging {
    fn create(parent: &Path) -> io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let mut last = None;
        for _ in 0..8 {
            let mut bytes = [0u8; 4];
            getrandom::fill(&mut bytes).map_err(|e| io::Error::other(format!("source d'aléa indisponible : {e}")))?;
            let suffix: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            let dir = parent.join(format!("{STAGING_PREFIX}{suffix}"));
            // Le mode est réduit par le umask, jamais élargi.
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => return Ok(Self(dir)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last.unwrap_or_else(|| io::Error::other("répertoire temporaire du socket impossible à créer")))
    }
}

#[cfg(unix)]
impl Drop for Staging {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// Entrées du répertoire : aucun répertoire temporaire ne doit rester.
    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> =
            std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    #[tokio::test]
    async fn socket_is_group_accessible_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mcp.sock");
        let _listener = bind_unix(&path).unwrap();
        assert_eq!(mode(&path), SOCKET_MODE);
        assert_eq!(entries(dir.path()), ["mcp.sock"], "répertoire temporaire supprimé");
    }

    #[tokio::test]
    async fn renamed_socket_accepts_connections() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mcp.sock");
        let listener = bind_unix(&path).unwrap();
        let client = tokio::net::UnixStream::connect(&path);
        let (accepted, connected) = tokio::join!(listener.accept(), client);
        accepted.unwrap();
        connected.unwrap();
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
        assert_eq!(entries(dir.path()), ["mcp.sock"]);
    }

    #[tokio::test]
    async fn other_files_and_relative_paths_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.xml");
        std::fs::write(&file, "x").unwrap();
        assert_eq!(bind_unix(&file).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "x", "fichier intact");
        assert_eq!(bind_unix(Path::new("mcp.sock")).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert_eq!(bind_unix(Path::new("/")).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn too_long_path_is_refused_without_leftovers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s".repeat(SUN_PATH_LEN));
        let err = bind_unix(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        assert!(err.to_string().contains("trop long"), "{err}");
        assert!(entries(dir.path()).is_empty(), "ni socket ni répertoire temporaire");
    }

    #[tokio::test]
    async fn staging_directory_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let staging = Staging::create(dir.path()).unwrap();
        assert_eq!(mode(&staging.0), 0o700);
        assert!(staging.0.file_name().unwrap().to_string_lossy().starts_with(STAGING_PREFIX));
        let kept = staging.0.clone();
        drop(staging);
        assert!(!kept.exists(), "supprimé à la libération");
    }
}
