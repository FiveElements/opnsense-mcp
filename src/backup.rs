//! Sauvegarde locale de la configuration avant toute écriture (P4).
//!
//! Le contenu (qui contient des secrets) n'est jamais renvoyé à l'agent : seuls le chemin et la taille le sont.
use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BackupRecord {
    /// Nom du fichier seulement (le répertoire n'est pas exposé à l'agent).
    pub file: String,
    pub bytes: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    #[error("sauvegarde invalide: le contenu reçu n'est pas une configuration OPNsense")]
    InvalidContent,
    #[error("écriture de la sauvegarde impossible: {0}")]
    Io(#[from] std::io::Error),
}

#[async_trait]
pub trait BackupStore: Send + Sync {
    async fn store(&self, config_xml: &[u8]) -> Result<BackupRecord, BackupError>;
}

/// Stockage dans un répertoire local avec rotation.
#[derive(Debug, Clone)]
pub struct FsBackupStore {
    dir: PathBuf,
    keep: usize,
}

const PREFIX: &str = "opnsense-config-";
static SEQ: AtomicU64 = AtomicU64::new(0);

/// Crée le répertoire en accès propriétaire seul (0700 sous Unix ; sous Windows, %LOCALAPPDATA% est déjà privé).
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

/// Écrit un nouveau fichier en accès propriétaire seul (0600 sous Unix), sans jamais écraser.
fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(data)
}

impl FsBackupStore {
    pub fn new(dir: impl Into<PathBuf>, keep: usize) -> Self {
        Self { dir: dir.into(), keep: keep.max(1) }
    }

    fn rotate(dir: &Path, keep: usize) -> std::io::Result<()> {
        let mut files: Vec<PathBuf> = std::fs::read_dir(dir)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(PREFIX)))
            .collect();
        files.sort();
        let excess = files.len().saturating_sub(keep);
        for old in files.into_iter().take(excess) {
            std::fs::remove_file(old)?;
        }
        Ok(())
    }
}

pub fn looks_like_config(bytes: &[u8]) -> bool {
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(512)]);
    let head = head.trim_start();
    (head.starts_with("<?xml") || head.starts_with("<opnsense")) && head.contains("<opnsense")
}

#[async_trait]
impl BackupStore for FsBackupStore {
    async fn store(&self, config_xml: &[u8]) -> Result<BackupRecord, BackupError> {
        if !looks_like_config(config_xml) {
            return Err(BackupError::InvalidContent);
        }
        let dir = self.dir.clone();
        let keep = self.keep;
        let data = config_xml.to_vec();
        tokio::task::spawn_blocking(move || {
            create_private_dir(&dir)?;
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let name = format!("{PREFIX}{:013}-{:06}-{seq:06}.xml", now.as_millis(), std::process::id());
            write_private(&dir.join(&name), &data)?;
            Self::rotate(&dir, keep)?;
            Ok(BackupRecord { file: name, bytes: data.len() })
        })
        .await
        .map_err(|e| BackupError::Io(std::io::Error::other(e)))?
    }
}

#[cfg(test)]
pub mod memory {
    use std::sync::Mutex;

    use super::*;

    /// Stockage en mémoire pour les tests.
    #[derive(Default)]
    pub struct MemoryBackupStore {
        pub stored: Mutex<Vec<Vec<u8>>>,
    }

    #[async_trait]
    impl BackupStore for MemoryBackupStore {
        async fn store(&self, config_xml: &[u8]) -> Result<BackupRecord, BackupError> {
            if !looks_like_config(config_xml) {
                return Err(BackupError::InvalidContent);
            }
            let mut s = self.stored.lock().unwrap();
            s.push(config_xml.to_vec());
            Ok(BackupRecord { file: format!("mem-{}", s.len()), bytes: config_xml.len() })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const XML: &[u8] = b"<?xml version=\"1.0\"?>\n<opnsense><system/></opnsense>";

    #[test]
    fn detects_config() {
        assert!(looks_like_config(XML));
        assert!(!looks_like_config(b"{\"errorMessage\":\"x\"}"));
        assert!(!looks_like_config(b""));
    }

    #[tokio::test]
    async fn stores_and_rotates() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBackupStore::new(dir.path(), 2);
        let mut last = None;
        for _ in 0..4 {
            last = Some(store.store(XML).await.unwrap());
        }
        let count = std::fs::read_dir(dir.path()).unwrap().count();
        assert_eq!(count, 2);
        let rec = last.unwrap();
        assert_eq!(rec.bytes, XML.len());
        assert!(!rec.file.contains('/') && !rec.file.contains('\\'), "nom de fichier seulement");
        assert_eq!(std::fs::read(dir.path().join(&rec.file)).unwrap(), XML);
    }

    #[tokio::test]
    async fn rotation_keeps_newest() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBackupStore::new(dir.path(), 1);
        store.store(XML).await.unwrap();
        let newest = store.store(XML).await.unwrap();
        let names: Vec<String> =
            std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        assert_eq!(names, vec![newest.file]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("bk");
        let rec = FsBackupStore::new(&sub, 3).store(XML).await.unwrap();
        let mode = std::fs::metadata(sub.join(rec.file)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(std::fs::metadata(&sub).unwrap().permissions().mode() & 0o777, 0o700);
    }

    #[tokio::test]
    async fn refuses_non_config() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBackupStore::new(dir.path(), 2);
        assert!(matches!(store.store(b"<html>").await, Err(BackupError::InvalidContent)));
    }
}
