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
    /// Révision OPNsense (`core/backup/backups/this`) en vigueur quand la sauvegarde a été prise, si connue.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<ConfigRevision>,
}

/// Révision de `config.xml` dans l'historique d'OPNsense (`/conf/backup`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConfigRevision {
    /// Identifiant (nom de fichier de la révision, ex. `config-1797673979.33.xml`).
    pub id: String,
    /// Horodatage Unix (secondes, décimales possibles) tel que renvoyé par OPNsense.
    pub time: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub time_iso: String,
    /// Compte qui a enregistré la révision (« root@10.0.0.2 », compte de la clé API…).
    pub username: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
}

impl ConfigRevision {
    /// Horodatage en secondes, si lisible.
    pub fn epoch(&self) -> Option<f64> {
        self.time.trim().parse().ok()
    }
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

    /// Protège une sauvegarde contre la rotation (sauvegarde de référence d'écritures non appliquées).
    async fn pin(&self, _file: &str) -> Result<(), BackupError> {
        Ok(())
    }

    /// Lève la protection : la sauvegarde redevient soumise à la rotation.
    async fn unpin(&self, _file: &str) -> Result<(), BackupError> {
        Ok(())
    }

    /// Sauvegardes protégées présentes et âge de leur protection en secondes. Au démarrage, une protection laissée
    /// par un processus arrêté (changeset perdu) est orpheline.
    async fn pinned(&self) -> Result<Vec<(String, u64)>, BackupError> {
        Ok(vec![])
    }
}

/// Stockage dans un répertoire local avec rotation.
#[derive(Debug, Clone)]
pub struct FsBackupStore {
    dir: PathBuf,
    keep: usize,
}

const PREFIX: &str = "opnsense-config-";
const EXTENSION: &str = ".xml";
/// Marqueur d'une sauvegarde protégée de la rotation : `<fichier>.keep` (sur disque, donc respecté par toutes
/// les instances qui partagent le répertoire).
const PIN_SUFFIX: &str = ".keep";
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

    /// Supprime les sauvegardes les plus anciennes au-delà de `keep`. Les sauvegardes protégées
    /// (marqueur `.keep`) ne sont jamais supprimées et ne comptent pas dans `keep`.
    fn rotate(dir: &Path, keep: usize) -> std::io::Result<()> {
        let mut files: Vec<PathBuf> = std::fs::read_dir(dir)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(PREFIX) && n.ends_with(EXTENSION))
            })
            .filter(|p| !pin_marker(p).exists())
            .collect();
        files.sort();
        let excess = files.len().saturating_sub(keep);
        for old in files.into_iter().take(excess) {
            std::fs::remove_file(old)?;
        }
        Ok(())
    }

    /// Chemin d'une sauvegarde de ce magasin ; refuse tout nom qui n'en est pas une (séparateurs, `..`).
    fn backup_path(&self, file: &str) -> Result<PathBuf, BackupError> {
        let valid = file.starts_with(PREFIX)
            && file.ends_with(EXTENSION)
            && file.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            && !file.contains("..");
        if !valid {
            return Err(BackupError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "nom de sauvegarde invalide",
            )));
        }
        Ok(self.dir.join(file))
    }
}

fn pin_marker(backup: &Path) -> PathBuf {
    let mut name = backup.as_os_str().to_owned();
    name.push(PIN_SUFFIX);
    PathBuf::from(name)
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
            Ok(BackupRecord { file: name, bytes: data.len(), revision: None })
        })
        .await
        .map_err(|e| BackupError::Io(std::io::Error::other(e)))?
    }

    async fn pin(&self, file: &str) -> Result<(), BackupError> {
        let path = self.backup_path(file)?;
        tokio::task::spawn_blocking(move || {
            if !path.exists() {
                return Err(std::io::Error::new(std::io::ErrorKind::NotFound, "sauvegarde à protéger introuvable"));
            }
            let marker = pin_marker(&path);
            if !marker.exists() {
                write_private(&marker, b"")?;
            }
            Ok(())
        })
        .await
        .map_err(|e| BackupError::Io(std::io::Error::other(e)))??;
        Ok(())
    }

    async fn unpin(&self, file: &str) -> Result<(), BackupError> {
        let marker = pin_marker(&self.backup_path(file)?);
        tokio::task::spawn_blocking(move || match std::fs::remove_file(marker) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        })
        .await
        .map_err(|e| BackupError::Io(std::io::Error::other(e)))??;
        Ok(())
    }

    async fn pinned(&self) -> Result<Vec<(String, u64)>, BackupError> {
        let dir = self.dir.clone();
        tokio::task::spawn_blocking(move || {
            let entries = match std::fs::read_dir(&dir) {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
                Err(e) => return Err(e),
            };
            let now = SystemTime::now();
            let mut out = Vec::new();
            for e in entries.filter_map(Result::ok) {
                let name = e.file_name().to_string_lossy().into_owned();
                let Some(file) = name.strip_suffix(PIN_SUFFIX) else { continue };
                if !(file.starts_with(PREFIX) && file.ends_with(EXTENSION)) {
                    continue;
                }
                let age = e
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| now.duration_since(t).ok())
                    .map_or(0, |d| d.as_secs());
                out.push((file.to_owned(), age));
            }
            out.sort();
            Ok(out)
        })
        .await
        .map_err(|e| BackupError::Io(std::io::Error::other(e)))?
        .map_err(BackupError::Io)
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
        /// Sauvegardes actuellement protégées de la rotation.
        pub pinned: Mutex<Vec<String>>,
        /// Âge rapporté des protections (secondes) : simule des marqueurs `.keep` anciens.
        pub pin_age: Mutex<u64>,
    }

    #[async_trait]
    impl BackupStore for MemoryBackupStore {
        async fn store(&self, config_xml: &[u8]) -> Result<BackupRecord, BackupError> {
            if !looks_like_config(config_xml) {
                return Err(BackupError::InvalidContent);
            }
            let mut s = self.stored.lock().unwrap();
            s.push(config_xml.to_vec());
            Ok(BackupRecord { file: format!("mem-{}", s.len()), bytes: config_xml.len(), revision: None })
        }

        async fn pin(&self, file: &str) -> Result<(), BackupError> {
            let mut p = self.pinned.lock().unwrap();
            if !p.iter().any(|f| f == file) {
                p.push(file.to_owned());
            }
            Ok(())
        }

        async fn unpin(&self, file: &str) -> Result<(), BackupError> {
            self.pinned.lock().unwrap().retain(|f| f != file);
            Ok(())
        }

        async fn pinned(&self) -> Result<Vec<(String, u64)>, BackupError> {
            let age = *self.pin_age.lock().unwrap();
            Ok(self.pinned.lock().unwrap().iter().map(|f| (f.clone(), age)).collect())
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

    /// La sauvegarde de référence (écritures non appliquées) survit à la rotation, sans compter dans `keep`.
    #[tokio::test]
    async fn pinned_backup_survives_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBackupStore::new(dir.path(), 2);
        let reference = store.store(XML).await.unwrap();
        store.pin(&reference.file).await.unwrap();
        let mut newest = Vec::new();
        for _ in 0..5 {
            newest.push(store.store(XML).await.unwrap().file);
        }
        let xml_files = |d: &Path| -> Vec<String> {
            let mut v: Vec<String> = std::fs::read_dir(d)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .filter(|n| n.ends_with(".xml"))
                .collect();
            v.sort();
            v
        };
        let mut expected = vec![reference.file.clone(), newest[3].clone(), newest[4].clone()];
        expected.sort();
        assert_eq!(xml_files(dir.path()), expected, "référence protégée + 2 plus récentes");
        // Une autre instance partageant le répertoire respecte aussi la protection (marqueur sur disque).
        let other = FsBackupStore::new(dir.path(), 1);
        other.store(XML).await.unwrap();
        assert!(dir.path().join(&reference.file).exists());
        // Sans protection, elle repart en rotation.
        store.unpin(&reference.file).await.unwrap();
        store.unpin(&reference.file).await.unwrap();
        store.store(XML).await.unwrap();
        assert!(!dir.path().join(&reference.file).exists());
        assert!(!dir.path().join(format!("{}.keep", reference.file)).exists());
    }

    #[tokio::test]
    async fn pin_rejects_foreign_names() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBackupStore::new(dir.path(), 2);
        for bad in ["../x.xml", "opnsense-config-../../a.xml", "other.xml", "opnsense-config-1/2.xml"] {
            assert!(store.pin(bad).await.is_err(), "{bad}");
        }
        assert!(store.pin("opnsense-config-0000000000001-000001-000001.xml").await.is_err(), "inexistante");
    }

    #[tokio::test]
    async fn refuses_non_config() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBackupStore::new(dir.path(), 2);
        assert!(matches!(store.store(b"<html>").await, Err(BackupError::InvalidContent)));
    }
}
