//! Sauvegarde locale de la configuration avant toute écriture (P4).
//!
//! Le contenu (qui contient des secrets) n'est jamais renvoyé à l'agent : seuls le chemin et la taille le sont.
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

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
    /// Droits du répertoire déjà restreints au propriétaire par ce processus.
    secured: Arc<AtomicBool>,
}

/// Âge au-delà duquel un marqueur `.keep` sans changeset vivant est jugé abandonné (processus arrêté avant apply ou
/// rollback). Gestion unique des marqueurs orphelins : **signalés** au démarrage ([`FsBackupStore::pins_at_startup`],
/// journal) puis à la première écriture ou au premier apply (avertissement et question d'apply), et **libérés**
/// seulement au-delà de cet âge, à ce moment-là (`OpnsenseService::orphan_pins`) : un marqueur récent peut appartenir
/// à une autre instance vivante dont il protège la sauvegarde de référence.
pub const STALE_PIN_AGE: Duration = Duration::from_secs(7 * 24 * 3600);

/// Marqueurs `.keep` du répertoire : (sauvegarde, âge en secondes), triés. Un marqueur dont la sauvegarde n'existe plus
/// ne protège rien : il est retiré. Répertoire absent : liste vide.
fn scan_pins(dir: &Path) -> std::io::Result<Vec<(String, u64)>> {
    let entries = match std::fs::read_dir(dir) {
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
        if !dir.join(file).exists() {
            if let Err(err) = std::fs::remove_file(e.path()) {
                tracing::warn!(error = %err, file, "marqueur .keep sans sauvegarde non retiré");
            }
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
}

const PREFIX: &str = "opnsense-config-";
const EXTENSION: &str = ".xml";
/// Marqueur d'une sauvegarde protégée de la rotation : `<fichier>.keep` (sur disque, donc respecté par toutes
/// les instances qui partagent le répertoire).
const PIN_SUFFIX: &str = ".keep";
static SEQ: AtomicU64 = AtomicU64::new(0);

/// Crée le répertoire en accès propriétaire seul : 0700 sous Unix ; sous Windows, ACL réduite à l'utilisateur courant
/// sans héritage (un `OPNSENSE_BACKUP_DIR` comme `C:\backups` hériterait sinon de « Utilisateurs authentifiés :
/// modification »). Les fichiers créés ensuite héritent de cette seule entrée.
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
    #[cfg(windows)]
    {
        std::fs::create_dir_all(dir)?;
        restrict_to_current_user(dir)
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::fs::create_dir_all(dir)
    }
}

/// SID de l'utilisateur courant (`whoami /user`) ; le code est sans `unsafe`, d'où les outils du système.
#[cfg(windows)]
fn current_user_sid() -> std::io::Result<String> {
    let out = std::process::Command::new("whoami").args(["/user", "/fo", "csv", "/nh"]).output()?;
    let text = String::from_utf8_lossy(&out.stdout);
    text.trim()
        .rsplit(',')
        .next()
        .map(|s| s.trim().trim_matches('"').to_owned())
        .filter(|s| s.starts_with("S-1-") && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        .ok_or_else(|| std::io::Error::other("SID de l'utilisateur courant introuvable (whoami /user)"))
}

/// Remplace l'ACL de `dir` par une seule entrée : contrôle total pour l'utilisateur courant, héritée par les fichiers.
/// Tout passe par des SID et du SDDL : la sortie affichée d'`icacls` (page de codes OEM, noms de comptes traduits) n'est
/// pas relisible sous un Windows localisé. Échoue si une autre entrée subsiste : les sauvegardes contiennent des secrets.
#[cfg(windows)]
fn restrict_to_current_user(dir: &Path) -> std::io::Result<()> {
    let grant = format!("*{}:(OI)(CI)F", current_user_sid()?);
    let restrict = || icacls(dir, &["/inheritance:r", "/grant:r", &grant]);
    restrict()?;
    if !is_single_private_ace(&read_dacl(dir)?) {
        // Entrées explicites d'autres comptes (répertoire préexistant) : `/reset` les retire toutes, refus compris.
        icacls(dir, &["/reset"])?;
        restrict()?;
        let dacl = read_dacl(dir)?;
        if !is_single_private_ace(&dacl) {
            return Err(std::io::Error::other(format!(
                "ACL du répertoire de sauvegarde non réduite à l'utilisateur courant ({dacl}) : la corriger ou choisir un autre OPNSENSE_BACKUP_DIR"
            )));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn icacls(target: &Path, args: &[&str]) -> std::io::Result<()> {
    let out = std::process::Command::new("icacls").arg(target).args(args).arg("/q").output()?;
    if out.status.success() {
        return Ok(());
    }
    Err(std::io::Error::other(format!(
        "icacls {} a échoué ({}) : droits du répertoire non restreints",
        args.first().unwrap_or(&""),
        out.status
    )))
}

/// DACL de `target` en SDDL (`icacls /save`, fichier UTF-16 écrit à côté des sauvegardes puis supprimé).
#[cfg(windows)]
fn read_dacl(target: &Path) -> std::io::Result<String> {
    let dir = if target.is_dir() { target } else { target.parent().unwrap_or(target) };
    let tmp = dir.join(format!(".acl-{}-{}.tmp", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
    let saved = icacls(target, &["/save", &tmp.to_string_lossy()]).and_then(|()| std::fs::read(&tmp));
    let _ = std::fs::remove_file(&tmp);
    let units: Vec<u16> = saved?.as_chunks::<2>().0.iter().map(|b| u16::from_le_bytes(*b)).collect();
    let text = String::from_utf16_lossy(&units);
    text.lines()
        .map(str::trim)
        .rfind(|l| l.starts_with("D:"))
        .map(str::to_owned)
        .ok_or_else(|| std::io::Error::other("ACL illisible (icacls /save)"))
}

/// DACL protégée de l'héritage et réduite à une entrée : celle que `/grant:r` vient de poser. L'entrée est comptée, pas
/// comparée au SID : SDDL abrège certains comptes (`LA`, `SY`).
#[cfg(any(windows, test))]
fn is_single_private_ace(sddl: &str) -> bool {
    let Some((flags, aces)) = sddl.strip_prefix("D:").and_then(|d| d.split_once('(')) else { return false };
    flags.contains('P') && aces.starts_with("A;") && !aces.contains('(')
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
        Self { dir: dir.into(), keep: keep.max(1), secured: Arc::default() }
    }

    /// Au démarrage : sauvegardes de référence encore protégées (`.keep`), à signaler ; rien n'est libéré ici (voir
    /// [`STALE_PIN_AGE`]), sauf les marqueurs dont la sauvegarde a disparu.
    pub fn pins_at_startup(&self) -> std::io::Result<Vec<(String, u64)>> {
        scan_pins(&self.dir)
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
        let secured = self.secured.clone();
        tokio::task::spawn_blocking(move || {
            if !secured.load(Ordering::SeqCst) {
                create_private_dir(&dir)?;
                secured.store(true, Ordering::SeqCst);
            }
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let name = format!("{PREFIX}{:013}-{:06}-{seq:06}.xml", now.as_millis(), std::process::id());
            write_private(&dir.join(&name), &data)?;
            // Rotation au mieux : la sauvegarde est écrite, un fichier ancien verrouillé (antivirus…) ne doit pas
            // faire échouer l'écriture qu'elle protège.
            if let Err(e) = Self::rotate(&dir, keep) {
                tracing::warn!(error = %e, "rotation des sauvegardes incomplète (nouvel essai à la prochaine sauvegarde)");
            }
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
        tokio::task::spawn_blocking(move || scan_pins(&dir))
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

    /// Au démarrage, les marqueurs `.keep` sont listés (avec leur âge) sans être levés, même anciens : la libération a
    /// lieu à la première écriture (`OpnsenseService::orphan_pins`). Un marqueur sans sauvegarde est retiré.
    #[tokio::test]
    async fn pins_are_listed_at_startup_and_dead_markers_removed() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBackupStore::new(dir.path(), 1);
        assert!(store.pins_at_startup().unwrap().is_empty());
        let old = store.store(XML).await.unwrap().file;
        store.pin(&old).await.unwrap();
        let recent = store.store(XML).await.unwrap().file;
        store.pin(&recent).await.unwrap();
        let week_ago = SystemTime::now() - STALE_PIN_AGE - Duration::from_secs(60);
        std::fs::File::options()
            .write(true)
            .open(dir.path().join(format!("{old}{PIN_SUFFIX}")))
            .unwrap()
            .set_modified(week_ago)
            .unwrap();
        let dead = format!("{PREFIX}0000000000001-000001-000001.xml{PIN_SUFFIX}");
        std::fs::write(dir.path().join(&dead), b"").unwrap();
        let pins = FsBackupStore::new(dir.path(), 1).pins_at_startup().unwrap();
        let names: Vec<&str> = pins.iter().map(|(f, _)| f.as_str()).collect();
        assert_eq!(names.len(), 2, "{names:?}");
        assert!(names.contains(&old.as_str()) && names.contains(&recent.as_str()), "{names:?}");
        assert!(pins.iter().any(|(f, age)| *f == old && *age > STALE_PIN_AGE.as_secs()));
        assert!(!dir.path().join(&dead).exists(), "marqueur sans sauvegarde retiré");
        // rien n'est levé au démarrage : les deux sauvegardes restent protégées de la rotation
        store.store(XML).await.unwrap();
        assert!(dir.path().join(&old).exists() && dir.path().join(&recent).exists());
        assert_eq!(store.pinned().await.unwrap().len(), 2);
    }

    /// Un ancien fichier impossible à supprimer ne fait pas échouer la sauvegarde qui vient d'être écrite.
    #[tokio::test]
    async fn rotation_failure_does_not_fail_the_backup() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(format!("{PREFIX}0000000000000-000000-000000.xml"))).unwrap();
        let rec = FsBackupStore::new(dir.path(), 1).store(XML).await.unwrap();
        assert!(dir.path().join(rec.file).exists());
    }

    #[test]
    fn only_a_protected_single_entry_dacl_is_private() {
        assert!(is_single_private_ace("D:PAI(A;OICI;FA;;;S-1-5-21-1-2-3-1001)"));
        assert!(is_single_private_ace("D:PAI(A;OICI;FA;;;LA)"), "administrateur intégré abrégé");
        for open in [
            "D:PAI(A;OICI;0x1301bf;;;AU)(A;OICI;FA;;;S-1-5-21-1-2-3-1001)",
            "D:PAI(D;;FR;;;BG)(A;OICI;FA;;;S-1-5-21-1-2-3-1001)",
            "D:AI(A;OICIID;FA;;;S-1-5-21-1-2-3-1001)",
            "D:PAI",
            "D:NO_ACCESS_CONTROL",
            "",
        ] {
            assert!(!is_single_private_ace(open), "{open}");
        }
    }

    /// Sous Windows aussi, le répertoire de sauvegarde n'est accessible qu'à l'utilisateur courant (aucune entrée
    /// héritée : un répertoire choisi par l'utilisateur hériterait sinon des droits de son parent).
    #[cfg(windows)]
    #[tokio::test]
    async fn backup_dir_is_private_on_windows() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("bk");
        std::fs::create_dir(&sub).unwrap();
        let rec = FsBackupStore::new(&sub, 3).store(XML).await.unwrap();
        let dacl = read_dacl(&sub).unwrap();
        assert!(is_single_private_ace(&dacl), "{dacl}");
        let dacl = read_dacl(&sub.join(&rec.file)).unwrap();
        assert_eq!(dacl.matches('(').count(), 1, "une seule entrée, héritée du répertoire : {dacl}");
    }

    /// Répertoire préexistant avec des entrées **explicites** d'autres comptes, désignés par SID : retirées quelle que soit
    /// la langue de Windows (« Utilisateurs authentifiés » n'était pas reconnu dans la sortie OEM d'`icacls`).
    #[cfg(windows)]
    #[tokio::test]
    async fn explicit_entries_of_other_accounts_are_removed_on_windows() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("bk");
        std::fs::create_dir(&sub).unwrap();
        icacls(&sub, &["/grant", "*S-1-5-11:(OI)(CI)M", "*S-1-1-0:(OI)(CI)RX"]).unwrap();
        icacls(&sub, &["/deny", "*S-1-5-32-546:(OI)(CI)W"]).unwrap();
        assert!(read_dacl(&sub).unwrap().contains(";;;AU)"), "entrée explicite posée");
        FsBackupStore::new(&sub, 3).store(XML).await.unwrap();
        let dacl = read_dacl(&sub).unwrap();
        assert!(is_single_private_ace(&dacl), "{dacl}");
        let names: Vec<_> = std::fs::read_dir(&sub).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names.len(), 1, "fichier SDDL temporaire retiré : {names:?}");
    }

    #[tokio::test]
    async fn refuses_non_config() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBackupStore::new(dir.path(), 2);
        assert!(matches!(store.store(b"<html>").await, Err(BackupError::InvalidContent)));
    }
}
