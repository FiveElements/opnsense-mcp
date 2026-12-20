//! Configuration (arguments CLI ou variables d'environnement). Les secrets ne sont jamais affichés.
use std::{fmt, net::SocketAddr, path::PathBuf, str::FromStr};

use clap::{
    ArgAction, ArgMatches, CommandFactory, FromArgMatches, Parser, ValueEnum, builder::BoolishValueParser,
    parser::ValueSource,
};

/// Chaîne sensible : son `Debug`/`Display` ne révèle jamais la valeur.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }
    /// Accès explicite à la valeur ; à n'utiliser que pour l'authentification.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(***)")
    }
}

impl FromStr for SecretString {
    type Err = std::convert::Infallible;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(s.to_owned()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Transport {
    /// Le client MCP lance le binaire et parle sur stdin/stdout.
    Stdio,
    /// Streamable HTTP sur `--bind` (chemin /mcp).
    Http,
}

#[derive(Debug, Clone, Parser)]
#[command(name = "opnsense-mcp", version, about = "Serveur MCP pour OPNsense")]
pub struct Config {
    /// URL de base d'OPNsense, ex. https://192.168.1.1 (https obligatoire hors boucle locale).
    #[arg(long, env = "OPNSENSE_URL")]
    pub url: String,
    /// Clé API (nom d'utilisateur HTTP Basic). Préférer la variable d'environnement ou --api-key-file.
    #[arg(long, env = "OPNSENSE_API_KEY", hide_env_values = true, required_unless_present = "api_key_file")]
    pub api_key: Option<SecretString>,
    /// Secret API (mot de passe HTTP Basic). Déprécié en argument (visible dans la liste des processus) :
    /// utiliser OPNSENSE_API_SECRET ou --api-key-file.
    #[arg(long, env = "OPNSENSE_API_SECRET", hide_env_values = true, required_unless_present = "api_key_file")]
    pub api_secret: Option<SecretString>,
    /// Fichier de clé API tel que téléchargé depuis OPNsense (lignes `key=…` et `secret=…`), lisible par son seul
    /// propriétaire : garde la clé hors de la configuration du client MCP (`.mcp.json`). Prioritaire sur la clé et
    /// le secret en variables.
    #[arg(long, env = "OPNSENSE_API_KEY_FILE")]
    pub api_key_file: Option<PathBuf>,
    /// Certificat d'autorité (PEM) pour valider le certificat d'OPNsense : seul ce CA est alors accepté
    /// (pas de repli sur les racines publiques). Incompatible avec --insecure.
    #[arg(long, env = "OPNSENSE_CA_CERT")]
    pub ca_cert: Option<PathBuf>,
    /// Empreinte SHA-256 du certificat d'OPNsense (64 chiffres hexadécimaux, « : » et espaces tolérés, ex. sortie de
    /// `openssl x509 -noout -fingerprint -sha256`) : seul ce certificat est accepté, sans contrôle de la chaîne ni du
    /// nom. Alternative à --insecure pour un certificat auto-signé ; incompatible avec --insecure et --ca-cert.
    #[arg(long, env = "OPNSENSE_CERT_SHA256")]
    pub cert_sha256: Option<String>,
    /// Désactive la vérification TLS (déconseillé ; préférer --ca-cert ou --cert-sha256, incompatible avec eux). Accepte 1/0, true/false, yes/no, on/off.
    #[arg(long, env = "OPNSENSE_INSECURE", value_parser = BoolishValueParser::new(), action = ArgAction::Set,
          num_args = 0..=1, default_value_t = false, default_missing_value = "true")]
    pub insecure: bool,
    /// Autorise les écritures (create/update/delete/toggle/apply/service). Lecture seule sinon.
    #[arg(long, env = "OPNSENSE_ALLOW_WRITES", value_parser = BoolishValueParser::new(), action = ArgAction::Set,
          num_args = 0..=1, default_value_t = false, default_missing_value = "true")]
    pub allow_writes: bool,
    /// Répertoire **absolu** des sauvegardes prises avant chaque écriture
    /// (défaut : %LOCALAPPDATA%\\opnsense-mcp\\backups ou $XDG_DATA_HOME/opnsense-mcp/backups).
    #[arg(long, env = "OPNSENSE_BACKUP_DIR")]
    pub backup_dir: Option<PathBuf>,
    /// Nombre de sauvegardes conservées.
    #[arg(long, env = "OPNSENSE_BACKUP_KEEP", default_value_t = 30)]
    pub backup_keep: usize,
    /// Masque aussi les clés publiques (WireGuard…).
    #[arg(long, env = "OPNSENSE_REDACT_PUBKEYS", value_parser = BoolishValueParser::new(), action = ArgAction::Set,
          num_args = 0..=1, default_value_t = false, default_missing_value = "true")]
    pub redact_pubkeys: bool,
    /// Désactive la confirmation utilisateur (élicitation) des actions destructives.
    /// Réservé aux clients MCP sans élicitation : c'est une décision de l'utilisateur, jamais de l'agent.
    #[arg(long, env = "OPNSENSE_SKIP_CONFIRMATION", value_parser = BoolishValueParser::new(), action = ArgAction::Set,
          num_args = 0..=1, default_value_t = false, default_missing_value = "true")]
    pub skip_confirmation: bool,
    /// Délai maximal des requêtes HTTP, en secondes (1 à 300).
    #[arg(long, env = "OPNSENSE_TIMEOUT_SECS", default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=300))]
    pub timeout_secs: u64,
    /// Délai maximal, en secondes, pendant lequel l'arrêt (fin de stdin, Ctrl-C, SIGTERM) attend les opérations en
    /// cours (écritures, apply, rollback, tâches) avant de quitter (1 à 3600).
    #[arg(long, env = "OPNSENSE_SHUTDOWN_SECS", default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub shutdown_secs: u64,
    /// Intervalle (secondes, au moins 10) des sondes qui alimentent les abonnements aux resources
    /// (resources/subscribe, subscriptions/listen). Aucune sonde sans abonné.
    #[arg(long, env = "OPNSENSE_POLL_SECS", default_value_t = 30, value_parser = clap::value_parser!(u64).range(MIN_POLL_SECS..))]
    pub poll_secs: u64,
    /// Transport MCP.
    #[arg(long, env = "MCP_TRANSPORT", value_enum, default_value_t = Transport::Stdio)]
    pub transport: Transport,
    /// Jeton exigé en mode HTTP (en-tête `Authorization: Bearer <jeton>`). Déprécié en argument
    /// (visible dans la liste des processus) : utiliser MCP_HTTP_TOKEN.
    #[arg(long, env = "MCP_HTTP_TOKEN", hide_env_values = true)]
    pub http_token: Option<SecretString>,
    /// Adresse d'écoute en mode HTTP (boucle locale obligatoire).
    #[arg(long, env = "MCP_BIND", default_value = "127.0.0.1:8765")]
    pub bind: SocketAddr,
    /// Origines navigateur autorisées en mode HTTP (séparées par des virgules, ex. http://localhost:6274).
    /// Par défaut aucune : toute requête portant un en-tête Origin est refusée (protection DNS rebinding / CSRF).
    #[arg(long, env = "MCP_ALLOWED_ORIGINS", value_delimiter = ',')]
    pub allowed_origins: Vec<String>,
}

/// Intervalle minimal des sondes d'abonnement (charge sur OPNsense).
pub const MIN_POLL_SECS: u64 = 10;

/// Préfixe des cibles de journal de ce crate : seules elles peuvent descendre sous `info`.
const OWN_TARGET: &str = "opnsense_mcp";

/// Filtre des journaux (stderr) : `spec` (`OPNSENSE_MCP_LOG`, syntaxe `EnvFilter`, `info` par défaut), avec un
/// **plafond à `info` pour toutes les bibliothèques** (rmcp, hyper, reqwest…), qui journalisent en debug/trace
/// les arguments bruts des requêtes ou les en-têtes. Le plafond est un second filtre combiné par « et » : aucune
/// directive, même plus spécifique (`rmcp::service=trace`), ne peut le lever.
pub fn log_filter<S>(spec: Option<&str>) -> impl tracing_subscriber::layer::Filter<S> + use<S>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    use tracing_subscriber::{EnvFilter, filter::FilterExt};
    let env = spec.and_then(|s| EnvFilter::try_new(s).ok()).unwrap_or_else(|| EnvFilter::new("info"));
    env.and(tracing_subscriber::filter::filter_fn(|meta| {
        meta.target().starts_with(OWN_TARGET) || *meta.level() <= tracing::Level::INFO
    }))
}

/// Secrets qu'il ne faut pas passer en argument de ligne de commande.
const CLI_SECRETS: [(&str, &str); 2] = [("api_secret", "OPNSENSE_API_SECRET"), ("http_token", "MCP_HTTP_TOKEN")];

impl Config {
    /// Analyse la ligne de commande et l'environnement ; renvoie aussi les avertissements de dépréciation.
    pub fn load() -> (Self, Vec<String>) {
        let matches = Self::command().get_matches();
        let cfg = Self::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
        (cfg, cli_secret_warnings(&matches))
    }

    /// Clé et secret API : variables (ou arguments), sinon fichier `OPNSENSE_API_KEY_FILE`. Les messages d'erreur
    /// ne citent jamais le contenu du fichier.
    pub fn credentials(&self) -> Result<(SecretString, SecretString), String> {
        match (&self.api_key_file, &self.api_key, &self.api_secret) {
            (Some(path), _, _) => read_key_file(path),
            (None, Some(k), Some(s)) => Ok((k.clone(), s.clone())),
            _ => Err("OPNSENSE_API_KEY et OPNSENSE_API_SECRET (ou OPNSENSE_API_KEY_FILE) sont requis".into()),
        }
    }

    /// Répertoire de sauvegarde effectif : toujours absolu, jamais relatif au répertoire courant du client.
    pub fn backup_dir(&self) -> Result<PathBuf, String> {
        resolve_backup_dir(self.backup_dir.as_deref(), |k| std::env::var_os(k))
    }
}

/// Lit un fichier de clé API OPNsense (`key=…`, `secret=…`). Sous Unix, refuse un fichier lisible par d'autres
/// comptes que son propriétaire.
fn read_key_file(path: &std::path::Path) -> Result<(SecretString, SecretString), String> {
    let shown = path.display();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode =
            std::fs::metadata(path).map_err(|e| format!("lecture de {shown} impossible : {e}"))?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(format!("{shown} est lisible par d'autres comptes (mode {:o}) : chmod 600", mode & 0o777));
        }
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("lecture de {shown} impossible : {e}"))?;
    let field = |name: &str| {
        text.lines()
            .filter_map(|l| l.trim().split_once('='))
            .find(|(k, _)| k.trim().eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    match (field("key"), field("secret")) {
        (Some(k), Some(s)) => Ok((SecretString::new(k), SecretString::new(s))),
        _ => Err(format!("{shown} : lignes key=… et secret=… attendues (fichier téléchargé depuis OPNsense)")),
    }
}

/// Avertit quand un secret est passé en argument (lisible par tout utilisateur via la liste des processus).
fn cli_secret_warnings(matches: &ArgMatches) -> Vec<String> {
    CLI_SECRETS
        .iter()
        .filter(|(id, _)| matches.value_source(id) == Some(ValueSource::CommandLine))
        .map(|(id, env)| {
            format!(
                "--{} est déprécié : visible dans la liste des processus, utiliser la variable {env}",
                id.replace('_', "-")
            )
        })
        .collect()
}

fn resolve_backup_dir(
    explicit: Option<&std::path::Path>,
    var: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf, String> {
    match explicit {
        Some(p) if p.is_absolute() => Ok(p.to_path_buf()),
        Some(p) => Err(format!("OPNSENSE_BACKUP_DIR doit être un chemin absolu (reçu {})", p.display())),
        None => default_data_dir(var).map(|d| d.join("backups")).ok_or_else(|| {
            "aucun répertoire de données (LOCALAPPDATA/XDG_DATA_HOME/HOME) : définir OPNSENSE_BACKUP_DIR".into()
        }),
    }
}

/// Répertoire de données par défaut, selon la plateforme.
fn default_data_dir(var: impl Fn(&str) -> Option<std::ffi::OsString>) -> Option<PathBuf> {
    let base = var("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| var("XDG_DATA_HOME").map(PathBuf::from))
        .or_else(|| var("HOME").map(|h| PathBuf::from(h).join(".local").join("share")))?;
    base.is_absolute().then(|| base.join("opnsense-mcp"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: [&str; 7] = ["opnsense-mcp", "--url", "https://fw", "--api-key", "KEY123", "--api-secret", "SECRET456"];

    #[test]
    fn secret_is_never_printed() {
        let s = SecretString::new("hunter2");
        assert_eq!(format!("{s:?}"), "SecretString(***)");
        assert_eq!(s.expose(), "hunter2");
    }

    #[test]
    fn config_debug_hides_credentials() {
        let cfg = Config::try_parse_from(BASE).unwrap();
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("KEY123"));
        assert!(!dbg.contains("SECRET456"));
        assert!(!cfg.allow_writes, "lecture seule par défaut");
        assert_eq!(cfg.transport, Transport::Stdio);
        assert!(cfg.bind.ip().is_loopback());
    }

    #[test]
    fn boolean_flags_accept_common_spellings() {
        for (v, expected) in
            [("1", true), ("true", true), ("yes", true), ("on", true), ("0", false), ("false", false), ("no", false)]
        {
            let mut args = BASE.to_vec();
            args.extend(["--allow-writes", v, "--insecure", v]);
            let cfg = Config::try_parse_from(args).unwrap();
            assert_eq!((cfg.allow_writes, cfg.insecure), (expected, expected), "{v}");
        }
        let mut bare = BASE.to_vec();
        bare.push("--allow-writes");
        assert!(Config::try_parse_from(bare).unwrap().allow_writes);
    }

    #[test]
    fn secrets_on_command_line_are_deprecated() {
        let m = Config::command().try_get_matches_from(BASE).unwrap();
        let warnings = cli_secret_warnings(&m);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("--api-secret") && warnings[0].contains("OPNSENSE_API_SECRET"));
        assert!(!warnings[0].contains("SECRET456"), "le secret n'est pas recopié");
        let mut with_token = BASE.to_vec();
        with_token.extend(["--http-token", "tok"]);
        let m = Config::command().try_get_matches_from(with_token).unwrap();
        assert_eq!(cli_secret_warnings(&m).len(), 2);
    }

    #[test]
    fn api_key_file_keeps_credentials_out_of_the_client_configuration() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("apikey.txt");
        std::fs::write(&path, "key=KEY123\nsecret=SECRET456\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let file = path.to_str().unwrap();
        let cfg = Config::try_parse_from(["opnsense-mcp", "--url", "https://fw", "--api-key-file", file]).unwrap();
        let (k, s) = cfg.credentials().unwrap();
        assert_eq!((k.expose(), s.expose()), ("KEY123", "SECRET456"));
        assert!(!format!("{cfg:?}").contains("SECRET456"));
        // Prioritaire sur la clé et le secret donnés autrement.
        let mut both = BASE.to_vec();
        both.extend(["--api-key-file", file]);
        assert_eq!(Config::try_parse_from(both).unwrap().credentials().unwrap().1.expose(), "SECRET456");
        std::fs::write(&path, "secret=SECRET456\n").unwrap();
        let err = cfg.credentials().unwrap_err();
        assert!(err.contains("key=") && !err.contains("SECRET456"), "{err}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(&path, "key=a\nsecret=b\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(cfg.credentials().unwrap_err().contains("chmod 600"));
        }
    }

    #[test]
    fn timeouts_are_bounded() {
        let cfg = Config::try_parse_from(BASE).unwrap();
        assert_eq!((cfg.timeout_secs, cfg.shutdown_secs), (30, 300));
        for bad in [["--timeout-secs", "0"], ["--timeout-secs", "301"], ["--shutdown-secs", "0"]] {
            let mut args = BASE.to_vec();
            args.extend(bad);
            assert!(Config::try_parse_from(args).is_err(), "{bad:?}");
        }
    }

    /// Écrivain de test : accumule les journaux formatés.
    #[derive(Clone, Default)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn captured_logs(spec: &str, emit: impl FnOnce()) -> String {
        use tracing_subscriber::{Layer, layer::SubscriberExt};
        let out = Captured::default();
        let writer = out.clone();
        let layer = tracing_subscriber::fmt::layer()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_filter(log_filter(Some(spec)));
        tracing::subscriber::with_default(tracing_subscriber::registry().with(layer), emit);
        let bytes = out.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        String::from_utf8(bytes).unwrap_or_default()
    }

    /// Une directive plus spécifique (`rmcp::service=trace`) ne lève pas le plafond des bibliothèques.
    #[test]
    fn library_debug_logs_stay_capped() {
        let logs = captured_logs("info,rmcp::service=trace,hyper=trace,opnsense_mcp=debug", || {
            tracing::trace!(target: "rmcp::service", "ARGS-BRUTS");
            tracing::debug!(target: "hyper::proto", "EN-TETES");
            tracing::info!(target: "rmcp::service", "rmcp-info");
            tracing::debug!(target: "opnsense_mcp::app", "notre-debug");
        });
        assert!(!logs.contains("ARGS-BRUTS") && !logs.contains("EN-TETES"), "{logs}");
        assert!(logs.contains("rmcp-info") && logs.contains("notre-debug"), "{logs}");
        let default = captured_logs("nimporte=quoi=", || tracing::info!(target: "opnsense_mcp", "par-defaut"));
        assert!(default.contains("par-defaut"), "spec invalide : repli sur info ({default})");
    }

    #[test]
    fn poll_interval_defaults_to_30s_with_10s_floor() {
        assert_eq!(Config::try_parse_from(BASE).unwrap().poll_secs, 30);
        let mut args = BASE.to_vec();
        args.extend(["--poll-secs", "10"]);
        assert_eq!(Config::try_parse_from(args).unwrap().poll_secs, 10);
        let mut too_fast = BASE.to_vec();
        too_fast.extend(["--poll-secs", "5"]);
        assert!(Config::try_parse_from(too_fast).is_err(), "moins de 10 s refusé");
    }

    #[test]
    fn allowed_origins_are_comma_separated() {
        assert!(Config::try_parse_from(BASE).unwrap().allowed_origins.is_empty());
        let mut args = BASE.to_vec();
        args.extend(["--allowed-origins", "http://localhost:6274,http://127.0.0.1:6274"]);
        assert_eq!(
            Config::try_parse_from(args).unwrap().allowed_origins,
            ["http://localhost:6274", "http://127.0.0.1:6274"]
        );
    }

    #[test]
    fn backup_dir_is_always_absolute() {
        let abs = if cfg!(windows) { "C:/data/bk" } else { "/data/bk" };
        assert_eq!(resolve_backup_dir(Some(std::path::Path::new(abs)), |_| None).unwrap(), PathBuf::from(abs));
        assert!(resolve_backup_dir(Some(std::path::Path::new("backups")), |_| None).is_err());
        assert!(resolve_backup_dir(None, |_| None).is_err(), "pas de repli sur le répertoire courant");
        assert!(resolve_backup_dir(None, |k| (k == "HOME").then(|| "relatif".into())).is_err());
    }

    #[test]
    fn default_data_dir_by_platform() {
        let root = if cfg!(windows) { "C:/Users/u" } else { "/home/u" };
        let win = default_data_dir(|k| (k == "LOCALAPPDATA").then(|| format!("{root}/AppData/Local").into()));
        assert_eq!(win, Some(PathBuf::from(format!("{root}/AppData/Local/opnsense-mcp"))));
        let home = default_data_dir(|k| (k == "HOME").then(|| root.into()));
        assert_eq!(home, Some(PathBuf::from(root).join(".local").join("share").join("opnsense-mcp")));
    }
}
