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
    /// Clé API (nom d'utilisateur HTTP Basic). Préférer la variable d'environnement.
    #[arg(long, env = "OPNSENSE_API_KEY", hide_env_values = true)]
    pub api_key: SecretString,
    /// Secret API (mot de passe HTTP Basic). Déprécié en argument (visible dans la liste des processus) :
    /// utiliser OPNSENSE_API_SECRET.
    #[arg(long, env = "OPNSENSE_API_SECRET", hide_env_values = true)]
    pub api_secret: SecretString,
    /// Certificat d'autorité (PEM) pour valider le certificat d'OPNsense : seul ce CA est alors accepté
    /// (pas de repli sur les racines publiques). Incompatible avec --insecure.
    #[arg(long, env = "OPNSENSE_CA_CERT")]
    pub ca_cert: Option<PathBuf>,
    /// Désactive la vérification TLS (déconseillé ; préférer --ca-cert, incompatible avec lui). Accepte 1/0, true/false, yes/no, on/off.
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
    /// Délai maximal des requêtes HTTP, en secondes.
    #[arg(long, env = "OPNSENSE_TIMEOUT_SECS", default_value_t = 30)]
    pub timeout_secs: u64,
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

/// Secrets qu'il ne faut pas passer en argument de ligne de commande.
const CLI_SECRETS: [(&str, &str); 2] = [("api_secret", "OPNSENSE_API_SECRET"), ("http_token", "MCP_HTTP_TOKEN")];

impl Config {
    /// Analyse la ligne de commande et l'environnement ; renvoie aussi les avertissements de dépréciation.
    pub fn load() -> (Self, Vec<String>) {
        let matches = Self::command().get_matches();
        let cfg = Self::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
        (cfg, cli_secret_warnings(&matches))
    }

    /// Répertoire de sauvegarde effectif : toujours absolu, jamais relatif au répertoire courant du client.
    pub fn backup_dir(&self) -> Result<PathBuf, String> {
        resolve_backup_dir(self.backup_dir.as_deref(), |k| std::env::var_os(k))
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
