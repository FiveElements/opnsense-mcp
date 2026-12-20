use std::{sync::Arc, time::Duration};

use anyhow::Context;
use opnsense_mcp::{
    app::{OpnsenseService, ServicePolicy},
    backup::{FsBackupStore, STALE_PIN_AGE},
    config::{self, Config, Transport},
    domain::{catalog::Catalog, kinds::Registry},
    mcp::{OpnsenseMcp, http},
    opnsense::{HttpClient, HttpClientOptions},
    systemd,
};
use rmcp::{ServiceExt, transport::stdio};
use tracing_subscriber::{Layer, layer::SubscriberExt, util::SubscriberInitExt};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // stdout est réservé au protocole MCP : journaux sur stderr. Les bibliothèques (rmcp, hyper…) journalisent les
    // arguments bruts des requêtes en trace/debug : plafonnées à info quelle que soit OPNSENSE_MCP_LOG (secrets).
    let spec = std::env::var("OPNSENSE_MCP_LOG").ok();
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_ansi(false)
                .with_filter(config::log_filter(spec.as_deref())),
        )
        .init();

    let (cfg, warnings) = Config::load();
    for w in &warnings {
        tracing::warn!("{w}");
    }
    // Registre et catalogue embarqués chargés tout de suite : une donnée invalide arrête le démarrage, jamais une
    // opération en cours (panic = "abort").
    tracing::debug!(kinds = Registry::embedded().len(), endpoints = Catalog::embedded().len(), "données embarquées");
    // Garde-fous avant toute construction (et sans appel réseau : démarrage immédiat).
    let http_token = match cfg.transport {
        Transport::Http => {
            http::validate_origins(&cfg.allowed_origins)?;
            let token = cfg.http_token().map_err(anyhow::Error::msg)?;
            Some(match &cfg.unix_socket {
                Some(path) => {
                    check_unix_socket(path)?;
                    http::validate_token(token.as_ref())?.clone()
                }
                None => http::validate(cfg.bind, token.as_ref())?.clone(),
            })
        }
        Transport::Stdio => None,
    };
    let server = build_server(&cfg)?;
    if cfg.skip_confirmation {
        tracing::warn!(
            "OPNSENSE_SKIP_CONFIRMATION : confirmations humaines DÉSACTIVÉES (suppressions, apply, actions et \
             services s'exécutent sans question) ; à réserver aux clients sans élicitation, sur décision de l'utilisateur"
        );
    }
    tracing::info!(
        writes = cfg.allow_writes,
        confirmations = !cfg.skip_confirmation,
        transport = ?cfg.transport,
        "démarrage opnsense-mcp"
    );

    let drain = server.clone();
    match http_token {
        None => serve_stdio(server).await?,
        Some(token) => serve_http(server, &cfg, token).await?,
    }
    // Les requêtes en cours tournent dans des tâches détachées que rmcp n'attend pas : les attendre avant que la fin
    // de main ne détruise le runtime au milieu d'un apply ou d'un rollback.
    if !drain.drain(Duration::from_secs(cfg.shutdown_secs)).await {
        tracing::error!(
            delay_secs = cfg.shutdown_secs,
            "arrêt : des opérations tournaient encore au terme du délai ; vérifier les écritures en attente sur OPNsense"
        );
    }
    tracing::info!("arrêt opnsense-mcp");
    Ok(())
}

fn build_server(cfg: &Config) -> anyhow::Result<OpnsenseMcp> {
    let (api_key, api_secret) = cfg.credentials().map_err(anyhow::Error::msg)?;
    let client = HttpClient::new(HttpClientOptions {
        base_url: cfg.url.clone(),
        api_key,
        api_secret,
        ca_cert: cfg.ca_cert(),
        cert_sha256: cfg.cert_sha256.clone(),
        insecure: cfg.insecure,
        timeout: Duration::from_secs(cfg.timeout_secs),
    })?;
    let backup_dir = cfg.backup_dir().map_err(anyhow::Error::msg)?;
    let store = FsBackupStore::new(backup_dir, cfg.backup_keep);
    report_pins(&store);
    let svc = OpnsenseService::new(
        Arc::new(client),
        Arc::new(store),
        ServicePolicy { allow_writes: cfg.allow_writes, redact_pubkeys: cfg.redact_pubkeys },
    );
    Ok(OpnsenseMcp::new(Arc::new(svc), cfg.skip_confirmation).with_poll_interval(Duration::from_secs(cfg.poll_secs)))
}

/// Signale au démarrage les sauvegardes de référence restées protégées (écritures non appliquées d'une session
/// précédente ou d'une autre instance). Rien n'est libéré ici : la libération (au-delà de [`STALE_PIN_AGE`]) a lieu à
/// la première écriture ou au premier apply, après un nouveau signalement à l'agent et à l'humain.
fn report_pins(store: &FsBackupStore) {
    match store.pins_at_startup() {
        Ok(pins) if pins.is_empty() => {}
        Ok(pins) => {
            let (old, recent): (Vec<_>, Vec<_>) = pins.into_iter().partition(|(_, age)| *age > STALE_PIN_AGE.as_secs());
            if !recent.is_empty() {
                tracing::warn!(
                    backups = ?recent.iter().map(|(f, _)| f).collect::<Vec<_>>(),
                    "sauvegardes de référence protégées au démarrage : écritures non appliquées d'une autre instance \
                     ou d'une session précédente (le rollback n'est possible que dans le processus qui les a faites)"
                );
            }
            if !old.is_empty() {
                tracing::warn!(
                    backups = ?old.iter().map(|(f, _)| f).collect::<Vec<_>>(),
                    "sauvegardes de référence protégées depuis plus de 7 jours : protection levée à la première \
                     écriture ou au premier apply ; des écritures jamais appliquées peuvent rester en attente sur OPNsense"
                );
            }
        }
        Err(e) => tracing::warn!(error = %e, "lecture des marqueurs de sauvegarde impossible"),
    }
}

/// Signal d'arrêt : Ctrl-C, et SIGTERM sous Unix.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn serve_stdio(server: OpnsenseMcp) -> anyhow::Result<()> {
    let running = server.serve(stdio()).await.context("initialisation MCP stdio")?;
    let ct = running.cancellation_token();
    tokio::select! {
        r = running.waiting() => { r?; }
        () = shutdown_signal() => {
            tracing::info!("signal d'arrêt reçu");
            ct.cancel();
        }
    }
    Ok(())
}

/// Socket Unix d'écoute : Unix seulement, chemin absolu (jamais relatif au répertoire courant du client).
fn check_unix_socket(path: &std::path::Path) -> anyhow::Result<()> {
    if !cfg!(unix) {
        anyhow::bail!("MCP_HTTP_UNIX_SOCKET n'est pris en charge que sous Unix");
    }
    if !path.is_absolute() {
        anyhow::bail!("MCP_HTTP_UNIX_SOCKET doit être un chemin absolu (reçu {})", path.display());
    }
    Ok(())
}

/// Prévient systemd (`Type=notify`) que le port ou le socket est ouvert ; sans `NOTIFY_SOCKET`, rien.
fn notify_ready() {
    match systemd::notify_ready() {
        Ok(true) => tracing::debug!("systemd notifié (READY=1)"),
        Ok(false) => {}
        Err(e) => tracing::warn!(error = %e, "notification systemd (NOTIFY_SOCKET) impossible"),
    }
}

async fn serve_http(server: OpnsenseMcp, cfg: &Config, token: config::SecretString) -> anyhow::Result<()> {
    let ct = tokio_util::sync::CancellationToken::new();
    let router = http::router(server, token, &cfg.allowed_origins, ct.child_token());
    let shutdown = async move {
        shutdown_signal().await;
        tracing::info!("signal d'arrêt reçu");
        ct.cancel();
    };
    #[cfg(unix)]
    if let Some(path) = &cfg.unix_socket {
        let listener =
            opnsense_mcp::listen::bind_unix(path).with_context(|| format!("écoute sur {}", path.display()))?;
        tracing::info!(socket = %path.display(), "MCP streamable HTTP sur /mcp (socket Unix)");
        notify_ready();
        let served = axum::serve(listener, router).with_graceful_shutdown(shutdown).await;
        let _ = std::fs::remove_file(path);
        served?;
        return Ok(());
    }
    let listener = tokio::net::TcpListener::bind(cfg.bind).await?;
    tracing::info!(bind = %cfg.bind, "MCP streamable HTTP sur /mcp");
    notify_ready();
    axum::serve(listener, router).with_graceful_shutdown(shutdown).await?;
    Ok(())
}
