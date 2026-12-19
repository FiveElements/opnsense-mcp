use std::{sync::Arc, time::Duration};

use anyhow::Context;
use opnsense_mcp::{
    app::{OpnsenseService, ServicePolicy},
    backup::FsBackupStore,
    config::{Config, Transport},
    mcp::{OpnsenseMcp, http},
    opnsense::{HttpClient, HttpClientOptions},
};
use rmcp::{ServiceExt, transport::stdio};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // stdout est réservé au protocole MCP : journaux sur stderr.
    // rmcp journalise les arguments bruts des requêtes en trace/debug : plafonné à info (secrets).
    let filter = EnvFilter::try_from_env("OPNSENSE_MCP_LOG")
        .unwrap_or_else(|_| EnvFilter::new("info"))
        .add_directive("rmcp=info".parse()?);
    tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr).with_ansi(false).init();

    let (cfg, warnings) = Config::load();
    for w in &warnings {
        tracing::warn!("{w}");
    }
    // Garde-fous avant toute construction (et sans appel réseau : démarrage immédiat).
    let http_token = match cfg.transport {
        Transport::Http => {
            http::validate_origins(&cfg.allowed_origins)?;
            Some(http::validate(cfg.bind, cfg.http_token.as_ref())?.clone())
        }
        Transport::Stdio => None,
    };
    let server = build_server(&cfg)?;
    tracing::info!(writes = cfg.allow_writes, transport = ?cfg.transport, "démarrage opnsense-mcp");

    match http_token {
        None => {
            let running = server.serve(stdio()).await.context("initialisation MCP stdio")?;
            running.waiting().await?;
        }
        Some(token) => serve_http(server, &cfg, token).await?,
    }
    Ok(())
}

fn build_server(cfg: &Config) -> anyhow::Result<OpnsenseMcp> {
    let client = HttpClient::new(HttpClientOptions {
        base_url: cfg.url.clone(),
        api_key: cfg.api_key.clone(),
        api_secret: cfg.api_secret.clone(),
        ca_cert: cfg.ca_cert.clone(),
        insecure: cfg.insecure,
        timeout: Duration::from_secs(cfg.timeout_secs),
    })?;
    let backup_dir = cfg.backup_dir().map_err(anyhow::Error::msg)?;
    let svc = OpnsenseService::new(
        Arc::new(client),
        Arc::new(FsBackupStore::new(backup_dir, cfg.backup_keep)),
        ServicePolicy { allow_writes: cfg.allow_writes, redact_pubkeys: cfg.redact_pubkeys },
    );
    Ok(OpnsenseMcp::new(Arc::new(svc), cfg.skip_confirmation).with_poll_interval(Duration::from_secs(cfg.poll_secs)))
}

async fn serve_http(
    server: OpnsenseMcp,
    cfg: &Config,
    token: opnsense_mcp::config::SecretString,
) -> anyhow::Result<()> {
    let ct = tokio_util::sync::CancellationToken::new();
    let router = http::router(server, token, &cfg.allowed_origins, ct.child_token());
    let listener = tokio::net::TcpListener::bind(cfg.bind).await?;
    tracing::info!(bind = %cfg.bind, "MCP streamable HTTP sur /mcp");
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            ct.cancel();
        })
        .await?;
    Ok(())
}
