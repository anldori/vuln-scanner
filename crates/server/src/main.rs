mod creds;
mod db;
mod installer;
mod newscan;
mod plugins;
mod web;
mod worker;

use anyhow::{Context, Result};
use creds::CredStore;
use std::sync::Arc;
use plugins::Registry;
use vs_core::Scope;
use vs_enrich::Enricher;
use worker::Worker;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let bind = std::env::var("BIND").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let db_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite://vuln-scanner.db".into());
    // Safe default: loopback only. Widen explicitly with e.g. SCOPE="127.0.0.0/8,192.168.56.0/24".
    let scope_str = std::env::var("SCOPE").unwrap_or_else(|_| "127.0.0.0/8,::1".into());
    let scope = Scope::parse_list(&scope_str).context("invalid SCOPE")?;
    // Plugins are resolved per scan (see plugins.rs): the server starts even with no tool installed, so tools
    // can be installed from the UI.
    let registry = Arc::new(Registry::from_env(&bind)?);
    let (usable, unavailable) = registry.scanners().await;
    let names: Vec<&str> = usable.iter().map(|s| s.name()).collect();
    for n in &unavailable {
        tracing::warn!("scanner unavailable: {n}");
    }
    if usable.is_empty() {
        tracing::warn!("no usable scanner yet: open /plugins to see what is missing");
    }

    let enricher = if std::env::var("ENRICH").map(|v| v == "0").unwrap_or(false) {
        tracing::info!("CVE enrichment disabled (ENRICH=0)");
        None
    } else {
        Some(Enricher::new(std::env::var("NVD_API_KEY").ok().filter(|k| !k.is_empty()))?)
    };

    let pool = db::connect(&db_url).await?;
    let n = db::fail_interrupted(&pool).await?;
    if n > 0 {
        tracing::warn!("marked {n} interrupted scan(s) as failed");
    }

    if let Some(r) = registry.deep_off() {
        tracing::info!("{r}");
    }

    let creds = CredStore::default();
    let worker = Worker { pool: pool.clone(), scope: scope.clone(), registry: registry.clone(), enricher, creds: creds.clone() };
    let worker_task = tokio::spawn(worker.run_loop());
    let installer = Arc::new(installer::Installer::new(registry.clone(), pool.clone())?);

    let app = web::router(web::AppState { pool: pool.clone(), scope, creds, registry, installer: installer.clone() });
    let listener = tokio::net::TcpListener::bind(&bind).await.with_context(|| format!("bind {bind}"))?;
    tracing::info!("listening on http://{bind} (scope: {scope_str}, scanners: {})", names.join(","));
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            wait_for_signal().await;
            tracing::info!("shutdown requested: stopping scans and installs (press Ctrl+C again to force)");
            // A second signal, or a hang, must never keep the process alive.
            tokio::spawn(async {
                tokio::select! {
                    _ = wait_for_signal() => tracing::warn!("second signal: exiting now"),
                    _ = tokio::time::sleep(std::time::Duration::from_secs(15)) => tracing::warn!("shutdown took too long: exiting now"),
                }
                std::process::exit(1);
            });
            stop_background(worker_task, &installer, &pool).await;
        })
        .await?;
    tracing::info!("bye");
    Ok(())
}

/// Resolves on SIGINT (Ctrl+C) or SIGTERM (systemd, `kill`, docker stop).
async fn wait_for_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = ctrl_c => {}
        _ = term => {}
    }
}

/// Stop the scan worker (dropping its future kills the tools it started, and removes temp files and credentials),
/// stop a running plugin install, then record what was interrupted.
async fn stop_background(worker: tokio::task::JoinHandle<()>, installer: &installer::Installer, pool: &sqlx::SqlitePool) {
    worker.abort();
    let _ = worker.await;
    installer.shutdown().await;
    match db::fail_for_shutdown(pool).await {
        Ok(ids) if !ids.is_empty() => {
            tracing::warn!("{} scan(s) interrupted by shutdown: {}", ids.len(), ids.join(", "));
            db::audit(pool, "shutdown", &format!("interrupted scans: {}", ids.join(","))).await;
        }
        Ok(_) => db::audit(pool, "shutdown", "clean").await,
        Err(e) => tracing::error!("could not record interrupted scans: {e:#}"),
    }
}
