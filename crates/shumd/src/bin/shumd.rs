use std::path::PathBuf;
use std::process::{Command as StdCommand, Stdio};
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use shum_core::ListManager;
use shum_tg_proxy::{start as start_tg_proxy, TgProxyMetrics};
use tokio::process::{Child, Command};
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

#[derive(Debug, Parser)]
#[command(name = "shumd", version, about = "Shum OpenWrt service daemon")]
struct Args {
    #[arg(long, default_value = "/etc/config/shum")]
    config: PathBuf,
    /// Validate settings and atomically render runtime configuration without starting services.
    #[arg(long)]
    check: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_target(false)
        .init();
    let cfg = shumd::load_config(&args.config)?;
    let (conf_path, nft_path) = shumd::prepare_check(&cfg)?;
    info!(
        "validated Shum config; rendered {} and {}",
        conf_path.display(),
        nft_path.display()
    );
    if args.check {
        return Ok(());
    }
    if !cfg.global.enabled {
        remove_managed_nft();
        return Ok(());
    }

    apply_nft(&nft_path)?;

    let layout = shumd::layout_for(&cfg);
    let cancel = CancellationToken::new();
    let metrics = Arc::new(TgProxyMetrics::default());
    let proxy = if cfg.tg_proxy.transparent_enabled || cfg.tg_proxy.explicit_enabled {
        Some(
            start_tg_proxy(cfg.tg_proxy.clone(), metrics.clone(), cancel.clone())
                .await
                .context("starting Telegram proxy")?,
        )
    } else {
        None
    };

    let child: Option<Child> = if cfg.zapret.enabled {
        let plan = shumd::compile_plan(&cfg)?;
        let executable = std::env::var_os("SHUM_NFQWS2")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/usr/bin/nfqws2"));
        let mut command = Command::new(&executable);
        command
            .args(plan.args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        Some(
            command
                .spawn()
                .with_context(|| format!("starting {}", executable.display()))?,
        )
    } else {
        None
    };

    let mut status = shumd::DaemonStatus::stopped(&cfg);
    status.running = true;
    status.nfqws2_running = child.is_some();
    status.nfqws2_pid = child.as_ref().and_then(|c| c.id());
    status.tg_proxy_running = proxy.is_some();
    status.fw4_active = true;
    status.tg_stats = serde_json::to_value(metrics.snapshot()).unwrap_or_default();
    shumd::atomic_write(
        &layout.run_dir.join("status.json"),
        serde_json::to_string_pretty(&status)?.as_bytes(),
    )?;
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = signal(SignalKind::terminate()).context("register SIGTERM handler")?;
        let mut hangup = signal(SignalKind::hangup()).context("register SIGHUP handler")?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => if let Err(e) = result { warn!("signal handler error: {e}"); },
            _ = terminate.recv() => info!("received SIGTERM; shutting down"),
            _ = hangup.recv() => info!("received SIGHUP; shutting down for procd restart"),
        }
    }
    #[cfg(not(unix))]
    if let Err(e) = tokio::signal::ctrl_c().await {
        tracing::warn!("signal handler error: {e}");
    }
    cancel.cancel();
    if let Some(handle) = proxy {
        handle.join().await;
    }
    if let Some(mut process) = child {
        if let Err(e) = process.kill().await {
            error!("failed to stop nfqws2: {e}");
        }
        let _ = process.wait().await;
    }
    remove_managed_nft();
    let _ = ListManager::new(&layout.lists_dir).ensure_defaults();
    let stopped = shumd::DaemonStatus::stopped(&cfg);
    shumd::atomic_write(
        &layout.run_dir.join("status.json"),
        serde_json::to_string_pretty(&stopped)?.as_bytes(),
    )?;
    Ok(())
}

fn apply_nft(path: &std::path::Path) -> Result<()> {
    remove_managed_nft();
    let status = StdCommand::new("nft")
        .arg("-f")
        .arg(path)
        .status()
        .context("applying generated nftables rules")?;
    if !status.success() {
        anyhow::bail!("nft -f {} exited with {status}", path.display());
    }
    Ok(())
}

fn remove_managed_nft() {
    let _ = StdCommand::new("nft")
        .args(["delete", "table", "inet", "shum_zapret"])
        .status();
    let _ = StdCommand::new("nft")
        .args(["delete", "table", "inet", "shum_disabled"])
        .status();
    if let Ok(existing) = StdCommand::new("nft")
        .args(["-a", "list", "chain", "inet", "fw4", "dstnat"])
        .output()
    {
        if existing.status.success() {
            let text = String::from_utf8_lossy(&existing.stdout);
            for line in text
                .lines()
                .filter(|line| line.contains("shum_tg_v4") || line.contains("shum_tg_v6"))
            {
                if let Some(handle) = line.rsplit_once("# handle ").map(|(_, h)| h.trim()) {
                    let _ = StdCommand::new("nft")
                        .args(["delete", "rule", "inet", "fw4", "dstnat", "handle", handle])
                        .status();
                }
            }
        }
    }
}
