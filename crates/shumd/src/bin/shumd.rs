use std::path::PathBuf;
use std::process::{Command as StdCommand, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use shum_core::ListManager;
use shum_tg_proxy::{TgProxyMetrics, start as start_tg_proxy};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

#[derive(Debug, Parser)]
#[command(
    name = "shumd",
    version,
    about = "Shum OpenWrt service daemon",
    long_about = "Shum OpenWrt service daemon. Test/runtime transport overrides are available through SHUM_TG_* environment variables, including SHUM_TG_TEST_ORIG_DST and SHUM_TG_DISABLE_STARTUP_MASK_PROBE."
)]
struct Args {
    #[arg(long, default_value = "/etc/config/shum")]
    config: PathBuf,
    /// Validate settings and atomically render runtime configuration without starting services.
    #[arg(long)]
    check: bool,
    /// Run only the Telegram proxy, without applying firewall rules or starting nfqws2.
    #[arg(long)]
    tg_proxy_only: bool,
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
    if args.tg_proxy_only && cfg.zapret.enabled {
        anyhow::bail!("--tg-proxy-only requires zapret.enabled=0");
    }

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

    if !args.tg_proxy_only {
        if let Err(error) = apply_nft(&nft_path) {
            cancel.cancel();
            if let Some(handle) = proxy {
                handle.join().await;
            }
            return Err(error);
        }
    }

    let nfqws2_pid = Arc::new(AtomicU32::new(0));
    let supervisor = if cfg.zapret.enabled && !args.tg_proxy_only {
        let plan = shumd::compile_plan(&cfg)?;
        let executable = std::env::var_os("SHUM_NFQWS2")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/usr/bin/nfqws2"));
        let args = plan.args;
        let stop = cancel.clone();
        let pid = nfqws2_pid.clone();
        Some(tokio::spawn(async move {
            supervise_nfqws2(executable, args, stop, pid).await;
        }))
    } else {
        None
    };

    let mut status = shumd::DaemonStatus::stopped(&cfg);
    status.running = true;
    status.nfqws2_running = nfqws2_pid.load(Ordering::Relaxed) != 0;
    status.nfqws2_pid = match nfqws2_pid.load(Ordering::Relaxed) {
        0 => None,
        pid => Some(pid),
    };
    status.tg_proxy_running = proxy.is_some();
    status.fw4_active = !args.tg_proxy_only && (cfg.zapret.enabled || cfg.tg_proxy.transparent_enabled);
    status.tg_stats = serde_json::to_value(metrics.snapshot()).unwrap_or_default();
    shumd::atomic_write(
        &layout.run_dir.join("status.json"),
        serde_json::to_string_pretty(&status)?.as_bytes(),
    )?;
    write_recent_logs(&metrics, &layout.run_dir)?;
    let mut refresh = tokio::time::interval(Duration::from_secs(2));
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate()).context("register SIGTERM handler")?;
        let mut hangup = signal(SignalKind::hangup()).context("register SIGHUP handler")?;
        loop {
            tokio::select! {
                result = &mut ctrl_c => {
                    if let Err(e) = result { warn!("signal handler error: {e}"); }
                    break;
                },
                _ = terminate.recv() => { info!("received SIGTERM; shutting down"); break; },
                _ = hangup.recv() => { info!("received SIGHUP; shutting down for procd restart"); break; },
                _ = refresh.tick() => refresh_status(&mut status, &metrics, &nfqws2_pid, &layout.run_dir)?,
            }
        }
    }
    #[cfg(not(unix))]
    loop {
        tokio::select! {
            result = &mut ctrl_c => {
                if let Err(e) = result { warn!("signal handler error: {e}"); }
                break;
            },
            _ = refresh.tick() => refresh_status(&mut status, &metrics, &nfqws2_pid, &layout.run_dir)?,
        }
    }
    cancel.cancel();
    if let Some(handle) = proxy {
        handle.join().await;
    }
    if let Some(task) = supervisor {
        if let Err(e) = task.await {
            error!("nfqws2 supervisor task failed: {e}");
        }
    }
    if !args.tg_proxy_only {
        remove_managed_nft();
    }
    let _ = ListManager::new(&layout.lists_dir).ensure_defaults();
    let stopped = shumd::DaemonStatus::stopped(&cfg);
    shumd::atomic_write(
        &layout.run_dir.join("status.json"),
        serde_json::to_string_pretty(&stopped)?.as_bytes(),
    )?;
    write_recent_logs(&metrics, &layout.run_dir)?;
    Ok(())
}

async fn supervise_nfqws2(
    executable: PathBuf,
    args: Vec<String>,
    cancel: CancellationToken,
    pid: Arc<AtomicU32>,
) {
    loop {
        if cancel.is_cancelled() {
            break;
        }
        let mut command = Command::new(&executable);
        command
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(e) => {
                warn!("failed to start {}: {e}", executable.display());
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_secs(2)) => continue,
                }
            }
        };
        pid.store(child.id().unwrap_or(0), Ordering::Relaxed);
        info!("started nfqws2 pid={}", pid.load(Ordering::Relaxed));
        let result = tokio::select! {
            _ = cancel.cancelled() => {
                if let Err(e) = child.kill().await { warn!("failed to stop nfqws2: {e}"); }
                let _ = child.wait().await;
                break;
            },
            result = child.wait() => result,
        };
        pid.store(0, Ordering::Relaxed);
        if let Err(e) = result {
            warn!("error waiting for nfqws2: {e}");
        } else if !cancel.is_cancelled() {
            warn!("nfqws2 exited; restarting after a short delay");
        }
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(Duration::from_secs(1)) => {},
        }
    }
}

fn refresh_status(
    status: &mut shumd::DaemonStatus,
    metrics: &TgProxyMetrics,
    pid: &AtomicU32,
    run_dir: &std::path::Path,
) -> Result<()> {
    let pid = pid.load(Ordering::Relaxed);
    status.nfqws2_running = pid != 0;
    status.nfqws2_pid = (pid != 0).then_some(pid);
    status.tg_stats = serde_json::to_value(metrics.snapshot())?;
    shumd::atomic_write(
        &run_dir.join("status.json"),
        serde_json::to_string_pretty(status)?.as_bytes(),
    )?;
    write_recent_logs(metrics, run_dir)?;
    Ok(())
}

fn write_recent_logs(metrics: &TgProxyMetrics, run_dir: &std::path::Path) -> Result<()> {
    let text = metrics
        .recent_logs(1024)
        .into_iter()
        .map(|entry| {
            format!(
                "{} {} [{}] {}",
                entry.timestamp_ms, entry.level, entry.target, entry.message
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    shumd::atomic_write(&run_dir.join("shum.log"), text.as_bytes())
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
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = StdCommand::new("nft")
        .args(["delete", "table", "inet", "shum_disabled"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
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
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
            }
        }
    }
}
