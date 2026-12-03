use std::path::PathBuf;
use std::process::{Command as StdCommand, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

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
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    #[cfg(unix)]
    let (mut terminate, mut hangup) = {
        use tokio::signal::unix::{SignalKind, signal};
        (
            signal(SignalKind::terminate()).context("register SIGTERM handler")?,
            signal(SignalKind::hangup()).context("register SIGHUP handler")?,
        )
    };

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

    let nfqws2_pid = Arc::new(AtomicU32::new(0));
    let mut supervisor = None;
    let mut shutting_down = false;
    if cfg.zapret.enabled && !args.tg_proxy_only {
        let plan = shumd::compile_plan(&cfg)?;
        let executable = std::env::var_os("SHUM_NFQWS2")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/usr/bin/nfqws2"));
        let args = plan.args;
        let stop = cancel.clone();
        let pid = nfqws2_pid.clone();
        let nft = nft_path.clone();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        supervisor = Some(tokio::spawn(async move {
            supervise_nfqws2(executable, args, stop, pid, nft, Some(ready_tx)).await;
        }));
        // Do not install queue rules until nfqws2 is demonstrably running:
        // a queued packet without a live queue handler is dropped by nftables,
        // which would take the whole LAN offline.
        let deadline = tokio::time::sleep(Duration::from_secs(8));
        tokio::pin!(deadline);
        tokio::pin!(ready_rx);
        #[cfg(unix)]
        {
            tokio::select! {
                res = &mut ready_rx => {
                    if res.is_err() {
                        warn!("nfqws2 supervisor closed before becoming healthy");
                        shutting_down = true;
                    }
                }
                _ = &mut deadline => {
                    warn!("nfqws2 did not become healthy; removing firewall rules");
                    shutting_down = true;
                }
                _ = &mut ctrl_c => { shutting_down = true; }
                _ = terminate.recv() => { info!("received SIGTERM during startup; shutting down"); shutting_down = true; }
                _ = hangup.recv() => { info!("received SIGHUP during startup; shutting down"); shutting_down = true; }
            }
        }
        #[cfg(not(unix))]
        {
            tokio::select! {
                res = &mut ready_rx => {
                    if res.is_err() {
                        warn!("nfqws2 supervisor closed before becoming healthy");
                        shutting_down = true;
                    }
                }
                _ = &mut deadline => {
                    warn!("nfqws2 did not become healthy; removing firewall rules");
                    shutting_down = true;
                }
                _ = &mut ctrl_c => { shutting_down = true; }
            }
        }
        if shutting_down {
            cancel.cancel();
            if let Some(handle) = proxy {
                handle.join().await;
            }
            if let Some(task) = supervisor {
                let _ = task.await;
            }
            remove_managed_nft();
            let stopped = shumd::DaemonStatus::stopped(&cfg);
            let _ = shumd::atomic_write(
                &layout.run_dir.join("status.json"),
                serde_json::to_string_pretty(&stopped)?.as_bytes(),
            );
            anyhow::bail!("nfqws2 startup aborted or failed; firewall rules were not applied");
        }
    } else if !args.tg_proxy_only {
        if let Err(error) = apply_nft(&nft_path) {
            cancel.cancel();
            if let Some(handle) = proxy {
                handle.join().await;
            }
            return Err(error);
        }
    }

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
    let mut last_status = serde_json::to_string_pretty(&status)?;
    shumd::atomic_write(&layout.run_dir.join("status.json"), last_status.as_bytes())?;
    let mut last_log = String::new();
    write_recent_logs(&metrics, &layout.run_dir, Some(&mut last_log))?;
    let mut refresh = tokio::time::interval(Duration::from_secs(2));
    #[cfg(unix)]
    {
        loop {
            tokio::select! {
                result = &mut ctrl_c => {
                    if let Err(e) = result { warn!("signal handler error: {e}"); }
                    break;
                },
                _ = terminate.recv() => { info!("received SIGTERM; shutting down"); break; },
                _ = hangup.recv() => { info!("received SIGHUP; shutting down for procd restart"); break; },
                _ = refresh.tick() => refresh_status(
                    &mut status,
                    &metrics,
                    &nfqws2_pid,
                    &layout.run_dir,
                    &mut last_status,
                    &mut last_log,
                )?,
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
            _ = refresh.tick() => refresh_status(
                &mut status,
                &metrics,
                &nfqws2_pid,
                &layout.run_dir,
                &mut last_status,
                &mut last_log,
            )?,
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
    write_recent_logs(&metrics, &layout.run_dir, None)?;
    Ok(())
}

async fn supervise_nfqws2(
    executable: PathBuf,
    args: Vec<String>,
    cancel: CancellationToken,
    pid: Arc<AtomicU32>,
    nft_path: PathBuf,
    mut ready: Option<tokio::sync::oneshot::Sender<()>>,
) {
    let mut backoff = Duration::from_secs(1);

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
        #[cfg(target_os = "linux")]
        unsafe {
            command.pre_exec(|| {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(e) => {
                warn!("failed to start {}: {e}", executable.display());
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(backoff) => {
                        backoff = next_restart_backoff(backoff, Duration::ZERO);
                        continue;
                    }
                }
            }
        };
        let started_at = Instant::now();
        pid.store(child.id().unwrap_or(0), Ordering::Relaxed);
        info!("started nfqws2 pid={}", pid.load(Ordering::Relaxed));

        // Give the process a moment to fail on missing/unreadable config,
        // hostlists or blobs before any queue rule is installed.
        let mut startup_exit = None;
        for _ in 0..15 {
            if cancel.is_cancelled() {
                break;
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    startup_exit = Some(status);
                    break;
                }
                Ok(None) => {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                    }
                }
                Err(e) => {
                    warn!("failed to poll nfqws2: {e}");
                    break;
                }
            }
        }

        if cancel.is_cancelled() {
            let _ = child.kill().await;
            let _ = child.wait().await;
            pid.store(0, Ordering::Relaxed);
            break;
        }

        if let Some(status) = startup_exit {
            pid.store(0, Ordering::Relaxed);
            warn!("nfqws2 exited during startup ({status}); firewall rules left unapplied");
            remove_managed_nft();
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(backoff) => {
                    backoff = next_restart_backoff(backoff, Duration::ZERO);
                    continue;
                }
            }
        }

        if let Err(e) = apply_nft(&nft_path) {
            warn!("nfqws2 is running but applying firewall rules failed: {e}");
            remove_managed_nft();
            let _ = child.kill().await;
            let _ = child.wait().await;
            pid.store(0, Ordering::Relaxed);
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(backoff) => {
                    backoff = next_restart_backoff(backoff, Duration::ZERO);
                    continue;
                }
            }
        }
        if let Some(tx) = ready.take() {
            let _ = tx.send(());
        }
        info!("nfqws2 is running; firewall rules applied");

        let result = tokio::select! {
            _ = cancel.cancelled() => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                pid.store(0, Ordering::Relaxed);
                break;
            },
            result = child.wait() => result,
        };
        pid.store(0, Ordering::Relaxed);
        // Fail open: if nfqws2 dies, remove the queue rules immediately so
        // packet forwarding is not blackholed while it is restarting.
        remove_managed_nft();
        if started_at.elapsed() >= Duration::from_secs(30) {
            backoff = Duration::from_secs(1);
        }
        if let Err(e) = result {
            warn!("error waiting for nfqws2: {e}");
        } else if !cancel.is_cancelled() {
            warn!("nfqws2 exited; firewall rules removed, restarting in {}s", backoff.as_secs());
        }
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(backoff) => {
                backoff = next_restart_backoff(backoff, Duration::ZERO);
            }
        }
    }
    remove_managed_nft();
}

fn refresh_status(
    status: &mut shumd::DaemonStatus,
    metrics: &TgProxyMetrics,
    pid: &AtomicU32,
    run_dir: &std::path::Path,
    last_status: &mut String,
    last_log: &mut String,
) -> Result<()> {
    let pid = pid.load(Ordering::Relaxed);
    status.nfqws2_running = pid != 0;
    status.nfqws2_pid = (pid != 0).then_some(pid);
    status.tg_stats = serde_json::to_value(metrics.snapshot())?;
    let serialized = serde_json::to_string_pretty(status)?;
    if serialized != *last_status {
        shumd::atomic_write(&run_dir.join("status.json"), serialized.as_bytes())?;
        *last_status = serialized;
    }
    write_recent_logs(metrics, run_dir, Some(last_log))?;
    Ok(())
}

fn write_recent_logs(
    metrics: &TgProxyMetrics,
    run_dir: &std::path::Path,
    last_log: Option<&mut String>,
) -> Result<()> {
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
    if let Some(prev) = last_log {
        if text == *prev && run_dir.join("shum.log").is_file() {
            return Ok(());
        }
        *prev = text.clone();
    }
    shumd::atomic_write(&run_dir.join("shum.log"), text.as_bytes())
}

fn apply_nft(path: &std::path::Path) -> Result<()> {
    remove_managed_nft();
    let status = StdCommand::new("nft")
        .arg("-f")
        .arg(path)
        .status()
        .context("applying generated nftables rules")?;
    if status.success() {
        return Ok(());
    }

    // If OpenWrt fw4 has not yet created `table inet fw4` (or `dstnat`),
    // apply the standalone `shum_zapret` + `shum_tg` tables without `add rule inet fw4 dstnat`
    // so transparent interception and DPI bypass still come up cleanly.
    if let Ok(content) = std::fs::read_to_string(path) {
        let filtered: String = content
            .lines()
            .filter(|line| !line.trim_start().starts_with("add rule inet fw4 dstnat "))
            .map(|line| format!("{line}\n"))
            .collect();
        if filtered != content {
            let fallback_path = path.with_extension("nofw4.nft");
            if shumd::atomic_write(&fallback_path, filtered.as_bytes()).is_ok() {
                let fb_status = StdCommand::new("nft").arg("-f").arg(&fallback_path).status();
                let _ = std::fs::remove_file(&fallback_path);
                if let Ok(st) = fb_status {
                    if st.success() {
                        warn!(
                            "inet fw4 dstnat unavailable; applied standalone shum_tg + shum_zapret tables"
                        );
                        return Ok(());
                    }
                }
            }
        }
    }

    anyhow::bail!("nft -f {} exited with {status}", path.display());
}

fn remove_managed_nft() {
    for table in ["shum_zapret", "shum_tg", "shum_disabled"] {
        let _ = StdCommand::new("nft")
            .args(["delete", "table", "inet", table])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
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

fn next_restart_backoff(current: Duration, ran_for: Duration) -> Duration {
    const BASE: Duration = Duration::from_secs(1);
    const MAX: Duration = Duration::from_secs(30);
    if ran_for >= MAX {
        BASE
    } else {
        (current * 2).min(MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_backoff_doubles_caps_and_resets() {
        let mut b = Duration::from_secs(1);
        for expected in [2, 4, 8, 16, 30, 30] {
            b = next_restart_backoff(b, Duration::from_secs(2));
            assert_eq!(b, Duration::from_secs(expected));
        }
        assert_eq!(
            next_restart_backoff(b, Duration::from_secs(30)),
            Duration::from_secs(1)
        );
    }
}
