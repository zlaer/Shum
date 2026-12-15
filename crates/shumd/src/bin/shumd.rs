use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::Parser;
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

fn main() -> Result<()> {
    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if let Some(ctl_args) = resolve_ctl_args(&raw_args) {
        return shumd::ctl::run_from_args(ctl_args);
    }
    let worker_threads = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 4))
        .unwrap_or(2);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .enable_all()
        .build()?
        .block_on(async_main(raw_args))
}

async fn async_main(raw_args: Vec<std::ffi::OsString>) -> Result<()> {
    let args = Args::parse_from(raw_args);
    let cfg = shumd::load_config(&args.config)?;
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(cfg.global.log_level.as_str()));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();
    let (plan, conf_path, nft_path) = shumd::prepare_check_plan(&cfg, args.check)?;
    info!(
        "validated Shum config; rendered {} and {}",
        conf_path.display(),
        nft_path.display()
    );
    if args.check {
        return Ok(());
    }
    if !cfg.global.enabled {
        remove_managed_nft().await;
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
    let (mut terminate, mut hangup, mut usr1, mut usr2) = {
        use tokio::signal::unix::{SignalKind, signal};
        (
            signal(SignalKind::terminate()).context("register SIGTERM handler")?,
            signal(SignalKind::hangup()).context("register SIGHUP handler")?,
            signal(SignalKind::user_defined1()).context("register SIGUSR1 handler")?,
            signal(SignalKind::user_defined2()).context("register SIGUSR2 handler")?,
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
        let executable = std::env::var_os("SHUM_NFQWS2")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/usr/bin/nfqws2"));
        let nfq_args = plan.args;
        let stop = cancel.clone();
        let pid = nfqws2_pid.clone();
        let nft = nft_path.clone();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let debug_stdout = cfg.zapret.debug;
        supervisor = Some(tokio::spawn(async move {
            supervise_nfqws2(executable, nfq_args, debug_stdout, stop, pid, nft, Some(ready_tx)).await;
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
                _ = usr1.recv() => {}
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
            remove_managed_nft().await;
            let stopped = shumd::DaemonStatus::stopped(&cfg);
            let _ = shumd::atomic_write_nosync(
                &layout.run_dir.join("status.json"),
                serde_json::to_string(&stopped)?.as_bytes(),
            );
            anyhow::bail!("nfqws2 startup aborted or failed; firewall rules were not applied");
        }
    } else if !args.tg_proxy_only {
        if let Err(error) = apply_nft(&nft_path).await {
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
    let mut last_stats_key = (metrics.stats_seq(), nfqws2_pid.load(Ordering::Relaxed));
    shumd::atomic_write_nosync(
        &layout.run_dir.join("status.json"),
        serde_json::to_string(&status)?.as_bytes(),
    )?;
    let mut last_log_seq = 0u64;
    let mut last_auto_sig = cfg
        .zapret
        .auto_hostlist
        .then(|| shumd::auto_hostlist_file_sig(&layout.run_dir.join("list-auto.txt")))
        .flatten();
    write_recent_logs(&metrics, &layout.run_dir, Some(&mut last_log_seq)).await?;
    let watchdog = if cfg.zapret.watchdog_enabled && cfg.zapret.enabled && !args.tg_proxy_only {
        Some(tokio::spawn(run_watchdog(
            cfg.clone(),
            args.config.clone(),
            cancel.clone(),
        )))
    } else {
        None
    };
    let mut refresh = tokio::time::interval(Duration::from_secs(2));
    #[cfg(unix)]
    {
        #[derive(Clone, Copy)]
        enum ReloadEvent {
            ApplyNft,
            ReloadLists,
        }
        let (reload_tx, mut reload_rx) = tokio::sync::mpsc::channel::<ReloadEvent>(8);
        let reload_worker = {
            let stop = cancel.clone();
            let cfg_path = args.config.clone();
            let nft_path = nft_path.clone();
            let nfq_pid = nfqws2_pid.clone();
            let tg_only = args.tg_proxy_only;
            tokio::spawn(async move {
                loop {
                    let ev = tokio::select! {
                        _ = stop.cancelled() => break,
                        msg = reload_rx.recv() => match msg {
                            Some(v) => v,
                            None => break,
                        }
                    };
                    match ev {
                        ReloadEvent::ApplyNft => {
                            if !tg_only {
                                info!("resyncing nftables rules");
                                if let Err(e) = apply_nft(&nft_path).await {
                                    warn!("nftables resync failed: {e}");
                                }
                            }
                        }
                        ReloadEvent::ReloadLists => {
                            info!("reloading lists via SIGUSR2");
                            let pid = nfq_pid.load(Ordering::Relaxed);
                            if pid != 0 {
                                let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGHUP) };
                                if rc != 0 {
                                    warn!(
                                        "failed to send SIGHUP to nfqws2 pid={pid}: {}",
                                        std::io::Error::last_os_error()
                                    );
                                }
                            }
                            if !tg_only {
                                let cp = cfg_path.clone();
                                let np = nft_path.clone();
                                match tokio::task::spawn_blocking(move || -> Result<()> {
                                    let latest_cfg = shumd::load_config(&cp)?;
                                    let rendered = shumd::render_nft(&latest_cfg)?;
                                    shumd::atomic_write_nosync(&np, rendered.as_bytes())?;
                                    Ok(())
                                })
                                .await
                                {
                                    Ok(Ok(())) => {
                                        if let Err(e) = apply_nft(&nft_path).await {
                                            warn!("nftables resync after list reload failed: {e}");
                                        }
                                    }
                                    Ok(Err(e)) => warn!("failed to regenerate nftables after list reload: {e}"),
                                    Err(e) => warn!("list reload task panicked: {e}"),
                                }
                            }
                        }
                    }
                }
            })
        };
        let mut lists_interval = (cfg.global.lists_update_interval_hours > 0).then(|| {
            let mut iv = tokio::time::interval(Duration::from_secs(
                u64::from(cfg.global.lists_update_interval_hours) * 3600,
            ));
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            iv
        });
        if let Some(ref mut iv) = lists_interval {
            // Skip immediate t=0 fire so startup stays instant.
            iv.tick().await;
        }
        loop {
            let lists_tick = async {
                match lists_interval.as_mut() {
                    Some(iv) => {
                        iv.tick().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                result = &mut ctrl_c => {
                    if let Err(e) = result { warn!("signal handler error: {e}"); }
                    break;
                },
                _ = terminate.recv() => { info!("received SIGTERM; shutting down"); break; },
                _ = hangup.recv() => { info!("received SIGHUP; shutting down for procd restart"); break; },
                _ = usr1.recv() => {
                    if let Some(ref handle) = proxy {
                        handle.flush_caches();
                    }
                    let _ = reload_tx.try_send(ReloadEvent::ApplyNft);
                },
                _ = usr2.recv() => {
                    let _ = reload_tx.try_send(ReloadEvent::ReloadLists);
                },
                _ = lists_tick => {
                    let cfg_clone = cfg.clone();
                    let tx = reload_tx.clone();
                    tokio::spawn(async move {
                        info!("scheduled list auto-update starting");
                        match tokio::task::spawn_blocking(move || shumd::update_lists_from_upstream(&cfg_clone)).await {
                            Ok(Ok(summary)) => {
                                info!("scheduled list auto-update finished: {}", summary["updated"]);
                                let _ = tx.try_send(ReloadEvent::ReloadLists);
                            }
                            Ok(Err(e)) => warn!("scheduled list auto-update failed: {e}"),
                            Err(e) => warn!("scheduled list auto-update task panicked: {e}"),
                        }
                    });
                },
                _ = refresh.tick() => {
                    refresh_status(
                        &mut status,
                        &metrics,
                        &nfqws2_pid,
                        &layout.run_dir,
                        &mut last_stats_key,
                        &mut last_log_seq,
                    ).await?;
                    sync_auto_hostlist_if_changed(&cfg, &mut last_auto_sig).await;
                },
            }
        }
        drop(reload_tx);
        let _ = reload_worker.await;
    }
    #[cfg(not(unix))]
    loop {
        tokio::select! {
            result = &mut ctrl_c => {
                if let Err(e) = result { warn!("signal handler error: {e}"); }
                break;
            },
            _ = refresh.tick() => {
                refresh_status(
                    &mut status,
                    &metrics,
                    &nfqws2_pid,
                    &layout.run_dir,
                    &mut last_stats_key,
                    &mut last_log_seq,
                ).await?;
                sync_auto_hostlist_if_changed(&cfg, &mut last_auto_sig).await;
            },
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
    if let Some(task) = watchdog {
        let _ = task.await;
    }
    if !args.tg_proxy_only {
        remove_managed_nft().await;
    }
    sync_auto_hostlist_if_changed(&cfg, &mut last_auto_sig).await;
    let stopped = shumd::DaemonStatus::stopped(&cfg);
    shumd::atomic_write_nosync(
        &layout.run_dir.join("status.json"),
        serde_json::to_string(&stopped)?.as_bytes(),
    )?;
    write_recent_logs(&metrics, &layout.run_dir, None).await?;
    Ok(())
}

async fn supervise_nfqws2(
    executable: PathBuf,
    args: Vec<String>,
    debug_stdout: bool,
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
            .stdout(if debug_stdout { Stdio::inherit() } else { Stdio::null() })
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

        // Wait until nfqws2 opens its netfilter queue (or exits early),
        // rather than sleeping unconditionally for 1.5 s on every start.
        let expected_qnum = extract_qnum_arg(&args);
        let mut startup_exit = None;
        for step in 0..40 {
            if cancel.is_cancelled() {
                break;
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    startup_exit = Some(status);
                    break;
                }
                Ok(None) => {
                    if let Some(q) = expected_qnum {
                        if shumd::nfqueue_ready(q) {
                            break;
                        }
                    } else if step >= 2 {
                        break;
                    }
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_millis(25)) => {}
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
            remove_managed_nft().await;
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(backoff) => {
                    backoff = next_restart_backoff(backoff, Duration::ZERO);
                    continue;
                }
            }
        }

        if let Err(e) = apply_nft(&nft_path).await {
            warn!("nfqws2 is running but applying firewall rules failed: {e}");
            remove_managed_nft().await;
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
        remove_managed_nft().await;
        backoff = next_restart_backoff(backoff, started_at.elapsed());
        if let Err(e) = result {
            warn!("error waiting for nfqws2: {e}");
        } else if !cancel.is_cancelled() {
            warn!("nfqws2 exited; firewall rules removed, restarting in {}s", backoff.as_secs());
        }
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(backoff) => {}
        }
    }
    remove_managed_nft().await;
}

async fn sync_auto_hostlist_if_changed(
    cfg: &shum_core::ShumConfig,
    last_sig: &mut Option<(u64, std::time::SystemTime)>,
) {
    if !cfg.zapret.auto_hostlist {
        return;
    }
    let live_auto = cfg.global.run_dir.join("list-auto.txt");
    let Some(cur_sig) = shumd::auto_hostlist_file_sig(&live_auto) else {
        return;
    };
    if *last_sig == Some(cur_sig) {
        return;
    }
    let cfg_clone = cfg.clone();
    let mut sig_copy = *last_sig;
    match tokio::task::spawn_blocking(move || {
        let res = shumd::sync_auto_hostlist_to_flash(&cfg_clone, &mut sig_copy);
        (res, sig_copy)
    })
    .await
    {
        Ok((Ok(_), updated_sig)) => *last_sig = updated_sig,
        Ok((Err(e), _)) => warn!("failed to sync list-auto.txt to flash: {e}"),
        Err(e) => warn!("list-auto sync task failed: {e}"),
    }
}

async fn refresh_status(
    status: &mut shumd::DaemonStatus,
    metrics: &TgProxyMetrics,
    pid: &AtomicU32,
    run_dir: &std::path::Path,
    last_stats_key: &mut (u64, u32),
    last_log_seq: &mut u64,
) -> Result<()> {
    let cur_pid = pid.load(Ordering::Relaxed);
    let stats_key = (metrics.stats_seq(), cur_pid);
    if stats_key != *last_stats_key {
        status.nfqws2_running = cur_pid != 0;
        status.nfqws2_pid = (cur_pid != 0).then_some(cur_pid);
        status.tg_stats = serde_json::to_value(metrics.snapshot())?;
        let serialized = serde_json::to_vec(status)?;
        let status_path = run_dir.join("status.json");
        tokio::task::spawn_blocking(move || shumd::atomic_write_nosync(&status_path, &serialized))
            .await
            .context("joining status writer task")??;
        *last_stats_key = stats_key;
    }
    write_recent_logs(metrics, run_dir, Some(last_log_seq)).await?;
    Ok(())
}

async fn write_recent_logs(
    metrics: &TgProxyMetrics,
    run_dir: &std::path::Path,
    last_log_seq: Option<&mut u64>,
) -> Result<()> {
    let cur_seq = metrics.log_seq();
    let log_path = run_dir.join("shum.log");
    if let Some(prev) = &last_log_seq {
        if cur_seq == **prev && log_path.is_file() {
            return Ok(());
        }
    }
    let entries = metrics.recent_logs(1024);
    if let Some(prev) = last_log_seq {
        *prev = cur_seq;
    }
    tokio::task::spawn_blocking(move || {
        use std::fmt::Write as _;
        let mut text = String::with_capacity(entries.len() * 64);
        for (idx, entry) in entries.iter().enumerate() {
            if idx > 0 {
                text.push('\n');
            }
            let _ = write!(
                text,
                "{} {} [{}] {}",
                entry.timestamp_ms, entry.level, entry.target, entry.message
            );
        }
        shumd::atomic_write_nosync(&log_path, text.as_bytes())
    })
    .await
    .context("joining log writer task")?
}

async fn apply_nft(path: &std::path::Path) -> Result<()> {
    remove_managed_nft().await;
    let status = Command::new("nft")
        .arg("-f")
        .arg(path)
        .status()
        .await
        .context("applying generated nftables rules")?;
    if status.success() {
        return Ok(());
    }

    // If OpenWrt fw4 has not yet created `table inet fw4` (or `dstnat`),
    // apply the standalone `shum_zapret` + `shum_tg` tables without `add rule inet fw4 dstnat`
    // so transparent interception and DPI bypass still come up cleanly.
    if let Ok(content) = std::fs::read_to_string(path) {
        let mut filtered = String::with_capacity(content.len());
        let mut changed = false;
        for line in content.lines() {
            if line.trim_start().starts_with("add rule inet fw4 dstnat ") {
                changed = true;
            } else {
                filtered.push_str(line);
                filtered.push('\n');
            }
        }
        if changed {
            let fallback_path = path.with_extension("nofw4.nft");
            if shumd::atomic_write_nosync(&fallback_path, filtered.as_bytes()).is_ok() {
                let fb_status = Command::new("nft").arg("-f").arg(&fallback_path).status().await;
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

async fn remove_managed_nft() {
    use std::fmt::Write as _;
    use tokio::io::AsyncWriteExt as _;

    let (tables_res, dstnat_res) = tokio::join!(
        Command::new("nft").args(["list", "tables"]).output(),
        Command::new("nft")
            .args(["-a", "list", "chain", "inet", "fw4", "dstnat"])
            .output(),
    );

    let mut batch = String::new();
    if let Ok(out) = tables_res {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for table in ["shum_zapret", "shum_tg", "shum_disabled"] {
                let needle = format!("table inet {table}");
                if text.lines().any(|l| l.trim() == needle) {
                    let _ = writeln!(batch, "delete table inet {table}");
                }
            }
        }
    } else {
        for table in ["shum_zapret", "shum_tg", "shum_disabled"] {
            let _ = Command::new("nft")
                .args(["delete", "table", "inet", table])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
        }
    }

    if let Ok(existing) = dstnat_res {
        if existing.status.success() {
            let text = String::from_utf8_lossy(&existing.stdout);
            for line in text
                .lines()
                .filter(|line| line.contains("shum_tg_v4") || line.contains("shum_tg_v6"))
            {
                if let Some(handle) = line.rsplit_once("# handle ").map(|(_, h)| h.trim()) {
                    let _ = writeln!(batch, "delete rule inet fw4 dstnat handle {handle}");
                }
            }
        }
    }

    if !batch.is_empty() {
        if let Ok(mut child) = Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(batch.as_bytes()).await;
            }
            let _ = child.wait().await;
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

fn resolve_ctl_args(raw: &[std::ffi::OsString]) -> Option<Vec<std::ffi::OsString>> {
    let arg0 = raw.first()?;
    let stem = std::path::Path::new(arg0)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if stem.eq_ignore_ascii_case("shumctl") {
        return Some(raw.to_vec());
    }
    if raw.get(1).and_then(|s| s.to_str()) == Some("ctl") {
        let mut forwarded = Vec::with_capacity(raw.len().saturating_sub(1));
        forwarded.push(std::ffi::OsString::from("shumctl"));
        forwarded.extend(raw.iter().skip(2).cloned());
        return Some(forwarded);
    }
    None
}

fn extract_qnum_arg(args: &[String]) -> Option<u16> {
    args.iter()
        .find_map(|a| a.strip_prefix("--qnum="))
        .and_then(|v| v.parse::<u16>().ok())
}

async fn run_watchdog(
    cfg: shum_core::ShumConfig,
    config_path: PathBuf,
    cancel: CancellationToken,
) {
    let interval_secs = cfg.zapret.watchdog_interval_secs.clamp(60, 3600);
    let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    let mut consecutive_failures = 0u8;

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = ticker.tick() => {
                let Ok((passed, total)) = shumd::tester::probe_default_targets_async(3500).await else {
                    continue;
                };
                if passed > 0 || total == 0 {
                    consecutive_failures = 0;
                    continue;
                }
                consecutive_failures = consecutive_failures.saturating_add(1);
                warn!(
                    "watchdog: 0/{total} probes succeeded under preset '{}' (streak={consecutive_failures}/2)",
                    cfg.zapret.preset
                );
                if consecutive_failures < 2 {
                    continue;
                }
                let cfg_clone = cfg.clone();
                let cfg_path_clone = config_path.clone();
                let switched = tokio::task::spawn_blocking(move || {
                    watchdog_find_and_switch(&cfg_clone, &cfg_path_clone)
                })
                .await
                .ok()
                .and_then(|r| r.ok())
                .flatten();
                if let Some(new_preset) = switched {
                    info!(
                        "watchdog switched preset '{}' -> '{}'; reloading service",
                        cfg.zapret.preset, new_preset
                    );
                    let _ = Command::new("/etc/init.d/shum").arg("reload").status().await;
                    break;
                }
                consecutive_failures = 0;
            }
        }
    }
}

fn watchdog_find_and_switch(
    cfg: &shum_core::ShumConfig,
    config_path: &std::path::Path,
) -> Result<Option<String>> {
    let mut candidates = Vec::new();
    for id in shumd::load_tester_top(cfg)
        .into_iter()
        .chain(["alt11", "alt12", "alt6", "general", "alt10"].into_iter().map(str::to_string))
    {
        if id != cfg.zapret.preset && !candidates.contains(&id) {
            candidates.push(id);
            if candidates.len() >= 5 {
                break;
            }
        }
    }
    if candidates.is_empty() {
        return Ok(None);
    }

    let nfqws2_bin = std::env::var_os("SHUM_NFQWS2")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/usr/bin/nfqws2"));
    let opts = shumd::tester::TestPresetsOptions {
        state_file: None,
        timeout_ms: 2500,
        preset_filter: Some(candidates),
        extra_targets: Vec::new(),
        nfqws2_bin,
        test_run_dir: PathBuf::from("/var/run/shum-watchdog-test"),
    };
    let report = shumd::tester::run_test_presets(cfg, &opts)?;
    if let Some(best) = report
        .top3
        .into_iter()
        .find(|r| r.passed >= 2 && r.id != cfg.zapret.preset)
    {
        update_uci_preset(config_path, &best.id)?;
        return Ok(Some(best.id));
    }
    Ok(None)
}

fn update_uci_preset(config_path: &std::path::Path, preset: &str) -> Result<()> {
    let raw = std::fs::read_to_string(config_path)?;
    let mut out = String::with_capacity(raw.len() + 32);
    let mut in_zapret = false;
    let mut replaced = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("config ") {
            if in_zapret && !replaced {
                out.push_str(&format!("\toption preset '{preset}'\n"));
                replaced = true;
            }
            in_zapret = trimmed == "config zapret" || trimmed.starts_with("config zapret ");
        }
        if in_zapret && trimmed.starts_with("option preset ") {
            out.push_str(&format!("\toption preset '{preset}'\n"));
            replaced = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if in_zapret && !replaced {
        out.push_str(&format!("\toption preset '{preset}'\n"));
    }
    shumd::atomic_write(config_path, out.as_bytes())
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

    #[test]
    fn resolve_ctl_args_handles_symlink_and_ctl_subcommand() {
        let s = |v: &[&str]| v.iter().map(std::ffi::OsString::from).collect::<Vec<_>>();
        assert_eq!(
            resolve_ctl_args(&s(&["/usr/bin/shumctl", "status", "--json"])),
            Some(s(&["/usr/bin/shumctl", "status", "--json"]))
        );
        assert_eq!(
            resolve_ctl_args(&s(&["/usr/bin/shumd", "ctl", "status", "--json"])),
            Some(s(&["shumctl", "status", "--json"]))
        );
        assert_eq!(
            resolve_ctl_args(&s(&["/usr/bin/shumd", "--config", "/etc/config/shum"])),
            None
        );
    }

    #[test]
    fn extract_qnum_and_parse_nfqueue_work() {
        let args = vec!["--qnum=200".to_string(), "--fwmark=0x40000000".to_string()];
        assert_eq!(extract_qnum_arg(&args), Some(200));
        let proc_sample = "  200   4123     0 2 65531     0     0        0  1\n";
        assert!(shumd::nfqueue_ready_in(proc_sample, 200));
        assert!(!shumd::nfqueue_ready_in(proc_sample, 201));
    }

    #[test]
    fn update_uci_preset_updates_only_zapret_section() {
        let dir = std::env::temp_dir().join(format!("shumd_uci_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("shum");
        std::fs::write(
            &path,
            "config global 'global'\n\toption log_level 'info'\n\nconfig zapret 'zapret'\n\toption preset 'alt11'\n",
        )
        .unwrap();
        update_uci_preset(&path, "general").unwrap();
        let updated = std::fs::read_to_string(&path).unwrap();
        assert!(updated.contains("option preset 'general'"));
        assert!(!updated.contains("option preset 'alt11'"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
