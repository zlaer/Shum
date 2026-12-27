pub mod bridge;
pub mod error;
pub mod fake_tls;
pub mod metrics;
pub mod mtproto;
pub mod performance;
pub mod platform;
pub mod router;
pub mod transport;
pub mod ws_client;

use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use shum_core::TgProxyConfig;

pub use error::{Result, TgProxyError};
pub use metrics::{DcStats, LogEntry, LogLevel, TgProxyMetrics, TgProxyStats};
pub use platform::{
    LinuxOriginalDstResolver, OriginalDstResolver, OutboundConnector, Socket2OutboundConnector,
    StaticOriginalDstResolver, TgProxyRuntimeOverrides,
};

use fake_tls::{ReplayCache, probe_appdata_len};
use mtproto::{ParsedSecret, parse_secret};
use platform::bind_tcp_listener;
use router::{ExplicitConnState, handle_explicit_conn, handle_transparent_conn};
pub use transport::{TgProbeItem, TgTransportReport, TransportManager};
pub use ws_client::TlsContexts;

#[derive(Debug, Clone, Default)]
pub struct BoundAddrs {
    pub transparent_v4: Option<SocketAddr>,
    pub transparent_v6: Option<SocketAddr>,
    pub explicit: Option<SocketAddr>,
}

pub struct TgProxyHandle {
    addrs: BoundAddrs,
    cancel: CancellationToken,
    tm: Option<Arc<TransportManager>>,
    tasks: Vec<JoinHandle<()>>,
}

impl TgProxyHandle {
    pub fn local_addrs(&self) -> &BoundAddrs {
        &self.addrs
    }

    pub fn flush_caches(&self) {
        if let Some(tm) = &self.tm {
            tm.flush_runtime_caches();
        }
    }

    pub fn shutdown(&self) {
        self.cancel.cancel();
    }

    pub async fn join(self) {
        for handle in self.tasks {
            let _ = handle.await;
        }
    }
}

pub async fn start(
    cfg: TgProxyConfig,
    metrics: Arc<TgProxyMetrics>,
    cancel: CancellationToken,
) -> Result<TgProxyHandle> {
    start_with_overrides(cfg, metrics, cancel, runtime_overrides_from_env()?).await
}

fn runtime_overrides_from_env() -> Result<TgProxyRuntimeOverrides> {
    let mut out = TgProxyRuntimeOverrides::default();
    if let Ok(value) = std::env::var("SHUM_TG_TEST_ORIG_DST") {
        out.orig_dst_override = Some(parse_env_addr("SHUM_TG_TEST_ORIG_DST", &value)?);
    }
    if let Ok(path) = std::env::var("SHUM_TG_CA_CERT") {
        out.custom_ca_pem = std::fs::read(&path).map_err(|e| {
            TgProxyError::Config(format!("cannot read SHUM_TG_CA_CERT {path:?}: {e}"))
        })?;
    }
    out.wss_endpoint = std::env::var("SHUM_TG_WSS_ENDPOINT").ok();
    out.wss_sni = std::env::var("SHUM_TG_WSS_SNI").ok();
    out.wss_host = std::env::var("SHUM_TG_WSS_HOST").ok();
    out.cf_h2_endpoint = std::env::var("SHUM_TG_CF_H2_ENDPOINT").ok();
    out.cf_ws_endpoint = std::env::var("SHUM_TG_CF_WS_ENDPOINT").ok();
    out.disable_startup_mask_probe = std::env::var_os("SHUM_TG_DISABLE_STARTUP_MASK_PROBE")
        .is_some_and(|value| value == "1" || value == "true");
    if let Ok(value) = std::env::var("SHUM_TG_DC_ENDPOINT") {
        out.dc_tcp_endpoint = Some(parse_env_addr("SHUM_TG_DC_ENDPOINT", &value)?);
    }
    if let Ok(value) = std::env::var("SHUM_TG_MASK_ADDR") {
        out.mask_addr = Some(parse_env_addr("SHUM_TG_MASK_ADDR", &value)?);
    }
    Ok(out)
}

fn parse_env_addr(name: &str, value: &str) -> Result<SocketAddr> {
    SocketAddr::from_str(value)
        .map_err(|e| TgProxyError::Config(format!("invalid {name} value {value:?}: {e}")))
}

pub async fn start_with_overrides(
    cfg: TgProxyConfig,
    metrics: Arc<TgProxyMetrics>,
    cancel: CancellationToken,
    overrides: TgProxyRuntimeOverrides,
) -> Result<TgProxyHandle> {
    if !cfg.transparent_enabled && !cfg.explicit_enabled {
        return Err(TgProxyError::Config(
            "at least one of transparent_enabled or explicit_enabled must be true".into(),
        ));
    }

    let governor = Arc::new(performance::Governor::new(&cfg));
    let connector: Arc<dyn OutboundConnector> = overrides
        .outbound_connector
        .clone()
        .unwrap_or_else(|| Arc::new(Socket2OutboundConnector::adaptive(governor.clone())));

    let resolver: Arc<dyn OriginalDstResolver> =
        if let Some(ref custom) = overrides.orig_dst_resolver {
            custom.clone()
        } else if let Some(addr) = overrides.orig_dst_override {
            Arc::new(StaticOriginalDstResolver(addr))
        } else {
            Arc::new(LinuxOriginalDstResolver)
        };

    let tls = TlsContexts::new(&overrides.custom_ca_pem)?;
    let tm = TransportManager::with_governor(
        cfg.clone(),
        overrides.clone(),
        connector.clone(),
        tls,
        metrics.clone(),
        governor,
    );

    let mut addrs = BoundAddrs::default();
    let mut tasks = Vec::new();
    let conn_limit = Arc::new(Semaphore::new(512));

    if cfg.transparent_enabled {
        let v4_addr: SocketAddr = cfg.transparent_listen_v4.parse().map_err(|e| {
            TgProxyError::Config(format!(
                "invalid transparent_listen_v4 '{}': {e}",
                cfg.transparent_listen_v4
            ))
        })?;
        let v4_listener = bind_tcp_listener(v4_addr, false)?;
        let bound_v4 = v4_listener.local_addr()?;
        addrs.transparent_v4 = Some(bound_v4);
        metrics.log(
            LogLevel::Info,
            "tg_proxy",
            format!("transparent IPv4 listener bound on {bound_v4}"),
        );
        tasks.push(spawn_transparent_accept_loop(
            v4_listener,
            resolver.clone(),
            connector.clone(),
            tm.clone(),
            metrics.clone(),
            overrides.clone(),
            conn_limit.clone(),
            cancel.clone(),
        ));

        let v6_str = cfg.transparent_listen_v6.trim();
        if !v6_str.is_empty() {
            let v6_addr: SocketAddr = v6_str.parse().map_err(|e| {
                TgProxyError::Config(format!("invalid transparent_listen_v6 '{v6_str}': {e}"))
            })?;
            match bind_tcp_listener(v6_addr, true) {
                Ok(v6_listener) => {
                    let bound_v6 = v6_listener.local_addr()?;
                    addrs.transparent_v6 = Some(bound_v6);
                    metrics.log(
                        LogLevel::Info,
                        "tg_proxy",
                        format!("transparent IPv6 listener bound on {bound_v6}"),
                    );
                    tasks.push(spawn_transparent_accept_loop(
                        v6_listener,
                        resolver.clone(),
                        connector.clone(),
                        tm.clone(),
                        metrics.clone(),
                        overrides.clone(),
                        conn_limit.clone(),
                        cancel.clone(),
                    ));
                }
                Err(e) => {
                    metrics.log(
                        LogLevel::Warn,
                        "tg_proxy",
                        format!("transparent IPv6 listener skipped ({v6_addr}): {e}"),
                    );
                }
            }
        }
    }

    if cfg.explicit_enabled {
        let parsed_secret = parse_secret(&cfg.secret_hex, &cfg.fake_tls_domain)?;
        let explicit_addr: SocketAddr = cfg.explicit_listen.parse().map_err(|e| {
            TgProxyError::Config(format!(
                "invalid explicit_listen '{}': {e}",
                cfg.explicit_listen
            ))
        })?;
        let exp_listener = bind_tcp_listener(explicit_addr, false)?;
        let bound_exp = exp_listener.local_addr()?;
        addrs.explicit = Some(bound_exp);

        let profiled_appdata_len = Arc::new(AtomicUsize::new(0));
        if !overrides.disable_startup_mask_probe {
            let mask_domain = match &parsed_secret {
                ParsedSecret::Ee { domain, .. } => domain.clone(),
                _ => cfg.fake_tls_domain.trim().to_string(),
            };
            if overrides.mask_addr.is_some() {
                if let Some(len) = probe_appdata_len(
                    &mask_domain,
                    overrides.mask_addr,
                    connector.as_ref(),
                    cfg.bypass_mark,
                )
                .await
                {
                    profiled_appdata_len.store(len, Ordering::Relaxed);
                }
            } else {
                let mask_addr = overrides.mask_addr;
                let probe_conn = connector.clone();
                let bypass_mark = cfg.bypass_mark;
                let probe_slot = profiled_appdata_len.clone();
                let probe_metrics = metrics.clone();
                let probe_cancel = cancel.clone();
                tasks.push(tokio::spawn(async move {
                    loop {
                        if let Some(len) = probe_appdata_len(
                            &mask_domain,
                            mask_addr,
                            probe_conn.as_ref(),
                            bypass_mark,
                        )
                        .await
                        {
                            probe_slot.store(len, Ordering::Relaxed);
                            probe_metrics.log(
                                LogLevel::Debug,
                                "tg_proxy",
                                format!("measured mask AppData len={len} for '{mask_domain}'"),
                            );
                            break;
                        }
                        tokio::select! {
                            _ = probe_cancel.cancelled() => break,
                            _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {}
                        }
                    }
                }));
            }
        }

        metrics.log(
            LogLevel::Info,
            "tg_proxy",
            format!("explicit MTProto listener bound on {bound_exp}"),
        );

        let exp_state = Arc::new(ExplicitConnState {
            parsed_secret,
            replay_cache: Arc::new(ReplayCache::default()),
            profiled_appdata_len,
            connector: connector.clone(),
            tm: tm.clone(),
            metrics: metrics.clone(),
            overrides: overrides.clone(),
        });
        tasks.push(spawn_explicit_accept_loop(
            exp_listener,
            exp_state,
            conn_limit.clone(),
            cancel.clone(),
        ));
    }

    let governor = tm.governor.clone();
    let stop = cancel.clone();
    tasks.push(tokio::spawn(async move {
        governor.monitor(metrics, stop).await;
    }));
    if !overrides.disable_startup_mask_probe {
        tm.prewarm_default_pools();
    }

    Ok(TgProxyHandle {
        addrs,
        cancel,
        tm: Some(tm),
        tasks,
    })
}

fn spawn_transparent_accept_loop(
    listener: TcpListener,
    resolver: Arc<dyn OriginalDstResolver>,
    connector: Arc<dyn OutboundConnector>,
    tm: Arc<TransportManager>,
    metrics: Arc<TgProxyMetrics>,
    overrides: TgProxyRuntimeOverrides,
    conn_limit: Arc<Semaphore>,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = listener.accept() => {
                    match res {
                        Ok((stream, _peer)) => {
                            let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                                metrics.inc_errors();
                                continue;
                            };
                            let resolver = resolver.clone();
                            let connector = connector.clone();
                            let tm = tm.clone();
                            let metrics = metrics.clone();
                            let overrides = overrides.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                handle_transparent_conn(
                                    stream, resolver, connector, tm, metrics, overrides,
                                )
                                .await;
                            });
                        }
                        Err(e) => {
                            metrics.inc_errors();
                            metrics.log(
                                LogLevel::Warn,
                                "tg_proxy",
                                format!("transparent accept error: {e}"),
                            );
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    })
}

fn spawn_explicit_accept_loop(
    listener: TcpListener,
    state: Arc<ExplicitConnState>,
    conn_limit: Arc<Semaphore>,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = listener.accept() => {
                    match res {
                        Ok((stream, _peer)) => {
                            let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                                state.metrics.inc_errors();
                                continue;
                            };
                            let state = state.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                handle_explicit_conn(stream, state).await;
                            });
                        }
                        Err(e) => {
                            state.metrics.inc_errors();
                            state.metrics.log(
                                LogLevel::Warn,
                                "tg_proxy",
                                format!("explicit accept error: {e}"),
                            );
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    })
}
