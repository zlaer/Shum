use crate::metrics::AtomicU64;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use h2::client::SendRequest;
use http::{Method, Request, StatusCode, Uri};
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::task::JoinSet;

use shum_core::TgProxyConfig;

use crate::error::{Result, TgProxyError};
use crate::metrics::{LogLevel, TgProxyMetrics};
use crate::mtproto::dc_default_ip;
use crate::platform::{OutboundConnector, ParsedEndpoint, TgProxyRuntimeOverrides};
use crate::ws_client::{RawWebSocket, TlsContexts, WsConnectParams, parse_server_name};

const CF_TIMEOUT_COOLDOWN: Duration = Duration::from_secs(30);
const CF_CONNECT_TIMEOUTS_SECS: &[u64] = &[2, 2, 3];
const WS_DIRECT_TIMEOUT: Duration = Duration::from_millis(2500);
const WS_FRONTED_TIMEOUT: Duration = Duration::from_millis(2500);
/// First dial timeout only skips the tier briefly: one slow handshake on a
/// loaded mobile uplink must not blackhole direct WS for half a minute.
const WS_TARGET_FIRST_COOLDOWN: Duration = Duration::from_secs(5);
/// Round-trip budget for the pooled-socket liveness ping. A dead pool entry is
/// discarded and re-dialled, which is far cheaper than a leg that dies 0.1 s
/// into the session with the app's first requests inside it.
const WS_POOL_PROBE_TIMEOUT: Duration = Duration::from_millis(400);
/// A socket returned or pre-warmed moments ago is handed out without a round trip.
const WS_POOL_FRESH_WINDOW: Duration = Duration::from_secs(1);
/// Sessions that die this soon never served the client: the dial path itself is
/// being reset by the DPI, not the app.
const WS_EARLY_DEATH: Duration = Duration::from_secs(2);
/// A session that lives this long proves the current dial variant works.
const WS_HEALTHY_SESSION: Duration = Duration::from_secs(30);
/// After an early death the client's next connection must not land on the same
/// dying path, so tier-1 steps aside. The window doubles per consecutive strike.
const WS_TIER_SKIP: Duration = Duration::from_secs(60);
const WS_MEDIA_TIER_SKIP: Duration = Duration::from_secs(600);
const WS_TIER_COOLDOWN_MAX: Duration = Duration::from_secs(1800);
/// Repeated timeouts on the same target IP mean a real blackhole.
const WS_TARGET_BLACKHOLE_COOLDOWN: Duration = Duration::from_secs(30);
const PASSTHROUGH_COOLDOWN: Duration = Duration::from_secs(120);
const TCP_FALLBACK_TIMEOUT: Duration = Duration::from_secs(4);
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(300);
const MEDIA_WS_RACE_DELAY: Duration = Duration::from_millis(150);
const HEDGED_DIAL_STAGGER: Duration = Duration::from_millis(200);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TgProbeItem {
    pub tier: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    pub ok: bool,
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TgTransportReport {
    pub ws_ok: bool,
    pub front_ok: bool,
    pub cf_h2_ok: bool,
    pub cf_ws_ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub best_cf_domain: Option<String>,
    pub items: Vec<TgProbeItem>,
}

pub enum WsOrCf {
    Direct { ws: RawWebSocket, fronted: bool },
    Cf { ws: RawWebSocket, host: String },
}

pub enum MediaRoute {
    DirectWs { ws: RawWebSocket, fronted: bool },
    CfH2(Vec<H2Lane>),
    CfWs { ws: RawWebSocket, host: String },
    None,
}

pub const H2_SETUP_TIMEOUT: Duration = Duration::from_secs(4);
pub const H2_MAX_DIAL_TIMEOUTS: usize = 2;
pub const H2_REQUEST_TIMEOUT: Duration = Duration::from_secs(65);
pub const H2_DOMAIN_COOLDOWN: Duration = Duration::from_secs(30);
pub const H2_MAX_CHANNEL_REQUESTS: usize = 8;
pub const H2_MAX_CHANNEL_BYTES: usize = 8 * 1024 * 1024;
pub const H2_MAX_LANE_REQUESTS: usize = 256;
pub const H2_MAX_LANE_BYTES: usize = 128 * 1024 * 1024;
pub const H2_MAX_LANE_REPLY_BYTES: usize = 128 * 1024 * 1024;

/// 20 XOR/Caesar-encoded default Cloudflare proxy domains from `Flowseal/tg-ws-proxy`.
const ENCODED_CFPROXY_DOMAINS: &[&str] = &[
    "virkgj.com",
    "vmmzovy.com",
    "mkuosckvso.com",
    "zaewayzmplad.com",
    "twdmbzcm.com",
    "awzwsldi.com",
    "clngqrflngqin.com",
    "tjacxbqtj.com",
    "bxaxtxmrw.com",
    "dmohrsgmohcrwb.com",
    "vwbmtmoi.com",
    "khgrre.com",
    "ulihssf.com",
    "tmhqsdqmfpmk.com",
    "xwuwoqbm.com",
    "orgcnunpj.com",
    "zhkuldz.com",
    "zypoljnslxa.com",
    "efabnxaowuzs.com",
    "zaftuzsftqdq.com",
];

pub fn decode_cf_domain(s: &str) -> String {
    let Some(p) = s.strip_suffix(".com") else {
        return s.to_string();
    };
    let n = p.bytes().filter(|b| b.is_ascii_alphabetic()).count() as u8;
    let shift = n % 26;
    let mut out = String::with_capacity(p.len() + 6);
    for ch in p.chars() {
        if ch.is_ascii_lowercase() {
            let off = (ch as u8 - b'a' + 26 - shift) % 26;
            out.push((b'a' + off) as char);
        } else if ch.is_ascii_uppercase() {
            let off = (ch as u8 - b'A' + 26 - shift) % 26;
            out.push((b'A' + off) as char);
        } else {
            out.push(ch);
        }
    }
    out.push_str(".co.uk");
    out
}

pub fn default_cf_domains() -> Vec<String> {
    ENCODED_CFPROXY_DOMAINS
        .iter()
        .map(|s| decode_cf_domain(s))
        .collect()
}

pub fn is_valid_domain(domain: &str) -> bool {
    let d = domain.trim();
    if d.is_empty() || d.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = d.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    let tld = labels[labels.len() - 1];
    tld.len() >= 2 && tld.bytes().any(|b| b.is_ascii_alphabetic())
}

pub fn coerce_domain_list(raw: &str) -> Vec<String> {
    raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| is_valid_domain(s))
        .collect()
}

pub fn ws_domains(dc_id: u16, is_media: bool) -> Vec<String> {
    let d = if dc_id == 203 { 2 } else { dc_id };
    if is_media {
        vec![
            format!("kws{d}-1.web.telegram.org"),
            format!("kws{d}.web.telegram.org"),
        ]
    } else {
        vec![format!("kws{d}.web.telegram.org")]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PoolKey {
    pub dc: u16,
    pub is_media: bool,
    pub is_test_dc: bool,
}

struct WsIpCooldown {
    until: Instant,
    /// Consecutive dial timeouts; drives the escalating cooldown length.
    strikes: u8,
}

#[derive(Default)]
struct WsPoolEntry {
    idle: VecDeque<(RawWebSocket, Instant, bool)>,
    failures: u32,
    backoff_until: Option<Instant>,
    refilling: bool,
}

#[derive(Clone)]
pub struct H2Lane {
    pub host: String,
    pub domain: String,
    pub api_uri: Uri,
    pub sender: SendRequest<Bytes>,
    pub closed: Arc<AtomicBool>,
    pub in_flight: Arc<AtomicUsize>,
    pub request_count: Arc<AtomicUsize>,
    pub bytes_sent: Arc<AtomicU64>,
    pub bytes_recv: Arc<AtomicU64>,
}

impl H2Lane {
    pub fn is_exhausted(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
            || self.request_count.load(Ordering::Relaxed) >= H2_MAX_LANE_REQUESTS
            || self.bytes_sent.load(Ordering::Relaxed) >= H2_MAX_LANE_BYTES as u64
            || self.bytes_recv.load(Ordering::Relaxed) >= H2_MAX_LANE_REPLY_BYTES as u64
    }

    pub fn in_flight_count(&self) -> usize {
        self.in_flight.load(Ordering::Relaxed)
    }
}

fn base_cf_domain(domain_or_authority: &str) -> &str {
    if let Some(after_kws) = domain_or_authority.strip_prefix("kws") {
        if let Some((digits, rest)) = after_kws.split_once('.') {
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                return rest;
            }
        }
    }
    domain_or_authority
}

#[derive(Default)]
struct TcpBackoffState {
    connecting: bool,
    failures: u32,
    retry_after: Option<Instant>,
}

pub struct TransportManager {
    pub(crate) governor: Arc<crate::performance::Governor>,
    cfg: TgProxyConfig,
    overrides: TgProxyRuntimeOverrides,
    connector: Arc<dyn OutboundConnector>,
    tls: TlsContexts,
    metrics: Arc<TgProxyMetrics>,

    // Tier 1: WsPool + fronting state + shared redirect-IP blackhole cooldown
    // Tier-1 health is tracked independently for [control=0, media=1] so
    // short-lived media WS rejections do not bench control DCs.
    ws_pool: Mutex<HashMap<PoolKey, WsPoolEntry>>,
    ws_ip_cooldowns: StdMutex<HashMap<IpAddr, WsIpCooldown>>,
    try_fronting_first: [AtomicBool; 2],
    ws_early_death_direct: [AtomicU32; 2],
    ws_early_death_fronted: [AtomicU32; 2],
    ws_tier_until: [StdMutex<Option<Instant>>; 2],

    // Tier 2 & 3: CfH2 + CfWs balancer, pool, EWMA RTT ranking & cooldowns
    cf_domains: Vec<String>,
    pinned_cf_domain: Option<String>,
    cf_domain_rtt: StdMutex<HashMap<String, f64>>,
    cf_sticky_dc: StdMutex<HashMap<u16, String>>,
    cf_ws_pool: Mutex<HashMap<u16, VecDeque<(RawWebSocket, Instant, String)>>>,
    cf_ws_refilling: StdMutex<HashSet<u16>>,
    cf_ws_cooldowns: StdMutex<HashMap<(String, bool), Instant>>,
    cf_tls_wins: AtomicU64,
    cf_plain_wins: AtomicU64,
    h2_lanes: Mutex<HashMap<String, H2Lane>>,
    h2_refilling: StdMutex<HashSet<u16>>,
    h2_cooldowns: StdMutex<HashMap<String, Instant>>,
    h2_validated: StdMutex<HashSet<String>>,

    // Passthrough blackhole cooldown for dead Telegram IP:port endpoints
    passthrough_cooldowns: StdMutex<HashMap<SocketAddr, Instant>>,

    // Tier 4: TcpFallback single-flight + exponential backoff (std::sync::Mutex, never held across .await)
    tcp_state: StdMutex<HashMap<SocketAddr, TcpBackoffState>>,
}

struct TcpConnectingGuard<'a> {
    state: &'a StdMutex<HashMap<SocketAddr, TcpBackoffState>>,
    dst: SocketAddr,
    active: bool,
}

impl TcpConnectingGuard<'_> {
    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for TcpConnectingGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(st) = guard.get_mut(&self.dst) {
                st.connecting = false;
            }
        }
    }
}

impl TransportManager {
    pub fn new(
        cfg: TgProxyConfig,
        overrides: TgProxyRuntimeOverrides,
        connector: Arc<dyn OutboundConnector>,
        tls: TlsContexts,
        metrics: Arc<TgProxyMetrics>,
    ) -> Arc<Self> {
        let governor = Arc::new(crate::performance::Governor::new(&cfg));
        Self::with_governor(cfg, overrides, connector, tls, metrics, governor)
    }

    pub(crate) fn with_governor(
        cfg: TgProxyConfig,
        overrides: TgProxyRuntimeOverrides,
        connector: Arc<dyn OutboundConnector>,
        tls: TlsContexts,
        metrics: Arc<TgProxyMetrics>,
        governor: Arc<crate::performance::Governor>,
    ) -> Arc<Self> {
        let user_cf = coerce_domain_list(&cfg.cf_proxy_domain);
        let pinned_cf_domain = (user_cf.len() == 1).then(|| user_cf[0].clone());
        let cf_domains = if !user_cf.is_empty() {
            user_cf
        } else if std::env::var_os("SHUM_TG_DISABLE_DEFAULT_CF").is_some() {
            // E2E runs must never talk to the public worker pool: it would make
            // transport-selection tests depend on the internet.
            Vec::new()
        } else {
            default_cf_domains()
        };

        let mut sticky = HashMap::new();
        let mut rng = rand::thread_rng();
        for &dc in crate::mtproto::PRODUCTION_DC_IDS {
            if let Some(d) = cf_domains.choose(&mut rng) {
                sticky.insert(dc, d.clone());
            }
        }

        Arc::new(Self {
            governor,
            cfg,
            overrides,
            connector,
            tls,
            metrics,
            ws_pool: Mutex::new(HashMap::new()),
            ws_ip_cooldowns: StdMutex::new(HashMap::new()),
            try_fronting_first: [AtomicBool::new(false), AtomicBool::new(false)],
            ws_early_death_direct: [AtomicU32::new(0), AtomicU32::new(0)],
            ws_early_death_fronted: [AtomicU32::new(0), AtomicU32::new(0)],
            ws_tier_until: [StdMutex::new(None), StdMutex::new(None)],
            cf_domains,
            pinned_cf_domain,
            cf_domain_rtt: StdMutex::new(HashMap::new()),
            cf_sticky_dc: StdMutex::new(sticky),
            cf_ws_pool: Mutex::new(HashMap::new()),
            cf_ws_refilling: StdMutex::new(HashSet::new()),
            cf_ws_cooldowns: StdMutex::new(HashMap::new()),
            cf_tls_wins: AtomicU64::new(0),
            cf_plain_wins: AtomicU64::new(0),
            h2_lanes: Mutex::new(HashMap::new()),
            h2_refilling: StdMutex::new(HashSet::new()),
            h2_cooldowns: StdMutex::new(HashMap::new()),
            h2_validated: StdMutex::new(HashSet::new()),
            passthrough_cooldowns: StdMutex::new(HashMap::new()),
            tcp_state: StdMutex::new(HashMap::new()),
        })
    }

    pub fn cfg(&self) -> &TgProxyConfig {
        &self.cfg
    }

    pub fn overrides(&self) -> &TgProxyRuntimeOverrides {
        &self.overrides
    }

    pub fn cf_prefers_tls(&self) -> bool {
        self.cf_tls_wins.load(Ordering::Relaxed) >= self.cf_plain_wins.load(Ordering::Relaxed)
    }

    /// Drops idle pooled sockets, short cooldowns and cached DNS after WAN changes.
    pub fn flush_runtime_caches(&self) {
        self.connector.clear_dns_cache();
        if let Ok(mut guard) = self.ws_pool.try_lock() {
            for entry in guard.values_mut() {
                entry.idle.clear();
                entry.backoff_until = None;
                entry.failures = 0;
            }
        }
        if let Ok(mut guard) = self.cf_ws_pool.try_lock() {
            guard.clear();
        }
        self.ws_ip_cooldowns
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        self.cf_ws_cooldowns
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        self.h2_cooldowns
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        self.passthrough_cooldowns
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        self.tcp_state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }

    /// Warms direct WS pools, CF WS pools, DNS cache and top CF H2 media lanes after startup.
    pub fn prewarm_default_pools(self: &Arc<Self>) {
        if self.overrides.outbound_connector.is_some() || self.overrides.wss_endpoint.is_some() {
            return;
        }
        let profile = self.governor.profile();
        if self.cfg.pool_size > 0 {
            for dc in [2u16, 4u16] {
                if self.redirect_ip_for_dc(dc).is_some() {
                    self.schedule_ws_refill(PoolKey {
                        dc,
                        is_media: false,
                        is_test_dc: false,
                    });
                }
                if self.cfg.fallback_cfproxy
                    && !self.cf_domains.is_empty()
                    && self.overrides.cf_ws_endpoint.is_none()
                {
                    self.schedule_cf_ws_refill(dc);
                }
            }
        }
        if self.overrides.cf_h2_endpoint.is_none()
            && !self.cf_domains.is_empty()
            && self.should_try_cf_h2(true, false)
        {
            let target = profile.h2_lanes_per_dc.min(self.cf_domains.len()).min(3);
            for &dc in profile.prewarm_dcs {
                self.spawn_h2_pool_warm(dc, target);
            }
        }
        if !self.cf_domains.is_empty() {
            let connector = self.connector.clone();
            let mut hosts = Vec::with_capacity(self.cf_domains.len().min(6));
            for dom in self.cf_domains.iter().take(6) {
                hosts.push((format!("kws2.{dom}"), 443u16));
            }
            tokio::spawn(async move {
                let mut set = tokio::task::JoinSet::new();
                for (host, port) in hosts {
                    let c = connector.clone();
                    set.spawn(async move {
                        let _ = c.prewarm_dns(&host, port).await;
                    });
                }
                while set.join_next().await.is_some() {}
            });
        }
    }

    fn redirect_ip_for_dc(&self, dc: u16) -> Option<IpAddr> {
        self.cfg
            .dc_redirects
            .iter()
            .find(|r| r.dc == dc)
            .map(|r| r.ip)
    }

    fn redirect_ips_for_dc(&self, dc: u16) -> Vec<IpAddr> {
        self.cfg
            .dc_redirects
            .iter()
            .filter(|r| r.dc == dc)
            .map(|r| r.ip)
            .collect()
    }

    pub fn fallback_dst_for_dc(
        &self,
        dc: u16,
        is_test_dc: bool,
        orig_dst: Option<SocketAddr>,
    ) -> Option<SocketAddr> {
        if let Some(ep) = self.overrides.dc_tcp_endpoint {
            return Some(ep);
        }
        if let Some(orig) = orig_dst {
            // Prefer exact IPv4 destination IP from transparent mode when it belongs to this DC
            if let IpAddr::V4(v4) = orig.ip() {
                if crate::mtproto::ip_to_dc(IpAddr::V4(v4))
                    .is_some_and(|(mapped_dc, _)| mapped_dc == dc)
                {
                    return Some(SocketAddr::new(IpAddr::V4(v4), 443));
                }
            }
        }
        dc_default_ip(dc, is_test_dc).map(|ip| SocketAddr::new(IpAddr::V4(ip), 443))
    }

    // -----------------------------------------------------------------------
    // Tier 1: Direct WsPool + Domain Fronting
    // -----------------------------------------------------------------------
    fn class_idx(is_media: bool) -> usize {
        usize::from(is_media)
    }

    pub async fn acquire_ws(self: &Arc<Self>, key: PoolKey) -> Option<(RawWebSocket, bool)> {
        let (verified, in_backoff) = self.take_pooled_ws_inner(key).await?;
        if let Some((ws, fronted)) = verified {
            self.metrics.inc_pool_hit();
            self.schedule_ws_refill(key);
            return Some((ws, fronted));
        }

        self.metrics.inc_pool_miss();

        // Explicit H2 media test / override: let media DC route directly to CfH2Pool
        if key.is_media && !key.is_test_dc && self.overrides.cf_h2_endpoint.is_some() {
            return None;
        }

        let has_override = self.overrides.wss_endpoint.is_some();
        let has_redirect = self.redirect_ip_for_dc(key.dc).is_some();
        if (!has_override && !has_redirect) || in_backoff {
            return None;
        }

        self.dial_ws_with_backoff(key).await
    }

    async fn take_pooled_ws_inner(
        self: &Arc<Self>,
        key: PoolKey,
    ) -> Option<(Option<(RawWebSocket, bool)>, bool)> {
        // After repeated early session deaths direct WS is taken out of rotation
        // for this traffic class so Cloudflare tiers carry it without benching other classes.
        if self.ws_tier_in_cooldown(key.is_media) {
            self.metrics.inc_pool_miss();
            return None;
        }
        let max_age = Duration::from_secs(self.cfg.max_age_secs.max(10));
        let now = Instant::now();

        let in_backoff = {
            let mut guard = self.ws_pool.lock().await;
            let entry = guard.entry(key).or_default();
            while let Some((_, ts, _)) = entry.idle.front() {
                if now.duration_since(*ts) < max_age {
                    break;
                }
                if let Some((old, _, _)) = entry.idle.pop_front() {
                    tokio::spawn(async move {
                        old.close().await;
                    });
                }
            }
            entry.backoff_until.map(|t| now < t).unwrap_or(false)
        };

        let mut verified: Option<(RawWebSocket, bool)> = None;
        let mut stale = 0u64;
        while verified.is_none() {
            let next = {
                let mut guard = self.ws_pool.lock().await;
                guard
                    .get_mut(&key)
                    .and_then(|entry| entry.idle.pop_front())
            };
            let Some((mut ws, ts, fronted)) = next else {
                break;
            };
            let fresh = now.saturating_duration_since(ts) < WS_POOL_FRESH_WINDOW;
            if fresh || ws.probe_alive(WS_POOL_PROBE_TIMEOUT).await {
                verified = Some((ws, fronted));
            } else {
                stale += 1;
                tokio::spawn(async move { ws.close().await });
            }
        }

        if stale > 0 {
            self.metrics.inc_pool_stale_by(stale);
            self.metrics.log(
                LogLevel::Debug,
                "ws_pool",
                format!("DC{} discarded {stale} dead pooled WS connection(s)", key.dc),
            );
        }

        Some((verified, in_backoff))
    }

    async fn dial_ws_with_backoff(self: &Arc<Self>, key: PoolKey) -> Option<(RawWebSocket, bool)> {
        match self.connect_ws_one(key).await {
            Ok((ws, fronted)) => {
                {
                    let mut guard = self.ws_pool.lock().await;
                    let entry = guard.entry(key).or_default();
                    entry.failures = 0;
                    entry.backoff_until = None;
                }
                self.schedule_ws_refill(key);
                Some((ws, fronted))
            }
            Err(e) => {
                let delay = {
                    let mut guard = self.ws_pool.lock().await;
                    let entry = guard.entry(key).or_default();
                    entry.failures = entry.failures.saturating_add(1);
                    let exp = (entry.failures - 1).min(12);
                    let secs = (1u64 << exp).clamp(5, 3600);
                    let d = Duration::from_secs(secs);
                    entry.backoff_until = Some(Instant::now() + d);
                    d
                };
                self.metrics.log(
                    LogLevel::Debug,
                    "ws_pool",
                    format!(
                        "DC{} WsPool dial failed ({e}), backoff {}s",
                        key.dc,
                        delay.as_secs()
                    ),
                );
                None
            }
        }
    }

    /// Acquires direct WS from pool/dial, or races CfWs after `HAPPY_EYEBALLS_DELAY`
    /// when a cold control-DC WS handshake stalls.
    pub async fn acquire_ws_or_race(self: &Arc<Self>, key: PoolKey) -> Option<WsOrCf> {
        let cf_eligible = !key.is_media
            && !key.is_test_dc
            && (self.cfg.fallback_cfproxy || self.overrides.cf_ws_endpoint.is_some());

        let (verified, in_backoff) = match self.take_pooled_ws_inner(key).await {
            Some(pair) => pair,
            None => {
                return if cf_eligible {
                    self.connect_cf_ws(key.dc)
                        .await
                        .map(|(ws, host)| WsOrCf::Cf { ws, host })
                } else {
                    None
                };
            }
        };

        if let Some((ws, fronted)) = verified {
            self.metrics.inc_pool_hit();
            self.schedule_ws_refill(key);
            return Some(WsOrCf::Direct { ws, fronted });
        }

        self.metrics.inc_pool_miss();

        if key.is_media && !key.is_test_dc && self.overrides.cf_h2_endpoint.is_some() {
            return None;
        }

        let has_override = self.overrides.wss_endpoint.is_some();
        let has_redirect = self.redirect_ip_for_dc(key.dc).is_some();
        let direct_eligible = (has_override || has_redirect) && !in_backoff;

        if !direct_eligible {
            return if cf_eligible {
                self.connect_cf_ws(key.dc)
                    .await
                    .map(|(ws, host)| WsOrCf::Cf { ws, host })
            } else {
                None
            };
        }

        if !cf_eligible {
            return self
                .dial_ws_with_backoff(key)
                .await
                .map(|(ws, fronted)| WsOrCf::Direct { ws, fronted });
        }

        let delay = self
            .overrides
            .connect_timeout_override
            .map(|t| (t / 4).min(HAPPY_EYEBALLS_DELAY).max(Duration::from_millis(50)))
            .unwrap_or(HAPPY_EYEBALLS_DELAY);
        let dial_direct = self.dial_ws_with_backoff(key);
        let dial_cf = async {
            tokio::time::sleep(delay).await;
            self.connect_cf_ws(key.dc).await
        };
        tokio::pin!(dial_direct);
        tokio::pin!(dial_cf);

        tokio::select! {
            res = &mut dial_direct => {
                if let Some((ws, fronted)) = res {
                    Some(WsOrCf::Direct { ws, fronted })
                } else {
                    dial_cf.await.map(|(ws, host)| WsOrCf::Cf { ws, host })
                }
            }
            res = &mut dial_cf => {
                if let Some((ws, host)) = res {
                    if let Some(target_ip) = self.redirect_ip_for_dc(key.dc) {
                        self.mark_ws_ip_cooldown(target_ip);
                    }
                    Some(WsOrCf::Cf { ws, host })
                } else {
                    dial_direct.await.map(|(ws, fronted)| WsOrCf::Direct { ws, fronted })
                }
            }
        }
    }

    /// Dials a brand-new direct WS connection, bypassing the idle pool.
    ///
    /// A pooled socket may already be dead (Cloudflare or the ISP drops idle
    /// connections), and the first frame written to it fails. Dialling a fresh
    /// one keeps the session on the fastest tier instead of falling through to
    /// a slower/blocked transport, which is what the user sees as a short
    /// "connection lost" flash in Telegram.
    pub async fn connect_ws_fresh(&self, key: PoolKey) -> Result<(RawWebSocket, bool)> {
        self.connect_ws_one(key).await
    }

    fn schedule_ws_refill(self: &Arc<Self>, key: PoolKey) {
        if self.cfg.pool_size == 0 || self.ws_tier_in_cooldown(key.is_media) {
            return;
        }
        let this = Arc::clone(self);
        tokio::spawn(async move {
            {
                let mut guard = this.ws_pool.lock().await;
                let entry = guard.entry(key).or_default();
                if entry.refilling
                    || entry.idle.len() >= this.governor.pool_size(this.cfg.pool_size)
                    || entry
                        .backoff_until
                        .map(|t| Instant::now() < t)
                        .unwrap_or(false)
                {
                    return;
                }
                entry.refilling = true;
            }

            loop {
                let need = {
                    let guard = this.ws_pool.lock().await;
                    let entry = guard.get(&key);
                    matches!(entry, Some(e) if e.idle.len() < this.governor.pool_size(this.cfg.pool_size))
                };
                if !need {
                    break;
                }
                match this.connect_ws_one(key).await {
                    Ok((ws, fronted)) => {
                        let mut guard = this.ws_pool.lock().await;
                        let entry = guard.entry(key).or_default();
                        entry.failures = 0;
                        entry.backoff_until = None;
                        if entry.idle.len() < this.governor.pool_size(this.cfg.pool_size) {
                            entry.idle.push_back((ws, Instant::now(), fronted));
                        } else {
                            tokio::spawn(async move {
                                ws.close().await;
                            });
                            break;
                        }
                    }
                    Err(_) => {
                        let mut guard = this.ws_pool.lock().await;
                        let entry = guard.entry(key).or_default();
                        entry.failures = entry.failures.saturating_add(1);
                        let secs = (1u64 << (entry.failures - 1).min(12)).clamp(5, 3600);
                        entry.backoff_until = Some(Instant::now() + Duration::from_secs(secs));
                        break;
                    }
                }
            }

            let mut guard = this.ws_pool.lock().await;
            if let Some(entry) = guard.get_mut(&key) {
                entry.refilling = false;
            }
        });
    }

    async fn connect_ws_one(&self, key: PoolKey) -> Result<(RawWebSocket, bool)> {
        let path = if key.is_test_dc {
            "/apiws_test"
        } else {
            "/apiws"
        };
        let domains = ws_domains(key.dc, key.is_media);

        if let Some(ref ep_str) = self.overrides.wss_endpoint {
            let ep = ParsedEndpoint::parse(ep_str, 443, true).map_err(TgProxyError::Config)?;
            let host_header = self
                .overrides
                .wss_host
                .clone()
                .unwrap_or_else(|| domains[0].clone());
            let sni = self
                .overrides
                .wss_sni
                .clone()
                .unwrap_or_else(|| host_header.clone());
            let fronted = sni != host_header;
            let timeout = self
                .overrides
                .connect_timeout_override
                .unwrap_or(Duration::from_secs(5));
            let ws = RawWebSocket::connect(
                self.connector.as_ref(),
                &self.tls,
                WsConnectParams {
                    target_host: &ep.host,
                    target_port: ep.port,
                    host_header: &host_header,
                    path,
                    sni: Some(&sni),
                    secure: ep.secure,
                    check_hostname: false,
                    bypass_mark: self.cfg.bypass_mark,
                    timeout,
                },
            )
            .await?;
            return Ok((ws, fronted));
        }

        let target_ips = self.redirect_ips_for_dc(key.dc);
        if target_ips.is_empty() {
            return Err(TgProxyError::TransportsExhausted { dc: key.dc });
        }
        let target_ip = target_ips
            .iter()
            .copied()
            .find(|ip| !self.is_ws_ip_in_cooldown(*ip))
            .ok_or(TgProxyError::Timeout)?;
        let target_host = target_ip.to_string();

        let cls = Self::class_idx(key.is_media);
        let first_fronted = self.try_fronting_first[cls].load(Ordering::Relaxed);
        let order = if first_fronted {
            [true, false]
        } else {
            [false, true]
        };

        let mut last_err = TgProxyError::TransportsExhausted { dc: key.dc };
        'domains: for domain in &domains {
            for &fronted in &order {
                let sni = if fronted {
                    "sprinthost.ru"
                } else {
                    domain.as_str()
                };
                let timeout = self.overrides.connect_timeout_override.unwrap_or(if fronted {
                    WS_FRONTED_TIMEOUT
                } else {
                    WS_DIRECT_TIMEOUT
                });
                match RawWebSocket::connect(
                    self.connector.as_ref(),
                    &self.tls,
                    WsConnectParams {
                        target_host: &target_host,
                        target_port: 443,
                        host_header: domain,
                        path,
                        sni: Some(sni),
                        secure: true,
                        check_hostname: !fronted,
                        bypass_mark: self.cfg.bypass_mark,
                        timeout,
                    },
                )
                .await
                {
                    Ok(ws) => {
                        self.clear_ws_ip_cooldown(target_ip);
                        self.try_fronting_first[cls].store(fronted, Ordering::Relaxed);
                        return Ok((ws, fronted));
                    }
                    Err(e) => {
                        let timed_out = e.is_timeout();
                        last_err = e;
                        if timed_out {
                            // TCP/TLS to target_ip:443 timed out (e.g. TSPU IP blackhole);
                            // avoid burning extra sequential timeouts on the same IP across
                            // alternate SNIs or other DCs, and fall through to CfWs/CfH2/TCP immediately.
                            self.mark_ws_ip_cooldown(target_ip);
                            break 'domains;
                        }
                    }
                }
            }
        }

        Err(last_err)
    }

    fn is_ws_ip_in_cooldown(&self, ip: IpAddr) -> bool {
        let guard = self
            .ws_ip_cooldowns
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        guard
            .get(&ip)
            .is_some_and(|entry| Instant::now() < entry.until)
    }

    /// Records a dial timeout for `ip`; the second consecutive timeout on the
    /// same target is treated as a blackhole instead of "just slow".
    fn mark_ws_ip_cooldown(&self, ip: IpAddr) {
        let mut guard = self
            .ws_ip_cooldowns
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let strikes = guard
            .get(&ip)
            .map_or(1, |entry| entry.strikes.saturating_add(1));
        let window = if strikes >= 2 {
            WS_TARGET_BLACKHOLE_COOLDOWN
        } else {
            WS_TARGET_FIRST_COOLDOWN
        };
        guard.insert(
            ip,
            WsIpCooldown {
                until: Instant::now() + window,
                strikes,
            },
        );
    }

    /// True while tier-1 direct WS is benched for `is_media` after early session deaths.
    pub fn ws_tier_benched(&self, is_media: bool) -> bool {
        self.ws_tier_in_cooldown(is_media)
    }

    pub fn ws_early_death_count(&self, is_media: bool) -> u32 {
        let cls = Self::class_idx(is_media);
        self.ws_early_death_direct[cls].load(Ordering::Relaxed)
            + self.ws_early_death_fronted[cls].load(Ordering::Relaxed)
    }

    pub async fn acquire_media_route(self: &Arc<Self>, key: PoolKey) -> MediaRoute {
        let h2_eligible = self.should_try_cf_h2(key.is_media, key.is_test_dc);
        if self.overrides.wss_endpoint.is_some() || !h2_eligible {
            return match self.acquire_ws_or_race(key).await {
                Some(WsOrCf::Direct { ws, fronted }) => MediaRoute::DirectWs { ws, fronted },
                Some(WsOrCf::Cf { ws, host }) => MediaRoute::CfWs { ws, host },
                None => MediaRoute::None,
            };
        }

        let target_lanes = self.governor.profile().h2_lanes_per_dc;
        if self.overrides.cf_h2_endpoint.is_some() {
            return match self.acquire_h2_lanes(key.dc, target_lanes).await {
                Ok(lanes) => MediaRoute::CfH2(lanes),
                Err(_) => MediaRoute::None,
            };
        }

        if let Some((verified, in_backoff)) = self.take_pooled_ws_inner(key).await {
            if let Some((ws, fronted)) = verified {
                if self.ws_early_death_count(true) == 0 {
                    self.metrics.inc_pool_hit();
                    self.schedule_ws_refill(key);
                    return MediaRoute::DirectWs { ws, fronted };
                }
                tokio::spawn(async move { ws.close().await });
            }
            self.metrics.inc_pool_miss();

            let skip_direct = self.ws_tier_in_cooldown(true)
                || self.ws_early_death_count(true) > 0
                || in_backoff
                || self.redirect_ip_for_dc(key.dc).is_none();

            if !skip_direct {
                let dial_ws = self.dial_ws_with_backoff(key);
                let dial_h2 = async {
                    tokio::time::sleep(MEDIA_WS_RACE_DELAY).await;
                    self.acquire_h2_lanes(key.dc, target_lanes).await
                };
                tokio::pin!(dial_ws);
                tokio::pin!(dial_h2);
                tokio::select! {
                    ws_res = &mut dial_ws => {
                        if let Some((ws, fronted)) = ws_res {
                            return MediaRoute::DirectWs { ws, fronted };
                        }
                        if let Ok(lanes) = dial_h2.await {
                            return MediaRoute::CfH2(lanes);
                        }
                        return MediaRoute::None;
                    }
                    h2_res = &mut dial_h2 => {
                        if let Ok(lanes) = h2_res {
                            return MediaRoute::CfH2(lanes);
                        }
                        if let Some((ws, fronted)) = dial_ws.await {
                            return MediaRoute::DirectWs { ws, fronted };
                        }
                        return MediaRoute::None;
                    }
                }
            }
        }

        match self.acquire_h2_lanes(key.dc, target_lanes).await {
            Ok(lanes) => MediaRoute::CfH2(lanes),
            Err(_) => MediaRoute::None,
        }
    }

    fn ws_tier_in_cooldown(&self, is_media: bool) -> bool {
        let cls = Self::class_idx(is_media);
        let guard = self.ws_tier_until[cls]
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        guard.is_some_and(|until| Instant::now() < until)
    }

    /// Feeds a finished tier-1 session back into transport selection.
    ///
    /// Scoped per traffic class (`control` vs `media`) so short-lived media WS
    /// resets never bench healthy direct WS control sessions.
    pub async fn note_ws_session_end(
        self: &Arc<Self>,
        is_media: bool,
        fronted: bool,
        alive: Duration,
        upstream_end: bool,
        metrics: &TgProxyMetrics,
    ) {
        let cls = Self::class_idx(is_media);
        if alive >= WS_HEALTHY_SESSION {
            // A session that survived proves the current path; forget the past.
            self.ws_early_death_direct[cls].store(0, Ordering::Relaxed);
            self.ws_early_death_fronted[cls].store(0, Ordering::Relaxed);
            let mut guard = self.ws_tier_until[cls]
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            *guard = None;
            return;
        }
        if !upstream_end || alive >= WS_EARLY_DEATH {
            return;
        }

        let counter = if fronted {
            &self.ws_early_death_fronted[cls]
        } else {
            &self.ws_early_death_direct[cls]
        };
        let strikes = counter.fetch_add(1, Ordering::Relaxed).saturating_add(1);

        // Bench tier-1 for a window that doubles per consecutive strike, so the
        // user sees at most one drop per window instead of a reconnecting storm.
        let factor = 1u64 << (strikes.saturating_sub(1)).min(5);
        let base_window = if is_media {
            WS_MEDIA_TIER_SKIP
        } else {
            WS_TIER_SKIP
        };
        let window = (base_window.saturating_mul(factor as u32)).min(WS_TIER_COOLDOWN_MAX);
        {
            let mut guard = self.ws_tier_until[cls]
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let until = Instant::now() + window;
            if guard.is_none_or(|current| current < until) {
                *guard = Some(until);
            }
        }

        // Second strike on the plain variant: hide the blocked name behind a
        // fronting SNI before giving up on tier-1 entirely.
        if !fronted && strikes == 2 && !self.try_fronting_first[cls].load(Ordering::Relaxed) {
            self.try_fronting_first[cls].store(true, Ordering::Relaxed);
            self.drop_idle_ws_pool(is_media).await;
            metrics.log(
                LogLevel::Info,
                "ws_pool",
                format!(
                    "direct{} WS sessions die after {:.0} ms; switching to domain fronting",
                    if is_media { " media" } else { "" },
                    alive.as_millis()
                ),
            );
        }

        self.drop_idle_ws_pool(is_media).await;
        metrics.log(
            LogLevel::Info,
            "ws_pool",
            format!(
                "tier-1{} WS session died after {:.0} ms ({}); routing to Cloudflare tiers for {} s",
                if is_media { " media" } else { "" },
                alive.as_millis(),
                if fronted { "fronted" } else { "direct" },
                window.as_secs()
            ),
        );
    }

    /// Closes idle pooled sockets for the affected traffic class after a dial-variant switch.
    async fn drop_idle_ws_pool(&self, is_media: bool) {
        let drained: Vec<RawWebSocket> = {
            let mut guard = self.ws_pool.lock().await;
            let mut out = Vec::new();
            for (k, entry) in guard.iter_mut() {
                if k.is_media == is_media {
                    while let Some((ws, _, _)) = entry.idle.pop_front() {
                        out.push(ws);
                    }
                }
            }
            out
        };
        for ws in drained {
            tokio::spawn(async move { ws.close().await });
        }
    }

    pub fn is_passthrough_in_cooldown(&self, dst: SocketAddr) -> bool {
        let guard = self
            .passthrough_cooldowns
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        guard.get(&dst).is_some_and(|&until| Instant::now() < until)
    }

    pub fn mark_passthrough_cooldown(&self, dst: SocketAddr) {
        let now = Instant::now();
        let mut guard = self
            .passthrough_cooldowns
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if guard.len() >= 256 {
            guard.retain(|_, &mut until| now < until);
            if guard.len() >= 256 {
                guard.clear();
            }
        }
        guard.insert(dst, now + PASSTHROUGH_COOLDOWN);
    }

    fn clear_ws_ip_cooldown(&self, ip: IpAddr) {
        let mut guard = self
            .ws_ip_cooldowns
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        guard.remove(&ip);
    }

    // -----------------------------------------------------------------------
    // Tier 2: Cloudflare H2 Media Pool
    // -----------------------------------------------------------------------
    pub fn should_try_cf_h2(&self, is_media: bool, is_test_dc: bool) -> bool {
        if !is_media || is_test_dc {
            return false;
        }
        if self.overrides.cf_h2_endpoint.is_some() {
            return true;
        }
        !self.cf_domains.is_empty() && self.cfg.fallback_cfproxy
    }

    pub fn record_cf_domain_rtt(&self, domain_or_authority: &str, rtt: Duration) {
        let domain = base_cf_domain(domain_or_authority);
        if domain.is_empty() {
            return;
        }
        let sample_ms = (rtt.as_secs_f64() * 1000.0).clamp(1.0, 10_000.0);
        let top3 = {
            let mut guard = self.cf_domain_rtt.lock().unwrap_or_else(|p| p.into_inner());
            let next = match guard.get(domain).copied() {
                Some(prev) => 0.35 * sample_ms + 0.65 * prev,
                None => sample_ms,
            };
            guard.insert(domain.to_string(), next);
            Self::compute_top_cf_domains(&guard)
        };
        self.metrics.set_top_cf_domains(top3);
    }

    pub fn penalize_cf_domain_rtt(&self, domain_or_authority: &str) {
        let domain = base_cf_domain(domain_or_authority);
        if domain.is_empty() {
            return;
        }
        let top3 = {
            let mut guard = self.cf_domain_rtt.lock().unwrap_or_else(|p| p.into_inner());
            let next = match guard.get(domain).copied() {
                Some(prev) => (prev * 1.5 + 250.0).min(10_000.0),
                None => 1_500.0,
            };
            guard.insert(domain.to_string(), next);
            Self::compute_top_cf_domains(&guard)
        };
        self.metrics.set_top_cf_domains(top3);
    }

    fn compute_top_cf_domains(map: &HashMap<String, f64>) -> Vec<(String, u64)> {
        let mut items: Vec<(String, u64)> = map
            .iter()
            .map(|(k, v)| (k.clone(), v.round().clamp(1.0, 10_000.0) as u64))
            .collect();
        items.sort_by_key(|(_, ms)| *ms);
        items.truncate(3);
        items
    }

    pub async fn cached_h2_lanes(&self, dc: u16, max_lanes: usize) -> Vec<H2Lane> {
        let candidates = self.get_h2_domains(dc).await;
        let max_lanes = max_lanes.max(1);
        let mut out = Vec::with_capacity(max_lanes);
        let mut lanes = self.h2_lanes.lock().await;
        for (authority, _, _) in candidates {
            if out.len() >= max_lanes {
                break;
            }
            if let Some(lane) = lanes.get(&authority) {
                if !lane.is_exhausted() {
                    out.push(lane.clone());
                } else {
                    lanes.remove(&authority);
                }
            }
        }
        out
    }

    pub fn spawn_h2_pool_warm(self: &Arc<Self>, dc: u16, target_lanes: usize) {
        if target_lanes == 0
            || self.cf_domains.is_empty()
            || self.overrides.cf_h2_endpoint.is_some()
            || self.overrides.outbound_connector.is_some()
        {
            return;
        }
        {
            let mut refilling = self.h2_refilling.lock().unwrap_or_else(|p| p.into_inner());
            if !refilling.insert(dc) {
                return;
            }
        }
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let candidates = this.get_h2_domains(dc).await;
            let mut to_dial = Vec::new();
            let mut existing = 0usize;
            {
                let mut lanes = this.h2_lanes.lock().await;
                let cd = this.h2_cooldowns.lock().unwrap_or_else(|p| p.into_inner());
                let now = Instant::now();
                for (authority, target_host, target_port) in candidates {
                    if cd.get(&authority).is_some_and(|&u| now < u) {
                        continue;
                    }
                    if let Some(lane) = lanes.get(&authority) {
                        if !lane.is_exhausted() {
                            existing += 1;
                            if existing >= target_lanes {
                                break;
                            }
                            continue;
                        }
                        lanes.remove(&authority);
                    }
                    if existing + to_dial.len() < target_lanes {
                        to_dial.push((authority, target_host, target_port));
                    }
                }
            }
            if !to_dial.is_empty() {
                let mut set = JoinSet::new();
                for (auth, host, port) in to_dial {
                    let tm = Arc::clone(&this);
                    set.spawn(async move {
                        let res = tm.dial_h2_lane(&auth, &host, port, true).await;
                        (auth, res)
                    });
                }
                while let Some(joined) = set.join_next().await {
                    let Ok((auth, res)) = joined else { continue };
                    match res {
                        Ok(lane) => {
                            let mut lanes = this.h2_lanes.lock().await;
                            if lanes.get(&auth).is_none_or(|cur| cur.is_exhausted()) {
                                lanes.insert(auth, lane);
                            }
                        }
                        Err(_) => {
                            this.mark_h2_cooldown(&auth).await;
                        }
                    }
                }
            }
            let mut refilling = this.h2_refilling.lock().unwrap_or_else(|p| p.into_inner());
            refilling.remove(&dc);
        });
    }

    pub async fn acquire_h2_lanes(
        self: &Arc<Self>,
        dc: u16,
        target_lanes: usize,
    ) -> Result<Vec<H2Lane>> {
        let target_lanes = target_lanes.max(1);
        let candidates = self.get_h2_domains(dc).await;
        if candidates.is_empty() {
            return Err(TgProxyError::H2("no CF H2 candidate domains".into()));
        }

        let check_hostname = self.overrides.cf_h2_endpoint.is_none();
        let mut last_err = TgProxyError::H2("all CF H2 candidates in cooldown or failed".into());

        let mut cached = Vec::new();
        let mut runnable = Vec::with_capacity(candidates.len());
        {
            let mut lanes = self.h2_lanes.lock().await;
            let cd = self.h2_cooldowns.lock().unwrap_or_else(|p| p.into_inner());
            let now = Instant::now();
            for (authority, target_host, target_port) in candidates {
                if cd.get(&authority).is_some_and(|&until| now < until) {
                    continue;
                }
                if let Some(lane) = lanes.get(&authority) {
                    if !lane.is_exhausted() {
                        if cached.len() < target_lanes {
                            cached.push(lane.clone());
                        }
                        continue;
                    }
                    lanes.remove(&authority);
                }
                runnable.push((authority, target_host, target_port));
            }
        }

        if !cached.is_empty() {
            if cached.len() < target_lanes && !runnable.is_empty() && check_hostname {
                self.spawn_h2_pool_warm(dc, target_lanes);
            }
            return Ok(cached);
        }

        if runnable.len() > 1 && self.overrides.cf_h2_endpoint.is_none() {
            let stagger = self
                .overrides
                .connect_timeout_override
                .map(|t| (t / 4).min(HEDGED_DIAL_STAGGER).max(Duration::from_millis(50)))
                .unwrap_or(HEDGED_DIAL_STAGGER);

            let wave_len = runnable.len().min(3);
            let rest = runnable.split_off(wave_len);
            let winner = race_hedged_wave(
                runnable.into_iter(),
                stagger,
                |(auth, host, port)| {
                    let tm = Arc::clone(self);
                    async move {
                        let res = tm.dial_h2_lane(&auth, &host, port, check_hostname).await;
                        (auth, res)
                    }
                },
                |auth, e| {
                    let tm = Arc::clone(self);
                    async move {
                        tm.mark_h2_cooldown(&auth).await;
                        e
                    }
                },
            )
            .await;
            match winner {
                Ok((auth, lane)) => {
                    let mut lanes = self.h2_lanes.lock().await;
                    lanes.insert(auth, lane.clone());
                    if target_lanes > 1 {
                        self.spawn_h2_pool_warm(dc, target_lanes);
                    }
                    return Ok(vec![lane]);
                }
                Err(Some(e)) => last_err = e,
                Err(None) => {}
            }
            runnable = rest;
        }

        for (authority, target_host, target_port) in runnable {
            match self
                .dial_h2_lane(&authority, &target_host, target_port, check_hostname)
                .await
            {
                Ok(lane) => {
                    let mut lanes = self.h2_lanes.lock().await;
                    lanes.insert(authority, lane.clone());
                    if target_lanes > 1 && check_hostname {
                        self.spawn_h2_pool_warm(dc, target_lanes);
                    }
                    return Ok(vec![lane]);
                }
                Err(e) => {
                    self.mark_h2_cooldown(&authority).await;
                    last_err = e;
                }
            }
        }

        Err(last_err)
    }

    pub async fn acquire_h2_lane(self: &Arc<Self>, dc: u16) -> Result<H2Lane> {
        let mut lanes = self.acquire_h2_lanes(dc, 1).await?;
        lanes
            .pop()
            .ok_or_else(|| TgProxyError::H2("no CF H2 lane available".into()))
    }

    pub async fn invalidate_h2_lane(&self, authority: &str, cooldown: bool) {
        {
            let mut lanes = self.h2_lanes.lock().await;
            lanes.remove(authority);
        }
        if cooldown {
            {
                let mut v = self.h2_validated.lock().unwrap_or_else(|p| p.into_inner());
                v.remove(authority);
            }
            self.mark_h2_cooldown(authority).await;
        }
    }

    async fn mark_h2_cooldown(&self, authority: &str) {
        self.penalize_cf_domain_rtt(authority);
        let now = Instant::now();
        let mut cd = self.h2_cooldowns.lock().unwrap_or_else(|p| p.into_inner());
        if cd.len() >= 128 {
            cd.retain(|_, &mut until| now < until);
        }
        cd.insert(authority.to_string(), now + H2_DOMAIN_COOLDOWN);
    }

    pub async fn get_h2_domains(&self, dc: u16) -> Vec<(String, String, u16)> {
        if let Some(ref ep_str) = self.overrides.cf_h2_endpoint {
            if let Ok(ep) = ParsedEndpoint::parse(ep_str, 443, true) {
                let base = self
                    .cf_domains
                    .first()
                    .map(|s| s.as_str())
                    .unwrap_or("cf-h2.example.com");
                let authority = format!("kws{dc}.{base}");
                return vec![(authority, ep.host, ep.port)];
            }
        }
        let ordered = self.get_cf_domains_for_dc(dc).await;
        ordered
            .into_iter()
            .map(|d| {
                let authority = format!("kws{dc}.{d}");
                (authority.clone(), authority, 443)
            })
            .collect()
    }

    pub async fn h2_candidate_count(&self, _dc: u16) -> usize {
        if self.overrides.cf_h2_endpoint.is_some() {
            1
        } else {
            self.cf_domains.len()
        }
    }

    async fn dial_h2_lane(
        &self,
        authority: &str,
        target_host: &str,
        target_port: u16,
        check_hostname: bool,
    ) -> Result<H2Lane> {
        let timeout = self
            .overrides
            .connect_timeout_override
            .unwrap_or(H2_SETUP_TIMEOUT);
        let profile = self.governor.profile();
        let started = Instant::now();

        tokio::time::timeout(timeout, async {
            let tcp = self
                .connector
                .connect_host(target_host, target_port, self.cfg.bypass_mark)
                .await?;
            let server_name = parse_server_name(authority)?;
            let tls_stream = self
                .tls
                .connector(check_hostname, true)
                .connect(server_name, tcp)
                .await
                .map_err(|e| TgProxyError::Tls(format!("H2 TLS handshake failed: {e}")))?;

            let (_, session) = tls_stream.get_ref();
            if session.alpn_protocol() != Some(b"h2") {
                return Err(TgProxyError::H2(
                    "upstream server did not negotiate ALPN h2".into(),
                ));
            }

            let mut builder = h2::client::Builder::new();
            builder
                .enable_push(false)
                .initial_window_size(profile.h2_stream_window)
                .initial_connection_window_size(profile.h2_conn_window);

            let (sender, conn) = builder
                .handshake(tls_stream)
                .await
                .map_err(|e| TgProxyError::H2(format!("h2 handshake failed: {e}")))?;

            let auth_owned = authority.to_string();
            let metrics = self.metrics.clone();
            let closed = Arc::new(AtomicBool::new(false));
            let closed_bg = closed.clone();
            tokio::spawn(async move {
                if let Err(e) = conn.await {
                    metrics.log(
                        LogLevel::Debug,
                        "cf_h2",
                        format!("H2 lane {auth_owned} connection closed: {e}"),
                    );
                }
                closed_bg.store(true, Ordering::Relaxed);
            });

            let api_uri: Uri = format!("https://{authority}/api")
                .parse()
                .map_err(|e| TgProxyError::H2(format!("invalid H2 URI: {e}")))?;

            let already_validated = {
                let v = self.h2_validated.lock().unwrap_or_else(|p| p.into_inner());
                v.contains(authority)
            };

            if !already_validated {
                let mut ready_sender = sender
                    .clone()
                    .ready()
                    .await
                    .map_err(|e| TgProxyError::H2(format!("h2 sender not ready: {e}")))?;

                // Preflight HEAD /api once per authority so subsequent redials skip an RTT.
                let req = Request::builder()
                    .method(Method::HEAD)
                    .uri(api_uri.clone())
                    .body(())
                    .map_err(|e| TgProxyError::H2(e.to_string()))?;

                let (resp_fut, _) = ready_sender
                    .send_request(req, true)
                    .map_err(|e| TgProxyError::H2(format!("H2 preflight send failed: {e}")))?;
                let resp = resp_fut
                    .await
                    .map_err(|e| TgProxyError::H2(format!("H2 preflight response failed: {e}")))?;

                let status = resp.status();
                if !status.is_success()
                    && status != StatusCode::METHOD_NOT_ALLOWED
                    && status != StatusCode::NOT_IMPLEMENTED
                {
                    return Err(TgProxyError::H2(format!(
                        "H2 preflight rejected with status {}",
                        status.as_u16()
                    )));
                }

                let mut v = self.h2_validated.lock().unwrap_or_else(|p| p.into_inner());
                if v.len() >= 256 {
                    v.clear();
                }
                v.insert(authority.to_string());
            }

            self.cf_tls_wins.fetch_add(1, Ordering::Relaxed);
            self.record_cf_domain_rtt(authority, started.elapsed());
            Ok(H2Lane {
                host: authority.to_string(),
                domain: base_cf_domain(authority).to_string(),
                api_uri,
                sender,
                closed,
                in_flight: Arc::new(AtomicUsize::new(0)),
                request_count: Arc::new(AtomicUsize::new(0)),
                bytes_sent: Arc::new(AtomicU64::new(0)),
                bytes_recv: Arc::new(AtomicU64::new(0)),
            })
        })
        .await
        .map_err(|_| TgProxyError::Timeout)?
    }

    // -----------------------------------------------------------------------
    // Tier 4: Cloudflare Proxy WebSocket + Balancer
    // -----------------------------------------------------------------------
    pub async fn get_cf_domains_for_dc(&self, dc: u16) -> Vec<String> {
        let sticky = {
            let guard = self.cf_sticky_dc.lock().unwrap_or_else(|p| p.into_inner());
            guard.get(&dc).cloned()
        };
        let (mut measured, mut unmeasured) = {
            let guard = self.cf_domain_rtt.lock().unwrap_or_else(|p| p.into_inner());
            let mut measured = Vec::new();
            let mut unmeasured = Vec::new();
            for dom in &self.cf_domains {
                if self.pinned_cf_domain.as_ref() == Some(dom) {
                    continue;
                }
                if let Some(&rtt) = guard.get(dom) {
                    measured.push((dom.clone(), rtt));
                } else if Some(dom) != sticky.as_ref() {
                    unmeasured.push(dom.clone());
                }
            }
            let sticky_measured = sticky.as_ref().is_some_and(|s| guard.contains_key(s));
            ((measured, sticky_measured), unmeasured)
        };
        measured.0.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
        unmeasured.shuffle(&mut rand::thread_rng());

        let mut out = Vec::with_capacity(self.cf_domains.len());
        if let Some(ref pinned) = self.pinned_cf_domain {
            out.push(pinned.clone());
        }
        let (measured_list, sticky_measured) = measured;
        for (dom, _) in measured_list {
            out.push(dom);
        }
        if !sticky_measured {
            if let Some(s) = sticky {
                if self.pinned_cf_domain.as_ref() != Some(&s) {
                    out.push(s);
                }
            }
        }
        out.extend(unmeasured);
        out
    }

    async fn update_cf_sticky(&self, dc: u16, domain: &str) {
        let mut guard = self.cf_sticky_dc.lock().unwrap_or_else(|p| p.into_inner());
        guard.insert(dc, domain.to_string());
    }

    async fn take_pooled_cf_ws(&self, dc: u16) -> Option<(RawWebSocket, String)> {
        if self.cfg.pool_size == 0 {
            return None;
        }
        let max_age = Duration::from_secs(self.cfg.max_age_secs.max(10));
        let now = Instant::now();
        {
            let mut guard = self.cf_ws_pool.lock().await;
            let entry = guard.entry(dc).or_default();
            while let Some((_, ts, _)) = entry.front() {
                if now.duration_since(*ts) < max_age {
                    break;
                }
                if let Some((old, _, _)) = entry.pop_front() {
                    tokio::spawn(async move { old.close().await });
                }
            }
        }

        loop {
            let next = {
                let mut guard = self.cf_ws_pool.lock().await;
                guard.get_mut(&dc).and_then(|q| q.pop_front())
            };
            let Some((mut ws, ts, host)) = next else {
                return None;
            };
            let fresh = now.saturating_duration_since(ts) < WS_POOL_FRESH_WINDOW;
            if fresh || ws.probe_alive(WS_POOL_PROBE_TIMEOUT).await {
                return Some((ws, host));
            }
            tokio::spawn(async move { ws.close().await });
        }
    }

    fn schedule_cf_ws_refill(self: &Arc<Self>, dc: u16) {
        if self.cfg.pool_size == 0
            || self.cf_domains.is_empty()
            || self.overrides.cf_ws_endpoint.is_some()
            || self.overrides.outbound_connector.is_some()
        {
            return;
        }
        {
            let mut refilling = self.cf_ws_refilling.lock().unwrap_or_else(|p| p.into_inner());
            if !refilling.insert(dc) {
                return;
            }
        }
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let have_warm = {
                let guard = this.cf_ws_pool.lock().await;
                guard.get(&dc).is_some_and(|q| !q.is_empty())
            };
            if !have_warm {
                if let Some((ws, host)) = this.dial_cf_ws_fresh(dc).await {
                    let mut guard = this.cf_ws_pool.lock().await;
                    let q = guard.entry(dc).or_default();
                    if q.is_empty() {
                        q.push_back((ws, Instant::now(), host));
                    } else {
                        tokio::spawn(async move { ws.close().await });
                    }
                }
            }
            let mut refilling = this.cf_ws_refilling.lock().unwrap_or_else(|p| p.into_inner());
            refilling.remove(&dc);
        });
    }

    async fn dial_one_cf_ws_candidate(
        &self,
        dc: u16,
        domain: &str,
        use_tls: bool,
        target_host: &str,
        target_port: u16,
        check_hostname: bool,
        timeout: Duration,
    ) -> Result<(RawWebSocket, String)> {
        let started = Instant::now();
        let host_header = format!("kws{dc}.{domain}");
        let ws = RawWebSocket::connect(
            self.connector.as_ref(),
            &self.tls,
            WsConnectParams {
                target_host,
                target_port,
                host_header: &host_header,
                path: "/apiws",
                sni: if use_tls { Some(&host_header) } else { None },
                secure: use_tls,
                check_hostname,
                bypass_mark: self.cfg.bypass_mark,
                timeout,
            },
        )
        .await?;
        self.record_cf_domain_rtt(domain, started.elapsed());
        Ok((ws, host_header))
    }

    async fn record_cf_ws_win(&self, dc: u16, domain: &str, use_tls: bool) {
        if use_tls {
            self.cf_tls_wins.fetch_add(1, Ordering::Relaxed);
        } else {
            self.cf_plain_wins.fetch_add(1, Ordering::Relaxed);
        }
        self.update_cf_sticky(dc, domain).await;
    }

    pub async fn connect_cf_ws(self: &Arc<Self>, dc: u16) -> Option<(RawWebSocket, String)> {
        if !self.cfg.fallback_cfproxy && self.overrides.cf_ws_endpoint.is_none() {
            return None;
        }
        if let Some((ws, host)) = self.take_pooled_cf_ws(dc).await {
            self.metrics.inc_pool_hit();
            self.schedule_cf_ws_refill(dc);
            return Some((ws, host));
        }
        let hit = self.dial_cf_ws_fresh(dc).await?;
        self.schedule_cf_ws_refill(dc);
        Some(hit)
    }

    async fn dial_cf_ws_fresh(self: &Arc<Self>, dc: u16) -> Option<(RawWebSocket, String)> {
        let domains = self.get_cf_domains_for_dc(dc).await;
        if domains.is_empty() {
            return None;
        }
        let prefers_tls = self.cf_prefers_tls();
        let multi_domain = domains.len() > 1 && self.overrides.cf_ws_endpoint.is_none();
        let attempts: Vec<(String, Option<bool>)> =
            if !multi_domain && domains.len() == 1 && self.overrides.cf_ws_endpoint.is_none() {
                // Single user domain: try preferred mode first, then opposite mode even on non-timeout errors.
                let d = domains.into_iter().next().expect("non-empty domains");
                vec![(d.clone(), Some(prefers_tls)), (d, Some(!prefers_tls))]
            } else {
                domains.into_iter().map(|d| (d, None)).collect()
            };

        let mut prepared = Vec::with_capacity(attempts.len());
        {
            let cd = self
                .cf_ws_cooldowns
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let now = Instant::now();
            for (idx, (domain, tls_override)) in attempts.into_iter().enumerate() {
                let (target_host, target_port, use_tls, check_hostname) =
                    if let Some(ref ep_str) = self.overrides.cf_ws_endpoint {
                        let ep = ParsedEndpoint::parse(ep_str, 443, true).ok()?;
                        (ep.host, ep.port, ep.secure, false)
                    } else {
                        let tls_flag = tls_override.unwrap_or(prefers_tls != (idx == 2));
                        let host = format!("kws{dc}.{domain}");
                        let port = if tls_flag { 443 } else { 80 };
                        (host, port, tls_flag, true)
                    };
                if cd
                    .get(&(domain.clone(), use_tls))
                    .is_none_or(|&until| now >= until)
                {
                    prepared.push((domain, target_host, target_port, use_tls, check_hostname));
                }
            }
        }

        let mut timeouts = 0usize;
        if multi_domain && prepared.len() > 1 {
            let stagger = self
                .overrides
                .connect_timeout_override
                .map(|t| (t / 4).min(HEDGED_DIAL_STAGGER).max(Duration::from_millis(50)))
                .unwrap_or(HEDGED_DIAL_STAGGER);
            let wave_len = prepared.len().min(3);
            let rest = prepared.split_off(wave_len);
            let timeout = self
                .overrides
                .connect_timeout_override
                .unwrap_or_else(|| Duration::from_secs(CF_CONNECT_TIMEOUTS_SECS[0]));

            let timeouts_cell = std::sync::atomic::AtomicUsize::new(0);
            let winner = race_hedged_wave(
                prepared.into_iter(),
                stagger,
                |(dom, host, port, use_tls, chk)| {
                    let tm = Arc::clone(self);
                    async move {
                        let res = tm
                            .dial_one_cf_ws_candidate(dc, &dom, use_tls, &host, port, chk, timeout)
                            .await;
                        ((dom, use_tls), res)
                    }
                },
                |(dom, use_tls), e| {
                    let tm = Arc::clone(self);
                    let tc = &timeouts_cell;
                    async move {
                        if e.is_timeout() {
                            tc.fetch_add(1, Ordering::Relaxed);
                            let now = Instant::now();
                            let mut cd = tm.cf_ws_cooldowns.lock().unwrap_or_else(|p| p.into_inner());
                            if cd.len() >= 128 {
                                cd.retain(|_, &mut u| now < u);
                            }
                            cd.insert((dom.clone(), use_tls), now + CF_TIMEOUT_COOLDOWN);
                        }
                        tm.metrics.log(LogLevel::Debug, "cf_ws", format!("CF WS kws{dc}.{dom} (tls={use_tls}) failed: {e}"));
                    }
                },
            )
            .await;
            timeouts += timeouts_cell.load(Ordering::Relaxed);
            if let Ok(((dom, use_tls), (ws, hh))) = winner {
                self.record_cf_ws_win(dc, &dom, use_tls).await;
                return Some((ws, hh));
            }
            prepared = rest;
        }

        for (domain, target_host, target_port, use_tls, check_hostname) in prepared {
            if timeouts >= CF_CONNECT_TIMEOUTS_SECS.len() {
                break;
            }
            let timeout = self
                .overrides
                .connect_timeout_override
                .unwrap_or_else(|| Duration::from_secs(CF_CONNECT_TIMEOUTS_SECS[timeouts]));
            match self
                .dial_one_cf_ws_candidate(
                    dc,
                    &domain,
                    use_tls,
                    &target_host,
                    target_port,
                    check_hostname,
                    timeout,
                )
                .await
            {
                Ok((ws, host_header)) => {
                    self.record_cf_ws_win(dc, &domain, use_tls).await;
                    return Some((ws, host_header));
                }
                Err(e) => {
                    if e.is_timeout() {
                        timeouts += 1;
                        let mut cd = self.cf_ws_cooldowns.lock().unwrap_or_else(|p| p.into_inner());
                        cd.insert((domain.clone(), use_tls), Instant::now() + CF_TIMEOUT_COOLDOWN);
                    }
                    self.metrics.log(
                        LogLevel::Debug,
                        "cf_ws",
                        format!("CF WS kws{dc}.{domain} (tls={use_tls}) failed: {e}"),
                    );
                }
            }
        }

        None
    }

    /// Benchmarks Tier-1 (direct & fronted WSS) and Cloudflare H2/WS candidate domains.
    pub async fn probe_tg_transports(self: &Arc<Self>, dc: u16, timeout: Duration) -> TgTransportReport {
        let mut items = Vec::new();
        let target_ip = self
            .redirect_ip_for_dc(dc)
            .or_else(|| dc_default_ip(dc, false).map(IpAddr::V4))
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::new(149, 154, 167, 220)));

        let (wss_target, wss_port, wss_secure, wss_check_host) =
            if let Some(ref ep_str) = self.overrides.wss_endpoint {
                if let Ok(ep) = ParsedEndpoint::parse(ep_str, 443, true) {
                    (ep.host, ep.port, ep.secure, false)
                } else {
                    (target_ip.to_string(), 443, true, true)
                }
            } else {
                (target_ip.to_string(), 443, true, true)
            };

        let host_hdr = format!("kws{dc}.web.telegram.org");
        let probe_tier = |tier: &'static str, sni: String, check_hostname: bool| {
            let wss_target = &wss_target;
            let host_hdr = &host_hdr;
            async move {
                let started = Instant::now();
                let res = RawWebSocket::connect(
                    self.connector.as_ref(),
                    &self.tls,
                    WsConnectParams {
                        target_host: wss_target,
                        target_port: wss_port,
                        host_header: host_hdr,
                        path: "/apiws",
                        sni: Some(sni.as_str()),
                        secure: wss_secure,
                        check_hostname,
                        bypass_mark: self.cfg.bypass_mark,
                        timeout,
                    },
                )
                .await;
                let lat = started.elapsed().as_millis() as u64;
                match res {
                    Ok(ws) => {
                        tokio::spawn(async move { ws.close().await });
                        TgProbeItem {
                            tier: tier.to_string(),
                            target: format!("{wss_target} ({sni})"),
                            domain: None,
                            ok: true,
                            latency_ms: lat,
                            error: None,
                        }
                    }
                    Err(e) => TgProbeItem {
                        tier: tier.to_string(),
                        target: format!("{wss_target} ({sni})"),
                        domain: None,
                        ok: false,
                        latency_ms: lat,
                        error: Some(e.to_string()),
                    },
                }
            }
        };
        // Race direct WS, fronted WS and all CF (H2 + WS) candidates concurrently so
        // total transport benchmarking takes ~1 timeout instead of serial waves.
        let mut cf_candidates = coerce_domain_list(&self.cfg.cf_proxy_domain);
        for d in default_cf_domains() {
            if !cf_candidates.iter().any(|existing| existing == &d) {
                cf_candidates.push(d);
            }
            if cf_candidates.len() >= 8 {
                break;
            }
        }

        let mut set = JoinSet::new();
        for domain in cf_candidates {
            let this = Arc::clone(self);
            set.spawn(async move {
                let authority = format!("kws{dc}.{domain}");
                let (h2_host, h2_port, h2_check) = if let Some(ref ep_str) = this.overrides.cf_h2_endpoint {
                    if let Ok(ep) = ParsedEndpoint::parse(ep_str, 443, true) {
                        (ep.host, ep.port, false)
                    } else {
                        (authority.clone(), 443, true)
                    }
                } else {
                    (authority.clone(), 443, true)
                };

                let (ws_host, ws_port, ws_sec, ws_check) = if let Some(ref ep_str) = this.overrides.cf_ws_endpoint {
                    if let Ok(ep) = ParsedEndpoint::parse(ep_str, 443, true) {
                        (ep.host, ep.port, ep.secure, false)
                    } else {
                        (authority.clone(), 443, true, true)
                    }
                } else {
                    (authority.clone(), 443, true, true)
                };

                let h2_fut = async {
                    let t0 = Instant::now();
                    let h2_res = tokio::time::timeout(
                        timeout,
                        this.dial_h2_lane(&authority, &h2_host, h2_port, h2_check),
                    )
                    .await;
                    let h2_lat = t0.elapsed().as_millis() as u64;
                    match h2_res {
                        Ok(Ok(_lane)) => TgProbeItem {
                            tier: "cf_h2".to_string(),
                            target: authority.clone(),
                            domain: Some(domain.clone()),
                            ok: true,
                            latency_ms: h2_lat,
                            error: None,
                        },
                        Ok(Err(e)) => TgProbeItem {
                            tier: "cf_h2".to_string(),
                            target: authority.clone(),
                            domain: Some(domain.clone()),
                            ok: false,
                            latency_ms: h2_lat,
                            error: Some(e.to_string()),
                        },
                        Err(_) => TgProbeItem {
                            tier: "cf_h2".to_string(),
                            target: authority.clone(),
                            domain: Some(domain.clone()),
                            ok: false,
                            latency_ms: h2_lat,
                            error: Some("timeout".to_string()),
                        },
                    }
                };

                let ws_fut = async {
                    let t1 = Instant::now();
                    let ws_res = RawWebSocket::connect(
                        this.connector.as_ref(),
                        &this.tls,
                        WsConnectParams {
                            target_host: &ws_host,
                            target_port: ws_port,
                            host_header: &authority,
                            path: "/apiws",
                            sni: ws_sec.then_some(authority.as_str()),
                            secure: ws_sec,
                            check_hostname: ws_check,
                            bypass_mark: this.cfg.bypass_mark,
                            timeout,
                        },
                    )
                    .await;
                    let ws_lat = t1.elapsed().as_millis() as u64;
                    match ws_res {
                        Ok(ws) => {
                            tokio::spawn(async move { ws.close().await });
                            TgProbeItem {
                                tier: "cf_ws".to_string(),
                                target: authority.clone(),
                                domain: Some(domain.clone()),
                                ok: true,
                                latency_ms: ws_lat,
                                error: None,
                            }
                        }
                        Err(e) => TgProbeItem {
                            tier: "cf_ws".to_string(),
                            target: authority.clone(),
                            domain: Some(domain.clone()),
                            ok: false,
                            latency_ms: ws_lat,
                            error: Some(e.to_string()),
                        },
                    }
                };

                tokio::join!(h2_fut, ws_fut)
            });
        }

        let cf_collect = async {
            let mut cf_items = Vec::new();
            while let Some(joined) = set.join_next().await {
                if let Ok((h2_item, ws_item)) = joined {
                    cf_items.push(h2_item);
                    cf_items.push(ws_item);
                }
            }
            cf_items
        };

        let (direct_item, front_item, mut cf_items) = tokio::join!(
            probe_tier("direct_ws", host_hdr.clone(), wss_check_host),
            probe_tier("front_ws", "sprinthost.ru".to_string(), false),
            cf_collect,
        );
        items.push(direct_item);
        items.push(front_item);
        cf_items.sort_by(|a, b| {
            b.ok.cmp(&a.ok)
                .then_with(|| a.latency_ms.cmp(&b.latency_ms))
                .then_with(|| a.target.cmp(&b.target))
        });

        let best_cf_domain = cf_items
            .iter()
            .find(|i| i.ok)
            .and_then(|i| i.domain.clone());
        let ws_ok = items.iter().any(|i| i.tier == "direct_ws" && i.ok);
        let front_ok = items.iter().any(|i| i.tier == "front_ws" && i.ok);
        let cf_h2_ok = cf_items.iter().any(|i| i.tier == "cf_h2" && i.ok);
        let cf_ws_ok = cf_items.iter().any(|i| i.tier == "cf_ws" && i.ok);
        items.extend(cf_items);

        TgTransportReport {
            ws_ok,
            front_ok,
            cf_h2_ok,
            cf_ws_ok,
            best_cf_domain,
            items,
        }
    }

    // -----------------------------------------------------------------------
    // Tier 4: Direct TCP Fallback (Single-Flight + Exponential Backoff)
    // -----------------------------------------------------------------------
    pub async fn connect_tcp_fallback(
        &self,
        dc: u16,
        is_test_dc: bool,
        orig_dst: Option<SocketAddr>,
    ) -> Option<(TcpStream, SocketAddr)> {
        if !self.cfg.tcp_fallback {
            return None;
        }
        let dst = self.fallback_dst_for_dc(dc, is_test_dc, orig_dst)?;

        {
            let mut guard = self.tcp_state.lock().unwrap_or_else(|p| p.into_inner());
            let st = guard.entry(dst).or_default();
            if st.connecting {
                return None;
            }
            if let Some(until) = st.retry_after {
                if Instant::now() < until {
                    return None;
                }
            }
            st.connecting = true;
        }
        let mut connecting_guard = TcpConnectingGuard {
            state: &self.tcp_state,
            dst,
            active: true,
        };

        let timeout = self
            .overrides
            .connect_timeout_override
            .unwrap_or(TCP_FALLBACK_TIMEOUT);
        let res =
            tokio::time::timeout(timeout, self.connector.connect(dst, self.cfg.bypass_mark)).await;

        let mut guard = self.tcp_state.lock().unwrap_or_else(|p| p.into_inner());
        let st = guard.entry(dst).or_default();
        st.connecting = false;
        connecting_guard.disarm();

        match res {
            Ok(Ok(stream)) => {
                st.failures = 0;
                st.retry_after = None;
                Some((stream, dst))
            }
            Ok(Err(e)) => {
                st.failures = st.failures.saturating_add(1);
                let exp = (st.failures - 1).min(7);
                let delay = (30u64 * (1u64 << exp)).min(3600);
                st.retry_after = Some(Instant::now() + Duration::from_secs(delay));
                self.metrics.log(
                    LogLevel::Debug,
                    "tcp_fallback",
                    format!("TCP fallback {dst} failed ({e}), backoff {delay}s"),
                );
                None
            }
            Err(_) => {
                st.failures = st.failures.saturating_add(1);
                let exp = (st.failures - 1).min(7);
                let delay = (30u64 * (1u64 << exp)).min(3600);
                st.retry_after = Some(Instant::now() + Duration::from_secs(delay));
                self.metrics.log(
                    LogLevel::Debug,
                    "tcp_fallback",
                    format!("TCP fallback {dst} timed out, backoff {delay}s"),
                );
                None
            }
        }
    }
}

/// Races item 0 up to `stagger` before launching the remaining candidates in parallel.
async fn race_hedged_wave<C, K, R, OutErr, DialFn, DialFut, ErrFn, ErrFut>(
    mut items: impl Iterator<Item = C>,
    stagger: Duration,
    dial: DialFn,
    on_err: ErrFn,
) -> std::result::Result<(K, R), Option<OutErr>>
where
    K: Send + 'static,
    R: Send + 'static,
    DialFn: Fn(C) -> DialFut,
    DialFut: std::future::Future<Output = (K, Result<R>)> + Send + 'static,
    ErrFn: Fn(K, TgProxyError) -> ErrFut,
    ErrFut: std::future::Future<Output = OutErr>,
{
    let mut set = JoinSet::new();
    if let Some(first) = items.next() {
        set.spawn(dial(first));
    }

    let mut last_err: Option<OutErr> = None;
    let delay = tokio::time::sleep(stagger);
    tokio::pin!(delay);
    tokio::select! {
        _ = &mut delay => {}
        joined = set.join_next() => {
            if let Some(Ok((key, res))) = joined {
                match res {
                    Ok(val) => return Ok((key, val)),
                    Err(e) => last_err = Some(on_err(key, e).await),
                }
            }
        }
    }

    for item in items {
        set.spawn(dial(item));
    }
    while let Some(joined) = set.join_next().await {
        let Ok((key, res)) = joined else { continue };
        match res {
            Ok(val) => {
                set.abort_all();
                return Ok((key, val));
            }
            Err(e) => last_err = Some(on_err(key, e).await),
        }
    }
    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_all_20_cfproxy_domains() {
        let expected = [
            "pclead.co.uk",
            "offshor.co.uk",
            "cakeisalie.co.uk",
            "noskomnadzor.co.uk",
            "lovetrue.co.uk",
            "sorokdva.co.uk",
            "pyatdesyatdva.co.uk",
            "kartoshka.co.uk",
            "sorokodin.co.uk",
            "pyatdesyatodin.co.uk",
            "notelega.co.uk",
            "ebally.co.uk",
            "nebally.co.uk",
            "havegreatday.co.uk",
            "pomogite.co.uk",
            "fixtelega.co.uk",
            "sadnews.co.uk",
            "onedaychamp.co.uk",
            "stopblocking.co.uk",
            "nothingthere.co.uk",
        ];
        let decoded = default_cf_domains();
        assert_eq!(decoded.len(), 20);
        for (got, exp) in decoded.iter().zip(expected.iter()) {
            assert_eq!(got, exp);
            assert!(is_valid_domain(got));
        }
    }

    #[test]
    fn test_ws_domains_and_coerce_domain_list() {
        assert_eq!(ws_domains(2, false), vec!["kws2.web.telegram.org"]);
        assert_eq!(ws_domains(203, false), vec!["kws2.web.telegram.org"]);
        assert_eq!(
            ws_domains(203, true),
            vec!["kws2-1.web.telegram.org", "kws2.web.telegram.org"]
        );
        assert_eq!(
            coerce_domain_list("foo.co.uk, invalid; bar.example.org  -bad.com"),
            vec!["foo.co.uk", "bar.example.org"]
        );
    }

    #[tokio::test]
    async fn test_tcp_fallback_cancel_mid_connect_clears_guard_without_backoff() {
        use std::future::Future;
        use std::pin::Pin;
        use tokio::net::TcpListener;

        struct HangFirstThenDialConnector {
            calls: AtomicUsize,
            target: SocketAddr,
        }

        impl OutboundConnector for HangFirstThenDialConnector {
            fn connect<'a>(
                &'a self,
                _addr: SocketAddr,
                _bypass_mark: u32,
            ) -> Pin<Box<dyn Future<Output = std::io::Result<TcpStream>> + Send + 'a>> {
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                let target = self.target;
                Box::pin(async move {
                    if n == 0 {
                        std::future::pending::<()>().await;
                        unreachable!()
                    } else {
                        TcpStream::connect(target).await
                    }
                })
            }

            fn connect_host<'a>(
                &'a self,
                _host: &'a str,
                _port: u16,
                _bypass_mark: u32,
            ) -> Pin<Box<dyn Future<Output = std::io::Result<TcpStream>> + Send + 'a>> {
                Box::pin(async { Err(std::io::Error::other("unused")) })
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connector = Arc::new(HangFirstThenDialConnector {
            calls: AtomicUsize::new(0),
            target: addr,
        });

        let cfg = TgProxyConfig {
            tcp_fallback: true,
            ..TgProxyConfig::default()
        };
        let ov = TgProxyRuntimeOverrides {
            dc_tcp_endpoint: Some(addr),
            ..TgProxyRuntimeOverrides::default()
        };
        let tls = TlsContexts::new(&[]).unwrap();
        let metrics = Arc::new(TgProxyMetrics::new(16));
        let tm = TransportManager::new(cfg, ov, connector.clone(), tls, metrics);

        // Cancel call #1 mid-connect
        let cancelled = tokio::time::timeout(
            Duration::from_millis(30),
            tm.connect_tcp_fallback(2, false, None),
        )
        .await;
        assert!(cancelled.is_err(), "expected timeout cancellation");

        // Call #2 must NOT be locked out by st.connecting or 30s backoff
        let res = tm.connect_tcp_fallback(2, false, None).await;
        assert!(res.is_some(), "expected recovery after mid-connect cancel");
        assert_eq!(connector.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn test_cf_ws_single_domain_non_timeout_falls_back_to_plain_port_80() {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD as BASE64;
        use sha1::{Digest as _, Sha1};
        use std::future::Future;
        use std::pin::Pin;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        struct PortRoutingConnector {
            calls: std::sync::Mutex<Vec<(String, u16, u32)>>,
            plain_ws_addr: Option<SocketAddr>,
        }

        impl OutboundConnector for PortRoutingConnector {
            fn connect<'a>(
                &'a self,
                _addr: SocketAddr,
                _bypass_mark: u32,
            ) -> Pin<Box<dyn Future<Output = std::io::Result<TcpStream>> + Send + 'a>> {
                Box::pin(async { Err(std::io::Error::other("unused")) })
            }

            fn connect_host<'a>(
                &'a self,
                host: &'a str,
                port: u16,
                bypass_mark: u32,
            ) -> Pin<Box<dyn Future<Output = std::io::Result<TcpStream>> + Send + 'a>> {
                self.calls
                    .lock()
                    .unwrap()
                    .push((host.to_string(), port, bypass_mark));
                let plain_addr = self.plain_ws_addr;
                Box::pin(async move {
                    if port == 80 {
                        if let Some(a) = plain_addr {
                            return TcpStream::connect(a).await;
                        }
                    }
                    Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "simulated non-timeout refusal",
                    ))
                })
            }
        }

        // Case 1: Both ports refuse -> must attempt 443 then 80 (not 443 twice)
        let conn_both_fail = Arc::new(PortRoutingConnector {
            calls: std::sync::Mutex::new(Vec::new()),
            plain_ws_addr: None,
        });
        let cfg = TgProxyConfig {
            cf_proxy_domain: "solo.co.uk".to_string(),
            fallback_cfproxy: true,
            ..TgProxyConfig::default()
        };
        let tm_fail = TransportManager::new(
            cfg.clone(),
            TgProxyRuntimeOverrides::default(),
            conn_both_fail.clone(),
            TlsContexts::new(&[]).unwrap(),
            Arc::new(TgProxyMetrics::new(16)),
        );
        assert!(tm_fail.cf_prefers_tls());
        assert!(tm_fail.connect_cf_ws(2).await.is_none());
        assert_eq!(
            *conn_both_fail.calls.lock().unwrap(),
            vec![
                ("kws2.solo.co.uk".to_string(), 443, 0x0800_0000),
                ("kws2.solo.co.uk".to_string(), 80, 0x0800_0000),
            ]
        );

        // Case 2: Port 443 refuses (non-timeout) -> port 80 plain WS succeeds and updates cf_prefers_tls
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut tmp).await.unwrap();
                if n == 0 {
                    return;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let req = String::from_utf8_lossy(&buf);
            let ws_key = req
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_string())
                })
                .unwrap();
            let mut sha1 = Sha1::new();
            sha1.update(ws_key.as_bytes());
            sha1.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
            let accept = BASE64.encode(sha1.finalize());
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: binary\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let conn_ok_80 = Arc::new(PortRoutingConnector {
            calls: std::sync::Mutex::new(Vec::new()),
            plain_ws_addr: Some(ws_addr),
        });
        let tm_ok = TransportManager::new(
            cfg,
            TgProxyRuntimeOverrides::default(),
            conn_ok_80.clone(),
            TlsContexts::new(&[]).unwrap(),
            Arc::new(TgProxyMetrics::new(16)),
        );
        let (ws, host) = tm_ok
            .connect_cf_ws(2)
            .await
            .expect("expected plain port 80 WS fallback");
        assert_eq!(host, "kws2.solo.co.uk");
        assert!(!tm_ok.cf_prefers_tls());
        assert_eq!(
            *conn_ok_80.calls.lock().unwrap(),
            vec![
                ("kws2.solo.co.uk".to_string(), 443, 0x0800_0000),
                ("kws2.solo.co.uk".to_string(), 80, 0x0800_0000),
            ]
        );
        ws.close().await;
        let _ = srv.await;
    }

    #[tokio::test]
    async fn test_media_early_death_does_not_bench_control_ws() {
        let tm = TransportManager::new(
            TgProxyConfig::default(),
            TgProxyRuntimeOverrides::default(),
            Arc::new(crate::platform::Socket2OutboundConnector::default()),
            TlsContexts::new(&[]).unwrap(),
            Arc::new(TgProxyMetrics::new(16)),
        );
        let metrics = TgProxyMetrics::new(16);

        assert!(!tm.ws_tier_benched(false));
        assert!(!tm.ws_tier_benched(true));

        tm.note_ws_session_end(true, false, Duration::from_millis(120), true, &metrics)
            .await;
        assert!(tm.ws_tier_benched(true), "media tier should be benched");
        assert!(
            !tm.ws_tier_benched(false),
            "control tier must stay unbenched after media early death"
        );
    }

    #[test]
    fn test_passthrough_cooldown_marks_and_tracks_addr() {
        let tm = TransportManager::new(
            TgProxyConfig::default(),
            TgProxyRuntimeOverrides::default(),
            Arc::new(crate::platform::Socket2OutboundConnector::default()),
            TlsContexts::new(&[]).unwrap(),
            Arc::new(TgProxyMetrics::new(16)),
        );
        let addr: SocketAddr = "149.154.167.151:80".parse().unwrap();
        assert!(!tm.is_passthrough_in_cooldown(addr));
        tm.mark_passthrough_cooldown(addr);
        assert!(tm.is_passthrough_in_cooldown(addr));
    }

    #[tokio::test]
    async fn test_happy_eyeballs_race_prefers_fast_cf_when_direct_stalls() {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD as BASE64;
        use sha1::{Digest as _, Sha1};
        use std::future::Future;
        use std::pin::Pin;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        struct StallWssFastCfConnector {
            cf_addr: SocketAddr,
        }

        impl OutboundConnector for StallWssFastCfConnector {
            fn connect<'a>(
                &'a self,
                _addr: SocketAddr,
                _bypass_mark: u32,
            ) -> Pin<Box<dyn Future<Output = std::io::Result<TcpStream>> + Send + 'a>> {
                Box::pin(async { Err(std::io::Error::other("unused")) })
            }

            fn connect_host<'a>(
                &'a self,
                host: &'a str,
                _port: u16,
                _bypass_mark: u32,
            ) -> Pin<Box<dyn Future<Output = std::io::Result<TcpStream>> + Send + 'a>> {
                let cf_addr = self.cf_addr;
                let is_cf = host == "cf.local";
                Box::pin(async move {
                    if is_cf {
                        TcpStream::connect(cf_addr).await
                    } else {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "simulated direct WS stall",
                        ))
                    }
                })
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cf_addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut tmp).await.unwrap();
                if n == 0 {
                    return;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let req = String::from_utf8_lossy(&buf);
            let ws_key = req
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_string())
                })
                .unwrap();
            let mut sha1 = Sha1::new();
            sha1.update(ws_key.as_bytes());
            sha1.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
            let accept = BASE64.encode(sha1.finalize());
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let tm = TransportManager::new(
            TgProxyConfig {
                cf_proxy_domain: "solo.co.uk".to_string(),
                fallback_cfproxy: true,
                ..TgProxyConfig::default()
            },
            TgProxyRuntimeOverrides {
                wss_endpoint: Some("https://stall.local:443".to_string()),
                cf_ws_endpoint: Some("ws://cf.local".to_string()),
                connect_timeout_override: Some(Duration::from_millis(800)),
                ..TgProxyRuntimeOverrides::default()
            },
            Arc::new(StallWssFastCfConnector { cf_addr }),
            TlsContexts::new(&[]).unwrap(),
            Arc::new(TgProxyMetrics::new(16)),
        );

        let key = PoolKey {
            dc: 2,
            is_media: false,
            is_test_dc: false,
        };
        let t0 = Instant::now();
        match tm.acquire_ws_or_race(key).await {
            Some(WsOrCf::Cf { ws, host }) => {
                assert_eq!(host, "kws2.solo.co.uk");
                assert!(
                    t0.elapsed() < Duration::from_secs(1),
                    "Happy Eyeballs should beat direct stall quickly"
                );
                ws.close().await;
            }
            Some(WsOrCf::Direct { .. }) => panic!("expected CF to win race"),
            None => panic!("expected CF winner, got None"),
        }
        let _ = srv.await;
    }

    #[tokio::test]
    async fn test_hedged_cf_ws_beats_stalled_domain_quickly() {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD as BASE64;
        use sha1::{Digest as _, Sha1};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        struct HedgedCfConnector {
            good_addr: SocketAddr,
            blackhole_addr: SocketAddr,
        }
        impl OutboundConnector for HedgedCfConnector {
            fn connect<'a>(
                &'a self,
                addr: SocketAddr,
                _bypass_mark: u32,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<TcpStream>> + Send + 'a>>
            {
                Box::pin(async move { TcpStream::connect(addr).await })
            }
            fn connect_host<'a>(
                &'a self,
                host: &'a str,
                _port: u16,
                _bypass_mark: u32,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<TcpStream>> + Send + 'a>>
            {
                let target = if host.contains("bad") {
                    self.blackhole_addr
                } else {
                    self.good_addr
                };
                Box::pin(async move { TcpStream::connect(target).await })
            }
        }

        let good_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = good_l.local_addr().unwrap();
        let bh_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let blackhole_addr = bh_l.local_addr().unwrap();

        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = bh_l.accept().await {
                held.push(s);
            }
        });
        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = good_l.accept().await {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 512];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = sock.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let req = String::from_utf8_lossy(&buf);
                let ws_key = req
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("sec-websocket-key")
                            .then(|| v.trim().to_string())
                    })
                    .unwrap();
                let mut sha1 = Sha1::new();
                sha1.update(ws_key.as_bytes());
                sha1.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
                let accept = BASE64.encode(sha1.finalize());
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let metrics = Arc::new(TgProxyMetrics::new(16));
        let tm = TransportManager::new(
            TgProxyConfig {
                cf_proxy_domain: "bad1.co.uk,good.co.uk".to_string(),
                fallback_cfproxy: true,
                pool_size: 1,
                ..TgProxyConfig::default()
            },
            TgProxyRuntimeOverrides {
                connect_timeout_override: Some(Duration::from_millis(800)),
                ..TgProxyRuntimeOverrides::default()
            },
            Arc::new(HedgedCfConnector {
                good_addr,
                blackhole_addr,
            }),
            TlsContexts::new(&[]).unwrap(),
            metrics.clone(),
        );
        // Pin TLS preference low so hedged racing connects plain WS against the local mock server.
        tm.cf_plain_wins.store(10, Ordering::Relaxed);
        {
            let mut sticky = tm.cf_sticky_dc.lock().unwrap_or_else(|p| p.into_inner());
            sticky.insert(2, "bad1.co.uk".to_string());
        }

        let t0 = Instant::now();
        let res = tm.connect_cf_ws(2).await;
        assert!(res.is_some(), "hedged CF WS should succeed via good.co.uk");
        let (ws, host) = res.unwrap();
        assert_eq!(host, "kws2.good.co.uk");
        assert!(
            t0.elapsed() < Duration::from_millis(650),
            "hedged race should beat 800ms stall cleanly, took {:?}",
            t0.elapsed()
        );
        // Pushing the socket back into cf_ws_pool should result in a 0ms pool hit.
        {
            let mut pool = tm.cf_ws_pool.lock().await;
            pool.entry(2)
                .or_default()
                .push_back((ws, Instant::now(), host.clone()));
        }
        let cached = tm.connect_cf_ws(2).await;
        assert!(cached.is_some());
        assert_eq!(metrics.snapshot().pool_hits, 1);
        cached.unwrap().0.close().await;
        let _ = srv.await;
    }

    #[tokio::test]
    async fn test_cf_domain_ewma_ranking_respects_manual_best_and_sorts_by_rtt() {
        let tm = TransportManager::new(
            TgProxyConfig {
                cf_proxy_domain: "slow.co.uk,fast.co.uk,mid.co.uk".to_string(),
                ..TgProxyConfig::default()
            },
            TgProxyRuntimeOverrides::default(),
            Arc::new(crate::platform::Socket2OutboundConnector::default()),
            TlsContexts::new(&[]).unwrap(),
            Arc::new(TgProxyMetrics::new(16)),
        );
        tm.record_cf_domain_rtt("kws2.slow.co.uk", Duration::from_millis(240));
        tm.record_cf_domain_rtt("kws2.mid.co.uk", Duration::from_millis(95));
        tm.record_cf_domain_rtt("fast.co.uk", Duration::from_millis(32));

        let ordered = tm.get_cf_domains_for_dc(2).await;
        assert_eq!(
            ordered,
            vec![
                "fast.co.uk".to_string(),
                "mid.co.uk".to_string(),
                "slow.co.uk".to_string(),
            ]
        );

        let pinned_tm = TransportManager::new(
            TgProxyConfig {
                cf_proxy_domain: "pinned.co.uk".to_string(),
                ..TgProxyConfig::default()
            },
            TgProxyRuntimeOverrides::default(),
            Arc::new(crate::platform::Socket2OutboundConnector::default()),
            TlsContexts::new(&[]).unwrap(),
            Arc::new(TgProxyMetrics::new(16)),
        );
        pinned_tm.record_cf_domain_rtt("pinned.co.uk", Duration::from_millis(300));
        let pinned_order = pinned_tm.get_cf_domains_for_dc(2).await;
        assert_eq!(pinned_order.first().map(String::as_str), Some("pinned.co.uk"));
    }

    #[tokio::test]
    async fn test_cf_plain_ws_win_does_not_disable_cf_h2() {
        let tm = TransportManager::new(
            TgProxyConfig {
                cf_proxy_domain: "solo.co.uk".to_string(),
                fallback_cfproxy: true,
                ..TgProxyConfig::default()
            },
            TgProxyRuntimeOverrides::default(),
            Arc::new(crate::platform::Socket2OutboundConnector::default()),
            TlsContexts::new(&[]).unwrap(),
            Arc::new(TgProxyMetrics::new(16)),
        );
        assert!(tm.should_try_cf_h2(true, false));

        // Even if a plain port-80 CF WS race finishes first, CF H2 must stay enabled.
        tm.record_cf_ws_win(2, "solo.co.uk", false).await;
        assert!(!tm.cf_prefers_tls());
        assert!(tm.should_try_cf_h2(true, false));
        assert!(!tm.should_try_cf_h2(false, false));
        assert!(!tm.should_try_cf_h2(true, true));
    }
}
