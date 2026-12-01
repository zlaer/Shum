use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use h2::client::SendRequest;
use http::{Method, Request, StatusCode};
use rand::seq::SliceRandom;
use tokio::net::TcpStream;
use tokio::sync::Mutex;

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
/// A socket that a session returned moments ago is handed out without a round
/// trip: upgrades die after seconds of idleness, not milliseconds.
const WS_POOL_FRESH_WINDOW: Duration = Duration::from_secs(1);
/// Sessions that die this soon never served the client: the dial path itself is
/// being reset by the DPI, not the app.
const WS_EARLY_DEATH: Duration = Duration::from_secs(2);
/// A session that lives this long proves the current dial variant works.
const WS_HEALTHY_SESSION: Duration = Duration::from_secs(30);
/// After an early death the client's next connection must not land on the same
/// dying path, so tier-1 steps aside. The window doubles per consecutive strike.
const WS_TIER_SKIP: Duration = Duration::from_secs(60);
/// How long the cascade skips tier-1 after repeated early deaths (doubles on
/// every repeat, up to the cap below).
const WS_TIER_COOLDOWN: Duration = Duration::from_secs(60);
const WS_TIER_COOLDOWN_MAX: Duration = Duration::from_secs(1800);
/// Repeated timeouts on the same target IP mean a real blackhole.
const WS_TARGET_BLACKHOLE_COOLDOWN: Duration = Duration::from_secs(30);
const TCP_FALLBACK_TIMEOUT: Duration = Duration::from_secs(4);

pub const H2_SETUP_TIMEOUT: Duration = Duration::from_secs(4);
pub const H2_MAX_DIAL_TIMEOUTS: usize = 2;
pub const H2_REQUEST_TIMEOUT: Duration = Duration::from_secs(65);
pub const H2_DOMAIN_COOLDOWN: Duration = Duration::from_secs(30);
pub const H2_MAX_CHANNEL_REQUESTS: usize = 8;
pub const H2_MAX_CHANNEL_BYTES: usize = 8 * 1024 * 1024;
pub const H2_MAX_LANE_REQUESTS: usize = 64;
pub const H2_MAX_LANE_BYTES: usize = 32 * 1024 * 1024;
pub const H2_MAX_LANE_REPLY_BYTES: usize = 32 * 1024 * 1024;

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
    pub sender: SendRequest<Bytes>,
    pub closed: Arc<AtomicBool>,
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
}

#[derive(Default)]
struct TcpBackoffState {
    connecting: bool,
    failures: u32,
    retry_after: Option<Instant>,
}

pub struct TransportManager {
    cfg: TgProxyConfig,
    overrides: TgProxyRuntimeOverrides,
    connector: Arc<dyn OutboundConnector>,
    tls: TlsContexts,
    metrics: Arc<TgProxyMetrics>,

    // Tier 1: WsPool + fronting state + shared redirect-IP blackhole cooldown
    ws_pool: Mutex<HashMap<PoolKey, WsPoolEntry>>,
    ws_ip_cooldowns: StdMutex<HashMap<IpAddr, WsIpCooldown>>,
    try_fronting_first: AtomicBool,
    ws_early_death_direct: AtomicU32,
    ws_early_death_fronted: AtomicU32,
    ws_tier_until: StdMutex<Option<Instant>>,

    // Tier 2 & 3: CfH2 + CfWs balancer & cooldowns
    cf_domains: Vec<String>,
    cf_sticky_dc: Mutex<HashMap<u16, String>>,
    cf_ws_cooldowns: Mutex<HashMap<(String, bool), Instant>>,
    cf_tls_wins: AtomicU64,
    cf_plain_wins: AtomicU64,
    h2_lanes: Mutex<HashMap<String, H2Lane>>,
    h2_cooldowns: Mutex<HashMap<String, Instant>>,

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
        let user_cf = coerce_domain_list(&cfg.cf_proxy_domain);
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
            cfg,
            overrides,
            connector,
            tls,
            metrics,
            ws_pool: Mutex::new(HashMap::new()),
            ws_ip_cooldowns: StdMutex::new(HashMap::new()),
            try_fronting_first: AtomicBool::new(false),
            ws_early_death_direct: AtomicU32::new(0),
            ws_early_death_fronted: AtomicU32::new(0),
            ws_tier_until: StdMutex::new(None),
            cf_domains,
            cf_sticky_dc: Mutex::new(sticky),
            cf_ws_cooldowns: Mutex::new(HashMap::new()),
            cf_tls_wins: AtomicU64::new(0),
            cf_plain_wins: AtomicU64::new(0),
            h2_lanes: Mutex::new(HashMap::new()),
            h2_cooldowns: Mutex::new(HashMap::new()),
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

    fn redirect_ip_for_dc(&self, dc: u16) -> Option<IpAddr> {
        self.cfg
            .dc_redirects
            .iter()
            .find(|r| r.dc == dc)
            .map(|r| r.ip)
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
    pub async fn acquire_ws(self: &Arc<Self>, key: PoolKey) -> Option<(RawWebSocket, bool)> {
        // After repeated early session deaths direct WS is taken out of rotation
        // so the Cloudflare tiers, which survive this DPI, carry the session.
        if self.ws_tier_in_cooldown() {
            self.metrics.inc_pool_miss();
            return None;
        }
        let max_age = Duration::from_secs(self.cfg.max_age_secs.max(10));
        let now = Instant::now();

        // Drop entries that outlived max_age before handing anything out.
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

        // A pooled socket may have been reaped while idle (ISP/CF edge, mobile
        // NAT rebind). Handing it to a session costs the client ~1 s of
        // "connecting", so verify it before use and fall back to a redial.
        let mut verified: Option<(RawWebSocket, bool)> = None;
        let mut stale = 0u64;
        while verified.is_none() {
            let next = {
                let mut guard = self.ws_pool.lock().await;
                guard
                    .get_mut(&key)
                    .and_then(|entry| entry.idle.pop_front())
                    .map(|(ws, ts, fronted)| (ws, ts, fronted))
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
        if !has_override && !has_redirect {
            return None;
        }
        if in_backoff {
            return None;
        }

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
        if self.cfg.pool_size == 0 || self.ws_tier_in_cooldown() {
            return;
        }
        let this = Arc::clone(self);
        tokio::spawn(async move {
            {
                let mut guard = this.ws_pool.lock().await;
                let entry = guard.entry(key).or_default();
                if entry.refilling
                    || entry.idle.len() >= this.cfg.pool_size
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
                    matches!(entry, Some(e) if e.idle.len() < this.cfg.pool_size)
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
                        if entry.idle.len() < this.cfg.pool_size {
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

        let target_ip = self
            .redirect_ip_for_dc(key.dc)
            .ok_or(TgProxyError::TransportsExhausted { dc: key.dc })?;
        if self.is_ws_ip_in_cooldown(target_ip) {
            return Err(TgProxyError::Timeout);
        }
        let target_host = target_ip.to_string();

        let first_fronted = self.try_fronting_first.load(Ordering::Relaxed);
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
                let timeout = self.overrides.connect_timeout_override.unwrap_or_else(|| {
                    if fronted {
                        WS_FRONTED_TIMEOUT
                    } else {
                        WS_DIRECT_TIMEOUT
                    }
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
                        self.try_fronting_first.store(fronted, Ordering::Relaxed);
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

    /// True while tier-1 direct WS is benched after early session deaths.
    pub fn ws_tier_benched(&self) -> bool {
        self.ws_tier_in_cooldown()
    }

    fn ws_tier_in_cooldown(&self) -> bool {
        let guard = self.ws_tier_until.lock().unwrap_or_else(|p| p.into_inner());
        guard.is_some_and(|until| Instant::now() < until)
    }

    /// Feeds a finished tier-1 session back into transport selection.
    ///
    /// A session that dies right after the handshake means the dial variant
    /// (direct or fronted SNI) is being reset upstream — something a dial-time
    /// failure never reveals, so without this feedback the proxy keeps handing
    /// sessions to a path that the DPI kills 200 ms later.
    ///
    /// `upstream_end` is true when the *upstream* half ended the session. A DPI
    /// kill arrives as a plain EOF with no TLS close_notify, which is reported
    /// as a clean `UpstreamClosed` rather than an error, so both count as
    /// evidence; only client-initiated hangs-up are ignored.
    pub async fn note_ws_session_end(
        self: &Arc<Self>,
        fronted: bool,
        alive: Duration,
        upstream_end: bool,
        metrics: &TgProxyMetrics,
    ) {
        if alive >= WS_HEALTHY_SESSION {
            // A session that survived proves the current path; forget the past.
            self.ws_early_death_direct.store(0, Ordering::Relaxed);
            self.ws_early_death_fronted.store(0, Ordering::Relaxed);
            let mut guard = self.ws_tier_until.lock().unwrap_or_else(|p| p.into_inner());
            *guard = None;
            return;
        }
        if !upstream_end || alive >= WS_EARLY_DEATH {
            return;
        }

        let counter = if fronted {
            &self.ws_early_death_fronted
        } else {
            &self.ws_early_death_direct
        };
        let strikes = counter.fetch_add(1, Ordering::Relaxed).saturating_add(1);

        // Bench tier-1 for a window that doubles per consecutive strike, so the
        // user sees at most one drop per window instead of a reconnecting storm.
        let factor = 1u64 << (strikes.saturating_sub(1)).min(5);
        let window = (WS_TIER_SKIP.saturating_mul(factor as u32)).min(WS_TIER_COOLDOWN_MAX);
        {
            let mut guard = self.ws_tier_until.lock().unwrap_or_else(|p| p.into_inner());
            let until = Instant::now() + window;
            if guard.is_none_or(|current| current < until) {
                *guard = Some(until);
            }
        }

        // Second strike on the plain variant: hide the blocked name behind a
        // fronting SNI before giving up on tier-1 entirely.
        if !fronted && strikes == 2 && !self.try_fronting_first.load(Ordering::Relaxed) {
            self.try_fronting_first.store(true, Ordering::Relaxed);
            self.drop_idle_ws_pool().await;
            metrics.log(
                LogLevel::Info,
                "ws_pool",
                format!(
                    "direct WS sessions die after {:.0} ms; switching to domain fronting",
                    alive.as_millis()
                ),
            );
        }

        self.drop_idle_ws_pool().await;
        metrics.log(
            LogLevel::Info,
            "ws_pool",
            format!(
                "tier-1 WS session died after {:.0} ms ({}); routing to Cloudflare tiers for {} s",
                alive.as_millis(),
                if fronted { "fronted" } else { "direct" },
                window.as_secs()
            ),
        );
    }

    /// Closes idle pooled sockets after a dial-variant switch, so refills use
    /// the new variant instead of handing out sockets from the old one.
    async fn drop_idle_ws_pool(&self) {
        let drained: Vec<RawWebSocket> = {
            let mut guard = self.ws_pool.lock().await;
            let mut out = Vec::new();
            for entry in guard.values_mut() {
                while let Some((ws, _, _)) = entry.idle.pop_front() {
                    out.push(ws);
                }
            }
            out
        };
        for ws in drained {
            tokio::spawn(async move { ws.close().await });
        }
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
        self.cfg.fallback_cfproxy && self.cf_prefers_tls()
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

    pub async fn h2_candidate_count(&self, dc: u16) -> usize {
        self.get_h2_domains(dc).await.len()
    }

    pub async fn acquire_h2_lane(&self, dc: u16) -> Result<H2Lane> {
        let candidates = self.get_h2_domains(dc).await;
        if candidates.is_empty() {
            return Err(TgProxyError::H2("no CF H2 candidate domains".into()));
        }

        let check_hostname = self.overrides.cf_h2_endpoint.is_none();
        let mut last_err = TgProxyError::H2("all CF H2 candidates in cooldown or failed".into());

        for (authority, target_host, target_port) in candidates {
            {
                let cd = self.h2_cooldowns.lock().await;
                if let Some(&until) = cd.get(&authority) {
                    if Instant::now() < until {
                        continue;
                    }
                }
            }

            {
                let mut lanes = self.h2_lanes.lock().await;
                if let Some(lane) = lanes.get(&authority) {
                    if !lane.is_exhausted() {
                        return Ok(lane.clone());
                    }
                    lanes.remove(&authority);
                }
            }

            match self
                .dial_h2_lane(&authority, &target_host, target_port, check_hostname)
                .await
            {
                Ok(lane) => {
                    let mut lanes = self.h2_lanes.lock().await;
                    lanes.insert(authority, lane.clone());
                    return Ok(lane);
                }
                Err(e) => {
                    self.mark_h2_cooldown(&authority).await;
                    last_err = e;
                }
            }
        }

        Err(last_err)
    }

    pub async fn invalidate_h2_lane(&self, authority: &str, cooldown: bool) {
        {
            let mut lanes = self.h2_lanes.lock().await;
            lanes.remove(authority);
        }
        if cooldown {
            self.mark_h2_cooldown(authority).await;
        }
    }

    async fn mark_h2_cooldown(&self, authority: &str) {
        let mut cd = self.h2_cooldowns.lock().await;
        cd.insert(authority.to_string(), Instant::now() + H2_DOMAIN_COOLDOWN);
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
                .initial_window_size(262_144)
                .initial_connection_window_size(4 * 1024 * 1024);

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

            let mut ready_sender = sender
                .clone()
                .ready()
                .await
                .map_err(|e| TgProxyError::H2(format!("h2 sender not ready: {e}")))?;

            // Preflight HEAD /api
            let req = Request::builder()
                .method(Method::HEAD)
                .uri(format!("https://{authority}/api"))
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

            Ok(H2Lane {
                host: authority.to_string(),
                sender,
                closed,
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
            let guard = self.cf_sticky_dc.lock().await;
            guard.get(&dc).cloned()
        };
        let mut rest: Vec<String> = self
            .cf_domains
            .iter()
            .filter(|d| Some(*d) != sticky.as_ref())
            .cloned()
            .collect();
        rest.shuffle(&mut rand::thread_rng());
        let mut out = Vec::with_capacity(self.cf_domains.len());
        if let Some(s) = sticky {
            out.push(s);
        }
        out.extend(rest);
        out
    }

    async fn update_cf_sticky(&self, dc: u16, domain: &str) {
        let mut guard = self.cf_sticky_dc.lock().await;
        guard.insert(dc, domain.to_string());
    }

    pub async fn connect_cf_ws(&self, dc: u16) -> Option<(RawWebSocket, String)> {
        if !self.cfg.fallback_cfproxy && self.overrides.cf_ws_endpoint.is_none() {
            return None;
        }

        let domains = self.get_cf_domains_for_dc(dc).await;
        if domains.is_empty() {
            return None;
        }
        let prefers_tls = self.cf_prefers_tls();
        let attempts: Vec<(String, Option<bool>)> =
            if domains.len() == 1 && self.overrides.cf_ws_endpoint.is_none() {
                // Single user domain: try preferred mode first, then opposite mode even on non-timeout errors.
                let d = domains.into_iter().next().expect("non-empty domains");
                vec![(d.clone(), Some(prefers_tls)), (d, Some(!prefers_tls))]
            } else {
                domains.into_iter().map(|d| (d, None)).collect()
            };

        let mut timeouts = 0usize;
        for (domain, tls_override) in attempts {
            if timeouts >= CF_CONNECT_TIMEOUTS_SECS.len() {
                break;
            }
            let (target_host, target_port, use_tls, check_hostname) =
                if let Some(ref ep_str) = self.overrides.cf_ws_endpoint {
                    let ep = ParsedEndpoint::parse(ep_str, 443, true).ok()?;
                    (ep.host, ep.port, ep.secure, false)
                } else {
                    let tls_flag = tls_override.unwrap_or(prefers_tls != (timeouts % 2 == 1));
                    let host = format!("kws{dc}.{domain}");
                    let port = if tls_flag { 443 } else { 80 };
                    (host, port, tls_flag, true)
                };

            {
                let cd = self.cf_ws_cooldowns.lock().await;
                if let Some(&until) = cd.get(&(domain.clone(), use_tls)) {
                    if Instant::now() < until {
                        continue;
                    }
                }
            }

            let timeout = self
                .overrides
                .connect_timeout_override
                .unwrap_or_else(|| Duration::from_secs(CF_CONNECT_TIMEOUTS_SECS[timeouts]));
            let host_header = format!("kws{dc}.{domain}");

            match RawWebSocket::connect(
                self.connector.as_ref(),
                &self.tls,
                WsConnectParams {
                    target_host: &target_host,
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
            .await
            {
                Ok(ws) => {
                    if use_tls {
                        self.cf_tls_wins.fetch_add(1, Ordering::Relaxed);
                    } else {
                        self.cf_plain_wins.fetch_add(1, Ordering::Relaxed);
                    }
                    self.update_cf_sticky(dc, &domain).await;
                    return Some((ws, host_header));
                }
                Err(e) => {
                    if e.is_timeout() {
                        timeouts += 1;
                        let mut cd = self.cf_ws_cooldowns.lock().await;
                        cd.insert(
                            (domain.clone(), use_tls),
                            Instant::now() + CF_TIMEOUT_COOLDOWN,
                        );
                    }
                    self.metrics.log(
                        LogLevel::Debug,
                        "cf_ws",
                        format!("CF WS {host_header} (tls={use_tls}) failed: {e}"),
                    );
                }
            }
        }

        None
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
}
