#[cfg(not(target_has_atomic = "64"))]
pub(crate) use portable_atomic::AtomicU64;
use std::collections::{BTreeMap, VecDeque};
#[cfg(target_has_atomic = "64")]
pub(crate) use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const DEFAULT_LOG_RING_CAPACITY: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            LogLevel::Trace => "trace",
            LogLevel::Debug => "debug",
            LogLevel::Info => "info",
            LogLevel::Warn => "warn",
            LogLevel::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogEntry {
    pub timestamp_ms: u64,
    pub level: String,
    pub target: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DcStats {
    pub connections: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub errors: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TgProxyStats {
    #[serde(default)]
    pub performance: crate::performance::Performance,
    #[serde(default)]
    pub h2_first_response_ms: u64,
    #[serde(default)]
    pub h2_queue_ms: u64,
    pub intercepted: u64,
    pub passthrough: u64,
    pub active_connections: u64,
    #[serde(default)]
    pub ws_bulk_sessions: u64,
    #[serde(default)]
    pub ws_bulk_download_bytes: u64,
    #[serde(default)]
    pub ws_bulk_upload_bytes: u64,
    pub ws_connections: u64,
    pub front: u64,
    pub cf_h2: u64,
    pub cf_ws: u64,
    pub tcp_fallback: u64,
    pub masked: u64,
    pub errors: u64,
    /// Pooled sockets discarded because they were already dead.
    pub pool_stale: u64,
    /// Sessions that never reached any transport (all four tiers refused).
    pub setup_errors: u64,
    /// Bridged sessions torn down by an IO/protocol error mid-flight.
    pub session_errors: u64,
    /// Passthrough connections that could not be dialled directly (TSPU/ISP).
    pub passthrough_errors: u64,
    /// Session ended because the upstream closed the tunnel cleanly.
    pub session_close_upstream: u64,
    /// Session ended because the client went away (app closed / network change).
    pub session_close_client: u64,
    /// Session ended on an upstream IO/protocol error.
    pub session_close_upstream_error: u64,
    /// Session ended because the client socket failed mid-write.
    pub session_close_client_error: u64,
    /// Upstream legs replaced in place while the client stayed connected.
    pub upstream_redials: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub pool_hits: u64,
    pub pool_misses: u64,
    pub cf_pool_hits: u64,
    pub cf_pool_misses: u64,
    pub h2_requests: u64,
    pub h2_errors: u64,
    #[serde(default)]
    pub top_cf_domains: Vec<(String, u64)>,
    pub per_dc: BTreeMap<i16, DcStats>,
}

#[derive(Debug, Default)]
pub struct AtomicDcCounters {
    connections: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    errors: AtomicU64,
}

#[derive(Clone)]
pub struct DcCounterHandle(std::sync::Arc<AtomicDcCounters>);

pub struct TgProxyMetrics {
    performance: Mutex<crate::performance::Performance>,
    h2_first_response_ms: AtomicU64,
    h2_queue_ms: AtomicU64,
    intercepted: AtomicU64,
    passthrough: AtomicU64,
    active_connections: AtomicU64,
    ws_bulk_sessions: AtomicU64,
    ws_bulk_download_bytes: AtomicU64,
    ws_bulk_upload_bytes: AtomicU64,
    ws_connections: AtomicU64,
    front: AtomicU64,
    cf_h2: AtomicU64,
    cf_ws: AtomicU64,
    tcp_fallback: AtomicU64,
    masked: AtomicU64,
    errors: AtomicU64,
    pool_stale: AtomicU64,
    setup_errors: AtomicU64,
    session_errors: AtomicU64,
    passthrough_errors: AtomicU64,
    session_close_upstream: AtomicU64,
    session_close_client: AtomicU64,
    session_close_upstream_error: AtomicU64,
    session_close_client_error: AtomicU64,
    upstream_redials: AtomicU64,
    log_throttle: Mutex<BTreeMap<&'static str, std::time::Instant>>,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    pool_hits: AtomicU64,
    pool_misses: AtomicU64,
    cf_pool_hits: AtomicU64,
    cf_pool_misses: AtomicU64,
    h2_requests: AtomicU64,
    h2_errors: AtomicU64,
    per_dc: Mutex<BTreeMap<i16, std::sync::Arc<AtomicDcCounters>>>,
    top_cf_domains: Mutex<Vec<(String, u64)>>,
    logs: Mutex<(VecDeque<LogEntry>, usize)>,
    max_logs: usize,
    stats_seq: AtomicU64,
    log_seq: AtomicU64,
}

impl Default for TgProxyMetrics {
    fn default() -> Self {
        Self::new(DEFAULT_LOG_RING_CAPACITY)
    }
}

impl TgProxyMetrics {
    pub fn new(max_logs: usize) -> Self {
        let cap = max_logs.max(1);
        Self {
            performance: Mutex::default(),
            h2_first_response_ms: AtomicU64::new(0),
            h2_queue_ms: AtomicU64::new(0),
            intercepted: AtomicU64::new(0),
            passthrough: AtomicU64::new(0),
            active_connections: AtomicU64::new(0),
            ws_bulk_sessions: AtomicU64::new(0),
            ws_bulk_download_bytes: AtomicU64::new(0),
            ws_bulk_upload_bytes: AtomicU64::new(0),
            ws_connections: AtomicU64::new(0),
            front: AtomicU64::new(0),
            cf_h2: AtomicU64::new(0),
            cf_ws: AtomicU64::new(0),
            tcp_fallback: AtomicU64::new(0),
            masked: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            pool_stale: AtomicU64::new(0),
            setup_errors: AtomicU64::new(0),
            session_errors: AtomicU64::new(0),
            passthrough_errors: AtomicU64::new(0),
            session_close_upstream: AtomicU64::new(0),
            session_close_client: AtomicU64::new(0),
            session_close_upstream_error: AtomicU64::new(0),
            session_close_client_error: AtomicU64::new(0),
            upstream_redials: AtomicU64::new(0),
            log_throttle: Mutex::new(BTreeMap::new()),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            pool_hits: AtomicU64::new(0),
            pool_misses: AtomicU64::new(0),
            cf_pool_hits: AtomicU64::new(0),
            cf_pool_misses: AtomicU64::new(0),
            h2_requests: AtomicU64::new(0),
            h2_errors: AtomicU64::new(0),
            per_dc: Mutex::new(BTreeMap::new()),
            top_cf_domains: Mutex::new(Vec::new()),
            logs: Mutex::new((VecDeque::with_capacity(cap.min(64)), 0)),
            max_logs: cap,
            stats_seq: AtomicU64::new(1),
            log_seq: AtomicU64::new(1),
        }
    }

    pub fn stats_seq(&self) -> u64 {
        self.stats_seq.load(Ordering::Relaxed)
    }

    pub fn log_seq(&self) -> u64 {
        self.log_seq.load(Ordering::Relaxed)
    }

    fn bump_stats(&self) {
        self.stats_seq.fetch_add(1, Ordering::Relaxed);
    }

    fn dc_entry(&self, dc_key: i16) -> std::sync::Arc<AtomicDcCounters> {
        let mut guard = self.per_dc.lock().unwrap_or_else(|p| p.into_inner());
        guard
            .entry(dc_key)
            .or_insert_with(|| std::sync::Arc::new(AtomicDcCounters::default()))
            .clone()
    }

    pub fn inc_intercepted(&self) {
        self.intercepted.fetch_add(1, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn inc_passthrough(&self) {
        self.passthrough.fetch_add(1, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn inc_active(&self) {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn dec_active(&self) {
        let mut cur = self.active_connections.load(Ordering::Relaxed);
        while cur > 0 {
            match self.active_connections.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.bump_stats();
                    break;
                }
                Err(next) => cur = next,
            }
        }
    }

    pub(crate) fn record_bulk(&self, first: bool, upload: bool, bytes: usize) {
        if first {
            self.ws_bulk_sessions.fetch_add(1, Ordering::Relaxed);
        }
        let counter = if upload { &self.ws_bulk_upload_bytes } else { &self.ws_bulk_download_bytes };
        counter.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn inc_ws(&self) {
        self.ws_connections.fetch_add(1, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn inc_front(&self) {
        self.front.fetch_add(1, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn inc_cf_h2(&self) {
        self.cf_h2.fetch_add(1, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn inc_cf_ws(&self) {
        self.cf_ws.fetch_add(1, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn inc_tcp_fallback(&self) {
        self.tcp_fallback.fetch_add(1, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn inc_masked(&self) {
        self.masked.fetch_add(1, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn inc_pool_stale(&self) {
        self.inc_pool_stale_by(1);
    }

    pub fn inc_pool_stale_by(&self, n: u64) {
        self.pool_stale.fetch_add(n, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn inc_setup_errors(&self) {
        self.setup_errors.fetch_add(1, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn inc_session_errors(&self) {
        self.session_errors.fetch_add(1, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn inc_passthrough_error(&self) {
        self.passthrough_errors.fetch_add(1, Ordering::Relaxed);
        self.bump_stats();
    }

    /// Counts an upstream leg that was replaced without dropping the client.
    pub fn inc_upstream_redial(&self) {
        self.upstream_redials.fetch_add(1, Ordering::Relaxed);
        self.bump_stats();
    }

    /// Records how a bridged session ended, so field reports can tell a dead
    /// tunnel apart from the mobile client simply closing the session.
    pub fn inc_session_close(&self, kind: &str) {
        let counter = match kind {
            "upstream" => &self.session_close_upstream,
            "client" => &self.session_close_client,
            "upstream_error" => &self.session_close_upstream_error,
            _ => &self.session_close_client_error,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        self.bump_stats();
    }

    /// True at most once per `every` for `key`; keeps the 1024-entry ring from
    /// being flooded by a single repeated failure.
    pub fn log_throttled(&self, key: &'static str, every: std::time::Duration) -> bool {
        let mut guard = self.log_throttle.lock().unwrap_or_else(|p| p.into_inner());
        let now = std::time::Instant::now();
        match guard.get(key) {
            Some(&last) if now.duration_since(last) < every => false,
            _ => {
                guard.insert(key, now);
                true
            }
        }
    }

    pub fn inc_errors(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn inc_pool_hit(&self) {
        self.pool_hits.fetch_add(1, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn inc_pool_miss(&self) {
        self.pool_misses.fetch_add(1, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn inc_cf_pool_hit(&self) {
        self.cf_pool_hits.fetch_add(1, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn inc_cf_pool_miss(&self) {
        self.cf_pool_misses.fetch_add(1, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn inc_h2_requests(&self) {
        self.h2_requests.fetch_add(1, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn inc_h2_errors(&self) {
        self.h2_errors.fetch_add(1, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn record_dc_connection(&self, dc_key: i16) {
        self.dc_entry(dc_key)
            .connections
            .fetch_add(1, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn record_dc_error(&self, dc_key: i16) {
        self.dc_entry(dc_key).errors.fetch_add(1, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn dc_handle(&self, dc_key: i16) -> DcCounterHandle {
        DcCounterHandle(self.dc_entry(dc_key))
    }

    pub fn add_bytes_in_handle(&self, handle: &DcCounterHandle, n: u64) {
        if n == 0 {
            return;
        }
        self.bytes_in.fetch_add(n, Ordering::Relaxed);
        handle.0.bytes_in.fetch_add(n, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn add_bytes_out_handle(&self, handle: &DcCounterHandle, n: u64) {
        if n == 0 {
            return;
        }
        self.bytes_out.fetch_add(n, Ordering::Relaxed);
        handle.0.bytes_out.fetch_add(n, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn add_bytes_in(&self, dc_key: Option<i16>, n: u64) {
        if n == 0 {
            return;
        }
        self.bytes_in.fetch_add(n, Ordering::Relaxed);
        if let Some(dc) = dc_key {
            self.dc_entry(dc).bytes_in.fetch_add(n, Ordering::Relaxed);
        }
        self.bump_stats();
    }

    pub fn add_bytes_out(&self, dc_key: Option<i16>, n: u64) {
        if n == 0 {
            return;
        }
        self.bytes_out.fetch_add(n, Ordering::Relaxed);
        if let Some(dc) = dc_key {
            self.dc_entry(dc).bytes_out.fetch_add(n, Ordering::Relaxed);
        }
        self.bump_stats();
    }

    pub fn set_top_cf_domains(&self, items: Vec<(String, u64)>) {
        {
            let mut guard = self
                .top_cf_domains
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if *guard == items {
                return;
            }
            *guard = items;
        }
        self.bump_stats();
    }

    pub(crate) fn set_performance(&self, status: &crate::performance::Performance) {
        let mut current = self.performance.lock().unwrap_or_else(|p| p.into_inner());
        if *current != *status {
            current.clone_from(status);
            self.bump_stats();
        }
    }

    pub(crate) fn record_h2_timing(&self, first: std::time::Duration, queue: std::time::Duration) {
        self.h2_first_response_ms
            .store(first.as_millis() as u64, Ordering::Relaxed);
        self.h2_queue_ms
            .store(queue.as_millis() as u64, Ordering::Relaxed);
        self.bump_stats();
    }

    pub fn snapshot(&self) -> TgProxyStats {
        let per_dc = {
            let guard = self.per_dc.lock().unwrap_or_else(|p| p.into_inner());
            guard
                .iter()
                .map(|(k, v)| {
                    (
                        *k,
                        DcStats {
                            connections: v.connections.load(Ordering::Relaxed),
                            bytes_in: v.bytes_in.load(Ordering::Relaxed),
                            bytes_out: v.bytes_out.load(Ordering::Relaxed),
                            errors: v.errors.load(Ordering::Relaxed),
                        },
                    )
                })
                .collect()
        };

        TgProxyStats {
            performance: self
                .performance
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone(),
            h2_first_response_ms: self.h2_first_response_ms.load(Ordering::Relaxed),
            h2_queue_ms: self.h2_queue_ms.load(Ordering::Relaxed),
            intercepted: self.intercepted.load(Ordering::Relaxed),
            passthrough: self.passthrough.load(Ordering::Relaxed),
            active_connections: self.active_connections.load(Ordering::Relaxed),
            ws_bulk_sessions: self.ws_bulk_sessions.load(Ordering::Relaxed),
            ws_bulk_download_bytes: self.ws_bulk_download_bytes.load(Ordering::Relaxed),
            ws_bulk_upload_bytes: self.ws_bulk_upload_bytes.load(Ordering::Relaxed),
            ws_connections: self.ws_connections.load(Ordering::Relaxed),
            front: self.front.load(Ordering::Relaxed),
            cf_h2: self.cf_h2.load(Ordering::Relaxed),
            cf_ws: self.cf_ws.load(Ordering::Relaxed),
            tcp_fallback: self.tcp_fallback.load(Ordering::Relaxed),
            masked: self.masked.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            pool_stale: self.pool_stale.load(Ordering::Relaxed),
            setup_errors: self.setup_errors.load(Ordering::Relaxed),
            session_errors: self.session_errors.load(Ordering::Relaxed),
            passthrough_errors: self.passthrough_errors.load(Ordering::Relaxed),
            session_close_upstream: self.session_close_upstream.load(Ordering::Relaxed),
            session_close_client: self.session_close_client.load(Ordering::Relaxed),
            session_close_upstream_error: self
                .session_close_upstream_error
                .load(Ordering::Relaxed),
            session_close_client_error: self.session_close_client_error.load(Ordering::Relaxed),
            upstream_redials: self.upstream_redials.load(Ordering::Relaxed),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
            pool_hits: self.pool_hits.load(Ordering::Relaxed),
            pool_misses: self.pool_misses.load(Ordering::Relaxed),
            cf_pool_hits: self.cf_pool_hits.load(Ordering::Relaxed),
            cf_pool_misses: self.cf_pool_misses.load(Ordering::Relaxed),
            h2_requests: self.h2_requests.load(Ordering::Relaxed),
            h2_errors: self.h2_errors.load(Ordering::Relaxed),
            top_cf_domains: self
                .top_cf_domains
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone(),
            per_dc,
        }
    }

    pub fn log(&self, level: LogLevel, target: &str, message: impl Into<String>) {
        match level {
            LogLevel::Trace if !tracing::enabled!(tracing::Level::TRACE) => return,
            LogLevel::Debug if !tracing::enabled!(tracing::Level::DEBUG) => return,
            _ => {}
        }
        let raw_msg = message.into();
        let censored = censor_domains(&raw_msg);
        match level {
            LogLevel::Trace => tracing::trace!(target = target, "{censored}"),
            LogLevel::Debug => tracing::debug!(target = target, "{censored}"),
            LogLevel::Info => tracing::info!(target = target, "{censored}"),
            LogLevel::Warn => tracing::warn!(target = target, "{censored}"),
            LogLevel::Error => tracing::error!(target = target, "{censored}"),
        }

        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let entry = LogEntry {
            timestamp_ms,
            level: level.as_str().to_string(),
            target: target.to_string(),
            message: censored,
        };

        let mut guard = self.logs.lock().unwrap_or_else(|p| p.into_inner());
        // Bound stored text as well as entry count; the daemon also snapshots this ring.
        let (entries, used) = &mut *guard;
        let size = |e: &LogEntry| e.message.len() + e.target.len() + e.level.len();
        let bytes = size(&entry);
        const LIMIT: usize = 96 * 1024;
        if bytes > LIMIT {
            return;
        }
        while entries.len() >= self.max_logs || *used + bytes > LIMIT {
            let Some(old) = entries.pop_front() else {
                break;
            };
            *used -= size(&old);
        }
        *used += bytes;
        entries.push_back(entry);
        self.log_seq.fetch_add(1, Ordering::Relaxed);
    }

    pub fn recent_logs(&self, limit: usize) -> Vec<LogEntry> {
        let guard = self.logs.lock().unwrap_or_else(|p| p.into_inner());
        if limit == 0 {
            return Vec::new();
        }
        let skip = guard.0.len().saturating_sub(limit);
        guard.0.iter().skip(skip).cloned().collect()
    }
}

/// Redacts non-Telegram domain names in log messages (`DomainCensorFilter` parity).
/// Replaces the second half of every label except the TLD with `*`.
pub fn censor_domains(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let bytes = input.as_bytes();

    while i < bytes.len() {
        if is_domain_char(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_domain_char(bytes[i]) {
                i += 1;
            }
            let token = &input[start..i];
            if should_censor_domain(token) {
                write_masked_domain(token, &mut out);
            } else {
                out.push_str(token);
            }
        } else {
            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }

    out
}

fn is_domain_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'.'
}

fn should_censor_domain(token: &str) -> bool {
    if !token.contains('.') || token.starts_with('.') || token.ends_with('.') {
        return false;
    }
    let mut labels = token.split('.');
    let mut count = 0usize;
    let mut prev_has_alpha = false;
    let mut last_label = "";
    for l in labels.by_ref() {
        if l.is_empty() || l.starts_with('-') || l.ends_with('-') {
            return false;
        }
        if count > 0 {
            prev_has_alpha |= last_label.bytes().any(|b| b.is_ascii_alphabetic());
        }
        last_label = l;
        count += 1;
    }
    if count < 2 || !prev_has_alpha {
        return false;
    }
    if last_label.len() < 2 || !last_label.bytes().any(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    // Exempt telegram.org (and subdomains) and .log (matching Flowseal/tg-ws-proxy)
    let ends_ci = |suffix: &str| {
        token.len() >= suffix.len()
            && token.as_bytes()[token.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
    };
    !(token.eq_ignore_ascii_case("telegram.org") || ends_ci(".telegram.org") || ends_ci(".log"))
}

fn write_masked_domain(token: &str, out: &mut String) {
    let mut it = token.split('.').peekable();
    let mut first = true;
    while let Some(label) = it.next() {
        if !first {
            out.push('.');
        }
        first = false;
        if it.peek().is_none() {
            out.push_str(label);
        } else {
            let char_count = label.chars().count();
            let half = char_count / 2;
            let keep = char_count - half;
            for ch in label.chars().take(keep) {
                out.push(ch);
            }
            for _ in 0..half {
                out.push('*');
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traffic_over_four_gib_and_bounded_log_text() {
        let m = TgProxyMetrics::default();
        m.add_bytes_in(None, u32::MAX as u64);
        m.add_bytes_in(None, 42);
        assert_eq!(m.snapshot().bytes_in, 4_294_967_337);
        for _ in 0..150 {
            m.log(LogLevel::Info, "test", "x".repeat(1024));
        }
        let entries = m.recent_logs(1024);
        assert!(entries.len() <= 96 && !entries.is_empty());
    }

    #[test]
    fn test_ring_buffer_capacity_and_recent_limit() {
        let m = TgProxyMetrics::new(3);
        for i in 0..5 {
            m.log(LogLevel::Info, "test", format!("msg-{i}"));
        }
        let all = m.recent_logs(10);
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].message, "msg-2");
        assert_eq!(all[2].message, "msg-4");

        let one = m.recent_logs(1);
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].message, "msg-4");
        assert!(m.recent_logs(0).is_empty());
    }

    #[test]
    fn test_censor_domains_preserves_telegram_and_redacts_others() {
        assert_eq!(
            censor_domains(
                "connecting to kws2.web.telegram.org via sprinthost.ru and 149.154.167.220"
            ),
            "connecting to kws2.web.telegram.org via sprin*****.ru and 149.154.167.220"
        );
        assert_eq!(
            censor_domains("relay pclead.co.uk and shumd.log"),
            "relay pcl***.c*.uk and shumd.log"
        );
    }

    #[test]
    fn test_metrics_counters_and_snapshot_json() {
        let m = TgProxyMetrics::new(16);
        m.inc_intercepted();
        m.inc_passthrough();
        m.inc_active();
        m.inc_ws();
        m.inc_front();
        m.inc_cf_h2();
        m.inc_cf_ws();
        m.inc_tcp_fallback();
        m.inc_masked();
        m.record_dc_connection(2);
        let h2 = m.dc_handle(2);
        m.add_bytes_in_handle(&h2, 120);
        m.add_bytes_out_handle(&h2, 240);
        m.dec_active();

        let snap = m.snapshot();
        assert_eq!(snap.intercepted, 1);
        assert_eq!(snap.passthrough, 1);
        assert_eq!(snap.active_connections, 0);
        assert_eq!(snap.ws_connections, 1);
        assert_eq!(snap.front, 1);
        assert_eq!(snap.cf_h2, 1);
        assert_eq!(snap.cf_ws, 1);
        assert_eq!(snap.tcp_fallback, 1);
        assert_eq!(snap.masked, 1);
        assert_eq!(snap.bytes_in, 120);
        assert_eq!(snap.bytes_out, 240);
        assert_eq!(snap.per_dc[&2].connections, 1);

        let v = serde_json::to_value(&snap).expect("serialize stats");
        assert_eq!(v["intercepted"], 1);
        assert_eq!(v["ws_connections"], 1);
        assert_eq!(v["per_dc"]["2"]["bytes_out"], 240);
    }
}
