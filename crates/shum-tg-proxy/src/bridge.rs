use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use aes::cipher::StreamCipher;
use bytes::{Bytes, BytesMut};
use http::{header, Method, Request, StatusCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use shum_core::MediaBoostProfile;

use crate::error::{Result, TgProxyError};
use crate::metrics::{DcCounterHandle, LogLevel, TgProxyMetrics};
use crate::mtproto::{
    build_relay_init, encode_mtproto_reply, frame_reply, h2_packet, Aes256Ctr, DecodedDc,
    MsgSplitter, ProtoTag, MAX_H2_PACKET_LEN,
};
use crate::transport::{H2Lane, MediaRoute, PoolKey, TransportManager, WsOrCf, H2_REQUEST_TIMEOUT};
use crate::ws_client::{RawWebSocket, WsReader, WsWriter};

const BRIDGE_BUF_SIZE: usize = 65_536;
const BRIDGE_BUF_SIZE_MEDIA: usize = 131_072;
const WS_SEND_INIT_TIMEOUT: Duration = Duration::from_secs(10);

const REPLAY_IDLE_SECONDS: Duration = Duration::from_secs(1);
const REPLAY_REQUEST_SECONDS: Duration = Duration::from_secs(3);
const REPLAY_CHECK_SECONDS: Duration = Duration::from_millis(250);
const REPLAY_MAX_AGE: Duration = Duration::from_secs(30);
const REPLAY_HISTORY_BYTES: usize = 64 * 1024;
const REPLAY_HISTORY_PACKETS: usize = 16;
const MAX_CHANNEL_REPLAYS: usize = 2;
const REPLAY_SLOT_SECONDS: Duration = Duration::from_secs(30);
const REPLAY_RETRY_SECONDS: Duration = Duration::from_secs(2);
const REPLAY_MAX_ATTEMPTS: usize = 3;
/// Max time a stalled head-of-line packet can hold later pipelined replies hostage.
const REORDER_HOL_BYPASS_TIMEOUT: Duration = Duration::from_millis(1500);

pub struct ClientBridgeContext<S> {
    pub stream: S,
    pub initial_plain: Vec<u8>,
    pub proto_tag: ProtoTag,
    pub dc: DecodedDc,
    pub orig_dst: Option<SocketAddr>,
    pub clt_dec: Option<Aes256Ctr>,
    pub clt_enc: Option<Aes256Ctr>,
}

/// Idle keepalive for an established upstream WebSocket. Mobile clients keep
/// one long-lived session; if the tunnel reaps an idle upgrade the client has to
/// reconnect, which shows up as Telegram blinking "connecting".
///
/// 90 s: field logs on a shared Cloudflare worker show the leg dying 0.1-2.6 s
/// after our ping (20 s cadence produced 20.1 s legs, 45 s produced a 47.6 s
/// leg with `idle=45.3s`), so the ping itself is what ends the upgrade there.
/// Real clients keep the leg warm with their own MTProto pings, so ours only
/// has to fire just before the 100 s Cloudflare WebSocket idle limit.
const WS_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(90);

/// Keepalive period, overridable through `SHUM_TG_WS_KEEPALIVE_SECS` (E2E).
fn ws_keepalive_interval() -> Duration {
    use std::sync::OnceLock;
    static CACHED: OnceLock<Duration> = OnceLock::new();
    *CACHED.get_or_init(|| {
        std::env::var("SHUM_TG_WS_KEEPALIVE_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&secs| secs > 0)
            .map_or(WS_KEEPALIVE_INTERVAL, Duration::from_secs)
    })
}

/// Routes an authenticated MTProto client session through the workerless 4-tier transport hierarchy:
/// 1) Direct `WsPool` (+ Domain Fronting)
/// 2) `CfH2Pool` (for `is_media` + `!is_test_dc` when eligible)
/// 3) `CfWs` (Cloudflare domain balancer, `!is_test_dc`)
/// 4) `TcpFallback` (direct obfuscated2 TCP with backoff)
pub async fn dispatch_and_bridge<S>(
    tm: Arc<TransportManager>,
    metrics: Arc<TgProxyMetrics>,
    mut ctx: ClientBridgeContext<S>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let dc_key = ctx.dc.relay_dc_idx();
    metrics.record_dc_connection(dc_key);

    let key = PoolKey {
        dc: ctx.dc.dc_id,
        is_media: ctx.dc.is_media,
        is_test_dc: ctx.dc.is_test_dc,
    };

    // Tier 1: Direct WsPool + Domain Fronting (or Media H2 race)
    let mut cf_ws_raced = false;
    let mut cf_h2_attempted = false;
    let mut pre_h2_lanes: Option<Vec<H2Lane>> = None;
    let mut ws_attempt = if key.is_media {
        match tm.acquire_media_route(key).await {
            MediaRoute::DirectWs { ws, fronted } => Some((ws, fronted, false)),
            MediaRoute::CfWs { ws, host: cf_host } => {
                cf_ws_raced = true;
                let (relay_init, tg_enc, tg_dec) = build_relay_init(ctx.proto_tag, dc_key);
                if tokio::time::timeout(WS_SEND_INIT_TIMEOUT, ws.send_binary(&relay_init))
                    .await
                    .is_ok_and(|r| r.is_ok())
                {
                    metrics.inc_cf_ws();
                    metrics.log(
                        LogLevel::Info,
                        "bridge",
                        format!("DC{} bridged via CF WS ({cf_host})", ctx.dc.dc_id),
                    );
                    let proto_tag = ctx.proto_tag;
                    let redial = Some(RedialPlan::new(
                        tm.clone(),
                        key,
                        ctx.dc.dc_id,
                        ctx.dc.is_test_dc,
                    ));
                    return bridge_ws_session(
                        ctx,
                        ws,
                        tg_enc,
                        tg_dec,
                        Some(MsgSplitter::new(proto_tag)),
                        dc_key,
                        metrics,
                        false,
                        false,
                        Some(cf_host),
                        redial,
                    )
                    .await;
                }
                ws.close().await;
                None
            }
            MediaRoute::CfH2(lanes) => {
                pre_h2_lanes = Some(lanes);
                None
            }
            MediaRoute::None => None,
        }
    } else {
        match tm.acquire_ws_or_race(key).await {
            Some(WsOrCf::Direct { ws, fronted }) => Some((ws, fronted, false)),
            Some(WsOrCf::Cf { ws, host: cf_host }) => {
                cf_ws_raced = true;
                let (relay_init, tg_enc, tg_dec) = build_relay_init(ctx.proto_tag, dc_key);
                if tokio::time::timeout(WS_SEND_INIT_TIMEOUT, ws.send_binary(&relay_init))
                    .await
                    .is_ok_and(|r| r.is_ok())
                {
                    metrics.inc_cf_ws();
                    metrics.log(
                        LogLevel::Info,
                        "bridge",
                        format!("DC{} bridged via CF WS ({cf_host})", ctx.dc.dc_id),
                    );
                    let proto_tag = ctx.proto_tag;
                    let redial = Some(RedialPlan::new(
                        tm.clone(),
                        key,
                        ctx.dc.dc_id,
                        ctx.dc.is_test_dc,
                    ));
                    return bridge_ws_session(
                        ctx,
                        ws,
                        tg_enc,
                        tg_dec,
                        Some(MsgSplitter::new(proto_tag)),
                        dc_key,
                        metrics,
                        false,
                        false,
                        Some(cf_host),
                        redial,
                    )
                    .await;
                }
                ws.close().await;
                None
            }
            None => None,
        }
    };
    loop {
        let Some((ws, fronted, is_retry)) = ws_attempt.take() else {
            break;
        };
        let (relay_init, tg_enc, tg_dec) = build_relay_init(ctx.proto_tag, dc_key);
        let sent = tokio::time::timeout(WS_SEND_INIT_TIMEOUT, ws.send_binary(&relay_init))
            .await
            .is_ok_and(|r| r.is_ok());
        if sent {
            metrics.inc_ws();
            if fronted {
                metrics.inc_front();
            }
            metrics.log(
                LogLevel::Info,
                "bridge",
                format!(
                    "DC{}{} bridged via WSS (fronted={}){}",
                    ctx.dc.dc_id,
                    if ctx.dc.is_media { " media" } else { "" },
                    fronted,
                    if is_retry { " after fresh redial" } else { "" }
                ),
            );
            let proto_tag = ctx.proto_tag;
            let redial = Some(RedialPlan::new(
                tm.clone(),
                key,
                ctx.dc.dc_id,
                ctx.dc.is_test_dc,
            ));
            return bridge_ws_session(
                ctx,
                ws,
                tg_enc,
                tg_dec,
                Some(MsgSplitter::new(proto_tag)),
                dc_key,
                metrics,
                true,
                fronted,
                None,
                redial,
            )
            .await;
        }
        ws.close().await;
        if is_retry {
            break;
        }
        metrics.log(
            LogLevel::Debug,
            "ws_pool",
            format!(
                "DC{}{} pooled WS connection was dead; redialling",
                ctx.dc.dc_id,
                if ctx.dc.is_media { " media" } else { "" }
            ),
        );
        ws_attempt = tm.connect_ws_fresh(key).await.ok().map(|(ws, fronted)| (ws, fronted, true));
        if ws_attempt.is_none() {
            break;
        }
    }

    // Tier 2: Cloudflare H2 Media Pool
    if let Some(lanes) = pre_h2_lanes.take() {
        cf_h2_attempted = true;
        match bridge_cf_h2_with_lanes(&tm, &metrics, &mut ctx, dc_key, Some(lanes)).await {
            Ok(()) => return Ok(()),
            Err(CfH2Outcome::CompletedWithError) => return Ok(()),
            Err(CfH2Outcome::FallbackAllowed(e)) => {
                metrics.log(
                    LogLevel::Debug,
                    "cf_h2",
                    format!("DC{} CF H2 fallback triggered: {e}", ctx.dc.dc_id),
                );
            }
        }
    }
    if !cf_h2_attempted && tm.should_try_cf_h2(ctx.dc.is_media, ctx.dc.is_test_dc) {
        match bridge_cf_h2_with_lanes(&tm, &metrics, &mut ctx, dc_key, None).await {
            Ok(()) => return Ok(()),
            Err(CfH2Outcome::CompletedWithError) => {
                // Error already forwarded cleanly to client (e.g. -404) or client closed
                return Ok(());
            }
            Err(CfH2Outcome::FallbackAllowed(e)) => {
                metrics.log(
                    LogLevel::Debug,
                    "cf_h2",
                    format!("DC{} CF H2 fallback triggered: {e}", ctx.dc.dc_id),
                );
            }
        }
    }

    // Tier 3: Cloudflare Proxy WS Balancer
    if !ctx.dc.is_test_dc && !cf_ws_raced {
        if let Some((ws, cf_host)) = tm.connect_cf_ws(ctx.dc.dc_id).await {
            let (relay_init, tg_enc, tg_dec) = build_relay_init(ctx.proto_tag, dc_key);
            if tokio::time::timeout(WS_SEND_INIT_TIMEOUT, ws.send_binary(&relay_init))
                .await
                .is_ok_and(|r| r.is_ok())
            {
                metrics.inc_cf_ws();
                metrics.log(
                    LogLevel::Info,
                    "bridge",
                    format!("DC{} bridged via CF WS ({cf_host})", ctx.dc.dc_id),
                );
                let proto_tag = ctx.proto_tag;
                let redial = Some(RedialPlan::new(
                    tm.clone(),
                    key,
                    ctx.dc.dc_id,
                    ctx.dc.is_test_dc,
                ));
                return bridge_ws_session(
                    ctx,
                    ws,
                    tg_enc,
                    tg_dec,
                    Some(MsgSplitter::new(proto_tag)),
                    dc_key,
                    metrics,
                    false,
                    false,
                    Some(cf_host),
                    redial,
                )
                .await;
            }
            ws.close().await;
        }
    }

    // Tier 4: Direct TCP Fallback
    if let Some((mut tg_tcp, dst)) = tm
        .connect_tcp_fallback(ctx.dc.dc_id, ctx.dc.is_test_dc, ctx.orig_dst)
        .await
    {
        let (relay_init, tg_enc, tg_dec) = build_relay_init(ctx.proto_tag, dc_key);
        if tokio::time::timeout(WS_SEND_INIT_TIMEOUT, tg_tcp.write_all(&relay_init))
            .await
            .is_ok_and(|r| r.is_ok())
            && tg_tcp.flush().await.is_ok()
        {
            metrics.inc_tcp_fallback();
            metrics.log(
                LogLevel::Info,
                "bridge",
                format!("DC{} bridged via TCP fallback ({dst})", ctx.dc.dc_id),
            );
            return bridge_tcp_reencrypt(ctx, tg_tcp, tg_enc, tg_dec, dc_key, metrics).await;
        }
    }

    metrics.record_dc_error(dc_key);
    metrics.inc_errors();
    metrics.inc_setup_errors();
    // Without this the counters show "errors" with no way to tell which DC or
    // handshake was involved, which makes field reports undiagnosable.
    metrics.log(
        LogLevel::Warn,
        "bridge",
        format!(
            "DC{}{}{} exhausted all transports (proto_tag={:?}, orig_dst={:?})",
            ctx.dc.dc_id,
            if ctx.dc.is_media { " media" } else { "" },
            if ctx.dc.is_test_dc { " test" } else { "" },
            ctx.proto_tag,
            ctx.orig_dst
        ),
    );
    let _ = ctx.stream.shutdown().await;
    Err(TgProxyError::TransportsExhausted { dc: ctx.dc.dc_id })
}

/// How a bridged session ended. Distinguishes the mobile client going away
/// (normal) from the tunnel dying under it (the "blink" the user sees).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionEnd {
    ClientEof,
    ClientReadError,
    ClientWriteError,
    UpstreamClosed,
    UpstreamError,
    UpstreamSendError,
}

impl SessionEnd {
    fn counter_key(self) -> &'static str {
        match self {
            SessionEnd::ClientEof | SessionEnd::ClientReadError => "client",
            SessionEnd::ClientWriteError => "client_error",
            SessionEnd::UpstreamClosed => "upstream",
            SessionEnd::UpstreamError | SessionEnd::UpstreamSendError => "upstream_error",
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            SessionEnd::ClientEof => "client_eof",
            SessionEnd::ClientReadError => "client_read_error",
            SessionEnd::ClientWriteError => "client_write_error",
            SessionEnd::UpstreamClosed => "upstream_closed",
            SessionEnd::UpstreamError => "upstream_error",
            SessionEnd::UpstreamSendError => "upstream_send_error",
        }
    }
}

/// One live upstream leg (WS reader + writer + its obfuscated2 ciphers).
struct UpstreamLeg {
    reader: WsReader,
    writer: Arc<tokio::sync::Mutex<WsWriter>>,
    enc: Aes256Ctr,
    dec: Aes256Ctr,
    /// True for Tier-1 direct/fronted WS; false for Cloudflare WS fallback.
    is_tier1: bool,
    /// True when the leg used the fronted SNI variant.
    fronted: bool,
    /// Cloudflare WS authority/host for RTT penalty when `!is_tier1`.
    cf_host: Option<String>,
}

impl UpstreamLeg {
    fn new(
        ws: RawWebSocket,
        enc: Aes256Ctr,
        dec: Aes256Ctr,
        is_tier1: bool,
        fronted: bool,
        cf_host: Option<String>,
    ) -> Self {
        let (reader, writer) = ws.split();
        Self {
            reader,
            writer,
            enc,
            dec,
            is_tier1,
            fronted,
            cf_host,
        }
    }

    async fn close(&self, code: u16) {
        let writer = self.writer.clone();
        let mut w = writer.lock().await;
        w.close(code).await;
    }
}

/// Everything needed to replace a dying upstream leg without touching the
/// client socket.
#[derive(Clone)]
pub struct RedialPlan {
    tm: Arc<TransportManager>,
    key: PoolKey,
    dc_id: u16,
    is_test_dc: bool,
}

impl RedialPlan {
    pub fn new(tm: Arc<TransportManager>, key: PoolKey, dc_id: u16, is_test_dc: bool) -> Self {
        Self {
            tm,
            key,
            dc_id,
            is_test_dc,
        }
    }

    /// Picks the best transport that is currently in rotation: tier-1 WS while
    /// it is not benched, Cloudflare WS afterwards.
    async fn dial(&self) -> Option<(RawWebSocket, bool, bool, Option<String>)> {
        if !self.tm.ws_tier_benched(self.key.is_media) {
            if let Some((ws, fronted)) = self.tm.acquire_ws(self.key).await {
                return Some((ws, true, fronted, None));
            }
            if let Ok((ws, fronted)) = self.tm.connect_ws_fresh(self.key).await {
                return Some((ws, true, fronted, None));
            }
        }
        if self.is_test_dc {
            return None;
        }
        self.tm
            .connect_cf_ws(self.dc_id)
            .await
            .map(|(ws, host)| (ws, false, false, Some(host)))
    }
}

async fn record_leg_failure(
    plan: &RedialPlan,
    up: &UpstreamLeg,
    alive: Duration,
    metrics: &TgProxyMetrics,
) {
    if up.is_tier1 {
        plan.tm
            .note_ws_session_end(plan.key.is_media, up.fronted, alive, true, metrics)
            .await;
    } else if let Some(ref host) = up.cf_host {
        if alive < Duration::from_secs(15) {
            plan.tm.penalize_cf_domain_rtt(host);
        }
    }
}

/// Replaces a dead upstream leg: new transport, new relay init, same client.
async fn redial_upstream(
    plan: &RedialPlan,
    proto_tag: ProtoTag,
    dc_key: i16,
    metrics: &TgProxyMetrics,
) -> Option<UpstreamLeg> {
    let (ws, is_tier1, fronted, cf_host) = plan.dial().await?;
    let (relay_init, enc, dec) = build_relay_init(proto_tag, dc_key);
    let leg = UpstreamLeg::new(ws, enc, dec, is_tier1, fronted, cf_host);
    let accepted = tokio::time::timeout(WS_SEND_INIT_TIMEOUT, async {
        let writer = leg.writer.clone();
        let mut w = writer.lock().await;
        w.send_binary(&relay_init).await
    })
    .await;
    match accepted {
        Ok(Ok(())) => {
            metrics.inc_upstream_redial();
            Some(leg)
        }
        _ => {
            leg.close(1000).await;
            None
        }
    }
}

/// Upper bound on in-place upstream re-dials for a single client session: a
/// hard-blocked link must still surface as a closed connection instead of an
/// endless reconnect loop.
const MAX_UPSTREAM_REDIALS: usize = 32;
/// Consecutive legs that die this fast mean nothing survives on this path; stop
/// replacing them and let the client pick another transport.
const MAX_CONSECUTIVE_QUICK_DEATHS: usize = 3;
/// Pause before re-dialling a leg that died immediately, so a blocked
/// transport does not spin.
const REDIAL_QUICK_DEATH_PAUSE: Duration = Duration::from_millis(300);
const REDIAL_QUICK_DEATH_WINDOW: Duration = Duration::from_secs(1);
/// How long the downlink keeps draining after the client hung up.
const CLIENT_EOF_DRAIN: Duration = Duration::from_secs(2);

// A phone can download files on a regular DC socket. Detect sustained traffic
// independently per direction. Never reinterpret the protocol DC or switch
// transports under a live stream.
struct TrafficWindow {
    since: Instant,
    bytes: usize,
    last_burst: Option<Instant>,
}

impl TrafficWindow {
    fn new(now: Instant) -> Self {
        Self { since: now, bytes: 0, last_burst: None }
    }

    fn observe(&mut self, n: usize, now: Instant) -> bool {
        if now.duration_since(self.since) >= Duration::from_secs(2) {
            self.since = now;
            self.bytes = 0;
        }
        self.bytes = self.bytes.saturating_add(n);
        if self.bytes >= 256 * 1024 {
            self.last_burst = Some(now);
            self.since = now;
            self.bytes = 0;
        }
        self.active(now)
    }

    fn active(&self, now: Instant) -> bool {
        self.last_burst.is_some_and(|t| now.duration_since(t) < Duration::from_secs(8))
    }
}

#[cfg(test)]
mod traffic_tests {
    use super::*;
    #[test]
    fn small_messages_stay_small_and_a_burst_expires() {
        let start = Instant::now();
        let mut traffic = TrafficWindow::new(start);
        for i in 0..50 {
            assert!(!traffic.observe(8192, start + Duration::from_millis(i * 100)));
        }
        let now = start + Duration::from_secs(7);
        assert!(!traffic.observe(128 * 1024, now));
        assert!(traffic.observe(128 * 1024, now + Duration::from_millis(100)));
        assert!(traffic.active(now + Duration::from_secs(6)));
        assert!(!traffic.observe(50, now + Duration::from_secs(9)));
    }
}

#[allow(clippy::too_many_arguments)]
async fn bridge_ws_session<S>(
    ctx: ClientBridgeContext<S>,
    ws: RawWebSocket,
    tg_enc: Aes256Ctr,
    tg_dec: Aes256Ctr,
    mut splitter: Option<MsgSplitter>,
    dc_key: i16,
    metrics: Arc<TgProxyMetrics>,
    // True when the initial leg is Tier-1 direct/fronted WS (vs CF WS fallback).
    is_tier1: bool,
    // Dial variant of the initial leg, for session-outcome feedback.
    fronted: bool,
    cf_host: Option<String>,
    // When present, a dying upstream is replaced in place: the client socket
    // stays open, so Telegram never sees the reconnect.
    redial: Option<RedialPlan>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let proto_tag = ctx.proto_tag;
    let ClientBridgeContext {
        stream,
        initial_plain,
        mut clt_dec,
        mut clt_enc,
        ..
    } = ctx;

    let (mut clt_read, mut clt_write) = tokio::io::split(stream);
    let mut up = UpstreamLeg::new(ws, tg_enc, tg_dec, is_tier1, fronted, cf_host);

    // Flush any pre-decrypted initial bytes (if caller had buffered plaintext)
    if !initial_plain.is_empty() {
        let mut up_buf = initial_plain.clone();
        up.enc.apply_keystream(&mut up_buf);
        let frames = match splitter {
            Some(ref mut sp) => match sp.feed(&up_buf, &initial_plain) {
                Ok(frames) => frames,
                Err(e) => {
                    up.close(1002).await;
                    return Err(e);
                }
            },
            None => vec![up_buf],
        };
        let writer = up.writer.clone();
        let mut w = writer.lock().await;
        let total: u64 = frames.iter().map(|f| f.len() as u64).sum();
        metrics.add_bytes_in(Some(dc_key), total);
        if w.send_binary_batch(&frames).await.is_err() {
            return Err(TgProxyError::WsProtocol("relay init failed".into()));
        }
    }

    let dc_handle = metrics.dc_handle(dc_key);

    let started = Instant::now();
    let mut leg_started = Instant::now();
    // Per-leg traffic, so a field log can tell an idle reaping from a kill.
    let mut leg_in = 0u64;
    let mut leg_out = 0u64;
    let mut leg_last_rx = Instant::now();
    let mut reconnects = 0usize;
    let mut quick_deaths = 0usize;
    let mut sess_in = 0u64;
    let mut sess_out = 0u64;
    drop(initial_plain);
    let mut upload = TrafficWindow::new(started);
    let mut download = TrafficWindow::new(started);
    let mut counted_bulk = false;
    let chunk_size = |bulk: bool| {
        redial.as_ref().map_or(BRIDGE_BUF_SIZE, |p| p.tm.governor.ws_chunk(bulk))
    };
    let mut cbuf = vec![0u8; chunk_size(false)];
    let mut cipher = Vec::new();
    let keepalive_interval = ws_keepalive_interval();
    // The upstream went away while the client was silent: nothing is in flight,
    // so the re-dial is deferred until the app actually writes something. A leg
    // that the worker reaps for being idle then costs nothing instead of turning
    // into a fresh dial every 45 s.
    let mut need_redial = false;
    let end: SessionEnd;

    loop {
        // The WS reader is cancel-safe. Give replies a turn even under sustained upload.
        let now = Instant::now();
        let chunk = chunk_size(upload.active(now));
        let down_chunk = chunk_size(dc_key < 0 || download.active(now));
        if chunk != cbuf.len() {
            cbuf.resize(chunk, 0);
            cbuf.shrink_to_fit();
            cipher.clear();
            cipher.shrink_to(chunk);
        }
        tokio::select! {
            read = clt_read.read(&mut cbuf) => {
                let n = match read {
                    Ok(n) => n,
                    Err(_) => {
                        end = SessionEnd::ClientReadError;
                        break;
                    }
                };
                if n == 0 {
                    // Client half-closed: flush the tail, say goodbye upstream,
                    // then drain whatever the server still sends.
                    if let Some(ref mut sp) = splitter {
                        if let Some(tail) = sp.flush() {
                            metrics.add_bytes_in_handle(&dc_handle, tail.len() as u64);
                            sess_in += tail.len() as u64;
                            let writer = up.writer.clone();
                            let mut w = writer.lock().await;
                            let _ = w.send_binary(&tail).await;
                        }
                    }
                    up.close(1000).await;
                    let deadline = tokio::time::Instant::now() + CLIENT_EOF_DRAIN;
                    loop {
                        let next = tokio::time::timeout_at(deadline, up.reader.recv_bytes(down_chunk)).await;
                        match next {
                            Ok(Ok(Some(mut data))) => {
                                if data.is_empty() {
                                    continue;
                                }
                                metrics.add_bytes_out_handle(&dc_handle, data.len() as u64);
                                sess_out += data.len() as u64;
                                up.dec.apply_keystream(&mut data);
                                if let Some(ref mut enc) = clt_enc {
                                    enc.apply_keystream(&mut data);
                                }
                                if clt_write.write_all(&data).await.is_err()
                                    || clt_write.flush().await.is_err()
                                {
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                    end = SessionEnd::ClientEof;
                    break;
                }

                if need_redial {
                    let Some(plan) = redial.as_ref() else {
                        end = SessionEnd::UpstreamClosed;
                        break;
                    };
                    if reconnects >= MAX_UPSTREAM_REDIALS {
                        end = SessionEnd::UpstreamClosed;
                        break;
                    }
                    let Some(leg) = redial_upstream(plan, proto_tag, dc_key, &metrics).await else {
                        end = SessionEnd::UpstreamClosed;
                        break;
                    };
                    reconnects += 1;
                    quick_deaths = 0;
                    metrics.log(
                        LogLevel::Info,
                        "bridge",
                        format!(
                            "DC{} re-dialled in place (#{reconnects}) on client data, session age {:.1}s",
                            dc_key,
                            started.elapsed().as_secs_f64()
                        ),
                    );
                    up = leg;
                    leg_started = Instant::now();
                    leg_last_rx = Instant::now();
                    leg_in = 0;
                    leg_out = 0;
                    need_redial = false;
                }

                if upload.observe(n, Instant::now()) {
                    metrics.record_bulk(!counted_bulk, true, n);
                    counted_bulk = true;
                }
                let plain = &mut cbuf[..n];
                if let Some(ref mut dec) = clt_dec {
                    dec.apply_keystream(plain);
                }

                cipher.clear();
                cipher.extend_from_slice(plain);
                up.enc.apply_keystream(&mut cipher);

                let single_frame;
                let frames: &[Vec<u8>] = match splitter {
                    Some(ref mut sp) => match sp.feed(&cipher, plain) {
                        Ok(frames) => {
                            single_frame = frames;
                            &single_frame
                        }
                        Err(_) => {
                            up.close(1002).await;
                            end = SessionEnd::ClientReadError;
                            break;
                        }
                    },
                    None => {
                        let total = cipher.len() as u64;
                        metrics.add_bytes_in_handle(&dc_handle, total);
                        sess_in += total;
                        leg_in += total;
                        let writer = up.writer.clone();
                        let send_ok = {
                            let mut w = writer.lock().await;
                            w.send_binary(&cipher).await.is_ok()
                        };
                        if send_ok {
                            continue;
                        }
                        single_frame = vec![cipher.clone()];
                        &single_frame
                    }
                };

                if frames.is_empty() {
                    continue;
                }

                let mut sent_all = true;
                if splitter.is_some() {
                    let total: u64 = frames.iter().map(|f| f.len() as u64).sum();
                    metrics.add_bytes_in_handle(&dc_handle, total);
                    sess_in += total;
                    leg_in += total;
                    let writer = up.writer.clone();
                    let mut w = writer.lock().await;
                    if let Err(e) = w.send_binary_batch(frames).await {
                        metrics.log(
                            LogLevel::Info,
                            "bridge",
                            format!("DC{} WS write error: {e}", dc_key),
                        );
                        sent_all = false;
                    }
                } else {
                    sent_all = false;
                }
                if sent_all {
                    continue;
                }

                // The write failed: the leg is dead. Swap it and replay the
                // frames; MTProto de-duplicates by msg_id, so replaying on the
                // fresh connection is safe.
                let reason = SessionEnd::UpstreamSendError;
                let Some(plan) = redial.as_ref() else {
                    end = reason;
                    break;
                };
                record_leg_failure(plan, &up, leg_started.elapsed(), &metrics).await;
                if reconnects >= MAX_UPSTREAM_REDIALS {
                    end = reason;
                    break;
                }
                let leg_age = leg_started.elapsed();
                if leg_age < REDIAL_QUICK_DEATH_WINDOW {
                    quick_deaths += 1;
                    if quick_deaths >= MAX_CONSECUTIVE_QUICK_DEATHS {
                        end = reason;
                        break;
                    }
                    tokio::time::sleep(REDIAL_QUICK_DEATH_PAUSE).await;
                } else {
                    quick_deaths = 0;
                }
                let Some(leg) = redial_upstream(plan, proto_tag, dc_key, &metrics).await else {
                    end = reason;
                    break;
                };
                reconnects += 1;
                metrics.log(
                    LogLevel::Info,
                    "bridge",
                    format!(
                        "DC{} upstream write failed; re-dialled in place (#{reconnects}) after {:.1}s",
                        dc_key,
                        started.elapsed().as_secs_f64()
                    ),
                );
                up = leg;
                leg_started = Instant::now();
                leg_last_rx = Instant::now();
                leg_in = 0;
                leg_out = 0;
                let writer = up.writer.clone();
                let mut w = writer.lock().await;
                if w.send_binary_batch(frames).await.is_err() {
                    sent_all = false;
                }
                drop(w);
                if sent_all {
                    continue;
                }
                end = SessionEnd::UpstreamSendError;
                break;
            }

            msg = tokio::time::timeout(keepalive_interval, up.reader.recv_bytes(down_chunk)), if !need_redial => {
                match msg {
                    Ok(Ok(Some(mut data))) => {
                        if data.is_empty() {
                            continue;
                        }
                        metrics.add_bytes_out_handle(&dc_handle, data.len() as u64);
                        sess_out += data.len() as u64;
                        leg_out += data.len() as u64;
                        leg_last_rx = Instant::now();
                        if download.observe(data.len(), leg_last_rx) {
                            metrics.record_bulk(!counted_bulk, false, data.len());
                            counted_bulk = true;
                        }
                        up.dec.apply_keystream(&mut data);
                        if let Some(ref mut enc) = clt_enc {
                            enc.apply_keystream(&mut data);
                        }
                        if clt_write.write_all(&data).await.is_err()
                            || clt_write.flush().await.is_err()
                        {
                            end = SessionEnd::ClientWriteError;
                            break;
                        }
                    }
                    Ok(Ok(None)) => {
                        // Upstream said goodbye while the client is still here.
                        // Nothing is in flight, so keep the client and dial again
                        // lazily, when it actually sends something.
                        if let Some(plan) = redial.as_ref() {
                            record_leg_failure(plan, &up, leg_started.elapsed(), &metrics).await;
                        }
                        metrics.log(
                            LogLevel::Info,
                            "bridge",
                            format!(
                                "DC{} upstream closed after {:.1}s (in={}B out={}B, idle={:.1}s); re-dialling on the next client write",
                                dc_key,
                                leg_started.elapsed().as_secs_f64(),
                                leg_in,
                                leg_out,
                                leg_last_rx.elapsed().as_secs_f64()
                            ),
                        );
                        need_redial = true;
                        continue;
                    }
                    Ok(Err(e)) => {
                        if let Some(plan) = redial.as_ref() {
                            record_leg_failure(plan, &up, leg_started.elapsed(), &metrics).await;
                        }
                        metrics.log(
                            LogLevel::Info,
                            "bridge",
                            format!(
                                "DC{} upstream errored ({e}) after {:.1}s (in={}B out={}B, idle={:.1}s); re-dialling on the next client write",
                                dc_key,
                                leg_started.elapsed().as_secs_f64(),
                                leg_in,
                                leg_out,
                                leg_last_rx.elapsed().as_secs_f64()
                            ),
                        );
                        need_redial = true;
                        continue;
                    }
                    Err(_elapsed) => {
                        // Idle session: keep the upgrade alive instead of
                        // letting the tunnel reap it.
                        let writer = up.writer.clone();
                        let mut w = writer.lock().await;
                        let healthy = !w.is_closed() && w.send_ping(b"shum").await.is_ok();
                        drop(w);
                        if healthy {
                            continue;
                        }
                        let reason = SessionEnd::UpstreamError;
                        let Some(plan) = redial.as_ref() else {
                            end = reason;
                            break;
                        };
                        record_leg_failure(plan, &up, leg_started.elapsed(), &metrics).await;
                        if reconnects >= MAX_UPSTREAM_REDIALS {
                            end = reason;
                            break;
                        }
                        let Some(leg) = redial_upstream(plan, proto_tag, dc_key, &metrics).await else {
                            end = reason;
                            break;
                        };
                        reconnects += 1;
                        up = leg;
                        leg_started = Instant::now();
                        leg_last_rx = Instant::now();
                        leg_in = 0;
                        leg_out = 0;
                        continue;
                    }
                }
            }
        }
    }

    metrics.inc_session_close(end.counter_key());

    let elapsed = started.elapsed();
    if matches!(
        end,
        SessionEnd::UpstreamError | SessionEnd::UpstreamSendError
    ) {
        metrics.record_dc_error(dc_key);
        metrics.inc_errors();
        metrics.inc_session_errors();
        metrics.log(
            LogLevel::Info,
            "bridge",
            format!(
                "DC{} WS tunnel died ({}) after {:.1}s, in={}B out={}B, redials={}",
                dc_key,
                end.as_str(),
                elapsed.as_secs_f64(),
                sess_in,
                sess_out,
                reconnects
            ),
        );
        return Err(TgProxyError::WsProtocol(format!(
            "upstream session ended: {}",
            end.as_str()
        )));
    }

    metrics.log(
        LogLevel::Debug,
        "bridge",
        format!(
            "DC{} WS session ended ({}): {:.1}s, in={}B out={}B, redials={}",
            dc_key,
            end.as_str(),
            elapsed.as_secs_f64(),
            sess_in,
            sess_out,
            reconnects
        ),
    );
    Ok(())
}

async fn bridge_tcp_reencrypt<S>(
    ctx: ClientBridgeContext<S>,
    tg_tcp: TcpStream,
    mut tg_enc: Aes256Ctr,
    mut tg_dec: Aes256Ctr,
    dc_key: i16,
    metrics: Arc<TgProxyMetrics>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ClientBridgeContext {
        stream,
        initial_plain,
        mut clt_dec,
        mut clt_enc,
        ..
    } = ctx;

    let (mut clt_read, mut clt_write) = tokio::io::split(stream);
    let (mut tg_read, mut tg_write) = tg_tcp.into_split();

    let dc_handle = metrics.dc_handle(dc_key);

    if !initial_plain.is_empty() {
        let mut up = initial_plain;
        tg_enc.apply_keystream(&mut up);
        metrics.add_bytes_in_handle(&dc_handle, up.len() as u64);
        tg_write.write_all(&up).await?;
    }

    const TCP_BRIDGE_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
    let m_up = metrics.clone();
    let h_up = dc_handle.clone();
    let mut up_task = tokio::spawn(async move {
        let mut buf = vec![0u8; BRIDGE_BUF_SIZE];
        loop {
            let n = tokio::time::timeout(TCP_BRIDGE_IDLE_TIMEOUT, clt_read.read(&mut buf))
                .await
                .map_err(|_| TgProxyError::Timeout)??;
            if n == 0 {
                let _ = tg_write.shutdown().await;
                return Ok::<(), TgProxyError>(());
            }
            let chunk = &mut buf[..n];
            if let Some(ref mut dec) = clt_dec {
                dec.apply_keystream(chunk);
            }
            tg_enc.apply_keystream(chunk);
            m_up.add_bytes_in_handle(&h_up, n as u64);
            tg_write.write_all(chunk).await?;
        }
    });

    let m_down = metrics.clone();
    let mut down_task = tokio::spawn(async move {
        let mut buf = vec![0u8; BRIDGE_BUF_SIZE];
        loop {
            let n = tokio::time::timeout(TCP_BRIDGE_IDLE_TIMEOUT, tg_read.read(&mut buf))
                .await
                .map_err(|_| TgProxyError::Timeout)??;
            if n == 0 {
                let _ = clt_write.shutdown().await;
                return Ok::<(), TgProxyError>(());
            }
            let chunk = &mut buf[..n];
            tg_dec.apply_keystream(chunk);
            if let Some(ref mut enc) = clt_enc {
                enc.apply_keystream(chunk);
            }
            m_down.add_bytes_out_handle(&dc_handle, n as u64);
            clt_write.write_all(chunk).await?;
            clt_write.flush().await?;
        }
    });

    let err: Option<TgProxyError> = tokio::select! {
        res_up = &mut up_task => {
            match res_up {
                Ok(Err(e)) => {
                    down_task.abort();
                    Some(e)
                }
                _ => {
                    match tokio::time::timeout(CLIENT_EOF_DRAIN, &mut down_task).await {
                        Ok(Ok(Err(e))) => Some(e),
                        Ok(_) => None,
                        Err(_) => {
                            down_task.abort();
                            None
                        }
                    }
                }
            }
        }
        res_down = &mut down_task => {
            up_task.abort();
            match res_down {
                Ok(Err(e)) => Some(e),
                _ => None,
            }
        }
    };
    if let Some(e) = err {
        metrics.record_dc_error(dc_key);
        metrics.inc_errors();
        metrics.inc_session_errors();
        return Err(e);
    }
    Ok(())
}

enum CfH2Outcome {
    FallbackAllowed(TgProxyError),
    CompletedWithError,
}

#[derive(Clone)]
struct ReplayPacket {
    body: Vec<u8>,
    attempts: usize,
    created_at: Instant,
    last_sent_at: Instant,
}

struct InFlightGuard(Arc<AtomicUsize>);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

// Keep the reservation until the response is written, including time queued
// behind an earlier sequence number. Cancellation drops it automatically.
struct Reply {
    packet: Vec<u8>,
    _permit: tokio::sync::OwnedSemaphorePermit,
    first: Duration,
    ready: Instant,
}
type H2TaskOutput = (u64, Bytes, String, Duration, Result<Reply>);

struct CfH2Session<'a, S> {
    tm: &'a Arc<TransportManager>,
    metrics: &'a Arc<TgProxyMetrics>,
    dc_handle: DcCounterHandle,
    ctx: &'a mut ClientBridgeContext<S>,
    profile: MediaBoostProfile,
    lanes: Vec<H2Lane>,
    lane_cursor: usize,
    last_lane_topup: Instant,
    multi_domain: bool,
    sent_any_reply_to_client: bool,
    uncommitted_plain: Vec<u8>,
    can_replay_initial: bool,
    recycled: Vec<Vec<u8>>,
    channel_requests: usize,
    channel_bytes: usize,
    reorder: BTreeMap<u64, Reply>,
    reorder_blocked_since: Option<Instant>,
    next_dispatch_seq: u64,
    next_write_seq: u64,
    replay_history: HashMap<[u8; 8], VecDeque<ReplayPacket>>,
    replay_total_bytes: usize,
    channel_replay_times: VecDeque<Instant>,
    last_client_activity: Instant,
    last_reply_at: Option<Instant>,
}

impl<'a, S> CfH2Session<'a, S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn fail_outcome(&mut self, e: TgProxyError) -> CfH2Outcome {
        if self.sent_any_reply_to_client || !self.can_replay_initial {
            CfH2Outcome::CompletedWithError
        } else {
            self.ctx.initial_plain = std::mem::take(&mut self.uncommitted_plain);
            CfH2Outcome::FallbackAllowed(e)
        }
    }

    fn prune_replay_history(&mut self, now: Instant) {
        self.replay_history.retain(|_, queue| {
            while let Some(front) = queue.front() {
                if now.duration_since(front.created_at) > REPLAY_MAX_AGE {
                    if let Some(old) = queue.pop_front() {
                        self.replay_total_bytes =
                            self.replay_total_bytes.saturating_sub(old.body.len());
                    }
                } else {
                    break;
                }
            }
            !queue.is_empty()
        });
    }

    fn record_replay_packet(&mut self, body: &[u8], now: Instant) {
        if body.len() < 24 || body[0..8] == [0u8; 8] || body.len() > REPLAY_HISTORY_BYTES {
            return;
        }
        self.prune_replay_history(now);

        let mut auth_key_id = [0u8; 8];
        auth_key_id.copy_from_slice(&body[0..8]);

        {
            let queue = self.replay_history.entry(auth_key_id).or_default();
            while queue.len() >= REPLAY_HISTORY_PACKETS {
                if let Some(old) = queue.pop_front() {
                    self.replay_total_bytes =
                        self.replay_total_bytes.saturating_sub(old.body.len());
                } else {
                    break;
                }
            }
        }

        while self.replay_total_bytes.saturating_add(body.len()) > REPLAY_HISTORY_BYTES {
            let oldest_key = self
                .replay_history
                .iter()
                .filter_map(|(k, q)| q.front().map(|p| (*k, p.created_at)))
                .min_by_key(|(_, ts)| *ts)
                .map(|(k, _)| k);
            let Some(k) = oldest_key else {
                break;
            };
            if let Some(q) = self.replay_history.get_mut(&k) {
                if let Some(old) = q.pop_front() {
                    self.replay_total_bytes =
                        self.replay_total_bytes.saturating_sub(old.body.len());
                }
                if q.is_empty() {
                    self.replay_history.remove(&k);
                }
            }
        }

        let queue = self.replay_history.entry(auth_key_id).or_default();
        self.replay_total_bytes += body.len();
        queue.push_back(ReplayPacket {
            body: body.to_vec(),
            attempts: 1,
            created_at: now,
            last_sent_at: now,
        });
    }

    fn has_pending_replays(&self, now: Instant) -> bool {
        let active_slots = self
            .channel_replay_times
            .iter()
            .filter(|t| now.duration_since(**t) < REPLAY_SLOT_SECONDS)
            .count();
        if active_slots >= MAX_CHANNEL_REPLAYS {
            return false;
        }
        self.replay_history.values().any(|q| {
            q.iter().any(|p| {
                p.attempts > 0
                    && p.attempts < REPLAY_MAX_ATTEMPTS
                    && now.duration_since(p.created_at) <= REPLAY_MAX_AGE
            })
        })
    }

    fn next_due_replay(&mut self, now: Instant) -> Option<(Vec<u8>, usize)> {
        self.prune_replay_history(now);
        while let Some(&front) = self.channel_replay_times.front() {
            if now.duration_since(front) >= REPLAY_SLOT_SECONDS {
                self.channel_replay_times.pop_front();
            } else {
                break;
            }
        }
        if self.channel_replay_times.len() >= MAX_CHANNEL_REPLAYS {
            return None;
        }
        if now.duration_since(self.last_client_activity) < REPLAY_IDLE_SECONDS {
            return None;
        }
        if self
            .last_reply_at
            .is_some_and(|t| now.duration_since(t) < REPLAY_IDLE_SECONDS)
        {
            return None;
        }

        let mut best: Option<([u8; 8], usize, Instant)> = None;
        for (ak, q) in &self.replay_history {
            for (idx, p) in q.iter().enumerate() {
                if p.attempts == 0 || p.attempts >= REPLAY_MAX_ATTEMPTS {
                    continue;
                }
                if now.duration_since(p.created_at) > REPLAY_MAX_AGE {
                    continue;
                }
                let elapsed_since_send = now.duration_since(p.last_sent_at);
                let overdue = if p.attempts == 1 {
                    elapsed_since_send >= REPLAY_IDLE_SECONDS
                        || now.duration_since(p.created_at) >= REPLAY_REQUEST_SECONDS
                } else {
                    elapsed_since_send >= REPLAY_RETRY_SECONDS
                };
                if overdue && best.is_none_or(|(_, _, ts)| p.created_at < ts) {
                    best = Some((*ak, idx, p.created_at));
                }
            }
        }

        let (ak, idx, _) = best?;
        let item = self.replay_history.get_mut(&ak)?.get_mut(idx)?;
        item.attempts += 1;
        item.last_sent_at = now;
        self.channel_replay_times.push_back(now);
        Some((item.body.clone(), item.attempts))
    }

    async fn select_lane_for(&mut self, incoming_bytes: usize) -> std::result::Result<H2Lane, CfH2Outcome> {
        self.lanes.retain(|l| !l.is_exhausted());
        let target_lanes = self.profile.h2_lanes_per_dc.max(1);
        if self.multi_domain
            && self.lanes.len() < target_lanes
            && (self.lanes.is_empty()
                || self.last_lane_topup.elapsed() >= Duration::from_secs(2))
        {
            self.last_lane_topup = Instant::now();
            let fresh = self.tm.cached_h2_lanes(self.ctx.dc.dc_id, target_lanes).await;
            for cand in fresh {
                if self.lanes.len() >= target_lanes {
                    break;
                }
                if !self.lanes.iter().any(|l| l.host == cand.host) {
                    self.lanes.push(cand);
                }
            }
        }
        if self.lanes.is_empty()
            || self.channel_requests >= self.profile.h2_channel_requests
            || self.channel_bytes.saturating_add(incoming_bytes) > self.profile.h2_channel_bytes
        {
            self.lanes = match self
                .tm
                .acquire_h2_lanes(self.ctx.dc.dc_id, target_lanes)
                .await
            {
                Ok(l) if !l.is_empty() => l,
                Ok(_) => return Err(self.fail_outcome(TgProxyError::H2("no H2 lanes available".into()))),
                Err(e) => return Err(self.fail_outcome(e)),
            };
            self.channel_requests = 0;
            self.channel_bytes = 0;
            self.lane_cursor = 0;
        }

        let len = self.lanes.len();
        let start = self.lane_cursor % len;
        let mut best_idx = start;
        let mut best_inflight = self.lanes[start].in_flight_count();
        for offset in 1..len {
            let idx = (start + offset) % len;
            let inflight = self.lanes[idx].in_flight_count();
            if inflight < best_inflight {
                best_inflight = inflight;
                best_idx = idx;
            }
        }
        self.lane_cursor = (best_idx + 1) % len;
        Ok(self.lanes[best_idx].clone())
    }

    async fn invalidate_and_remove_lane(&mut self, host: &str, cooldown: bool) {
        self.lanes.retain(|l| l.host != host);
        self.tm.invalidate_h2_lane(host, cooldown).await;
        if self.lanes.is_empty() {
            if let Ok(fresh) = self
                .tm
                .acquire_h2_lanes(self.ctx.dc.dc_id, self.profile.h2_lanes_per_dc)
                .await
            {
                self.lanes = fresh;
                self.lane_cursor = 0;
            }
        }
    }

    async fn handle_mtproto_code(&mut self, code: i32) -> CfH2Outcome {
        let code_bytes = code.to_le_bytes();
        if let Ok(mut framed) = encode_mtproto_reply(&code_bytes, self.ctx.proto_tag) {
            if let Some(ref mut enc) = self.ctx.clt_enc {
                enc.apply_keystream(&mut framed);
            }
            let _ = self.ctx.stream.write_all(&framed).await;
            let _ = self.ctx.stream.flush().await;
        }
        let _ = self.ctx.stream.shutdown().await;
        CfH2Outcome::CompletedWithError
    }

    fn acknowledge_reply(&mut self, reply_bytes: &[u8]) {
        if reply_bytes.len() >= 24 {
            if let Ok(ak) = <[u8; 8]>::try_from(&reply_bytes[..8]) {
                if let Some(q) = self.replay_history.get_mut(&ak) {
                    for item in q.iter_mut() {
                        item.attempts = 0;
                    }
                }
            }
        }
    }

    async fn write_reply(&mut self, mut reply: Reply) -> std::result::Result<(), CfH2Outcome> {
        self.metrics
            .record_h2_timing(reply.first, reply.ready.elapsed());
        let len = reply.packet.len() - 4;
        if len == 0 {
            return Ok(());
        }
        let start = frame_reply(&mut reply.packet, self.ctx.proto_tag)
            .map_err(|_| CfH2Outcome::CompletedWithError)?;
        let frame = &mut reply.packet[start..];
        if let Some(ref mut enc) = self.ctx.clt_enc {
            enc.apply_keystream(frame);
        }
        self.ctx
            .stream
            .write_all(frame)
            .await
            .map_err(|_| CfH2Outcome::CompletedWithError)?;
        self.metrics
            .add_bytes_out_handle(&self.dc_handle, len as u64);
        if !self.sent_any_reply_to_client {
            self.sent_any_reply_to_client = true;
            self.uncommitted_plain = Vec::new();
        }
        // Reuse ordinary responses only. Do not retain large transfers per connection.
        if self.recycled.len() < 2 && reply.packet.capacity() <= 65536 + 32 {
            self.recycled.push(reply.packet);
        }
        self.last_reply_at = Some(Instant::now());
        Ok(())
    }

    async fn deliver_reply(
        &mut self,
        seq: u64,
        reply: Reply,
    ) -> std::result::Result<(), CfH2Outcome> {
        if reply.packet.len() > 4 {
            self.acknowledge_reply(&reply.packet[4..]);
        }
        if seq <= self.next_write_seq {
            if seq == self.next_write_seq {
                self.next_write_seq += 1;
            }
            self.write_reply(reply).await?;
            if self.reorder.is_empty() {
                return self
                    .ctx
                    .stream
                    .flush()
                    .await
                    .map_err(|_| CfH2Outcome::CompletedWithError);
            }
            return self.flush_ready_replies(false, true).await;
        }
        self.reorder.insert(seq, reply);
        self.flush_ready_replies(false, false).await
    }

    async fn flush_ready_replies(
        &mut self,
        drain: bool,
        mut wrote: bool,
    ) -> std::result::Result<(), CfH2Outcome> {
        while let Some(reply) = self.reorder.remove(&self.next_write_seq) {
            self.next_write_seq += 1;
            self.write_reply(reply).await?;
            wrote = true;
        }
        if self.reorder.is_empty() {
            self.reorder_blocked_since = None;
        } else {
            let since = *self.reorder_blocked_since.get_or_insert_with(Instant::now);
            if drain || since.elapsed() >= REORDER_HOL_BYPASS_TIMEOUT {
                while let Some((seq, reply)) = self.reorder.pop_first() {
                    self.next_write_seq = seq + 1;
                    self.write_reply(reply).await?;
                    wrote = true;
                }
                self.reorder_blocked_since = None;
            }
        }
        if wrote {
            self.ctx
                .stream
                .flush()
                .await
                .map_err(|_| CfH2Outcome::CompletedWithError)?;
        }
        Ok(())
    }

    async fn spawn_post(
        &mut self,
        set: &mut tokio::task::JoinSet<H2TaskOutput>,
        seq: u64,
        body: Bytes,
        count_metrics: bool,
    ) -> std::result::Result<(), CfH2Outcome> {
        let lane = self.select_lane_for(body.len()).await?;
        if count_metrics {
            self.metrics
                .add_bytes_in_handle(&self.dc_handle, body.len() as u64);
            self.channel_requests += 1;
            self.channel_bytes += body.len();
        }
        self.metrics.inc_h2_requests();
        lane.in_flight.fetch_add(1, Ordering::Relaxed);
        let buffer = self.recycled.pop().unwrap_or_default();
        let slots = self.tm.governor.slots.clone();
        set.spawn(async move {
            let _guard = InFlightGuard(lane.in_flight.clone());
            let host = lane.host.clone();
            // Wait in the worker, never in the loop that drains completed replies.
            let permit = slots
                .acquire_owned()
                .await
                .expect("reply budget lives with the proxy");
            let started = Instant::now();
            let res = send_h2_post(&lane, body.clone(), permit, buffer).await;
            (seq, body, host, started.elapsed(), res)
        });
        Ok(())
    }
}

async fn bridge_cf_h2_with_lanes<S>(
    tm: &Arc<TransportManager>,
    metrics: &Arc<TgProxyMetrics>,
    ctx: &mut ClientBridgeContext<S>,
    dc_key: i16,
    initial_lanes: Option<Vec<H2Lane>>,
) -> std::result::Result<(), CfH2Outcome>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let profile = tm.governor.profile();
    let lanes = match initial_lanes {
        Some(l) if !l.is_empty() => l,
        _ => tm
            .acquire_h2_lanes(ctx.dc.dc_id, profile.h2_lanes_per_dc)
            .await
            .map_err(CfH2Outcome::FallbackAllowed)?,
    };
    let multi_domain = tm.h2_candidate_count(ctx.dc.dc_id).await > 1;
    let first_hosts: Vec<&str> = lanes.iter().map(|l| l.host.as_str()).collect();

    metrics.inc_cf_h2();
    metrics.log(
        LogLevel::Info,
        "cf_h2",
        format!(
            "DC{} media bridged via CF H2 ({}, lanes={})",
            ctx.dc.dc_id,
            first_hosts.join(","),
            lanes.len()
        ),
    );

    let uncommitted_plain = std::mem::take(&mut ctx.initial_plain);
    let mut plain_buf = BytesMut::from(uncommitted_plain.as_slice());
    let mut saw_eof = false;

    let mut session = CfH2Session {
        tm,
        metrics,
        dc_handle: metrics.dc_handle(dc_key),
        ctx,
        profile,
        lanes,
        lane_cursor: 0,
        last_lane_topup: Instant::now(),
        multi_domain,
        sent_any_reply_to_client: false,
        uncommitted_plain,
        can_replay_initial: true,
        recycled: Vec::new(),
        channel_requests: 0,
        channel_bytes: 0,
        reorder: BTreeMap::new(),
        reorder_blocked_since: None,
        next_dispatch_seq: 0,
        next_write_seq: 0,
        replay_history: HashMap::new(),
        replay_total_bytes: 0,
        channel_replay_times: VecDeque::new(),
        last_client_activity: Instant::now(),
        last_reply_at: None,
    };

    let mut h2_tasks: tokio::task::JoinSet<H2TaskOutput> = tokio::task::JoinSet::new();
    let mut seq_retries: HashMap<u64, usize> = HashMap::new();

    loop {
        let pipeline_depth = tm.governor.depth();
        let capacity =
            pipeline_depth.min((h2_tasks.len() + tm.governor.slots.available_permits()).max(1));
        while h2_tasks.len() + session.reorder.len() < capacity {
            let Some((body, consumed)) = (match h2_packet(&plain_buf, session.ctx.proto_tag) {
                Ok(v) => v,
                Err(e) => {
                    h2_tasks.abort_all();
                    return Err(session.fail_outcome(e));
                }
            }) else {
                break;
            };
            let body = plain_buf.split_to(consumed).freeze().slice(body);
            let now = Instant::now();
            session.last_client_activity = now;
            session.record_replay_packet(&body, now);
            let seq = session.next_dispatch_seq;
            session.next_dispatch_seq += 1;
            if let Err(outcome) = session.spawn_post(&mut h2_tasks, seq, body, true).await {
                h2_tasks.abort_all();
                return Err(outcome);
            }
        }

        let now = Instant::now();
        let has_replays = session.has_pending_replays(now);
        if saw_eof && h2_tasks.is_empty() && !has_replays {
            session.flush_ready_replies(true, false).await?;
            let _ = session.ctx.stream.shutdown().await;
            return Ok(());
        }

        if saw_eof && h2_tasks.is_empty() {
            tokio::time::sleep(REPLAY_CHECK_SECONDS).await;
            if let Err(outcome) = session.flush_ready_replies(false, false).await {
                h2_tasks.abort_all();
                return Err(outcome);
            }
            if let Some((replay_body, attempt_num)) = session.next_due_replay(Instant::now()) {
                session.metrics.log(
                    LogLevel::Debug,
                    "cf_h2",
                    format!(
                        "DC{} CF H2 replaying stalled packet (attempt {}/{})",
                        session.ctx.dc.dc_id, attempt_num, REPLAY_MAX_ATTEMPTS
                    ),
                );
                let seq = session.next_dispatch_seq;
                session.next_dispatch_seq += 1;
                if let Err(outcome) = session
                    .spawn_post(&mut h2_tasks, seq, Bytes::from(replay_body), true)
                    .await
                {
                    h2_tasks.abort_all();
                    return Err(outcome);
                }
            }
            continue;
        }

        let hol_deadline = session
            .reorder_blocked_since
            .map(|t| tokio::time::Instant::from_std(t + REORDER_HOL_BYPASS_TIMEOUT));

        let old_len = plain_buf.len();
        tokio::select! {
            biased;
            Some(joined) = h2_tasks.join_next(), if !h2_tasks.is_empty() => {
                let Ok((seq, body, host, elapsed, res)) = joined else {
                    continue;
                };
                match res {
                    Ok(reply_bytes) => {
                        seq_retries.remove(&seq);
                        session.tm.record_cf_domain_rtt(&host, elapsed);
                        if let Err(outcome) = session.deliver_reply(seq, reply_bytes).await {
                            h2_tasks.abort_all();
                            return Err(outcome);
                        }
                    }
                    Err(TgProxyError::MtprotoCode(code)) => {
                        h2_tasks.abort_all();
                        return Err(session.handle_mtproto_code(code).await);
                    }
                    Err(e) => {
                        session.metrics.inc_h2_errors();
                        let next_attempt = seq_retries.get(&seq).copied().unwrap_or(1) + 1;
                        session.metrics.log(
                            LogLevel::Info,
                            "cf_h2",
                            format!(
                                "DC{} H2 POST error on {host} seq={seq} (attempt {next_attempt}, {:.1}s, {}B): {e}",
                                session.ctx.dc.dc_id,
                                elapsed.as_secs_f64(),
                                body.len()
                            ),
                        );
                        let cooldown = session.multi_domain || next_attempt > REPLAY_MAX_ATTEMPTS;
                        session.invalidate_and_remove_lane(&host, cooldown).await;
                        if next_attempt <= REPLAY_MAX_ATTEMPTS {
                            seq_retries.insert(seq, next_attempt);
                            if let Err(outcome) = session
                                .spawn_post(&mut h2_tasks, seq, body, false)
                                .await
                            {
                                h2_tasks.abort_all();
                                return Err(outcome);
                            }
                        } else {
                            h2_tasks.abort_all();
                            return Err(session.fail_outcome(e));
                        }
                    }
                }
            }
            _ = async {
                if let Some(dl) = hol_deadline {
                    tokio::time::sleep_until(dl).await;
                }
            }, if hol_deadline.is_some() => {
                if let Err(outcome) = session.flush_ready_replies(false, false).await {
                    h2_tasks.abort_all();
                    return Err(outcome);
                }
            }
            read_event = async {
                // Read directly into the packet assembler. Leave incomplete frames in place.
                if plain_buf.capacity() == old_len {
                    plain_buf.reserve(if old_len == 0 { BRIDGE_BUF_SIZE } else { BRIDGE_BUF_SIZE_MEDIA });
                }
                let mut stream = (&mut session.ctx.stream).take(BRIDGE_BUF_SIZE_MEDIA as u64);
                let read = stream.read_buf(&mut plain_buf);
                if has_replays {
                    tokio::time::timeout(REPLAY_CHECK_SECONDS, read).await.ok()
                } else {
                    Some(read.await)
                }
            }, if !saw_eof && h2_tasks.len() + session.reorder.len() < capacity => {
                match read_event {
                    Some(Ok(0)) => {
                        saw_eof = true;
                    }
                    Some(Ok(n)) => {
                        let chunk = &mut plain_buf[old_len..old_len+n];
                        if let Some(ref mut dec) = session.ctx.clt_dec {
                            dec.apply_keystream(chunk);
                        }
                        if !session.sent_any_reply_to_client && session.can_replay_initial {
                            if session.uncommitted_plain.len() + n <= MAX_H2_PACKET_LEN + 1024 {
                                session.uncommitted_plain.extend_from_slice(chunk);
                            } else {
                                // A fallback must never send a partial prefix.
                                session.uncommitted_plain = Vec::new();
                                session.can_replay_initial = false;
                            }
                        }
                        session.last_client_activity = Instant::now();
                    }
                    Some(Err(_)) => {
                        h2_tasks.abort_all();
                        return Err(CfH2Outcome::CompletedWithError);
                    }
                    None => {
                        if let Some((replay_body, attempt_num)) =
                            session.next_due_replay(Instant::now())
                        {
                            session.metrics.log(
                                LogLevel::Debug,
                                "cf_h2",
                                format!(
                                    "DC{} CF H2 replaying stalled packet (attempt {}/{})",
                                    session.ctx.dc.dc_id, attempt_num, REPLAY_MAX_ATTEMPTS
                                ),
                            );
                            let seq = session.next_dispatch_seq;
                            session.next_dispatch_seq += 1;
                            if let Err(outcome) = session
                                .spawn_post(&mut h2_tasks, seq, Bytes::from(replay_body), true)
                                .await
                            {
                                h2_tasks.abort_all();
                                return Err(outcome);
                            }
                        }
                    }
                }
            }
        }
    }
}

async fn send_h2_post(
    lane: &H2Lane,
    payload: Bytes,
    permit: tokio::sync::OwnedSemaphorePermit,
    mut out: Vec<u8>,
) -> Result<Reply> {
    let start = Instant::now();
    let sender = lane.sender.clone();
    tokio::time::timeout(H2_REQUEST_TIMEOUT, async {
        let mut sender = sender
            .ready()
            .await
            .map_err(|e| TgProxyError::H2(format!("h2 sender not ready: {e}")))?;

        let req = Request::builder()
            .method(Method::POST)
            .uri(lane.api_uri.clone())
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::ACCEPT_ENCODING, "identity")
            .body(())
            .map_err(|e| TgProxyError::H2(e.to_string()))?;

        let payload_len = payload.len();
        let (resp_fut, mut send_stream) = sender
            .send_request(req, payload.is_empty())
            .map_err(|e| TgProxyError::H2(format!("h2 send_request failed: {e}")))?;

        if !payload.is_empty() {
            send_stream
                .send_data(payload, true)
                .map_err(|e| TgProxyError::H2(format!("h2 send_data failed: {e}")))?;
        }

        lane.request_count.fetch_add(1, Ordering::Relaxed);
        lane.bytes_sent
            .fetch_add(payload_len as u64, Ordering::Relaxed);

        let resp = resp_fut
            .await
            .map_err(|e| TgProxyError::H2(format!("h2 response await failed: {e}")))?;
        let first = start.elapsed();
        let status = resp.status();

        if matches!(status.as_u16(), 403 | 404 | 429 | 444) {
            return Err(TgProxyError::MtprotoCode(-(status.as_u16() as i32)));
        }

        let is_html = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("text/html"));
        if is_html {
            return Err(TgProxyError::H2(
                "CF H2 returned text/html error page".into(),
            ));
        }

        let mut body_stream = resp.into_body();
        // Keep space for the transport header. Larger replies cannot be framed.
        out.clear();
        out.resize(4, 0);
        while let Some(chunk_res) = body_stream.data().await {
            let chunk =
                chunk_res.map_err(|e| TgProxyError::H2(format!("h2 body read failed: {e}")))?;
            let _ = body_stream.flow_control().release_capacity(chunk.len());
            if (out.len() - 4).saturating_add(chunk.len()) > MAX_H2_PACKET_LEN {
                return Err(TgProxyError::H2(
                    "CF H2 response exceeded max reply bytes".into(),
                ));
            }
            let needed = out.len() + chunk.len() + 3;
            if needed > out.capacity() {
                let cap = needed
                    .max(out.capacity() * 2)
                    .max(32768 + 7)
                    .min(MAX_H2_PACKET_LEN + 7);
                out.reserve_exact(cap - out.len());
            }
            out.extend_from_slice(&chunk);
        }

        lane.bytes_recv
            .fetch_add((out.len() - 4) as u64, Ordering::Relaxed);

        if status != StatusCode::OK {
            return Err(TgProxyError::H2(format!(
                "CF H2 unexpected HTTP status {}",
                status.as_u16()
            )));
        }

        if out.len() == 8 {
            let code = i32::from_le_bytes([out[4], out[5], out[6], out[7]]);
            if code < 0 {
                return Err(TgProxyError::MtprotoCode(code));
            }
        }

        if !out.is_empty() && out.len() % 4 != 0 {
            return Err(TgProxyError::H2(format!(
                "CF H2 unaligned reply length {}",
                out.len()
            )));
        }

        Ok(Reply {
            packet: out,
            _permit: permit,
            first,
            ready: Instant::now(),
        })
    })
    .await
    .map_err(|_| TgProxyError::Timeout)?
}
