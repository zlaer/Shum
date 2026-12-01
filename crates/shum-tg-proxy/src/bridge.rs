use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use aes::cipher::StreamCipher;
use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::{Result, TgProxyError};
use crate::metrics::{LogLevel, TgProxyMetrics};
use crate::mtproto::{
    Aes256Ctr, DecodedDc, MsgSplitter, ProtoTag, build_relay_init, encode_mtproto_reply,
    pop_h2_packet,
};
use crate::transport::{
    H2_MAX_CHANNEL_BYTES, H2_MAX_CHANNEL_REQUESTS, H2_MAX_LANE_REPLY_BYTES, H2_REQUEST_TIMEOUT,
    H2Lane, PoolKey, TransportManager,
};
use crate::ws_client::{RawWebSocket, WsReader, WsWriter};

const BRIDGE_BUF_SIZE: usize = 65_536;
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
const WS_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);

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

    // Tier 1: Direct WsPool + Domain Fronting
    //
    // A pooled socket can already be dead (Cloudflare/ISP drop idle WS), in
    // which case the first frame write fails. Retry once with a freshly dialled
    // connection so the session stays on the fastest tier instead of dropping
    // to a slower or blocked one, which the client renders as a reconnect blip.
    let mut ws_attempt = tm.acquire_ws(key).await.map(|(ws, fronted)| (ws, fronted, false));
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
                fronted,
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
    if tm.should_try_cf_h2(ctx.dc.is_media, ctx.dc.is_test_dc) {
        match bridge_cf_h2(&tm, &metrics, &mut ctx, dc_key).await {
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
    if !ctx.dc.is_test_dc {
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
    /// True when the leg used the fronted SNI variant.
    fronted: bool,
}

impl UpstreamLeg {
    fn new(ws: RawWebSocket, enc: Aes256Ctr, dec: Aes256Ctr, fronted: bool) -> Self {
        let (reader, writer) = ws.split();
        Self {
            reader,
            writer,
            enc,
            dec,
            fronted,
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
    async fn dial(&self) -> Option<(RawWebSocket, bool)> {
        if !self.tm.ws_tier_benched() {
            if let Some((ws, fronted)) = self.tm.acquire_ws(self.key).await {
                return Some((ws, fronted));
            }
            if let Ok((ws, fronted)) = self.tm.connect_ws_fresh(self.key).await {
                return Some((ws, fronted));
            }
        }
        if self.is_test_dc {
            return None;
        }
        self.tm
            .connect_cf_ws(self.dc_id)
            .await
            .map(|(ws, _)| (ws, false))
    }
}

/// Re-sends the last frames the client pushed into the dying leg.
///
/// A swap keeps the client socket, so the app cannot tell that a request it
/// already sent was lost with the old transport - it only notices when its RPC
/// timeout expires, which is exactly the "stuck on Updating..." a mobile client
/// reports. Replaying the same msg_ids on the fresh connection lets the DC
/// answer from its duplicate-response cache instead.
async fn replay_on_new_leg(
    leg: &mut UpstreamLeg,
    frames: &VecDeque<Vec<u8>>,
    metrics: &TgProxyMetrics,
    dc_key: i16,
) {
    if frames.is_empty() {
        return;
    }
    let writer = leg.writer.clone();
    let mut w = writer.lock().await;
    let mut sent = 0usize;
    for plain in frames {
        let mut buf = plain.clone();
        leg.enc.apply_keystream(&mut buf);
        if w.send_binary(&buf).await.is_err() {
            break;
        }
        sent += 1;
    }
    drop(w);
    if sent > 0 {
        metrics.log(
            LogLevel::Info,
            "bridge",
            format!("DC{dc_key} replayed {sent} frame(s) on the new upstream leg"),
        );
    }
}

/// Replaces a dead upstream leg: new transport, new relay init, same client.
async fn redial_upstream(
    plan: &RedialPlan,
    proto_tag: ProtoTag,
    dc_key: i16,
    metrics: &TgProxyMetrics,
) -> Option<UpstreamLeg> {
    let (ws, fronted) = plan.dial().await?;
    let (relay_init, enc, dec) = build_relay_init(proto_tag, dc_key);
    let leg = UpstreamLeg::new(ws, enc, dec, fronted);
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

async fn bridge_ws_session<S>(
    ctx: ClientBridgeContext<S>,
    ws: RawWebSocket,
    tg_enc: Aes256Ctr,
    tg_dec: Aes256Ctr,
    mut splitter: Option<MsgSplitter>,
    dc_key: i16,
    metrics: Arc<TgProxyMetrics>,
    // Dial variant of the initial leg, for session-outcome feedback.
    fronted: bool,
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
    let mut up = UpstreamLeg::new(ws, tg_enc, tg_dec, fronted);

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
        for f in frames {
            metrics.add_bytes_in(Some(dc_key), f.len() as u64);
            if w.send_binary(&f).await.is_err() {
                return Err(TgProxyError::WsProtocol("relay init failed".into()));
            }
        }
    }

    let started = Instant::now();
    let mut leg_started = Instant::now();
    let mut reconnects = 0usize;
    let mut quick_deaths = 0usize;
    let mut sess_in = 0u64;
    let mut sess_out = 0u64;
    let mut cbuf = vec![0u8; BRIDGE_BUF_SIZE];
    // Plaintext of the frames pushed into the current leg, so they can be
    // re-encrypted and replayed when that leg dies.
    let mut plain_tail: Vec<u8> = Vec::new();
    let mut leg_frames: VecDeque<Vec<u8>> = VecDeque::new();
    let mut leg_frame_bytes = 0usize;
    let keepalive_interval = ws_keepalive_interval();
    let mut end = SessionEnd::ClientEof;

    loop {
        tokio::select! {
            biased;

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
                            metrics.add_bytes_in(Some(dc_key), tail.len() as u64);
                            sess_in += tail.len() as u64;
                            let writer = up.writer.clone();
                            let mut w = writer.lock().await;
                            let _ = w.send_binary(&tail).await;
                        }
                    }
                    up.close(1000).await;
                    let deadline = tokio::time::Instant::now() + CLIENT_EOF_DRAIN;
                    loop {
                        let next = tokio::time::timeout_at(deadline, up.reader.recv_message()).await;
                        match next {
                            Ok(Ok(Some(mut data))) => {
                                if data.is_empty() {
                                    continue;
                                }
                                metrics.add_bytes_out(Some(dc_key), data.len() as u64);
                                sess_out += data.len() as u64;
                                up.dec.apply_keystream(&mut data);
                                if let Some(ref mut enc) = clt_enc {
                                    enc.apply_keystream(&mut data);
                                }
                                if clt_write.write_all(&data).await.is_err() {
                                    break;
                                }
                                let _ = clt_write.flush().await;
                            }
                            _ => break,
                        }
                    }
                    end = SessionEnd::ClientEof;
                    break;
                }

                let mut plain = cbuf[..n].to_vec();
                if let Some(ref mut dec) = clt_dec {
                    dec.apply_keystream(&mut plain);
                }

                plain_tail.extend_from_slice(&plain);
                let mut cipher = plain.clone();
                up.enc.apply_keystream(&mut cipher);

                let frames = match splitter {
                    Some(ref mut sp) => match sp.feed(&cipher, &plain) {
                        Ok(frames) => frames,
                        Err(_) => {
                            up.close(1002).await;
                            end = SessionEnd::ClientReadError;
                            break;
                        }
                    },
                    None => vec![cipher],
                };

                if frames.is_empty() {
                    continue;
                }

                // Keep the tail of the client stream in frame granularity.
                for frame in &frames {
                    let take = frame.len().min(plain_tail.len());
                    if take == 0 {
                        continue;
                    }
                    leg_frames.push_back(plain_tail[..take].to_vec());
                    leg_frame_bytes += take;
                    plain_tail.drain(..take);
                    while leg_frames.len() > REPLAY_HISTORY_PACKETS
                        || leg_frame_bytes > REPLAY_HISTORY_BYTES
                    {
                        match leg_frames.pop_front() {
                            Some(dropped) => leg_frame_bytes -= dropped.len(),
                            None => break,
                        }
                    }
                }

                let mut sent_all = true;
                {
                    let writer = up.writer.clone();
                    let mut w = writer.lock().await;
                    for frame in &frames {
                        metrics.add_bytes_in(Some(dc_key), frame.len() as u64);
                        sess_in += frame.len() as u64;
                        if w.send_binary(frame).await.is_err() {
                            sent_all = false;
                            break;
                        }
                    }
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
                plan.tm
                    .note_ws_session_end(up.fronted, leg_started.elapsed(), true, &metrics)
                    .await;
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
                let mut leg = leg;
                replay_on_new_leg(&mut leg, &leg_frames, &metrics, dc_key).await;
                leg_frames.clear();
                leg_frame_bytes = 0;
                plain_tail.clear();
                up = leg;
                leg_started = Instant::now();
                let writer = up.writer.clone();
                let mut w = writer.lock().await;
                for frame in &frames {
                    if w.send_binary(frame).await.is_err() {
                        sent_all = false;
                        break;
                    }
                }
                drop(w);
                if sent_all {
                    continue;
                }
                end = SessionEnd::UpstreamSendError;
                break;
            }

            msg = tokio::time::timeout(keepalive_interval, up.reader.recv_message()) => {
                match msg {
                    Ok(Ok(Some(mut data))) => {
                        if data.is_empty() {
                            continue;
                        }
                        metrics.add_bytes_out(Some(dc_key), data.len() as u64);
                        sess_out += data.len() as u64;
                        up.dec.apply_keystream(&mut data);
                        if let Some(ref mut enc) = clt_enc {
                            enc.apply_keystream(&mut data);
                        }
                        if clt_write.write_all(&data).await.is_err() {
                            end = SessionEnd::ClientWriteError;
                            break;
                        }
                        if clt_write.flush().await.is_err() {
                            end = SessionEnd::ClientWriteError;
                            break;
                        }
                    }
                    Ok(Ok(None)) => {
                        // Upstream said goodbye while the client is still here:
                        // keep the client and continue on a new leg.
                        let reason = SessionEnd::UpstreamClosed;
                        let Some(plan) = redial.as_ref() else {
                            let _ = clt_write.shutdown().await;
                            end = reason;
                            break;
                        };
                        plan.tm
                            .note_ws_session_end(up.fronted, leg_started.elapsed(), true, &metrics)
                            .await;
                        if reconnects >= MAX_UPSTREAM_REDIALS {
                            let _ = clt_write.shutdown().await;
                            end = reason;
                            break;
                        }
                        let leg_age = leg_started.elapsed();
                        if leg_age < REDIAL_QUICK_DEATH_WINDOW {
                            quick_deaths += 1;
                            if quick_deaths >= MAX_CONSECUTIVE_QUICK_DEATHS {
                                let _ = clt_write.shutdown().await;
                                end = reason;
                                break;
                            }
                            tokio::time::sleep(REDIAL_QUICK_DEATH_PAUSE).await;
                        } else {
                            quick_deaths = 0;
                        }
                        let Some(leg) = redial_upstream(plan, proto_tag, dc_key, &metrics).await else {
                            let _ = clt_write.shutdown().await;
                            end = reason;
                            break;
                        };
                        reconnects += 1;
                        metrics.log(
                            LogLevel::Info,
                            "bridge",
                            format!(
                                "DC{} upstream closed after {:.1}s; re-dialled in place (#{reconnects}), client stays connected",
                                dc_key,
                                leg_age.as_secs_f64()
                            ),
                        );
                        let mut leg = leg;
                        replay_on_new_leg(&mut leg, &leg_frames, &metrics, dc_key).await;
                        leg_frames.clear();
                        leg_frame_bytes = 0;
                        plain_tail.clear();
                        up = leg;
                        leg_started = Instant::now();
                        continue;
                    }
                    Ok(Err(_)) => {
                        let reason = SessionEnd::UpstreamError;
                        let Some(plan) = redial.as_ref() else {
                            end = reason;
                            break;
                        };
                        plan.tm
                            .note_ws_session_end(up.fronted, leg_started.elapsed(), true, &metrics)
                            .await;
                        if reconnects >= MAX_UPSTREAM_REDIALS {
                            end = reason;
                            break;
                        }
                        let leg_age = leg_started.elapsed();
                        if leg_age < REDIAL_QUICK_DEATH_WINDOW {
                            quick_deaths += 1;
                            if quick_deaths >= MAX_CONSECUTIVE_QUICK_DEATHS {
                                let _ = clt_write.shutdown().await;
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
                                "DC{} upstream errored after {:.1}s; re-dialled in place (#{reconnects})",
                                dc_key,
                                leg_age.as_secs_f64()
                            ),
                        );
                        let mut leg = leg;
                        replay_on_new_leg(&mut leg, &leg_frames, &metrics, dc_key).await;
                        leg_frames.clear();
                        leg_frame_bytes = 0;
                        plain_tail.clear();
                        up = leg;
                        leg_started = Instant::now();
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
                        plan.tm
                            .note_ws_session_end(up.fronted, leg_started.elapsed(), true, &metrics)
                            .await;
                        if reconnects >= MAX_UPSTREAM_REDIALS {
                            end = reason;
                            break;
                        }
                        let Some(leg) = redial_upstream(plan, proto_tag, dc_key, &metrics).await else {
                            end = reason;
                            break;
                        };
                        reconnects += 1;
                        let mut leg = leg;
                        replay_on_new_leg(&mut leg, &leg_frames, &metrics, dc_key).await;
                        leg_frames.clear();
                        leg_frame_bytes = 0;
                        plain_tail.clear();
                        up = leg;
                        leg_started = Instant::now();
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

    if !initial_plain.is_empty() {
        let mut up = initial_plain;
        tg_enc.apply_keystream(&mut up);
        metrics.add_bytes_in(Some(dc_key), up.len() as u64);
        tg_write.write_all(&up).await?;
        tg_write.flush().await?;
    }

    let m_up = metrics.clone();
    let up_task = tokio::spawn(async move {
        let mut buf = vec![0u8; BRIDGE_BUF_SIZE];
        loop {
            let n = clt_read.read(&mut buf).await?;
            if n == 0 {
                let _ = tg_write.shutdown().await;
                return Ok::<(), TgProxyError>(());
            }
            let chunk = &mut buf[..n];
            if let Some(ref mut dec) = clt_dec {
                dec.apply_keystream(chunk);
            }
            tg_enc.apply_keystream(chunk);
            m_up.add_bytes_in(Some(dc_key), n as u64);
            tg_write.write_all(chunk).await?;
            tg_write.flush().await?;
        }
    });

    let m_down = metrics.clone();
    let down_task = tokio::spawn(async move {
        let mut buf = vec![0u8; BRIDGE_BUF_SIZE];
        loop {
            let n = tg_read.read(&mut buf).await?;
            if n == 0 {
                let _ = clt_write.shutdown().await;
                return Ok::<(), TgProxyError>(());
            }
            let chunk = &mut buf[..n];
            tg_dec.apply_keystream(chunk);
            if let Some(ref mut enc) = clt_enc {
                enc.apply_keystream(chunk);
            }
            m_down.add_bytes_out(Some(dc_key), n as u64);
            clt_write.write_all(chunk).await?;
            clt_write.flush().await?;
        }
    });

    let (r1, r2) = tokio::join!(up_task, down_task);
    if let Ok(Err(e)) = r1 {
        metrics.record_dc_error(dc_key);
        metrics.inc_errors();
        metrics.inc_session_errors();
        return Err(e);
    }
    if let Ok(Err(e)) = r2 {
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

struct CfH2Session<'a, S> {
    tm: &'a Arc<TransportManager>,
    metrics: &'a Arc<TgProxyMetrics>,
    ctx: &'a mut ClientBridgeContext<S>,
    dc_key: i16,
    lane: H2Lane,
    multi_domain: bool,
    sent_any_reply_to_client: bool,
    uncommitted_plain: Vec<u8>,
    channel_requests: usize,
    channel_bytes: usize,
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
        if self.sent_any_reply_to_client {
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

    async fn post_and_handle(&mut self, body: &[u8]) -> std::result::Result<(), CfH2Outcome> {
        if self.channel_requests >= H2_MAX_CHANNEL_REQUESTS
            || self.channel_bytes.saturating_add(body.len()) > H2_MAX_CHANNEL_BYTES
            || self.lane.is_exhausted()
        {
            self.lane = match self.tm.acquire_h2_lane(self.ctx.dc.dc_id).await {
                Ok(l) => l,
                Err(e) => return Err(self.fail_outcome(e)),
            };
            self.channel_requests = 0;
            self.channel_bytes = 0;
        }

        self.metrics
            .add_bytes_in(Some(self.dc_key), body.len() as u64);
        let mut attempt = 0usize;
        let reply_bytes = loop {
            attempt += 1;
            self.metrics.inc_h2_requests();
            match send_h2_post(&self.lane, body).await {
                Ok(resp) => break resp,
                Err(TgProxyError::MtprotoCode(code)) => {
                    let code_bytes = code.to_le_bytes();
                    if let Ok(mut framed) = encode_mtproto_reply(&code_bytes, self.ctx.proto_tag) {
                        if let Some(ref mut enc) = self.ctx.clt_enc {
                            enc.apply_keystream(&mut framed);
                        }
                        let _ = self.ctx.stream.write_all(&framed).await;
                        let _ = self.ctx.stream.flush().await;
                    }
                    let _ = self.ctx.stream.shutdown().await;
                    return Err(CfH2Outcome::CompletedWithError);
                }
                Err(e) => {
                    self.metrics.inc_h2_errors();
                    let cooldown = self.multi_domain || attempt >= REPLAY_MAX_ATTEMPTS;
                    self.tm.invalidate_h2_lane(&self.lane.host, cooldown).await;
                    if attempt < REPLAY_MAX_ATTEMPTS {
                        if let Ok(new_lane) = self.tm.acquire_h2_lane(self.ctx.dc.dc_id).await {
                            self.lane = new_lane;
                            continue;
                        }
                    }
                    if self.sent_any_reply_to_client {
                        let _ = self.ctx.stream.shutdown().await;
                    }
                    return Err(self.fail_outcome(e));
                }
            }
        };

        self.channel_requests += 1;
        self.channel_bytes += body.len();

        if !reply_bytes.is_empty() {
            // Reset replay attempts if reply matches a tracked auth_key_id
            if reply_bytes.len() >= 24 {
                if let Ok(ak) = <[u8; 8]>::try_from(&reply_bytes[..8]) {
                    if let Some(q) = self.replay_history.get_mut(&ak) {
                        for item in q.iter_mut() {
                            item.attempts = 0;
                        }
                    }
                }
            }
            self.metrics
                .add_bytes_out(Some(self.dc_key), reply_bytes.len() as u64);
            let mut framed = encode_mtproto_reply(&reply_bytes, self.ctx.proto_tag)
                .map_err(|_| CfH2Outcome::CompletedWithError)?;
            if let Some(ref mut enc) = self.ctx.clt_enc {
                enc.apply_keystream(&mut framed);
            }
            if self.ctx.stream.write_all(&framed).await.is_err()
                || self.ctx.stream.flush().await.is_err()
            {
                return Err(CfH2Outcome::CompletedWithError);
            }
            self.sent_any_reply_to_client = true;
            self.uncommitted_plain.clear();
            self.last_reply_at = Some(Instant::now());
        }

        Ok(())
    }
}

async fn bridge_cf_h2<S>(
    tm: &Arc<TransportManager>,
    metrics: &Arc<TgProxyMetrics>,
    ctx: &mut ClientBridgeContext<S>,
    dc_key: i16,
) -> std::result::Result<(), CfH2Outcome>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let lane = tm
        .acquire_h2_lane(ctx.dc.dc_id)
        .await
        .map_err(CfH2Outcome::FallbackAllowed)?;
    let multi_domain = tm.h2_candidate_count(ctx.dc.dc_id).await > 1;

    metrics.inc_cf_h2();
    metrics.log(
        LogLevel::Info,
        "cf_h2",
        format!("DC{} media bridged via CF H2 ({})", ctx.dc.dc_id, lane.host),
    );

    let mut plain_buf = std::mem::take(&mut ctx.initial_plain);
    let uncommitted_plain = plain_buf.clone();
    let mut read_buf = vec![0u8; BRIDGE_BUF_SIZE];
    let mut saw_eof = false;

    let mut session = CfH2Session {
        tm,
        metrics,
        ctx,
        dc_key,
        lane,
        multi_domain,
        sent_any_reply_to_client: false,
        uncommitted_plain,
        channel_requests: 0,
        channel_bytes: 0,
        replay_history: HashMap::new(),
        replay_total_bytes: 0,
        channel_replay_times: VecDeque::new(),
        last_client_activity: Instant::now(),
        last_reply_at: None,
    };

    loop {
        while let Some((body, consumed)) = match pop_h2_packet(&plain_buf, session.ctx.proto_tag) {
            Ok(v) => v,
            Err(e) => return Err(session.fail_outcome(e)),
        } {
            plain_buf.drain(..consumed);
            let now = Instant::now();
            session.last_client_activity = now;
            session.record_replay_packet(&body, now);
            session.post_and_handle(&body).await?;
        }

        let now = Instant::now();
        if saw_eof {
            if !session.has_pending_replays(now) {
                let _ = session.ctx.stream.shutdown().await;
                return Ok(());
            }
            tokio::time::sleep(REPLAY_CHECK_SECONDS).await;
            if let Some((replay_body, attempt_num)) = session.next_due_replay(Instant::now()) {
                session.metrics.log(
                    LogLevel::Debug,
                    "cf_h2",
                    format!(
                        "DC{} CF H2 replaying stalled packet (attempt {}/{})",
                        session.ctx.dc.dc_id, attempt_num, REPLAY_MAX_ATTEMPTS
                    ),
                );
                session.post_and_handle(&replay_body).await?;
            }
            continue;
        }

        if session.has_pending_replays(now) {
            match tokio::time::timeout(REPLAY_CHECK_SECONDS, session.ctx.stream.read(&mut read_buf))
                .await
            {
                Ok(Ok(0)) => {
                    saw_eof = true;
                    continue;
                }
                Ok(Ok(n)) => {
                    let chunk = &mut read_buf[..n];
                    if let Some(ref mut dec) = session.ctx.clt_dec {
                        dec.apply_keystream(chunk);
                    }
                    if !session.sent_any_reply_to_client {
                        session.uncommitted_plain.extend_from_slice(chunk);
                    }
                    plain_buf.extend_from_slice(chunk);
                    session.last_client_activity = Instant::now();
                }
                Ok(Err(_)) => return Err(CfH2Outcome::CompletedWithError),
                Err(_) => {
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
                        session.post_and_handle(&replay_body).await?;
                    }
                }
            }
        } else {
            let n = match session.ctx.stream.read(&mut read_buf).await {
                Ok(0) => {
                    let _ = session.ctx.stream.shutdown().await;
                    return Ok(());
                }
                Ok(n) => n,
                Err(_) => return Err(CfH2Outcome::CompletedWithError),
            };

            let chunk = &mut read_buf[..n];
            if let Some(ref mut dec) = session.ctx.clt_dec {
                dec.apply_keystream(chunk);
            }
            if !session.sent_any_reply_to_client {
                session.uncommitted_plain.extend_from_slice(chunk);
            }
            plain_buf.extend_from_slice(chunk);
            session.last_client_activity = Instant::now();
        }
    }
}

async fn send_h2_post(lane: &H2Lane, payload: &[u8]) -> Result<Vec<u8>> {
    let start = Instant::now();
    let sender = lane.sender.clone();
    tokio::time::timeout(H2_REQUEST_TIMEOUT, async {
        let mut sender = sender
            .ready()
            .await
            .map_err(|e| TgProxyError::H2(format!("h2 sender not ready: {e}")))?;

        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("https://{}/api", lane.host))
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::ACCEPT_ENCODING, "identity")
            .body(())
            .map_err(|e| TgProxyError::H2(e.to_string()))?;

        let (resp_fut, mut send_stream) = sender
            .send_request(req, payload.is_empty())
            .map_err(|e| TgProxyError::H2(format!("h2 send_request failed: {e}")))?;

        if !payload.is_empty() {
            send_stream
                .send_data(Bytes::copy_from_slice(payload), true)
                .map_err(|e| TgProxyError::H2(format!("h2 send_data failed: {e}")))?;
        }

        lane.request_count.fetch_add(1, Ordering::Relaxed);
        lane.bytes_sent
            .fetch_add(payload.len() as u64, Ordering::Relaxed);

        let resp = resp_fut
            .await
            .map_err(|e| TgProxyError::H2(format!("h2 response await failed: {e}")))?;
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
        let mut out = Vec::new();
        while let Some(chunk_res) = body_stream.data().await {
            let chunk =
                chunk_res.map_err(|e| TgProxyError::H2(format!("h2 body read failed: {e}")))?;
            let _ = body_stream.flow_control().release_capacity(chunk.len());
            if out.len().saturating_add(chunk.len()) > H2_MAX_LANE_REPLY_BYTES {
                return Err(TgProxyError::H2(
                    "CF H2 response exceeded max reply bytes".into(),
                ));
            }
            out.extend_from_slice(&chunk);
        }

        lane.bytes_recv
            .fetch_add(out.len() as u64, Ordering::Relaxed);

        if status != StatusCode::OK {
            return Err(TgProxyError::H2(format!(
                "CF H2 unexpected HTTP status {}",
                status.as_u16()
            )));
        }

        if out.len() == 4 {
            let code = i32::from_le_bytes([out[0], out[1], out[2], out[3]]);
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

        let _ = start;
        Ok(out)
    })
    .await
    .map_err(|_| TgProxyError::Timeout)?
}
