use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use aes::cipher::StreamCipher;
use rand::Rng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use crate::bridge::{ClientBridgeContext, dispatch_and_bridge};
use crate::fake_tls::{
    FakeTlsStream, ReplayCache, TLS_RECORD_HANDSHAKE, build_server_hello, mask_tls_probe,
    now_unix_secs, parse_client_hello, pick_appdata_len, send_http_301_redirect,
    verify_client_hello,
};
use crate::metrics::{LogLevel, TgProxyMetrics};
use crate::mtproto::{
    DecodedDc, ParsedSecret, decode_client_dc_idx, ip_to_dc, parse_client_obfs2,
    probe_plain_mtproto,
};
use crate::platform::{OriginalDstResolver, OutboundConnector, TgProxyRuntimeOverrides};
use crate::transport::TransportManager;

const PEEK_TIMEOUT: Duration = Duration::from_secs(5);
const HANDSHAKE_READ_TIMEOUT: Duration = Duration::from_secs(10);
const DRAIN_LIMIT_BYTES: usize = 64 * 1024;

struct ActiveConnGuard {
    metrics: Arc<TgProxyMetrics>,
}

impl ActiveConnGuard {
    fn new(metrics: Arc<TgProxyMetrics>) -> Self {
        metrics.inc_active();
        Self { metrics }
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.metrics.dec_active();
    }
}

/// AsyncRead + AsyncWrite adapter prepending already-read bytes ahead of `inner`.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let avail = &self.prefix[self.pos..];
            let take = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..take]);
            self.pos += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub fn looks_like_http(buf: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"GET ", b"POST", b"HEAD", b"OPTI", b"PUT ", b"DELE", b"CONN", b"TRAC", b"PATC",
    ];
    PREFIXES
        .iter()
        .any(|p| buf.len() >= p.len() && &buf[..p.len()] == *p)
}

pub fn looks_like_ssh_banner(buf: &[u8]) -> bool {
    buf.starts_with(b"SSH-")
}

pub fn looks_like_tls_client_hello(buf: &[u8]) -> bool {
    buf.len() >= 6 && buf[0] == TLS_RECORD_HANDSHAKE && buf[1] == 0x03 && buf[5] == 0x01
}

pub async fn handle_transparent_conn(
    mut stream: TcpStream,
    resolver: Arc<dyn OriginalDstResolver>,
    connector: Arc<dyn OutboundConnector>,
    tm: Arc<TransportManager>,
    metrics: Arc<TgProxyMetrics>,
    overrides: TgProxyRuntimeOverrides,
) {
    let _guard = ActiveConnGuard::new(metrics.clone());
    crate::platform::tune_socket(&stream, tm.governor.socket_buffer());

    let orig_dst = match resolver.resolve(&stream) {
        Ok(Some(addr)) => addr,
        Ok(None) => {
            metrics.log(
                LogLevel::Warn,
                "router",
                "rejected transparent connection with missing/self-loop original destination",
            );
            let _ = stream.shutdown().await;
            return;
        }
        Err(e) => {
            metrics.inc_errors();
            metrics.log(
                LogLevel::Warn,
                "router",
                format!("original destination lookup failed: {e}"),
            );
            let _ = stream.shutdown().await;
            return;
        }
    };

    let mapped_dst_dc = ip_to_dc(orig_dst.ip());
    let telegram_dst = mapped_dst_dc.is_some();

    let mut peek_buf = Vec::with_capacity(64);
    let mut tmp = [0u8; 64];
    let deadline = tokio::time::Instant::now() + PEEK_TIMEOUT;
    let mut saw_eof = false;
    let mut plain_mtproto = None;

    loop {
        if telegram_dst {
            if let Ok(Some(found)) = probe_plain_mtproto(&peek_buf) {
                plain_mtproto = Some(found);
                break;
            }
        }
        if peek_buf.len() >= 64
            || looks_like_tls_client_hello(&peek_buf)
            || looks_like_http(&peek_buf)
            || looks_like_ssh_banner(&peek_buf)
        {
            break;
        }
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            break;
        }
        let need = 64 - peek_buf.len();
        match tokio::time::timeout(remain, stream.read(&mut tmp[..need])).await {
            Ok(Ok(0)) => {
                saw_eof = true;
                break;
            }
            Ok(Ok(n)) => {
                peek_buf.extend_from_slice(&tmp[..n]);
            }
            Ok(Err(e)) => {
                metrics.log(
                    LogLevel::Debug,
                    "router",
                    format!("transparent peek read error from {orig_dst}: {e}"),
                );
                return;
            }
            Err(_) => break,
        }
    }

    if peek_buf.is_empty() && saw_eof {
        return;
    }

    // Plain (unobfuscated) MTProto transport (`0xef`, `0xeeeeeeee`, `0xdddddddd`)
    // sent by mobile clients directly to a known Telegram DC IP.
    if !saw_eof {
        if let (Some((proto_tag, hdr_len)), Some((mapped_dc, mapped_test))) =
            (plain_mtproto, mapped_dst_dc)
        {
            metrics.inc_intercepted();
            let dc = DecodedDc {
                dc_id: mapped_dc,
                is_media: false,
                is_test_dc: overrides.force_test_dc || mapped_test,
            };
            let extra = peek_buf[hdr_len..].to_vec();
            let ctx = ClientBridgeContext {
                stream,
                initial_plain: extra,
                proto_tag,
                dc,
                orig_dst: Some(orig_dst),
                clt_dec: None,
                clt_enc: None,
            };
            let _ = dispatch_and_bridge(tm, metrics, ctx).await;
            return;
        }
    }

    // A client that half-closes before sending a full 64-byte obfuscated2 header
    // cannot be a valid MTProto session for a Telegram DC. Passing the partial
    // prefix through would connect to the real DC and hold the client open
    // until the upstream closes, so reject it immediately. Non-Telegram
    // destinations keep the generic passthrough behavior.
    if saw_eof && peek_buf.len() < 64 && telegram_dst {
        metrics.log(
            LogLevel::Debug,
            "router",
            format!(
                "incomplete initial handshake from {orig_dst} ({} bytes); closing",
                peek_buf.len()
            ),
        );
        let _ = stream.shutdown().await;
        return;
    }

    if peek_buf.len() >= 64
        && !looks_like_tls_client_hello(&peek_buf)
        && !looks_like_http(&peek_buf)
        && !looks_like_ssh_banner(&peek_buf)
    {
        let hs: [u8; 64] = peek_buf[..64].try_into().expect("64B slice");
        if let Some(mut parsed) = parse_client_obfs2(&hs, None) {
            let mut dc = decode_client_dc_idx(parsed.dc_idx, overrides.force_test_dc);
            if dc.dc_id == 0 {
                if parsed.dc_idx != 0 {
                    metrics.log(
                        LogLevel::Warn,
                        "router",
                        format!(
                            "client sent non-DC dc_idx={} from {orig_dst}; resolving the DC from the destination IP instead",
                            parsed.dc_idx
                        ),
                    );
                }
                if let Some((mapped_dc, mapped_test)) = mapped_dst_dc {
                    dc.dc_id = mapped_dc;
                    dc.is_test_dc = dc.is_test_dc || mapped_test;
                } else {
                    metrics.log(
                        LogLevel::Debug,
                        "router",
                        format!(
                            "dc_idx=0 for unmapped IP {orig_dst}, falling back to transparent passthrough"
                        ),
                    );
                    passthrough_stream(
                        stream,
                        peek_buf,
                        orig_dst,
                        telegram_dst,
                        &tm,
                        connector.as_ref(),
                        &metrics,
                    )
                    .await;
                    return;
                }
            }

            metrics.inc_intercepted();
            let mut extra = peek_buf[64..].to_vec();
            if !extra.is_empty() {
                if let Some(ref mut dec) = parsed.clt_dec {
                    dec.apply_keystream(&mut extra);
                }
            }
            let ctx = ClientBridgeContext {
                stream,
                initial_plain: extra,
                proto_tag: parsed.proto_tag,
                dc,
                orig_dst: telegram_dst.then_some(orig_dst),
                clt_dec: parsed.clt_dec,
                clt_enc: parsed.clt_enc,
            };
            let _ = dispatch_and_bridge(tm, metrics, ctx).await;
            return;
        } else if telegram_dst {
            // A full 64-byte prefix that is neither a recognized cleartext
            // protocol nor a valid obfuscated2 header must not be replayed to
            // a Telegram DC: the client is not a session we can route, and a
            // passthrough would leak the probe upstream.
            metrics.log(
                LogLevel::Debug,
                "router",
                format!(
                    "unrecognized 64-byte initial handshake from {orig_dst}; closing"
                ),
            );
            drain_and_close(stream).await;
            return;
        }
    }

    // TLS ClientHello, HTTP, SSH banner, or short cleartext -> transparent passthrough
    passthrough_stream(
        stream,
        peek_buf,
        orig_dst,
        telegram_dst,
        &tm,
        connector.as_ref(),
        &metrics,
    )
    .await;
}

/// Closes a client socket with an RST. A redirected Telegram connection that we
/// cannot serve must fail fast: a polite FIN makes the app wait for its own
/// timeout, which the user perceives as the tunnel "hanging".
fn reset_client(client: tokio::net::TcpStream) {
    // SO_LINGER=0 turns close() into an RST, so the client retries immediately.
    let sock = socket2::SockRef::from(&client);
    let _ = sock.set_linger(Some(std::time::Duration::ZERO));
    drop(client);
}

async fn passthrough_stream(
    mut client: TcpStream,
    peeked: Vec<u8>,
    orig_dst: SocketAddr,
    telegram_dst: bool,
    tm: &TransportManager,
    connector: &dyn OutboundConnector,
    metrics: &TgProxyMetrics,
) {
    metrics.inc_passthrough();
    if telegram_dst && tm.is_passthrough_in_cooldown(orig_dst) {
        metrics.inc_errors();
        metrics.inc_passthrough_error();
        if metrics.log_throttled("passthrough_cooldown", Duration::from_secs(10)) {
            metrics.log(
                LogLevel::Debug,
                "passthrough",
                format!("fast-failing passthrough to blackholed Telegram target {orig_dst}"),
            );
        }
        reset_client(client);
        return;
    }

    metrics.log(
        LogLevel::Debug,
        "passthrough",
        format!(
            "transparent passthrough to {orig_dst} ({} peeked bytes)",
            peeked.len()
        ),
    );

    let connect_timeout = if telegram_dst {
        Duration::from_millis(1200)
    } else {
        Duration::from_secs(10)
    };
    let mut upstream = match tokio::time::timeout(
        connect_timeout,
        connector.connect(orig_dst, tm.cfg().bypass_mark),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            metrics.inc_errors();
            metrics.inc_passthrough_error();
            if telegram_dst {
                tm.mark_passthrough_cooldown(orig_dst);
            }
            if metrics.log_throttled("passthrough_connect", Duration::from_secs(5)) {
                metrics.log(
                    LogLevel::Info,
                    "passthrough",
                    format!("passthrough connect to {orig_dst} failed: {e}"),
                );
            }
            reset_client(client);
            return;
        }
        Err(_) => {
            metrics.inc_errors();
            metrics.inc_passthrough_error();
            if telegram_dst {
                tm.mark_passthrough_cooldown(orig_dst);
            }
            if metrics.log_throttled("passthrough_connect", Duration::from_secs(5)) {
                metrics.log(
                    LogLevel::Info,
                    "passthrough",
                    format!("passthrough connect to {orig_dst} timed out"),
                );
            }
            reset_client(client);
            return;
        }
    };

    crate::platform::tune_socket(&upstream, tm.governor.socket_buffer());
    if !peeked.is_empty() {
        metrics.add_bytes_in(None, peeked.len() as u64);
        if upstream.write_all(&peeked).await.is_err() || upstream.flush().await.is_err() {
            metrics.inc_errors();
            metrics.inc_passthrough_error();
            return;
        }
    }

    let mut counted = MeteredClient {
        inner: &mut client,
        metrics,
    };
    // Persist progress even when a long-lived socket is reset.
    let _ = tokio::io::copy_bidirectional(&mut counted, &mut upstream).await;
}

struct MeteredClient<'a, S> {
    inner: &'a mut S,
    metrics: &'a TgProxyMetrics,
}

impl<S: AsyncRead + Unpin> AsyncRead for MeteredClient<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = buf.filled().len();
        let res = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) {
            self.metrics
                .add_bytes_in(None, (buf.filled().len() - start) as u64);
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MeteredClient<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut *self.inner).poll_write(cx, bytes);
        if let Poll::Ready(Ok(n)) = res {
            self.metrics.add_bytes_out(None, n as u64);
        }
        res
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

pub struct ExplicitConnState {
    pub parsed_secret: ParsedSecret,
    pub replay_cache: Arc<ReplayCache>,
    pub profiled_appdata_len: Arc<AtomicUsize>,
    pub connector: Arc<dyn OutboundConnector>,
    pub tm: Arc<TransportManager>,
    pub metrics: Arc<TgProxyMetrics>,
    pub overrides: TgProxyRuntimeOverrides,
}

pub async fn handle_explicit_conn(mut stream: TcpStream, state: Arc<ExplicitConnState>) {
    let _guard = ActiveConnGuard::new(state.metrics.clone());
    crate::platform::tune_socket(&stream, state.tm.governor.socket_buffer());

    let mut first = [0u8; 1];
    match tokio::time::timeout(HANDSHAKE_READ_TIMEOUT, stream.read_exact(&mut first)).await {
        Ok(Ok(_)) => {}
        _ => return,
    }

    let (secret_bytes, fake_tls_domain): (Option<[u8; 16]>, String) = match &state.parsed_secret {
        ParsedSecret::Raw => (None, state.tm.cfg().fake_tls_domain.trim().to_string()),
        ParsedSecret::Dd(sec) => (
            Some(*sec),
            state.tm.cfg().fake_tls_domain.trim().to_string(),
        ),
        ParsedSecret::Ee { secret, domain } => (Some(*secret), domain.clone()),
    };
    let fake_tls_secret = match &state.parsed_secret {
        ParsedSecret::Ee { secret, .. } => Some(*secret),
        ParsedSecret::Raw | ParsedSecret::Dd(_) => None,
    };

    if first[0] == TLS_RECORD_HANDSHAKE {
        let mut hdr_tail = [0u8; 4];
        if tokio::time::timeout(HANDSHAKE_READ_TIMEOUT, stream.read_exact(&mut hdr_tail))
            .await
            .is_err_and(|_| true)
        {
            return;
        }
        let rec_len = u16::from_be_bytes([hdr_tail[2], hdr_tail[3]]) as usize;
        if rec_len > 18_432 {
            return;
        }
        let mut client_hello = Vec::with_capacity(5 + rec_len);
        client_hello.push(first[0]);
        client_hello.extend_from_slice(&hdr_tail);
        client_hello.resize(5 + rec_len, 0);
        if !matches!(
            tokio::time::timeout(
                HANDSHAKE_READ_TIMEOUT,
                stream.read_exact(&mut client_hello[5..]),
            )
            .await,
            Ok(Ok(_))
        ) {
            return;
        }

        if let Some(sec) = fake_tls_secret {
            if let Some(verified) = verify_client_hello(&client_hello, &sec, now_unix_secs()) {
                if state.replay_cache.check_and_insert(verified.client_random) {
                    let info = parse_client_hello(&client_hello);
                    let delay_ms = rand::thread_rng().gen_range(8..=24);
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    let probed = state.profiled_appdata_len.load(Ordering::Relaxed);
                    let app_len = pick_appdata_len((probed != 0).then_some(probed));
                    let sh_flight = build_server_hello(
                        &info,
                        &verified.client_random,
                        &verified.session_id,
                        &sec,
                        app_len,
                    );
                    if stream.write_all(&sh_flight).await.is_err() || stream.flush().await.is_err()
                    {
                        return;
                    }

                    let mut tls_stream = FakeTlsStream::new(stream);
                    let mut hs = [0u8; 64];
                    if !matches!(
                        tokio::time::timeout(
                            HANDSHAKE_READ_TIMEOUT,
                            tls_stream.read_exact(&mut hs)
                        )
                        .await,
                        Ok(Ok(_))
                    ) {
                        return;
                    }

                    let Some(parsed) = parse_client_obfs2(&hs, Some(&sec)) else {
                        drain_and_close(tls_stream).await;
                        return;
                    };
                    let dc = decode_client_dc_idx(parsed.dc_idx, state.overrides.force_test_dc);
                    if dc.dc_id == 0 {
                        state.metrics.log(
                            LogLevel::Warn,
                            "fake_tls",
                            format!(
                                "rejecting Fake-TLS session with non-DC dc_idx={}",
                                parsed.dc_idx
                            ),
                        );
                        drain_and_close(tls_stream).await;
                        return;
                    }

                    state.metrics.inc_intercepted();
                    let ctx = ClientBridgeContext {
                        stream: tls_stream,
                        initial_plain: Vec::new(),
                        proto_tag: parsed.proto_tag,
                        dc,
                        orig_dst: None,
                        clt_dec: parsed.clt_dec,
                        clt_enc: parsed.clt_enc,
                    };
                    let _ = dispatch_and_bridge(state.tm.clone(), state.metrics.clone(), ctx).await;
                    return;
                }
            }
        }

        // Invalid or replayed Fake-TLS ClientHello -> active-probe masking
        state.metrics.inc_masked();
        if !fake_tls_domain.is_empty() || state.overrides.mask_addr.is_some() {
            state.metrics.log(
                LogLevel::Info,
                "fake_tls",
                format!(
                    "masking unauthenticated/replayed TLS probe to {} (mask_addr={:?})",
                    if fake_tls_domain.is_empty() {
                        "<domain>"
                    } else {
                        fake_tls_domain.as_str()
                    },
                    state.overrides.mask_addr
                ),
            );
            if let Err(e) = mask_tls_probe(
                stream,
                &client_hello,
                &fake_tls_domain,
                state.overrides.mask_addr,
                state.connector.as_ref(),
                state.tm.cfg().bypass_mark,
            )
            .await
            {
                state.metrics.log(
                    LogLevel::Warn,
                    "fake_tls",
                    format!("TLS probe masking failed: {e}"),
                );
            }
        }
        return;
    }

    // Non-0x16 on explicit port: could be HTTP probe (301 redirect) or dd obfuscated2 (64B)
    let mut buf = Vec::with_capacity(64);
    buf.push(first[0]);
    let mut tmp = [0u8; 64];
    let deadline = tokio::time::Instant::now() + HANDSHAKE_READ_TIMEOUT;

    while buf.len() < 64 {
        if looks_like_http(&buf) {
            if !fake_tls_domain.is_empty() {
                state.metrics.inc_masked();
                let _ = send_http_301_redirect(&mut stream, &fake_tls_domain).await;
            }
            return;
        }
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            return;
        }
        let need = 64 - buf.len();
        match tokio::time::timeout(remain, stream.read(&mut tmp[..need])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
        }
    }

    let hs: [u8; 64] = buf[..64].try_into().expect("64B slice");
    if let Some(mut parsed) = parse_client_obfs2(&hs, secret_bytes.as_ref()) {
        let dc = decode_client_dc_idx(parsed.dc_idx, state.overrides.force_test_dc);
        if dc.dc_id == 0 {
            state.metrics.log(
                LogLevel::Warn,
                "explicit",
                format!("rejecting session with non-DC dc_idx={}", parsed.dc_idx),
            );
            drain_and_close(stream).await;
            return;
        }
        state.metrics.inc_intercepted();
        let mut extra = buf[64..].to_vec();
        if !extra.is_empty() {
            if let Some(ref mut dec) = parsed.clt_dec {
                dec.apply_keystream(&mut extra);
            }
        }
        let ctx = ClientBridgeContext {
            stream,
            initial_plain: extra,
            proto_tag: parsed.proto_tag,
            dc,
            orig_dst: None,
            clt_dec: parsed.clt_dec,
            clt_enc: parsed.clt_enc,
        };
        let _ = dispatch_and_bridge(state.tm.clone(), state.metrics.clone(), ctx).await;
        return;
    }

    if looks_like_http(&buf) && !fake_tls_domain.is_empty() {
        state.metrics.inc_masked();
        let _ = send_http_301_redirect(&mut stream, &fake_tls_domain).await;
        return;
    }

    drain_and_close(stream).await;
}

async fn drain_and_close<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S) {
    let mut sink = [0u8; 4096];
    let mut total = 0usize;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while total < DRAIN_LIMIT_BYTES {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            break;
        }
        match tokio::time::timeout(remain, stream.read(&mut sink)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => total += n,
        }
    }
    let _ = stream.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn traffic_is_visible_before_disconnect() {
        let (mut client, mut peer) = tokio::io::duplex(32);
        let metrics = TgProxyMetrics::default();
        let mut stream = MeteredClient {
            inner: &mut client,
            metrics: &metrics,
        };
        peer.write_all(b"upload").await.unwrap();
        stream.read_exact(&mut [0; 6]).await.unwrap();
        stream.write_all(b"download").await.unwrap();
        let snapshot = metrics.snapshot();
        assert_eq!((snapshot.bytes_in, snapshot.bytes_out), (6, 8));
        stream.shutdown().await.unwrap();
    }

    #[test]
    fn test_looks_like_tls_client_hello_requires_6_bytes_and_handshake_type() {
        assert!(looks_like_tls_client_hello(&[
            0x16, 0x03, 0x01, 0x00, 0x10, 0x01
        ]));
        assert!(!looks_like_tls_client_hello(&[0x16, 0x03, 0x01]));
        assert!(!looks_like_tls_client_hello(&[
            0x16, 0x03, 0x09, 0x00, 0x10, 0x42
        ]));
    }
}
