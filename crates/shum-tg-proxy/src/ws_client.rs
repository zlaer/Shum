use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::{Buf, BytesMut};
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::verify_server_cert_signed_by_trust_anchor;
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::error::{Result, TgProxyError};
use crate::platform::OutboundConnector;

pub const WS_MAX_MESSAGE_LEN: usize = 16 * 1024 * 1024;
pub const WS_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Payload of the liveness ping sent to a pooled socket.
const WS_PROBE_PING: &[u8] = b"shum-probe";

const OP_CONT: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

#[derive(Debug)]
struct NoHostnameCheckVerifier {
    roots: Arc<RootCertStore>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for NoHostnameCheckVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let cert = ParsedCertificate::try_from(end_entity)?;
        verify_server_cert_signed_by_trust_anchor(
            &cert,
            &self.roots,
            intermediates,
            now,
            self.provider.signature_verification_algorithms.all,
        )?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Clone)]
pub struct TlsContexts {
    pub ws_verified: Arc<ClientConfig>,
    pub ws_no_hostname: Arc<ClientConfig>,
    pub h2_verified: Arc<ClientConfig>,
    pub h2_no_hostname: Arc<ClientConfig>,
}

impl TlsContexts {
    pub fn new(custom_ca_pem: &[u8]) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        if !custom_ca_pem.is_empty() {
            for cert_res in CertificateDer::pem_slice_iter(custom_ca_pem) {
                let cert = cert_res
                    .map_err(|e| TgProxyError::Tls(format!("invalid custom CA PEM: {e}")))?;
                roots
                    .add(cert)
                    .map_err(|e| TgProxyError::Tls(format!("failed to add custom CA cert: {e}")))?;
            }
        }

        let roots = Arc::new(roots);
        let provider = Arc::new(rustls::crypto::ring::default_provider());

        let mut ws_verified = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| TgProxyError::Tls(e.to_string()))?
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        ws_verified.resumption = rustls::client::Resumption::in_memory_sessions(512);

        let no_host_verifier = Arc::new(NoHostnameCheckVerifier {
            roots: roots.clone(),
            provider: provider.clone(),
        });

        let mut ws_no_hostname = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| TgProxyError::Tls(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(no_host_verifier.clone())
            .with_no_client_auth();
        ws_no_hostname.resumption = rustls::client::Resumption::in_memory_sessions(512);

        let mut h2_verified = ws_verified.clone();
        h2_verified.alpn_protocols = vec![b"h2".to_vec()];

        let mut h2_no_hostname = ws_no_hostname.clone();
        h2_no_hostname.alpn_protocols = vec![b"h2".to_vec()];

        Ok(Self {
            ws_verified: Arc::new(ws_verified),
            ws_no_hostname: Arc::new(ws_no_hostname),
            h2_verified: Arc::new(h2_verified),
            h2_no_hostname: Arc::new(h2_no_hostname),
        })
    }

    pub fn connector(&self, check_hostname: bool, h2: bool) -> TlsConnector {
        let cfg = match (h2, check_hostname) {
            (false, true) => self.ws_verified.clone(),
            (false, false) => self.ws_no_hostname.clone(),
            (true, true) => self.h2_verified.clone(),
            (true, false) => self.h2_no_hostname.clone(),
        };
        TlsConnector::from(cfg)
    }
}

pub fn parse_server_name(name: &str) -> Result<ServerName<'static>> {
    if let Ok(ip) = name.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(name.to_string())
        .map_err(|e| TgProxyError::Tls(format!("invalid TLS SNI '{name}': {e}")))
}

pub enum WsStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for WsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            WsStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            WsStream::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for WsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            WsStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            WsStream::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            WsStream::Plain(s) => Pin::new(s).poll_flush(cx),
            WsStream::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            WsStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            WsStream::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

pub struct WsConnectParams<'a> {
    pub target_host: &'a str,
    pub target_port: u16,
    pub host_header: &'a str,
    pub path: &'a str,
    pub sni: Option<&'a str>,
    pub secure: bool,
    pub check_hostname: bool,
    pub bypass_mark: u32,
    pub timeout: Duration,
}

/// Pure-Rust RFC 6455 binary WebSocket client split into independent reader + mutex-protected writer
/// so uplink sends and downlink reads (plus OP_PING -> OP_PONG) run concurrently.
pub struct RawWebSocket {
    reader: WsReader,
    writer: Arc<Mutex<WsWriter>>,
}

pub struct WsReader {
    inner: ReadHalf<WsStream>,
    buf: BytesMut,
    writer: Arc<Mutex<WsWriter>>,
    fragmented: Option<BytesMut>,
    closed: bool,
}

pub struct WsWriter {
    inner: WriteHalf<WsStream>,
    scratch: Vec<u8>,
    closed: bool,
}

impl RawWebSocket {
    pub async fn connect(
        connector: &dyn OutboundConnector,
        tls: &TlsContexts,
        params: WsConnectParams<'_>,
    ) -> Result<Self> {
        let timeout = params.timeout;
        let fut = Self::connect_inner(connector, tls, params);
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| TgProxyError::Timeout)?
    }

    async fn connect_inner(
        connector: &dyn OutboundConnector,
        tls: &TlsContexts,
        params: WsConnectParams<'_>,
    ) -> Result<Self> {
        let tcp = connector
            .connect_host(params.target_host, params.target_port, params.bypass_mark)
            .await?;

        let mut stream = if params.secure {
            let sni_str = params.sni.unwrap_or(params.host_header);
            let server_name = parse_server_name(sni_str)?;
            let tls_conn = tls.connector(params.check_hostname, false);
            let tls_stream = tls_conn
                .connect(server_name, tcp)
                .await
                .map_err(|e| TgProxyError::Tls(format!("TLS handshake failed: {e}")))?;
            WsStream::Tls(Box::new(tls_stream))
        } else {
            WsStream::Plain(tcp)
        };

        let mut key_raw = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut key_raw);
        let ws_key = BASE64.encode(key_raw);

        let req = format!(
            "GET {} HTTP/1.1\r\n\
             Host: {}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {}\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Protocol: binary\r\n\
             \r\n",
            params.path, params.host_header, ws_key
        );
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let mut resp_buf = BytesMut::with_capacity(4096);
        let header_end = loop {
            if let Some(pos) = find_double_crlf(&resp_buf) {
                break pos;
            }
            if resp_buf.len() > 16 * 1024 {
                return Err(TgProxyError::WsProtocol(
                    "HTTP upgrade response headers exceeded 16 KiB".into(),
                ));
            }
            let n = stream.read_buf(&mut resp_buf).await?;
            if n == 0 {
                return Err(TgProxyError::WsProtocol(
                    "EOF during WebSocket HTTP upgrade".into(),
                ));
            }
        };

        let header_bytes = &resp_buf[..header_end];
        let mut parsed_headers = [httparse::EMPTY_HEADER; 64];
        let mut resp = httparse::Response::new(&mut parsed_headers);
        let status = match resp.parse(header_bytes) {
            Ok(httparse::Status::Complete(_)) | Ok(httparse::Status::Partial) => resp.code,
            Err(e) => {
                return Err(TgProxyError::WsProtocol(format!(
                    "malformed HTTP upgrade response: {e}"
                )));
            }
        };

        let status_code = status.ok_or_else(|| {
            TgProxyError::WsProtocol("missing HTTP status code in WS upgrade".into())
        })?;
        let reason = resp.reason.unwrap_or("").to_string();

        if status_code != 101 {
            let mut location = None;
            let mut retry_after_secs = None;
            for h in resp.headers.iter() {
                if h.name.eq_ignore_ascii_case("location") {
                    location = Some(String::from_utf8_lossy(h.value).to_string());
                } else if h.name.eq_ignore_ascii_case("retry-after") {
                    if let Ok(s) = std::str::from_utf8(h.value) {
                        retry_after_secs = s.trim().parse::<u64>().ok();
                    }
                }
            }
            return Err(TgProxyError::WsHandshake {
                status: status_code,
                reason,
                location,
                retry_after_secs,
            });
        }

        resp_buf.advance(header_end);

        let (read_half, write_half) = tokio::io::split(stream);
        let writer = Arc::new(Mutex::new(WsWriter {
            inner: write_half,
            scratch: Vec::new(),
            closed: false,
        }));
        let reader = WsReader {
            inner: read_half,
            buf: resp_buf,
            writer: writer.clone(),
            fragmented: None,
            closed: false,
        };

        Ok(Self { reader, writer })
    }

    /// Actively verifies that a socket taken out of the idle pool still works.
    ///
    /// A passive read only notices a teardown that already reached us: a worker
    /// that reaped the upgrade, or a NAT rebind, leaves the socket looking fine
    /// until the next write, so the leg dies immediately after the session
    /// started and every request the app already pushed is lost. A ping/pong
    /// round trip is the cheapest honest answer.
    pub async fn probe_alive(&mut self, timeout: Duration) -> bool {
        if self.reader.closed {
            return false;
        }
        {
            let mut w = self.writer.lock().await;
            if w.closed || w.send_ping(WS_PROBE_PING).await.is_err() {
                self.reader.closed = true;
                return false;
            }
        }
        let alive = self.reader.wait_pong(timeout).await;
        if !alive {
            self.reader.closed = true;
        }
        alive
    }

    pub fn split(self) -> (WsReader, Arc<Mutex<WsWriter>>) {
        (self.reader, self.writer)
    }

    pub async fn send_binary(&self, data: &[u8]) -> Result<()> {
        let mut w = self.writer.lock().await;
        w.send_binary(data).await
    }

    pub async fn recv_message(&mut self) -> Result<Option<Vec<u8>>> {
        self.reader.recv_message().await
    }

    pub async fn close(&self) {
        let mut w = self.writer.lock().await;
        w.close(1000).await;
    }
}

impl WsWriter {
    pub async fn send_binary(&mut self, data: &[u8]) -> Result<()> {
        self.send_frame(OP_BINARY, data).await
    }

    pub async fn send_binary_batch(&mut self, frames: &[Vec<u8>]) -> Result<()> {
        if frames.is_empty() {
            return Ok(());
        }
        let total_hint: usize = frames.iter().map(|f| 14 + f.len()).sum();
        self.scratch.clear();
        self.scratch.reserve(total_hint);
        for frame in frames {
            self.append_masked_frame(OP_BINARY, frame);
        }
        self.flush_scratch().await?;
        self.inner.flush().await?;
        Ok(())
    }

    pub async fn send_pong(&mut self, payload: &[u8]) -> Result<()> {
        self.send_frame(OP_PONG, payload).await
    }

    /// Keepalive ping. Idle WebSocket upgrades through CF/ISP paths are often
    /// reaped after ~60 s; a periodic ping keeps the session usable.
    pub async fn send_ping(&mut self, payload: &[u8]) -> Result<()> {
        if self.closed {
            return Err(TgProxyError::WsProtocol("websocket already closed".into()));
        }
        self.send_frame(OP_PING, payload).await
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    pub async fn close(&mut self, code: u16) {
        if self.closed {
            return;
        }
        self.closed = true;
        let payload = code.to_be_bytes();
        let _ = tokio::time::timeout(WS_CLOSE_TIMEOUT, self.send_frame(OP_CLOSE, &payload)).await;
        let _ = tokio::time::timeout(WS_CLOSE_TIMEOUT, self.inner.shutdown()).await;
    }

    fn append_masked_frame(&mut self, opcode: u8, payload: &[u8]) {
        let len = payload.len();
        self.scratch.push(0x80 | (opcode & 0x0F)); // FIN=1

        if len < 126 {
            self.scratch.push(0x80 | (len as u8));
        } else if len <= 0xFFFF {
            self.scratch.push(0x80 | 126);
            self.scratch.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            self.scratch.push(0x80 | 127);
            self.scratch.extend_from_slice(&(len as u64).to_be_bytes());
        }

        let mut mask = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut mask);
        self.scratch.extend_from_slice(&mask);

        let base = self.scratch.len();
        self.scratch.extend_from_slice(payload);
        let mask_u32 = u32::from_ne_bytes(mask);
        let mut chunks = self.scratch[base..].chunks_exact_mut(4);
        for chunk in chunks.by_ref() {
            let word = u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) ^ mask_u32;
            chunk.copy_from_slice(&word.to_ne_bytes());
        }
        for (i, b) in chunks.into_remainder().iter_mut().enumerate() {
            *b ^= mask[i];
        }
    }

    async fn write_frame_buffered(&mut self, opcode: u8, payload: &[u8]) -> Result<()> {
        self.scratch.clear();
        self.scratch.reserve(14 + payload.len());
        self.append_masked_frame(opcode, payload);
        // Write header + masked payload together so one frame becomes one record/write.
        self.flush_scratch().await
    }

    async fn flush_scratch(&mut self) -> Result<()> {
        self.inner.write_all(&self.scratch).await?;
        self.scratch.clear();
        // Keep a normal frame hot but release exceptional bursts before the next idle period.
        if self.scratch.capacity() > 256 * 1024 {
            self.scratch.shrink_to(64 * 1024 + 14);
        }
        Ok(())
    }

    async fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<()> {
        self.write_frame_buffered(opcode, payload).await?;
        self.inner.flush().await?;
        Ok(())
    }
}

impl WsReader {
    pub async fn recv_message(&mut self) -> Result<Option<Vec<u8>>> {
        Ok(self.recv_bytes(8192).await?.map(|data| data.to_vec()))
    }

    /// Keep incomplete frames in the reader when select cancels a read.
    /// The bridge can consume an unfragmented payload in place.
    pub(crate) async fn recv_bytes(&mut self, chunk: usize) -> Result<Option<BytesMut>> {
        if self.closed {
            return Ok(None);
        }
        loop {
            let Some((fin, opcode, payload)) = self.read_frame(chunk).await? else {
                self.fragmented = None;
                self.closed = true;
                return Ok(None);
            };

            match opcode {
                OP_PING => {
                    let mut w = self.writer.lock().await;
                    let _ = w.send_pong(&payload).await;
                }
                OP_PONG => {}
                OP_CLOSE => {
                    self.fragmented = None;
                    self.closed = true;
                    let mut w = self.writer.lock().await;
                    if !w.closed {
                        w.closed = true;
                        let echo = if payload.len() >= 2 {
                            &payload[..2]
                        } else {
                            &[]
                        };
                        let _ =
                            tokio::time::timeout(WS_CLOSE_TIMEOUT, w.send_frame(OP_CLOSE, echo))
                                .await;
                    }
                    return Ok(None);
                }
                OP_BINARY | OP_TEXT => {
                    if self.fragmented.is_some() {
                        self.fragmented = None;
                        return Err(TgProxyError::WsProtocol(
                            "unexpected new data frame while fragmented message pending".into(),
                        ));
                    }
                    if fin {
                        return Ok(Some(payload));
                    }
                    self.fragmented = Some(payload);
                }
                OP_CONT => {
                    let Some(ref mut acc) = self.fragmented else {
                        return Err(TgProxyError::WsProtocol(
                            "unexpected continuation frame without initial data frame".into(),
                        ));
                    };
                    if acc.len().saturating_add(payload.len()) > WS_MAX_MESSAGE_LEN {
                        self.fragmented = None;
                        return Err(TgProxyError::WsProtocol(format!(
                            "fragmented WS message exceeds {WS_MAX_MESSAGE_LEN} bytes"
                        )));
                    }
                    acc.extend_from_slice(&payload);
                    if fin {
                        return Ok(self.fragmented.take());
                    }
                }
                other => {
                    self.fragmented = None;
                    return Err(TgProxyError::WsProtocol(format!(
                        "unsupported WebSocket opcode 0x{other:02x}"
                    )));
                }
            }
        }
    }

    /// Blocks until the peer answers our liveness ping, answering pings of its
    /// own on the way.
    ///
    /// Anything that is not control traffic means the pooled upgrade is dirty
    /// (the peer sent data or a close while we were not looking), so it is
    /// reported as dead and dropped instead of handed to a session.
    pub async fn wait_pong(&mut self, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self.closed {
                return false;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let frame = tokio::time::timeout(remaining, self.read_frame(4096)).await;
            match frame {
                Ok(Ok(Some((_, OP_PONG, _)))) => return true,
                Ok(Ok(Some((_, OP_PING, payload)))) => {
                    let mut w = self.writer.lock().await;
                    let _ = w.send_pong(&payload).await;
                }
                _ => {
                    self.closed = true;
                    return false;
                }
            }
        }
    }

    async fn read_frame(&mut self, chunk: usize) -> Result<Option<(bool, u8, BytesMut)>> {
        loop {
            if let Some(frame) = try_take_frame(&mut self.buf)? {
                return Ok(Some(frame));
            }
            // Drop oversized backing storage after a burst. Avoid preallocating
            // an entire frame from its header before the bytes arrive.
            if self.buf.is_empty() && self.buf.capacity() > 2 * chunk {
                self.buf = BytesMut::new();
            }
            if self.buf.capacity() - self.buf.len() < 1024 {
                self.buf.reserve(chunk);
            }
            let n = (&mut self.inner).take(chunk as u64).read_buf(&mut self.buf).await?;
            if n == 0 {
                if !self.buf.is_empty() {
                    return Err(TgProxyError::WsProtocol(
                        "unexpected EOF inside WebSocket frame".into(),
                    ));
                }
                return Ok(None);
            }
        }
    }
}

fn try_take_frame(buf: &mut BytesMut) -> Result<Option<(bool, u8, BytesMut)>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let fin = (buf[0] & 0x80) != 0;
    let opcode = buf[0] & 0x0F;
    let masked = (buf[1] & 0x80) != 0;
    let len7 = buf[1] & 0x7F;

    let mut hdr_len = 2usize;
    let payload_len: usize = if len7 < 126 {
        len7 as usize
    } else if len7 == 126 {
        if buf.len() < 4 {
            return Ok(None);
        }
        hdr_len = 4;
        u16::from_be_bytes([buf[2], buf[3]]) as usize
    } else {
        if buf.len() < 10 {
            return Ok(None);
        }
        hdr_len = 10;
        let len64 = u64::from_be_bytes(buf[2..10].try_into().expect("8B ext len"));
        if len64 > WS_MAX_MESSAGE_LEN as u64 {
            return Err(TgProxyError::WsProtocol(format!(
                "WS frame length {len64} exceeds {WS_MAX_MESSAGE_LEN}"
            )));
        }
        len64 as usize
    };

    if payload_len > WS_MAX_MESSAGE_LEN {
        return Err(TgProxyError::WsProtocol(format!(
            "WS frame length {payload_len} exceeds {WS_MAX_MESSAGE_LEN}"
        )));
    }

    let mask_offset = hdr_len;
    if masked {
        hdr_len += 4;
    }
    let total_len = hdr_len.saturating_add(payload_len);
    if buf.len() < total_len {
        return Ok(None);
    }

    let mask_key = masked.then(|| {
        [
            buf[mask_offset],
            buf[mask_offset + 1],
            buf[mask_offset + 2],
            buf[mask_offset + 3],
        ]
    });
    let mut out = buf.split_to(total_len);
    out.advance(hdr_len);

    if let Some(mk) = mask_key {
        for (i, b) in out.iter_mut().enumerate() {
            *b ^= mk[i & 3];
        }
    }

    Ok(Some((fin, opcode, out)))
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::Socket2OutboundConnector;
    use tokio::net::TcpListener;

    #[test]
    fn large_frame_is_borrowed_and_trailing_data_remains_intact() {
        let mut buf = BytesMut::from(&[0x82, 127][..]);
        buf.extend_from_slice(&65536u64.to_be_bytes());
        buf.resize(65545, 37);
        assert!(try_take_frame(&mut buf).unwrap().is_none());
        buf.extend_from_slice(&[37, 0x82, 0x81, 1, 2, 3, 4, 43]);
        let ptr = buf[10..].as_ptr();
        let (_, _, mut frame) = try_take_frame(&mut buf).unwrap().unwrap();
        assert_eq!(frame.as_ptr(), ptr);
        assert_eq!(frame.len(), 65536);
        frame.fill(0);
        let (_, _, next) = try_take_frame(&mut buf).unwrap().unwrap();
        assert_eq!(&next[..], &[42]);
        assert!(buf.is_empty());
    }

    #[tokio::test]
    async fn test_raw_websocket_upgrade_ping_pong_and_fragmentation() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = vec![0u8; 2048];
            let mut total = 0;
            loop {
                let n = sock.read(&mut req[total..]).await.unwrap();
                total += n;
                if req[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let req_str = String::from_utf8_lossy(&req[..total]);
            assert!(req_str.contains("GET /apiws HTTP/1.1\r\n"));
            assert!(req_str.contains("Host: kws2.web.telegram.org\r\n"));
            assert!(req_str.contains("Sec-WebSocket-Protocol: binary\r\n"));
            assert!(!req_str.contains("User-Agent:"));

            sock.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            )
            .await
            .unwrap();

            // Read client masked binary frame
            let mut hdr = [0u8; 6];
            sock.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], 0x82);
            let len = (hdr[1] & 0x7F) as usize;
            let mask = [hdr[2], hdr[3], hdr[4], hdr[5]];
            let mut payload = vec![0u8; len];
            sock.read_exact(&mut payload).await.unwrap();
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
            assert_eq!(&payload, b"HELLO_WS");

            // Send unsolicited OP_PING
            sock.write_all(&[0x89, 0x04, b'P', b'I', b'N', b'G'])
                .await
                .unwrap();

            // Read masked OP_PONG
            let mut pong_hdr = [0u8; 6];
            sock.read_exact(&mut pong_hdr).await.unwrap();
            assert_eq!(pong_hdr[0], 0x8A);
            let plen = (pong_hdr[1] & 0x7F) as usize;
            let pmask = [pong_hdr[2], pong_hdr[3], pong_hdr[4], pong_hdr[5]];
            let mut pdata = vec![0u8; plen];
            sock.read_exact(&mut pdata).await.unwrap();
            for (i, b) in pdata.iter_mut().enumerate() {
                *b ^= pmask[i & 3];
            }
            assert_eq!(&pdata, b"PING");

            // Send fragmented binary message: "FRAG" + "_MENTED"
            sock.write_all(&[0x02, 0x04, b'F', b'R', b'A', b'G'])
                .await
                .unwrap();
            sock.write_all(&[0x80, 0x07, b'_', b'M', b'E', b'N', b'T', b'E', b'D'])
                .await
                .unwrap();
            // Send OP_CLOSE
            sock.write_all(&[0x88, 0x02, 0x03, 0xE8]).await.unwrap();
        });

        let connector = Socket2OutboundConnector::default();
        let tls = TlsContexts::new(&[]).unwrap();
        let mut ws = RawWebSocket::connect(
            &connector,
            &tls,
            WsConnectParams {
                target_host: "127.0.0.1",
                target_port: addr.port(),
                host_header: "kws2.web.telegram.org",
                path: "/apiws",
                sni: None,
                secure: false,
                check_hostname: false,
                bypass_mark: 0,
                timeout: Duration::from_secs(5),
            },
        )
        .await
        .unwrap();

        ws.send_binary(b"HELLO_WS").await.unwrap();
        let msg = ws.recv_message().await.unwrap().unwrap();
        assert_eq!(&msg, b"FRAG_MENTED");
        assert_eq!(ws.recv_message().await.unwrap(), None);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn test_pooled_socket_probe_detects_reaped_upgrade() {
        // A pooled upgrade that the worker reaped while it sat idle looks
        // perfectly fine to a passive read; the ping has to answer for it.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            // 1) healthy peer: answers the liveness ping
            let (mut live, _) = listener.accept().await.unwrap();
            let mut req = vec![0u8; 2048];
            let mut total = 0;
            loop {
                let n = live.read(&mut req[total..]).await.unwrap();
                total += n;
                if req[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            live.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            )
            .await
            .unwrap();
            let mut hdr = [0u8; 2];
            live.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], 0x89, "probe must be a WS ping");
            let len = (hdr[1] & 0x7F) as usize;
            let mut mask = [0u8; 4];
            live.read_exact(&mut mask).await.unwrap();
            let mut payload = vec![0u8; len];
            live.read_exact(&mut payload).await.unwrap();
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
            assert_eq!(&payload, WS_PROBE_PING);
            let mut pong = vec![0x8A, len as u8];
            pong.extend_from_slice(&payload);
            live.write_all(&pong).await.unwrap();

            // 2) reaped peer: upgrade returned, then the worker dropped it
            let (mut dead, _) = listener.accept().await.unwrap();
            let mut req = vec![0u8; 2048];
            let mut total = 0;
            loop {
                let n = dead.read(&mut req[total..]).await.unwrap();
                if n == 0 {
                    break;
                }
                total += n;
                if req[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            dead.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            )
            .await
            .unwrap();
            dead.shutdown().await.unwrap();
        });

        let connector = Socket2OutboundConnector::default();
        let tls = TlsContexts::new(&[]).unwrap();
        let params = || WsConnectParams {
            target_host: "127.0.0.1",
            target_port: addr.port(),
            host_header: "kws2.web.telegram.org",
            path: "/apiws",
            sni: None,
            secure: false,
            check_hostname: false,
            bypass_mark: 0,
            timeout: Duration::from_secs(5),
        };

        let mut alive = RawWebSocket::connect(&connector, &tls, params())
            .await
            .unwrap();
        assert!(
            alive.probe_alive(Duration::from_secs(2)).await,
            "a live pooled upgrade must answer the probe"
        );

        let mut reaped = RawWebSocket::connect(&connector, &tls, params()).await.unwrap();
        assert!(
            !reaped.probe_alive(Duration::from_secs(2)).await,
            "a reaped pooled upgrade must be reported dead"
        );
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn test_raw_websocket_302_handshake_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: https://telegram.org/\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
        });

        let connector = Socket2OutboundConnector::default();
        let tls = TlsContexts::new(&[]).unwrap();
        let err = RawWebSocket::connect(
            &connector,
            &tls,
            WsConnectParams {
                target_host: "127.0.0.1",
                target_port: addr.port(),
                host_header: "kws2.web.telegram.org",
                path: "/apiws",
                sni: None,
                secure: false,
                check_hostname: false,
                bypass_mark: 0,
                timeout: Duration::from_secs(5),
            },
        )
        .await
        .err()
        .expect("expected 302 WsHandshake error");

        match err {
            TgProxyError::WsHandshake {
                status, location, ..
            } => {
                assert_eq!(status, 302);
                assert_eq!(location.as_deref(), Some("https://telegram.org/"));
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[tokio::test]
    async fn test_send_binary_batch_masks_multiple_frames_including_tail_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 1024];
            let mut total = 0;
            loop {
                let n = sock.read(&mut req[total..]).await.unwrap();
                total += n;
                if req[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            sock.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            )
            .await
            .unwrap();

            let mut received = Vec::new();
            for _ in 0..2 {
                let mut hdr = [0u8; 6];
                sock.read_exact(&mut hdr).await.unwrap();
                let len = (hdr[1] & 0x7F) as usize;
                let mask = [hdr[2], hdr[3], hdr[4], hdr[5]];
                let mut payload = vec![0u8; len];
                sock.read_exact(&mut payload).await.unwrap();
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask[i & 3];
                }
                received.push(payload);
            }
            received
        });

        let connector = Socket2OutboundConnector::default();
        let tls = TlsContexts::new(&[]).unwrap();
        let ws = RawWebSocket::connect(
            &connector,
            &tls,
            WsConnectParams {
                target_host: "127.0.0.1",
                target_port: addr.port(),
                host_header: "kws2.web.telegram.org",
                path: "/apiws",
                sni: None,
                secure: false,
                check_hostname: false,
                bypass_mark: 0,
                timeout: Duration::from_secs(5),
            },
        )
        .await
        .unwrap();

        let (_, writer) = ws.split();
        {
            let mut w = writer.lock().await;
            w.send_binary_batch(&[b"1234567".to_vec(), b"ab".to_vec()])
                .await
                .unwrap();
        }
        let got = srv.await.unwrap();
        assert_eq!(got, vec![b"1234567".to_vec(), b"ab".to_vec()]);
    }

    #[tokio::test]
    async fn test_ws_reader_cancel_safe_across_select_mid_frame() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (tx_step, mut rx_step) = tokio::sync::mpsc::channel::<()>(4);
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = vec![0u8; 2048];
            let mut total = 0;
            loop {
                let n = sock.read(&mut req[total..]).await.unwrap();
                total += n;
                if req[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            sock.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            )
            .await
            .unwrap();

            // Send first fragment header + partial payload (with a 0x07 byte inside payload that would fail if desynced!)
            let part1 = [0x07u8; 32];
            let part2 = [0x04u8; 32];
            sock.write_all(&[0x02, 32]).await.unwrap();
            sock.write_all(&part1[..10]).await.unwrap();
            let _ = rx_step.recv().await;
            sock.write_all(&part1[10..]).await.unwrap();
            let _ = rx_step.recv().await;
            // Send second fragment header + partial continuation payload
            sock.write_all(&[0x80, 32]).await.unwrap();
            sock.write_all(&part2[..12]).await.unwrap();
            let _ = rx_step.recv().await;
            sock.write_all(&part2[12..]).await.unwrap();
            sock.write_all(&[0x88, 0x02, 0x03, 0xE8]).await.unwrap();
            (part1, part2)
        });

        let connector = Socket2OutboundConnector::default();
        let tls = TlsContexts::new(&[]).unwrap();
        let ws = RawWebSocket::connect(
            &connector,
            &tls,
            WsConnectParams {
                target_host: "127.0.0.1",
                target_port: addr.port(),
                host_header: "kws2.web.telegram.org",
                path: "/apiws",
                sni: None,
                secure: false,
                check_hostname: false,
                bypass_mark: 0,
                timeout: Duration::from_secs(5),
            },
        )
        .await
        .unwrap();

        let (mut reader, _writer) = ws.split();
        for step in 0..3 {
            let res = tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(30)) => None,
                msg = reader.recv_message() => Some(msg),
            };
            assert!(res.is_none(), "step {step} should cancel mid-frame/mid-fragment");
            let _ = tx_step.send(()).await;
        }
        let msg = reader.recv_message().await.unwrap().unwrap();
        let (p1, p2) = srv.await.unwrap();
        let mut expected = p1.to_vec();
        expected.extend_from_slice(&p2);
        assert_eq!(msg, expected);
        assert_eq!(reader.recv_message().await.unwrap(), None);
    }
}
