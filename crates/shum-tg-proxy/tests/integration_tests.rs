use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aes::cipher::StreamCipher;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bytes::Bytes;
use http::{Response, StatusCode};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use sha1::{Digest as _, Sha1};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use shum_core::{DcRedirect, TgProxyConfig};
use shum_tg_proxy::fake_tls::{
    build_fake_tls_client_hello, now_unix_secs, verify_client_hello, FakeTlsStream,
    TLS_RECORD_APPDATA, TLS_RECORD_CCS, TLS_RECORD_HANDSHAKE,
};
use shum_tg_proxy::mtproto::{
    build_client_obfs2, is_reserved_obfs2_prefix, parse_client_obfs2, Aes256Ctr, ProtoTag,
};
use shum_tg_proxy::platform::{
    OriginalDstResolver, OutboundConnector, Socket2OutboundConnector, TgProxyRuntimeOverrides,
};
use shum_tg_proxy::{start_with_overrides, LogLevel, TgProxyMetrics};

// ---------------------------------------------------------------------------
// Test Helpers: Ephemeral ECDSA P-256 X.509 Cert Builder (pure ring, zero deps)
// ---------------------------------------------------------------------------

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xFF) as u8]
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(tag);
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x31, &body)
}

fn der_oid(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, bytes)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_pem(label: &str, der: &[u8]) -> String {
    let b64 = BASE64.encode(der);
    let mut s = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(chunk).unwrap());
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}

struct TestCertBundle {
    ca_pem: Vec<u8>,
    server_cfg_ws: Arc<ServerConfig>,
    server_cfg_h2: Arc<ServerConfig>,
}

fn make_ecdsa_spki(pubkey: &[u8]) -> Vec<u8> {
    der_seq(&[
        der_seq(&[
            der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
            der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
        ]),
        der_bit_string(pubkey),
    ])
}

fn make_cn_name(cn: &[u8]) -> Vec<u8> {
    der_seq(&[der_set(&[der_seq(&[
        der_oid(&[0x55, 0x04, 0x03]),
        der_tlv(0x0C, cn),
    ])])])
}

fn generate_test_cert(dns_names: &[&str]) -> TestCertBundle {
    let rng = SystemRandom::new();
    let sig_alg = der_seq(&[der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])]);
    let validity = der_seq(&[
        der_tlv(0x17, b"200101000000Z"),
        der_tlv(0x17, b"491231235959Z"),
    ]);

    // 1. CA keypair & self-signed CA cert (BasicConstraints CA:TRUE, KeyUsage keyCertSign)
    let ca_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let ca_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ca_pkcs8.as_ref(), &rng).unwrap();
    let ca_name = make_cn_name(b"ShumTestRootCA");
    let ca_spki = make_ecdsa_spki(ca_kp.public_key().as_ref());

    let ca_bc_val = der_seq(&[der_tlv(0x01, &[0xFF])]);
    let ca_bc_ext = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x13]),
        der_tlv(0x01, &[0xFF]),
        der_tlv(0x04, &ca_bc_val),
    ]);
    // KeyUsage: bit 5 = keyCertSign (0x04 with unused bits 2 -> 0x02, 0x04)
    let ca_ku_val = der_tlv(0x03, &[0x02, 0x04]);
    let ca_ku_ext = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x0F]),
        der_tlv(0x01, &[0xFF]),
        der_tlv(0x04, &ca_ku_val),
    ]);
    let ca_tbs = der_seq(&[
        der_tlv(0xA0, &der_tlv(0x02, &[0x02])),
        der_tlv(0x02, &[0x01]),
        sig_alg.clone(),
        ca_name.clone(),
        validity.clone(),
        ca_name.clone(),
        ca_spki,
        der_tlv(0xA3, &der_seq(&[ca_bc_ext, ca_ku_ext])),
    ]);
    let ca_sig = ca_kp.sign(&rng, &ca_tbs).unwrap();
    let ca_der = der_seq(&[ca_tbs, sig_alg.clone(), der_bit_string(ca_sig.as_ref())]);
    let ca_pem = der_pem("CERTIFICATE", &ca_der).into_bytes();

    // 2. Leaf server keypair & cert signed by CA (BasicConstraints CA:FALSE, SAN, EKU serverAuth)
    let leaf_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let leaf_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, leaf_pkcs8.as_ref(), &rng)
            .unwrap();
    let leaf_name = make_cn_name(b"ShumTestServer");
    let leaf_spki = make_ecdsa_spki(leaf_kp.public_key().as_ref());

    let mut san_entries = Vec::new();
    for d in dns_names {
        san_entries.push(der_tlv(0x82, d.as_bytes()));
    }
    san_entries.push(der_tlv(0x87, &[127, 0, 0, 1]));
    let mut v6_loop = [0u8; 16];
    v6_loop[15] = 1;
    san_entries.push(der_tlv(0x87, &v6_loop));
    let san_val = der_seq(&san_entries);
    let san_ext = der_seq(&[der_oid(&[0x55, 0x1D, 0x11]), der_tlv(0x04, &san_val)]);

    // BasicConstraints CA:FALSE
    let leaf_bc_val = der_seq(&[]);
    let leaf_bc_ext = der_seq(&[
        der_oid(&[0x55, 0x1D, 0x13]),
        der_tlv(0x01, &[0xFF]),
        der_tlv(0x04, &leaf_bc_val),
    ]);
    // EKU: id-kp-serverAuth (1.3.6.1.5.5.7.3.1)
    let eku_val = der_seq(&[der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])]);
    let eku_ext = der_seq(&[der_oid(&[0x55, 0x1D, 0x25]), der_tlv(0x04, &eku_val)]);

    let leaf_tbs = der_seq(&[
        der_tlv(0xA0, &der_tlv(0x02, &[0x02])),
        der_tlv(0x02, &[0x02]),
        sig_alg.clone(),
        ca_name,
        validity,
        leaf_name,
        leaf_spki,
        der_tlv(0xA3, &der_seq(&[leaf_bc_ext, san_ext, eku_ext])),
    ]);
    let leaf_sig = ca_kp.sign(&rng, &leaf_tbs).unwrap();
    let leaf_der = der_seq(&[leaf_tbs, sig_alg, der_bit_string(leaf_sig.as_ref())]);

    let cert_chain = vec![CertificateDer::from(leaf_der), CertificateDer::from(ca_der)];
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut cfg_ws = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            cert_chain.clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_pkcs8.as_ref().to_vec())),
        )
        .unwrap();
    cfg_ws.alpn_protocols = vec![b"http/1.1".to_vec()];

    let mut cfg_h2 = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            cert_chain,
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_pkcs8.as_ref().to_vec())),
        )
        .unwrap();
    cfg_h2.alpn_protocols = vec![b"h2".to_vec()];

    TestCertBundle {
        ca_pem,
        server_cfg_ws: Arc::new(cfg_ws),
        server_cfg_h2: Arc::new(cfg_h2),
    }
}

// ---------------------------------------------------------------------------
// Test Hooks: Recording OutboundConnector & Dynamic OriginalDstResolver
// ---------------------------------------------------------------------------

#[derive(Default)]
struct RecordingConnector {
    inner: Socket2OutboundConnector,
    marks_seen: Mutex<Vec<(String, u16, u32)>>,
}

impl RecordingConnector {
    fn marks(&self) -> Vec<(String, u16, u32)> {
        self.marks_seen.lock().unwrap().clone()
    }
}

impl OutboundConnector for RecordingConnector {
    fn connect<'a>(
        &'a self,
        addr: SocketAddr,
        bypass_mark: u32,
    ) -> Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send + 'a>> {
        self.marks_seen
            .lock()
            .unwrap()
            .push((addr.ip().to_string(), addr.port(), bypass_mark));
        self.inner.connect(addr, bypass_mark)
    }

    fn connect_host<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        bypass_mark: u32,
    ) -> Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send + 'a>> {
        self.marks_seen
            .lock()
            .unwrap()
            .push((host.to_string(), port, bypass_mark));
        self.inner.connect_host(host, port, bypass_mark)
    }
}

struct DynamicOrigDstResolver {
    current: Mutex<Option<SocketAddr>>,
}

impl DynamicOrigDstResolver {
    fn new(initial: Option<SocketAddr>) -> Self {
        Self {
            current: Mutex::new(initial),
        }
    }

    fn set(&self, addr: Option<SocketAddr>) {
        *self.current.lock().unwrap() = addr;
    }
}

impl OriginalDstResolver for DynamicOrigDstResolver {
    fn resolve(&self, stream: &TcpStream) -> io::Result<Option<SocketAddr>> {
        let _ = stream.local_addr()?;
        Ok(*self.current.lock().unwrap())
    }
}

// ---------------------------------------------------------------------------
// Mock Upstream Servers (RFC 6455 WS, ALPN H2, Direct DC Obfs2, Raw Origin)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct WsConnRecord {
    #[allow(dead_code)]
    path: String,
    host_header: String,
    sni: Option<String>,
    relay_init: Vec<u8>,
    dc_idx: Option<i16>,
    frames: Vec<Vec<u8>>,
    pongs_received: usize,
}

struct MockWssOptions {
    tls_acceptor: Option<TlsAcceptor>,
    force_status: Option<u16>,
    retry_after: Option<String>,
    redirect_location: Option<String>,
    send_ping: bool,
    fragment_reply: bool,
}

async fn spawn_mock_ws_server(
    opts: MockWssOptions,
) -> (SocketAddr, Arc<Mutex<Vec<WsConnRecord>>>, CancellationToken) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let records = Arc::new(Mutex::new(Vec::new()));
    let cancel = CancellationToken::new();
    let opts = Arc::new(opts);

    let rec_bg = records.clone();
    let cancel_bg = cancel.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel_bg.cancelled() => break,
                res = listener.accept() => {
                    let Ok((tcp, _)) = res else { break };
                    let opts = opts.clone();
                    let rec_bg = rec_bg.clone();
                    tokio::spawn(async move {
                        if let Some(ref acc) = opts.tls_acceptor {
                            if let Ok(tls_stream) = acc.accept(tcp).await {
                                let sni = tls_stream.get_ref().1.server_name().map(|s| s.to_string());
                                handle_mock_ws_stream(tls_stream, sni, opts, rec_bg).await;
                            }
                        } else {
                            handle_mock_ws_stream(tcp, None, opts, rec_bg).await;
                        }
                    });
                }
            }
        }
    });

    (addr, records, cancel)
}

async fn handle_mock_ws_stream<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut stream: S,
    sni: Option<String>,
    opts: Arc<MockWssOptions>,
    records: Arc<Mutex<Vec<WsConnRecord>>>,
) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let Ok(n) = stream.read(&mut tmp).await else {
            return;
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }

    let req_str = String::from_utf8_lossy(&buf);
    let mut lines = req_str.split("\r\n");
    let first = lines.next().unwrap_or("");
    let path = first.split_whitespace().nth(1).unwrap_or("/").to_string();
    let mut host_header = String::new();
    let mut ws_key = String::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                host_header = v.trim().to_string();
            } else if k.eq_ignore_ascii_case("sec-websocket-key") {
                ws_key = v.trim().to_string();
            }
        }
    }

    if let Some(status) = opts.force_status {
        let mut resp = format!("HTTP/1.1 {status} Error\r\nContent-Length: 0\r\n");
        if let Some(ref ra) = opts.retry_after {
            resp.push_str(&format!("Retry-After: {ra}\r\n"));
        }
        if let Some(ref loc) = opts.redirect_location {
            resp.push_str(&format!("Location: {loc}\r\n"));
        }
        resp.push_str("Connection: close\r\n\r\n");
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.flush().await;
        records.lock().unwrap().push(WsConnRecord {
            path,
            host_header,
            sni,
            relay_init: Vec::new(),
            dc_idx: None,
            frames: Vec::new(),
            pongs_received: 0,
        });
        return;
    }

    let mut sha1 = Sha1::new();
    sha1.update(ws_key.as_bytes());
    sha1.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept = BASE64.encode(sha1.finalize());
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\
         Sec-WebSocket-Protocol: binary\r\n\r\n"
    );
    if stream.write_all(resp.as_bytes()).await.is_err() || stream.flush().await.is_err() {
        return;
    }

    let mut rec = WsConnRecord {
        path,
        host_header,
        sni,
        relay_init: Vec::new(),
        dc_idx: None,
        frames: Vec::new(),
        pongs_received: 0,
    };

    let mut srv_dec: Option<Aes256Ctr> = None;
    let mut srv_enc: Option<Aes256Ctr> = None;

    while let Ok(Some((opcode, payload))) = read_server_ws_frame(&mut stream).await {
        if opcode == 0x8 {
            let _ = write_server_ws_frame(&mut stream, true, 0x8, &[]).await;
            break;
        }
        if opcode == 0xA {
            rec.pongs_received += 1;
            continue;
        }
        if opcode != 0x2 {
            continue;
        }

        if rec.relay_init.is_empty() {
            if payload.len() >= 64 {
                rec.relay_init = payload[..64].to_vec();
                let hs: [u8; 64] = payload[..64].try_into().unwrap();
                if let Some(parsed) = parse_client_obfs2(&hs, None) {
                    rec.dc_idx = Some(parsed.dc_idx);
                    srv_dec = parsed.clt_dec;
                    srv_enc = parsed.clt_enc;
                }
                if opts.send_ping {
                    let _ = write_server_ws_frame(&mut stream, true, 0x9, b"PING").await;
                }
                if payload.len() == 64 {
                    continue;
                }
                let tail = payload[64..].to_vec();
                rec.frames.push(tail.clone());
                if let (Some(dec), Some(enc)) = (srv_dec.as_mut(), srv_enc.as_mut()) {
                    let mut plain = tail;
                    dec.apply_keystream(&mut plain);
                    enc.apply_keystream(&mut plain);
                    let _ = write_server_ws_frame(&mut stream, true, 0x2, &plain).await;
                }
                continue;
            }
            rec.relay_init = payload.clone();
            continue;
        }

        rec.frames.push(payload.clone());
        if let (Some(dec), Some(enc)) = (srv_dec.as_mut(), srv_enc.as_mut()) {
            let mut plain = payload;
            dec.apply_keystream(&mut plain);
            enc.apply_keystream(&mut plain);
            if opts.fragment_reply && plain.len() >= 4 {
                let mid = plain.len() / 2;
                let _ = write_server_ws_frame(&mut stream, false, 0x2, &plain[..mid]).await;
                let _ = write_server_ws_frame(&mut stream, true, 0x0, &plain[mid..]).await;
            } else {
                let _ = write_server_ws_frame(&mut stream, true, 0x2, &plain).await;
            }
        }
    }

    records.lock().unwrap().push(rec);
}

async fn read_server_ws_frame<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut hdr = [0u8; 2];
    match stream.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    let len7 = hdr[1] & 0x7F;
    let len: usize = if len7 < 126 {
        len7 as usize
    } else if len7 == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext).await?;
        u16::from_be_bytes(ext) as usize
    } else {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext).await?;
        u64::from_be_bytes(ext) as usize
    };
    let mask = if masked {
        let mut m = [0u8; 4];
        stream.read_exact(&mut m).await?;
        Some(m)
    } else {
        None
    };
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut payload).await?;
    }
    if let Some(m) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i & 3];
        }
    }
    Ok(Some((opcode, payload)))
}

async fn write_server_ws_frame<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    fin: bool,
    opcode: u8,
    payload: &[u8],
) -> io::Result<()> {
    let mut hdr = Vec::with_capacity(10);
    hdr.push((if fin { 0x80 } else { 0x00 }) | (opcode & 0x0F));
    if payload.len() < 126 {
        hdr.push(payload.len() as u8);
    } else if payload.len() <= 0xFFFF {
        hdr.push(126);
        hdr.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        hdr.push(127);
        hdr.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    stream.write_all(&hdr).await?;
    if !payload.is_empty() {
        stream.write_all(payload).await?;
    }
    stream.flush().await
}

async fn spawn_mock_h2_server(
    tls_acceptor: TlsAcceptor,
    force_post_status: Option<u16>,
) -> (SocketAddr, Arc<Mutex<Vec<Vec<u8>>>>, CancellationToken) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let cancel = CancellationToken::new();

    let bodies_bg = bodies.clone();
    let cancel_bg = cancel.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel_bg.cancelled() => break,
                res = listener.accept() => {
                    let Ok((tcp, _)) = res else { break };
                    let acc = tls_acceptor.clone();
                    let bodies_bg = bodies_bg.clone();
                    tokio::spawn(async move {
                        let Ok(tls) = acc.accept(tcp).await else { return };
                        let Ok(mut conn) = h2::server::handshake(tls).await else { return };
                        while let Some(Ok((req, mut respond))) = conn.accept().await {
                            let method = req.method().clone();
                            let mut body_stream = req.into_body();
                            let mut req_body = Vec::new();
                            while let Some(Ok(chunk)) = body_stream.data().await {
                                let _ = body_stream.flow_control().release_capacity(chunk.len());
                                req_body.extend_from_slice(&chunk);
                            }
                            if method == http::Method::HEAD {
                                let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                                let _ = respond.send_response(resp, true);
                                continue;
                            }
                            if let Some(st) = force_post_status {
                                let resp = Response::builder()
                                    .status(StatusCode::from_u16(st).unwrap())
                                    .body(())
                                    .unwrap();
                                let _ = respond.send_response(resp, true);
                                continue;
                            }
                            bodies_bg.lock().unwrap().push(req_body.clone());
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/octet-stream")
                                .body(())
                                .unwrap();
                            if let Ok(mut send) = respond.send_response(resp, false) {
                                let _ = send.send_data(Bytes::from(req_body), true);
                            }
                        }
                    });
                }
            }
        }
    });

    (addr, bodies, cancel)
}

async fn spawn_mock_dc_tcp_server() -> (SocketAddr, Arc<AtomicUsize>, CancellationToken) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let cancel = CancellationToken::new();

    let count_bg = count.clone();
    let cancel_bg = cancel.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel_bg.cancelled() => break,
                res = listener.accept() => {
                    let Ok((mut sock, _)) = res else { break };
                    let count_bg = count_bg.clone();
                    tokio::spawn(async move {
                        let mut hs = [0u8; 64];
                        if sock.read_exact(&mut hs).await.is_err() {
                            return;
                        }
                        let Some(parsed) = parse_client_obfs2(&hs, None) else { return };
                        let mut clt_dec = parsed.clt_dec.expect("clt_dec");
                        let mut clt_enc = parsed.clt_enc.expect("clt_enc");
                        count_bg.fetch_add(1, Ordering::Relaxed);
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = sock.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            let chunk = &mut buf[..n];
                            clt_dec.apply_keystream(chunk);
                            clt_enc.apply_keystream(chunk);
                            if sock.write_all(chunk).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }
        }
    });

    (addr, count, cancel)
}

async fn spawn_mock_passthrough_echo() -> (SocketAddr, Arc<Mutex<Vec<Vec<u8>>>>, CancellationToken) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let cancel = CancellationToken::new();

    let seen_bg = seen.clone();
    let cancel_bg = cancel.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel_bg.cancelled() => break,
                res = listener.accept() => {
                    let Ok((mut sock, _)) = res else { break };
                    let seen_bg = seen_bg.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let Ok(n) = sock.read(&mut buf).await else { return };
                        if n > 0 {
                            seen_bg.lock().unwrap().push(buf[..n].to_vec());
                            let _ = sock.write_all(&buf[..n]).await;
                            let _ = sock.shutdown().await;
                        }
                    });
                }
            }
        }
    });

    (addr, seen, cancel)
}

async fn spawn_mock_mask_tls_server(
    tls_acceptor: TlsAcceptor,
) -> (SocketAddr, Arc<AtomicUsize>, CancellationToken) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let cancel = CancellationToken::new();

    let hits_bg = hits.clone();
    let cancel_bg = cancel.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel_bg.cancelled() => break,
                res = listener.accept() => {
                    let Ok((tcp, _)) = res else { break };
                    let acc = tls_acceptor.clone();
                    let hits_bg = hits_bg.clone();
                    tokio::spawn(async move {
                        hits_bg.fetch_add(1, Ordering::Relaxed);
                        if let Ok(mut tls) = acc.accept(tcp).await {
                            let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK").await;
                            let _ = tls.shutdown().await;
                        }
                    });
                }
            }
        }
    });

    (addr, hits, cancel)
}

fn encode_intermediate(payload: &[u8], quickack: bool) -> Vec<u8> {
    let mut len = payload.len() as u32;
    if quickack {
        len |= 0x8000_0000;
    }
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn encode_abridged(payload: &[u8], quickack: bool) -> Vec<u8> {
    assert!(payload.len().is_multiple_of(4));
    let words = payload.len() / 4;
    let qa = if quickack { 0x80u8 } else { 0x00 };
    let mut out = Vec::with_capacity(4 + payload.len());
    if words < 0x7F {
        out.push((words as u8) | qa);
    } else {
        out.push(0x7F | qa);
        out.extend_from_slice(&(words as u32).to_le_bytes()[0..3]);
    }
    out.extend_from_slice(payload);
    out
}

async fn obfs2_intermediate_roundtrip(
    addr: SocketAddr,
    dc_idx: i16,
    secret: Option<&[u8; 16]>,
    payload: &[u8],
) -> Vec<u8> {
    let (init, mut enc, mut dec) = build_client_obfs2(ProtoTag::Intermediate, dc_idx, secret);
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut wire = encode_intermediate(payload, false);
    enc.apply_keystream(&mut wire);
    stream.write_all(&init).await.unwrap();
    stream.write_all(&wire).await.unwrap();
    stream.flush().await.unwrap();

    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await.unwrap();
    dec.apply_keystream(&mut len_buf);
    let rlen = (u32::from_le_bytes(len_buf) & 0x7FFF_FFFF) as usize;
    let mut body = vec![0u8; rlen];
    stream.read_exact(&mut body).await.unwrap();
    dec.apply_keystream(&mut body);
    let _ = stream.shutdown().await;
    body
}

// ---------------------------------------------------------------------------
// Integration Tests (Features #6 - #10)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ws_bulk_transfer_on_regular_dc() {
    // Loopback only. No external transports or public data centres.
    let (ws_addr, _records, ws_cancel) = spawn_mock_ws_server(MockWssOptions {
        tls_acceptor: None, force_status: None, retry_after: None,
        redirect_location: None, send_ping: true, fragment_reply: false,
    }).await;
    let cfg = TgProxyConfig {
        media_boost_mode: shum_core::MediaBoostMode::Auto,
        transparent_enabled: true,
        transparent_listen_v4: "127.0.0.1:0".into(),
        transparent_listen_v6: String::new(),
        explicit_enabled: false,
        dc_redirects: vec![DcRedirect { dc: 2, ip: IpAddr::V4(Ipv4Addr::LOCALHOST) }],
        pool_size: 1, fallback_cfproxy: false, tcp_fallback: false, bypass_mark: 0,
        ..Default::default()
    };
    let metrics = Arc::new(TgProxyMetrics::new(8));
    let overrides = TgProxyRuntimeOverrides {
        orig_dst_override: Some(ws_addr), wss_endpoint: Some(format!("ws://{ws_addr}")),
        disable_startup_mask_probe: true,
        ..Default::default()
    };
    let handle = start_with_overrides(cfg, metrics.clone(), CancellationToken::new(), overrides).await.unwrap();
    let addr = handle.local_addrs().transparent_v4.unwrap();
    let (init, mut enc, mut dec) = build_client_obfs2(ProtoTag::Intermediate, 2, None);
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.set_nodelay(true).unwrap();
    stream.write_all(&init).await.unwrap();
    let start = std::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(12), async {
        for i in 0..10u8 {
            let payload = vec![i; if i == 0 || i == 9 { 40 } else { 128 * 1024 }];
            let mut wire = encode_intermediate(&payload, false);
            enc.apply_keystream(&mut wire);
            stream.write_all(&wire).await.unwrap();
            stream.read_exact(&mut wire).await.unwrap();
            dec.apply_keystream(&mut wire);
            assert_eq!(wire[..4], (payload.len() as u32).to_le_bytes());
            assert!(wire[4..] == payload);
            if i == 0 { assert_eq!(metrics.snapshot().ws_bulk_sessions, 0); }
            tokio::time::sleep(Duration::from_millis(32)).await;
        }
    }).await.unwrap();
    let st = metrics.snapshot();
    assert_eq!(st.ws_bulk_sessions, 1);
    assert!(st.ws_bulk_download_bytes > 512 * 1024);
    assert!(st.ws_bulk_upload_bytes > 512 * 1024);
    assert_eq!(st.h2_requests, 0);
    assert_eq!(st.errors, 0);
    assert_eq!(st.per_dc[&2].connections, 1);
    println!("WS echo 1 MiB each way, paced: {:?}, bulk up={}, down={}", start.elapsed(), st.ws_bulk_upload_bytes, st.ws_bulk_download_bytes);
    drop(stream);
    handle.shutdown();
    handle.join().await;
    ws_cancel.cancel();
}

#[tokio::test]
async fn test_f06_transparent_raw_obfs2_ip_to_dc_and_passthrough() {
    let (ws_addr, ws_records, ws_cancel) = spawn_mock_ws_server(MockWssOptions {
        tls_acceptor: None,
        force_status: None,
        retry_after: None,
        redirect_location: None,
        send_ping: false,
        fragment_reply: false,
    })
    .await;
    let (echo_addr, echo_seen, echo_cancel) = spawn_mock_passthrough_echo().await;

    let resolver = Arc::new(DynamicOrigDstResolver::new(Some(echo_addr)));
    let connector = Arc::new(RecordingConnector::default());
    let metrics = Arc::new(TgProxyMetrics::new(128));
    let cancel = CancellationToken::new();

    let cfg = TgProxyConfig {
        transparent_enabled: true,
        transparent_listen_v4: "127.0.0.1:0".to_string(),
        transparent_listen_v6: String::new(),
        explicit_enabled: false,
        dc_redirects: vec![
            DcRedirect {
                dc: 2,
                ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            },
            DcRedirect {
                dc: 4,
                ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            },
        ],
        pool_size: 1,
        fallback_cfproxy: false,
        tcp_fallback: false,
        bypass_mark: 0x0800_0000,
        ..TgProxyConfig::default()
    };

    let overrides = TgProxyRuntimeOverrides {
        orig_dst_resolver: Some(resolver.clone()),
        outbound_connector: Some(connector.clone()),
        wss_endpoint: Some(format!("ws://{ws_addr}")),
        ..TgProxyRuntimeOverrides::default()
    };

    let handle = start_with_overrides(cfg, metrics.clone(), cancel.clone(), overrides)
        .await
        .unwrap();
    let listen_addr = handle.local_addrs().transparent_v4.unwrap();

    // 1) Raw obfuscated2 DC2
    let p1 = b"TRANSPARENT_DC2_PAYLOAD!";
    let r1 = obfs2_intermediate_roundtrip(listen_addr, 2, None, p1).await;
    assert_eq!(r1, p1);

    // 2) dc_idx == 0 with DC4 IP (149.154.167.91:443) -> mapped to DC4
    resolver.set(Some("149.154.167.91:443".parse().unwrap()));
    let p2 = b"DC0_MAPPED_TO_DC4_TEST!!";
    let r2 = obfs2_intermediate_roundtrip(listen_addr, 0, None, p2).await;
    assert_eq!(r2, p2);

    // 3) TLS ClientHello -> passthrough to echo_addr
    resolver.set(Some(echo_addr));
    let mut tls_s = TcpStream::connect(listen_addr).await.unwrap();
    let ch = [0x16, 0x03, 0x01, 0x00, 0x10, 0x01, 0xAA, 0xBB, 0xCC, 0xDD];
    tls_s.write_all(&ch).await.unwrap();
    let mut tls_out = vec![0u8; ch.len()];
    tls_s.read_exact(&mut tls_out).await.unwrap();
    assert_eq!(tls_out, ch);
    drop(tls_s);

    // 4) HTTP GET -> passthrough to echo_addr
    let mut http_s = TcpStream::connect(listen_addr).await.unwrap();
    let http_req = b"GET /bot/getMe HTTP/1.1\r\nHost: api.telegram.org\r\n\r\n";
    http_s.write_all(http_req).await.unwrap();
    let mut http_out = vec![0u8; http_req.len()];
    http_s.read_exact(&mut http_out).await.unwrap();
    assert_eq!(&http_out, http_req);
    drop(http_s);

    // 5) Unmapped non-DC raw TCP -> passthrough
    let mut raw_s = TcpStream::connect(listen_addr).await.unwrap();
    let mut raw_64 = [0x42u8; 64];
    raw_64[0] = 0x11;
    raw_s.write_all(&raw_64).await.unwrap();
    let mut raw_out = [0u8; 64];
    raw_s.read_exact(&mut raw_out).await.unwrap();
    assert_eq!(raw_out, raw_64);
    drop(raw_s);

    tokio::time::sleep(Duration::from_millis(50)).await;
    let snap = metrics.snapshot();
    assert_eq!(snap.intercepted, 2);
    assert_eq!(snap.passthrough, 3);
    assert_eq!(snap.ws_connections, 2);
    assert_eq!(snap.active_connections, 0);
    assert!(snap.bytes_in > 0 && snap.bytes_out > 0);
    assert_eq!(snap.per_dc.get(&2).map(|d| d.connections), Some(1));
    assert_eq!(snap.per_dc.get(&4).map(|d| d.connections), Some(1));

    // Verify all outbound sockets carried bypass_mark = 0x0800_0000
    let marks = connector.marks();
    assert!(!marks.is_empty());
    assert!(marks.iter().all(|(_, _, m)| *m == 0x0800_0000));

    // Verify relay_init dc_idx and non-reserved prefix
    {
        let recs = ws_records.lock().unwrap();
        let used: Vec<_> = recs.iter().filter(|r| !r.relay_init.is_empty()).collect();
        assert_eq!(used.len(), 2);
        assert!(used.iter().any(|r| r.dc_idx == Some(2)));
        assert!(used.iter().any(|r| r.dc_idx == Some(4)));
        for r in used {
            assert!(!is_reserved_obfs2_prefix(&r.relay_init));
        }
    }
    assert_eq!(echo_seen.lock().unwrap().len(), 3);

    handle.shutdown();
    handle.join().await;
    ws_cancel.cancel();
    echo_cancel.cancel();
}

#[tokio::test]
async fn test_f06_transparent_ipv6_dual_stack_and_self_loop_rejection() {
    let (ws_addr, _ws_records, ws_cancel) = spawn_mock_ws_server(MockWssOptions {
        tls_acceptor: None,
        force_status: None,
        retry_after: None,
        redirect_location: None,
        send_ping: false,
        fragment_reply: false,
    })
    .await;

    let resolver = Arc::new(DynamicOrigDstResolver::new(None));
    let metrics = Arc::new(TgProxyMetrics::new(32));
    let cancel = CancellationToken::new();

    let cfg = TgProxyConfig {
        transparent_enabled: true,
        transparent_listen_v4: "127.0.0.1:0".to_string(),
        transparent_listen_v6: "[::1]:0".to_string(),
        explicit_enabled: false,
        pool_size: 1,
        fallback_cfproxy: false,
        tcp_fallback: false,
        ..TgProxyConfig::default()
    };
    let overrides = TgProxyRuntimeOverrides {
        orig_dst_resolver: Some(resolver.clone()),
        wss_endpoint: Some(format!("ws://{ws_addr}")),
        ..TgProxyRuntimeOverrides::default()
    };

    let handle = start_with_overrides(cfg, metrics.clone(), cancel.clone(), overrides)
        .await
        .unwrap();
    let v4_addr = handle.local_addrs().transparent_v4.unwrap();
    let v6_addr = handle.local_addrs().transparent_v6.unwrap();

    // Missing orig_dst (self-loop guard) closes cleanly without looping
    let mut s_loop = TcpStream::connect(v4_addr).await.unwrap();
    let mut tmp = [0u8; 16];
    let n = s_loop.read(&mut tmp).await.unwrap();
    assert_eq!(n, 0);

    // IPv6 transparent raw obfs2 (skip client connect only if host OS firewall blocks ::1 with PermissionDenied)
    resolver.set(Some("149.154.167.51:443".parse().unwrap()));
    match TcpStream::connect(v6_addr).await {
        Ok(mut s6) => {
            let payload = b"IPV6_TRANSPARENT_OK!";
            let (init, mut enc, mut dec) = build_client_obfs2(ProtoTag::Intermediate, 2, None);
            let mut wire = encode_intermediate(payload, false);
            enc.apply_keystream(&mut wire);
            s6.write_all(&init).await.unwrap();
            s6.write_all(&wire).await.unwrap();
            s6.flush().await.unwrap();
            let mut len_buf = [0u8; 4];
            s6.read_exact(&mut len_buf).await.unwrap();
            dec.apply_keystream(&mut len_buf);
            let rlen = (u32::from_le_bytes(len_buf) & 0x7FFF_FFFF) as usize;
            let mut body = vec![0u8; rlen];
            s6.read_exact(&mut body).await.unwrap();
            dec.apply_keystream(&mut body);
            assert_eq!(&body, payload);
        }
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            // Host firewall/sandbox blocks outbound ::1 TCP connect (WinError 10013); dual-stack bind verified above.
        }
        Err(e) => panic!("unexpected IPv6 connect failure to {v6_addr}: {e}"),
    }

    handle.shutdown();
    handle.join().await;
    ws_cancel.cancel();
}

#[tokio::test]
async fn test_f07_explicit_ee_faketls_dd_antireplay_and_masking() {
    let cert = generate_test_cert(&["www.cloudflare.com"]);
    let tls_acc = TlsAcceptor::from(cert.server_cfg_ws.clone());
    let (mask_addr, mask_hits, mask_cancel) = spawn_mock_mask_tls_server(tls_acc).await;
    let (ws_addr, _ws_records, ws_cancel) = spawn_mock_ws_server(MockWssOptions {
        tls_acceptor: None,
        force_status: None,
        retry_after: None,
        redirect_location: None,
        send_ping: false,
        fragment_reply: false,
    })
    .await;

    let secret = [0xCCu8; 16];
    let secret_hex = "cccccccccccccccccccccccccccccccc".to_string();
    let connector = Arc::new(RecordingConnector::default());
    let metrics = Arc::new(TgProxyMetrics::new(64));
    let cancel = CancellationToken::new();

    let cfg = TgProxyConfig {
        transparent_enabled: false,
        explicit_enabled: true,
        explicit_listen: "127.0.0.1:0".to_string(),
        secret_hex,
        fake_tls_domain: "www.cloudflare.com".to_string(),
        pool_size: 1,
        fallback_cfproxy: false,
        tcp_fallback: false,
        bypass_mark: 0x0800_0000,
        ..TgProxyConfig::default()
    };

    let overrides = TgProxyRuntimeOverrides {
        outbound_connector: Some(connector.clone()),
        wss_endpoint: Some(format!("ws://{ws_addr}")),
        mask_addr: Some(mask_addr),
        disable_startup_mask_probe: false,
        ..TgProxyRuntimeOverrides::default()
    };

    let handle = start_with_overrides(cfg, metrics.clone(), cancel.clone(), overrides)
        .await
        .unwrap();
    let exp_addr = handle.local_addrs().explicit.unwrap();
    // Startup mask probe should have hit mask_addr once
    assert!(mask_hits.load(Ordering::Relaxed) >= 1);

    // 1) Valid Fake-TLS ee + inner dd obfs2
    let now = now_unix_secs() as u32;
    let (ch, client_random) = build_fake_tls_client_hello(&secret, "www.cloudflare.com", now, false);
    let mut s = TcpStream::connect(exp_addr).await.unwrap();
    s.write_all(&ch).await.unwrap();
    s.flush().await.unwrap();

    // Read ServerHello + CCS + AppData flight and verify HMAC server_random
    let mut sh_hdr = [0u8; 5];
    s.read_exact(&mut sh_hdr).await.unwrap();
    assert_eq!(sh_hdr[0], TLS_RECORD_HANDSHAKE);
    let sh_len = u16::from_be_bytes([sh_hdr[3], sh_hdr[4]]) as usize;
    let mut sh_body = vec![0u8; sh_len];
    s.read_exact(&mut sh_body).await.unwrap();

    let mut ccs = [0u8; 6];
    s.read_exact(&mut ccs).await.unwrap();
    assert_eq!(ccs[0], TLS_RECORD_CCS);

    let mut app_hdr = [0u8; 5];
    s.read_exact(&mut app_hdr).await.unwrap();
    assert_eq!(app_hdr[0], TLS_RECORD_APPDATA);
    let app_len = u16::from_be_bytes([app_hdr[3], app_hdr[4]]) as usize;
    let mut app_body = vec![0u8; app_len];
    s.read_exact(&mut app_body).await.unwrap();

    let mut flight = Vec::new();
    flight.extend_from_slice(&sh_hdr);
    flight.extend_from_slice(&sh_body);
    flight.extend_from_slice(&ccs);
    flight.extend_from_slice(&app_hdr);
    flight.extend_from_slice(&app_body);
    let server_random: [u8; 32] = flight[11..43].try_into().unwrap();
    flight[11..43].fill(0);
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = Hmac::<Sha256>::new_from_slice(&secret).unwrap();
    mac.update(&client_random);
    mac.update(&flight);
    assert_eq!(&server_random[..], mac.finalize().into_bytes().as_slice());

    // Send CCS + inner dd obfs2 + payload through FakeTlsStream
    s.write_all(&[TLS_RECORD_CCS, 0x03, 0x03, 0x00, 0x01, 0x01])
        .await
        .unwrap();
    let mut tls_client = FakeTlsStream::new(s);
    let (init, mut enc, mut dec) =
        build_client_obfs2(ProtoTag::Intermediate, 2, Some(&secret));
    let msg = b"EE_FAKETLS_ROUNDTRIP_OK!";
    let mut wire = encode_intermediate(msg, false);
    enc.apply_keystream(&mut wire);
    tls_client.write_all(&init).await.unwrap();
    tls_client.write_all(&wire).await.unwrap();
    tls_client.flush().await.unwrap();

    let mut len_buf = [0u8; 4];
    tls_client.read_exact(&mut len_buf).await.unwrap();
    dec.apply_keystream(&mut len_buf);
    let rlen = (u32::from_le_bytes(len_buf) & 0x7FFF_FFFF) as usize;
    let mut reply = vec![0u8; rlen];
    tls_client.read_exact(&mut reply).await.unwrap();
    dec.apply_keystream(&mut reply);
    assert_eq!(&reply, msg);
    drop(tls_client);

    // 2) Anti-replay: replaying exact same `ch` MUST mask to mask_addr!
    assert!(verify_client_hello(&ch, &secret, now_unix_secs()).is_some());
    let mut s_replay = TcpStream::connect(exp_addr).await.unwrap();
    s_replay.write_all(&ch).await.unwrap();
    s_replay.flush().await.unwrap();
    // Since mock mask server completes TLS and writes HTTP 200 (not FakeTLS), we can read TLS ServerHello from mask server
    let mut mask_hdr = [0u8; 5];
    s_replay.read_exact(&mut mask_hdr).await.unwrap();
    assert_eq!(mask_hdr[0], TLS_RECORD_HANDSHAKE);
    drop(s_replay);

    // 3) Invalid secret ClientHello -> masked
    let (bad_ch, _) = build_fake_tls_client_hello(&[0x11u8; 16], "www.cloudflare.com", now, false);
    let mut s_bad = TcpStream::connect(exp_addr).await.unwrap();
    s_bad.write_all(&bad_ch).await.unwrap();
    let mut bad_hdr = [0u8; 5];
    s_bad.read_exact(&mut bad_hdr).await.unwrap();
    assert_eq!(bad_hdr[0], TLS_RECORD_HANDSHAKE);
    drop(s_bad);

    // 4) HTTP active probe -> HTTP 301 redirect
    let mut s_http = TcpStream::connect(exp_addr).await.unwrap();
    s_http
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut http_resp = Vec::new();
    s_http.read_to_end(&mut http_resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&http_resp);
    assert!(resp_str.contains("HTTP/1.1 301 Moved Permanently"));
    assert!(resp_str.contains("Location: https://www.cloudflare.com/"));

    // 5) Direct dd obfuscated2 on same explicit port
    let dd_payload = b"DIRECT_DD_EXPLICIT_OK!!";
    let dd_echo = obfs2_intermediate_roundtrip(exp_addr, 2, Some(&secret), dd_payload).await;
    assert_eq!(dd_echo, dd_payload);

    tokio::time::sleep(Duration::from_millis(50)).await;
    let snap = metrics.snapshot();
    assert_eq!(snap.intercepted, 2);
    assert_eq!(snap.masked, 3);
    assert!(connector
        .marks()
        .iter()
        .all(|(_, _, m)| *m == 0x0800_0000));

    handle.shutdown();
    handle.join().await;
    ws_cancel.cancel();
    mask_cancel.cancel();
}

#[tokio::test]
async fn test_f08_msg_splitter_trickle_fragmentation_ping_and_invalid_rejection() {
    let (ws_addr, ws_records, ws_cancel) = spawn_mock_ws_server(MockWssOptions {
        tls_acceptor: None,
        force_status: None,
        retry_after: None,
        redirect_location: None,
        send_ping: true,
        fragment_reply: true,
    })
    .await;

    let resolver = Arc::new(DynamicOrigDstResolver::new(Some(
        "149.154.167.51:443".parse().unwrap(),
    )));
    let metrics = Arc::new(TgProxyMetrics::new(64));
    let cancel = CancellationToken::new();

    let cfg = TgProxyConfig {
        transparent_enabled: true,
        transparent_listen_v4: "127.0.0.1:0".to_string(),
        transparent_listen_v6: String::new(),
        explicit_enabled: false,
        pool_size: 1,
        fallback_cfproxy: false,
        tcp_fallback: false,
        ..TgProxyConfig::default()
    };
    let overrides = TgProxyRuntimeOverrides {
        orig_dst_resolver: Some(resolver),
        wss_endpoint: Some(format!("ws://{ws_addr}")),
        ..TgProxyRuntimeOverrides::default()
    };

    let handle = start_with_overrides(cfg, metrics.clone(), cancel.clone(), overrides)
        .await
        .unwrap();
    let addr = handle.local_addrs().transparent_v4.unwrap();

    // 1) Abridged 508B + short quickack delivered in 1-byte trickles + OP_PING + fragmented OP_CONT
    let (init, mut enc, mut dec) = build_client_obfs2(ProtoTag::Abridged, 2, None);
    let p1 = vec![0xAA; 12]; // 3 words
    let p2 = vec![0xBB; 508]; // 127 words (extended 4-byte abridged header)
    let mut wire = encode_abridged(&p1, true);
    wire.extend_from_slice(&encode_abridged(&p2, false));
    enc.apply_keystream(&mut wire);

    let mut full = Vec::with_capacity(64 + wire.len());
    full.extend_from_slice(&init);
    full.extend_from_slice(&wire);

    let mut s = TcpStream::connect(addr).await.unwrap();
    s.set_nodelay(true).unwrap();
    for chunk in full.chunks(1) {
        s.write_all(chunk).await.unwrap();
    }
    s.flush().await.unwrap();

    let mut dec_out = Vec::new();
    let mut expected_total = encode_abridged(&p1, true).len() + encode_abridged(&p2, false).len();
    let mut buf = [0u8; 1024];
    while dec_out.len() < expected_total {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0, "unexpected EOF before full abridged reply");
        let chunk = &mut buf[..n];
        dec.apply_keystream(chunk);
        dec_out.extend_from_slice(chunk);
    }
    expected_total = 0;
    let _ = expected_total;
    assert_eq!(&dec_out[1..1 + p1.len()], &p1[..]);
    assert_eq!(&dec_out[1 + p1.len() + 4..], &p2[..]);
    let _ = s.shutdown().await;

    // 2) Invalid 0-word abridged header rejected cleanly
    let (bad_init, mut bad_enc, _) = build_client_obfs2(ProtoTag::Abridged, 2, None);
    let mut bad_frame = [0x00, 0x01, 0x02, 0x03];
    bad_enc.apply_keystream(&mut bad_frame);
    let mut bad_s = TcpStream::connect(addr).await.unwrap();
    bad_s.write_all(&bad_init).await.unwrap();
    bad_s.write_all(&bad_frame).await.unwrap();
    bad_s.shutdown().await.unwrap();
    let mut sink = [0u8; 64];
    let n = bad_s.read(&mut sink).await.unwrap();
    assert_eq!(n, 0);

    tokio::time::sleep(Duration::from_millis(80)).await;
    {
        let recs = ws_records.lock().unwrap();
        let valid_rec = recs.iter().find(|r| r.frames.len() == 2).unwrap();
        assert_eq!(valid_rec.pongs_received, 1);
    }

    handle.shutdown();
    handle.join().await;
    ws_cancel.cancel();
}

#[tokio::test]
async fn test_f09_real_tls_fronting_h2_media_cf_ws_and_tcp_fallback() {
    let cert = generate_test_cert(&[
        "kws2.web.telegram.org",
        "sprinthost.ru",
        "kws2.cf-ws.example.com",
        "kws2.pclead.co.uk",
    ]);
    let ws_acc = TlsAcceptor::from(cert.server_cfg_ws.clone());
    let h2_acc = TlsAcceptor::from(cert.server_cfg_h2.clone());
    let connector = Arc::new(RecordingConnector::default());
    let resolver = Arc::new(DynamicOrigDstResolver::new(Some(
        "149.154.167.51:443".parse().unwrap(),
    )));

    // --- 9a: Real TLS WSS with SNI fronting ("sprinthost.ru") vs Host ("kws2.web.telegram.org") ---
    let (wss_addr, wss_recs, wss_cancel) = spawn_mock_ws_server(MockWssOptions {
        tls_acceptor: Some(ws_acc.clone()),
        force_status: None,
        retry_after: None,
        redirect_location: None,
        send_ping: false,
        fragment_reply: false,
    })
    .await;

    let metrics_a = Arc::new(TgProxyMetrics::new(64));
    let cancel_a = CancellationToken::new();
    let cfg_a = TgProxyConfig {
        transparent_enabled: true,
        transparent_listen_v4: "127.0.0.1:0".to_string(),
        transparent_listen_v6: String::new(),
        pool_size: 2,
        fallback_cfproxy: false,
        tcp_fallback: false,
        ..TgProxyConfig::default()
    };
    let ov_a = TgProxyRuntimeOverrides {
        orig_dst_resolver: Some(resolver.clone()),
        outbound_connector: Some(connector.clone()),
        custom_ca_pem: cert.ca_pem.clone(),
        wss_endpoint: Some(format!("https://127.0.0.1:{}", wss_addr.port())),
        wss_sni: Some("sprinthost.ru".to_string()),
        wss_host: Some("kws2.web.telegram.org".to_string()),
        ..TgProxyRuntimeOverrides::default()
    };
    let h_a = start_with_overrides(cfg_a, metrics_a.clone(), cancel_a.clone(), ov_a)
        .await
        .unwrap();
    let addr_a = h_a.local_addrs().transparent_v4.unwrap();
    let got_a = obfs2_intermediate_roundtrip(addr_a, 2, None, b"FRONTING_TLS_OK!").await;
    assert_eq!(got_a, b"FRONTING_TLS_OK!");
    // Let refill warm pool, then do a second connection to confirm pool hit
    tokio::time::sleep(Duration::from_millis(80)).await;
    let got_a2 = obfs2_intermediate_roundtrip(addr_a, 2, None, b"POOL_REUSE_TLS!!").await;
    assert_eq!(got_a2, b"POOL_REUSE_TLS!!");

    let snap_a = metrics_a.snapshot();
    assert_eq!(snap_a.ws_connections, 2);
    assert_eq!(snap_a.front, 2);
    assert!(snap_a.pool_hits >= 1);
    {
        let recs = wss_recs.lock().unwrap();
        assert!(recs.iter().all(|r| r.sni.as_deref() == Some("sprinthost.ru")));
        assert!(recs.iter().all(|r| r.host_header == "kws2.web.telegram.org"));
    }
    h_a.shutdown();
    h_a.join().await;
    wss_cancel.cancel();

    // --- 9b: Real TLS ALPN H2 Media Pool + 404 MTProto error + 500 fallback ---
    let (h2_ok_addr, h2_bodies, h2_ok_cancel) = spawn_mock_h2_server(h2_acc.clone(), None).await;
    let metrics_c = Arc::new(TgProxyMetrics::new(64));
    let cancel_c = CancellationToken::new();
    let cfg_c = TgProxyConfig {
        transparent_enabled: true,
        transparent_listen_v4: "127.0.0.1:0".to_string(),
        transparent_listen_v6: String::new(),
        fallback_cfproxy: false,
        tcp_fallback: false,
        ..TgProxyConfig::default()
    };
    let ov_c = TgProxyRuntimeOverrides {
        orig_dst_resolver: Some(resolver.clone()),
        outbound_connector: Some(connector.clone()),
        custom_ca_pem: cert.ca_pem.clone(),
        cf_h2_endpoint: Some(format!("https://127.0.0.1:{}", h2_ok_addr.port())),
        ..TgProxyRuntimeOverrides::default()
    };
    let h_c = start_with_overrides(cfg_c, metrics_c.clone(), cancel_c.clone(), ov_c)
        .await
        .unwrap();
    let addr_c = h_c.local_addrs().transparent_v4.unwrap();
    let media_msg = b"MEDIA_H2_PAYLOAD_24BYTES"; // 24B >= 24B min H2 packet size
    let media_echo = obfs2_intermediate_roundtrip(addr_c, -2, None, media_msg).await;
    assert_eq!(media_echo, media_msg);
    assert_eq!(h2_bodies.lock().unwrap()[0], media_msg);
    let snap_c = metrics_c.snapshot();
    assert_eq!(snap_c.cf_h2, 1);
    assert_eq!(snap_c.h2_requests, 1);
    h_c.shutdown();
    h_c.join().await;
    h2_ok_cancel.cancel();

    // H2 404 -> -404 MTProto error packet forwarded to client
    let (h2_404_addr, _, h2_404_cancel) = spawn_mock_h2_server(h2_acc.clone(), Some(404)).await;
    let metrics_404 = Arc::new(TgProxyMetrics::new(32));
    let cancel_404 = CancellationToken::new();
    let cfg_404 = TgProxyConfig {
        transparent_enabled: true,
        transparent_listen_v4: "127.0.0.1:0".to_string(),
        transparent_listen_v6: String::new(),
        fallback_cfproxy: false,
        tcp_fallback: false,
        ..TgProxyConfig::default()
    };
    let ov_404 = TgProxyRuntimeOverrides {
        orig_dst_resolver: Some(resolver.clone()),
        custom_ca_pem: cert.ca_pem.clone(),
        cf_h2_endpoint: Some(format!("https://127.0.0.1:{}", h2_404_addr.port())),
        ..TgProxyRuntimeOverrides::default()
    };
    let h_404 = start_with_overrides(cfg_404, metrics_404, cancel_404.clone(), ov_404)
        .await
        .unwrap();
    let err_pkt =
        obfs2_intermediate_roundtrip(h_404.local_addrs().transparent_v4.unwrap(), -2, None, media_msg)
            .await;
    assert_eq!(err_pkt, (-404i32).to_le_bytes());
    h_404.shutdown();
    h_404.join().await;
    h2_404_cancel.cancel();

    // H2 500 -> domain cooldown + replay failure triggers fallback to TCP DC
    let (h2_500_addr, _, h2_500_cancel) = spawn_mock_h2_server(h2_acc, Some(500)).await;
    let (h2_fb_tcp_addr, h2_fb_tcp_hits, h2_fb_tcp_cancel) = spawn_mock_dc_tcp_server().await;
    let metrics_500 = Arc::new(TgProxyMetrics::new(32));
    let cancel_500 = CancellationToken::new();
    let cfg_500 = TgProxyConfig {
        transparent_enabled: true,
        transparent_listen_v4: "127.0.0.1:0".to_string(),
        transparent_listen_v6: String::new(),
        fallback_cfproxy: false,
        tcp_fallback: true,
        ..TgProxyConfig::default()
    };
    let ov_500 = TgProxyRuntimeOverrides {
        orig_dst_resolver: Some(resolver.clone()),
        outbound_connector: Some(connector.clone()),
        custom_ca_pem: cert.ca_pem.clone(),
        cf_h2_endpoint: Some(format!("https://127.0.0.1:{}", h2_500_addr.port())),
        dc_tcp_endpoint: Some(h2_fb_tcp_addr),
        ..TgProxyRuntimeOverrides::default()
    };
    let h_500 = start_with_overrides(cfg_500, metrics_500.clone(), cancel_500.clone(), ov_500)
        .await
        .unwrap();
    let fb_echo = obfs2_intermediate_roundtrip(
        h_500.local_addrs().transparent_v4.unwrap(),
        -2,
        None,
        media_msg,
    )
    .await;
    assert_eq!(fb_echo, media_msg);
    let snap_500 = metrics_500.snapshot();
    assert!(snap_500.h2_errors >= 1);
    assert_eq!(snap_500.tcp_fallback, 1);
    assert_eq!(h2_fb_tcp_hits.load(Ordering::Relaxed), 1);
    h_500.shutdown();
    h_500.join().await;
    h2_500_cancel.cancel();
    h2_fb_tcp_cancel.cancel();

    // --- 9d: CF WS Balancer + Full Cascade to TCP Fallback ---
    let dead_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let (cf_ws_addr, cf_ws_recs, cf_ws_cancel) = spawn_mock_ws_server(MockWssOptions {
        tls_acceptor: Some(ws_acc),
        force_status: None,
        retry_after: None,
        redirect_location: None,
        send_ping: false,
        fragment_reply: false,
    })
    .await;
    let metrics_d = Arc::new(TgProxyMetrics::new(64));
    let cancel_d = CancellationToken::new();
    let cfg_d = TgProxyConfig {
        transparent_enabled: true,
        transparent_listen_v4: "127.0.0.1:0".to_string(),
        transparent_listen_v6: String::new(),
        cf_proxy_domain: "cf-ws.example.com".to_string(),
        fallback_cfproxy: true,
        tcp_fallback: false,
        ..TgProxyConfig::default()
    };
    let ov_d = TgProxyRuntimeOverrides {
        orig_dst_resolver: Some(resolver.clone()),
        outbound_connector: Some(connector.clone()),
        custom_ca_pem: cert.ca_pem.clone(),
        wss_endpoint: Some(format!("ws://127.0.0.1:{dead_port}")),
        cf_ws_endpoint: Some(format!("https://127.0.0.1:{}", cf_ws_addr.port())),
        ..TgProxyRuntimeOverrides::default()
    };
    let h_d = start_with_overrides(cfg_d, metrics_d.clone(), cancel_d.clone(), ov_d)
        .await
        .unwrap();
    let cf_echo = obfs2_intermediate_roundtrip(
        h_d.local_addrs().transparent_v4.unwrap(),
        2,
        None,
        b"CF_WS_BALANCER!!",
    )
    .await;
    assert_eq!(cf_echo, b"CF_WS_BALANCER!!");
    assert_eq!(metrics_d.snapshot().cf_ws, 1);
    for _ in 0..20 {
        if !cf_ws_recs.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        cf_ws_recs.lock().unwrap()[0].host_header,
        "kws2.cf-ws.example.com"
    );
    h_d.shutdown();
    h_d.join().await;
    cf_ws_cancel.cancel();

    // Full Cascade -> TCP Fallback
    let (dc_tcp_addr, dc_tcp_hits, dc_tcp_cancel) = spawn_mock_dc_tcp_server().await;
    let metrics_e = Arc::new(TgProxyMetrics::new(64));
    let cancel_e = CancellationToken::new();
    let cfg_e = TgProxyConfig {
        transparent_enabled: true,
        transparent_listen_v4: "127.0.0.1:0".to_string(),
        transparent_listen_v6: String::new(),
        cf_proxy_domain: "cf-ws.example.com".to_string(),
        fallback_cfproxy: true,
        tcp_fallback: true,
        bypass_mark: 0x0800_0000,
        ..TgProxyConfig::default()
    };
    let ov_e = TgProxyRuntimeOverrides {
        orig_dst_resolver: Some(resolver),
        outbound_connector: Some(connector.clone()),
        wss_endpoint: Some(format!("ws://127.0.0.1:{dead_port}")),
        cf_ws_endpoint: Some(format!("ws://127.0.0.1:{dead_port}")),
        dc_tcp_endpoint: Some(dc_tcp_addr),
        ..TgProxyRuntimeOverrides::default()
    };
    let h_e = start_with_overrides(cfg_e, metrics_e.clone(), cancel_e.clone(), ov_e)
        .await
        .unwrap();
    let tcp_echo = obfs2_intermediate_roundtrip(
        h_e.local_addrs().transparent_v4.unwrap(),
        2,
        None,
        b"TCP_FALLBACK_OK!",
    )
    .await;
    assert_eq!(tcp_echo, b"TCP_FALLBACK_OK!");
    assert_eq!(metrics_e.snapshot().tcp_fallback, 1);
    assert_eq!(dc_tcp_hits.load(Ordering::Relaxed), 1);
    assert!(connector
        .marks()
        .iter()
        .all(|(_, _, m)| *m == 0x0800_0000));
    h_e.shutdown();
    h_e.join().await;
    dc_tcp_cancel.cancel();
}

#[tokio::test]
async fn test_f10_all_transports_exhausted_metrics_and_ring_buffer_redaction() {
    let dead_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let resolver = Arc::new(DynamicOrigDstResolver::new(Some(
        "149.154.167.51:443".parse().unwrap(),
    )));
    let metrics = Arc::new(TgProxyMetrics::new(5));
    let cancel = CancellationToken::new();

    let cfg = TgProxyConfig {
        transparent_enabled: true,
        transparent_listen_v4: "127.0.0.1:0".to_string(),
        transparent_listen_v6: String::new(),
        fallback_cfproxy: false,
        tcp_fallback: false,
        ..TgProxyConfig::default()
    };
    let ov = TgProxyRuntimeOverrides {
        orig_dst_resolver: Some(resolver),
        wss_endpoint: Some(format!("ws://127.0.0.1:{dead_port}")),
        ..TgProxyRuntimeOverrides::default()
    };
    let handle = start_with_overrides(cfg, metrics.clone(), cancel.clone(), ov)
        .await
        .unwrap();

    // Exhausted transport closes client cleanly without hang
    let (init, mut enc, _) = build_client_obfs2(ProtoTag::Intermediate, 2, None);
    let mut wire = encode_intermediate(b"EXHAUSTED_PAYLOAD", false);
    enc.apply_keystream(&mut wire);
    let mut s = TcpStream::connect(handle.local_addrs().transparent_v4.unwrap())
        .await
        .unwrap();
    s.write_all(&init).await.unwrap();
    s.write_all(&wire).await.unwrap();
    let mut buf = [0u8; 64];
    let n = s.read(&mut buf).await.unwrap();
    assert_eq!(n, 0);

    for i in 0..8 {
        metrics.log(
            LogLevel::Info,
            "audit",
            format!("event {i} via sprinthost.ru -> kws2.web.telegram.org"),
        );
    }

    let snap = metrics.snapshot();
    assert_eq!(snap.intercepted, 1);
    assert!(snap.errors >= 1);
    assert_eq!(snap.active_connections, 0);

    let logs = metrics.recent_logs(10);
    assert_eq!(logs.len(), 5);
    assert!(logs.last().unwrap().message.contains("sprin*****.ru"));
    assert!(logs
        .last()
        .unwrap()
        .message
        .contains("kws2.web.telegram.org"));

    let json = serde_json::to_value(&snap).unwrap();
    assert!(json.get("intercepted").is_some());
    assert!(json.get("passthrough").is_some());
    assert!(json.get("ws_connections").is_some());
    assert!(json.get("cf_worker").is_none());
    assert!(json.get("cf_h2").is_some());
    assert!(json.get("cf_ws").is_some());
    assert!(json.get("tcp_fallback").is_some());
    assert!(json.get("bytes_in").is_some());
    assert!(json.get("bytes_out").is_some());
    assert!(json.get("per_dc").is_some());

    handle.shutdown();
    handle.join().await;
}

#[tokio::test]
async fn test_f09_h2_replay_history_recovers_after_empty_200_ok_and_single_domain_retry() {
    let cert = generate_test_cert(&["kws2.pclead.co.uk"]);
    let h2_acc = TlsAcceptor::from(cert.server_cfg_h2.clone());
    let resolver = Arc::new(DynamicOrigDstResolver::new(Some(
        "149.154.167.51:443".parse().unwrap(),
    )));
    let connector = Arc::new(RecordingConnector::default());

    // Part A: 1st POST /api returns empty 200 OK; 2nd POST /api (replay after 1s idle) echoes reply
    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_a = listener_a.local_addr().unwrap();
    let post_count_a = Arc::new(AtomicUsize::new(0));
    let cancel_srv_a = CancellationToken::new();
    {
        let h2_acc = h2_acc.clone();
        let post_count_a = post_count_a.clone();
        let cancel_bg = cancel_srv_a.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_bg.cancelled() => break,
                    res = listener_a.accept() => {
                        let Ok((tcp, _)) = res else { break };
                        let acc = h2_acc.clone();
                        let post_count = post_count_a.clone();
                        tokio::spawn(async move {
                            let Ok(tls) = acc.accept(tcp).await else { return };
                            let Ok(mut conn) = h2::server::handshake(tls).await else { return };
                            while let Some(Ok((req, mut respond))) = conn.accept().await {
                                let method = req.method().clone();
                                let mut body_stream = req.into_body();
                                let mut req_body = Vec::new();
                                while let Some(Ok(chunk)) = body_stream.data().await {
                                    let _ = body_stream.flow_control().release_capacity(chunk.len());
                                    req_body.extend_from_slice(&chunk);
                                }
                                if method == http::Method::HEAD {
                                    let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                                    let _ = respond.send_response(resp, true);
                                    continue;
                                }
                                let idx = post_count.fetch_add(1, Ordering::SeqCst);
                                let resp = Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/octet-stream")
                                    .body(())
                                    .unwrap();
                                if idx == 0 {
                                    // Empty 200 OK simulating stalled/dropped downstream reply
                                    let _ = respond.send_response(resp, true);
                                } else if let Ok(mut send) = respond.send_response(resp, false) {
                                    let _ = send.send_data(Bytes::from(req_body), true);
                                }
                            }
                        });
                    }
                }
            }
        });
    }

    let metrics_a = Arc::new(TgProxyMetrics::new(64));
    let cancel_a = CancellationToken::new();
    let cfg_a = TgProxyConfig {
        transparent_enabled: true,
        transparent_listen_v4: "127.0.0.1:0".to_string(),
        transparent_listen_v6: String::new(),
        fallback_cfproxy: false,
        tcp_fallback: false,
        ..TgProxyConfig::default()
    };
    let ov_a = TgProxyRuntimeOverrides {
        orig_dst_resolver: Some(resolver.clone()),
        outbound_connector: Some(connector.clone()),
        custom_ca_pem: cert.ca_pem.clone(),
        cf_h2_endpoint: Some(format!("https://127.0.0.1:{}", addr_a.port())),
        ..TgProxyRuntimeOverrides::default()
    };
    let h_a = start_with_overrides(cfg_a, metrics_a.clone(), cancel_a.clone(), ov_a)
        .await
        .unwrap();

    // Encrypted MTProto payload (>=24B, non-zero auth_key_id[0..8])
    let media_msg = b"AUTHKEY1MEDIA_H2_REPLAY!";
    let replay_echo = obfs2_intermediate_roundtrip(
        h_a.local_addrs().transparent_v4.unwrap(),
        -2,
        None,
        media_msg,
    )
    .await;
    assert_eq!(replay_echo, media_msg);
    assert_eq!(post_count_a.load(Ordering::SeqCst), 2);
    assert!(metrics_a.snapshot().h2_requests >= 2);
    h_a.shutdown();
    h_a.join().await;
    cancel_srv_a.cancel();

    // Part B: Single-domain H2 transient 500 on 1st POST recovers on 2nd attempt without 30s cooldown blocking
    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = listener_b.local_addr().unwrap();
    let post_count_b = Arc::new(AtomicUsize::new(0));
    let cancel_srv_b = CancellationToken::new();
    {
        let h2_acc = h2_acc.clone();
        let post_count_b = post_count_b.clone();
        let cancel_bg = cancel_srv_b.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_bg.cancelled() => break,
                    res = listener_b.accept() => {
                        let Ok((tcp, _)) = res else { break };
                        let acc = h2_acc.clone();
                        let post_count = post_count_b.clone();
                        tokio::spawn(async move {
                            let Ok(tls) = acc.accept(tcp).await else { return };
                            let Ok(mut conn) = h2::server::handshake(tls).await else { return };
                            while let Some(Ok((req, mut respond))) = conn.accept().await {
                                let method = req.method().clone();
                                let mut body_stream = req.into_body();
                                let mut req_body = Vec::new();
                                while let Some(Ok(chunk)) = body_stream.data().await {
                                    let _ = body_stream.flow_control().release_capacity(chunk.len());
                                    req_body.extend_from_slice(&chunk);
                                }
                                if method == http::Method::HEAD {
                                    let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                                    let _ = respond.send_response(resp, true);
                                    continue;
                                }
                                let idx = post_count.fetch_add(1, Ordering::SeqCst);
                                if idx == 0 {
                                    let resp = Response::builder().status(StatusCode::INTERNAL_SERVER_ERROR).body(()).unwrap();
                                    let _ = respond.send_response(resp, true);
                                } else {
                                    let resp = Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "application/octet-stream")
                                        .body(())
                                        .unwrap();
                                    if let Ok(mut send) = respond.send_response(resp, false) {
                                        let _ = send.send_data(Bytes::from(req_body), true);
                                    }
                                }
                            }
                        });
                    }
                }
            }
        });
    }

    let metrics_b = Arc::new(TgProxyMetrics::new(64));
    let cancel_b = CancellationToken::new();
    let cfg_b = TgProxyConfig {
        transparent_enabled: true,
        transparent_listen_v4: "127.0.0.1:0".to_string(),
        transparent_listen_v6: String::new(),
        fallback_cfproxy: false,
        tcp_fallback: false,
        ..TgProxyConfig::default()
    };
    let ov_b = TgProxyRuntimeOverrides {
        orig_dst_resolver: Some(resolver),
        outbound_connector: Some(connector),
        custom_ca_pem: cert.ca_pem.clone(),
        cf_h2_endpoint: Some(format!("https://127.0.0.1:{}", addr_b.port())),
        ..TgProxyRuntimeOverrides::default()
    };
    let h_b = start_with_overrides(cfg_b, metrics_b.clone(), cancel_b.clone(), ov_b)
        .await
        .unwrap();
    let retry_echo = obfs2_intermediate_roundtrip(
        h_b.local_addrs().transparent_v4.unwrap(),
        -2,
        None,
        media_msg,
    )
    .await;
    assert_eq!(retry_echo, media_msg);
    assert_eq!(post_count_b.load(Ordering::SeqCst), 2);
    assert_eq!(metrics_b.snapshot().h2_errors, 1);
    h_b.shutdown();
    h_b.join().await;
    cancel_srv_b.cancel();

    // Part C: Empty 200 OK followed by 500 on replay must fall back to TCP losslessly
    let listener_c = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_c = listener_c.local_addr().unwrap();
    let post_count_c = Arc::new(AtomicUsize::new(0));
    let cancel_srv_c = CancellationToken::new();
    {
        let h2_acc = h2_acc.clone();
        let post_count_c = post_count_c.clone();
        let cancel_bg = cancel_srv_c.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_bg.cancelled() => break,
                    res = listener_c.accept() => {
                        let Ok((tcp, _)) = res else { break };
                        let acc = h2_acc.clone();
                        let post_count = post_count_c.clone();
                        tokio::spawn(async move {
                            let Ok(tls) = acc.accept(tcp).await else { return };
                            let Ok(mut conn) = h2::server::handshake(tls).await else { return };
                            while let Some(Ok((req, mut respond))) = conn.accept().await {
                                let method = req.method().clone();
                                let mut body_stream = req.into_body();
                                while let Some(Ok(chunk)) = body_stream.data().await {
                                    let _ = body_stream.flow_control().release_capacity(chunk.len());
                                }
                                if method == http::Method::HEAD {
                                    let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                                    let _ = respond.send_response(resp, true);
                                    continue;
                                }
                                let idx = post_count.fetch_add(1, Ordering::SeqCst);
                                let status = if idx == 0 {
                                    StatusCode::OK
                                } else {
                                    StatusCode::INTERNAL_SERVER_ERROR
                                };
                                let resp = Response::builder().status(status).body(()).unwrap();
                                let _ = respond.send_response(resp, true);
                            }
                        });
                    }
                }
            }
        });
    }

    let (fb_tcp_addr, fb_tcp_hits, fb_tcp_cancel) = spawn_mock_dc_tcp_server().await;
    let metrics_c = Arc::new(TgProxyMetrics::new(64));
    let cancel_c = CancellationToken::new();
    let cfg_c = TgProxyConfig {
        transparent_enabled: true,
        transparent_listen_v4: "127.0.0.1:0".to_string(),
        transparent_listen_v6: String::new(),
        fallback_cfproxy: false,
        tcp_fallback: true,
        ..TgProxyConfig::default()
    };
    let ov_c = TgProxyRuntimeOverrides {
        orig_dst_resolver: Some(Arc::new(DynamicOrigDstResolver::new(Some(
            "149.154.167.51:443".parse().unwrap(),
        )))),
        outbound_connector: Some(Arc::new(RecordingConnector::default())),
        custom_ca_pem: cert.ca_pem.clone(),
        cf_h2_endpoint: Some(format!("https://127.0.0.1:{}", addr_c.port())),
        dc_tcp_endpoint: Some(fb_tcp_addr),
        ..TgProxyRuntimeOverrides::default()
    };
    let h_c = start_with_overrides(cfg_c, metrics_c.clone(), cancel_c.clone(), ov_c)
        .await
        .unwrap();
    let fb_echo = obfs2_intermediate_roundtrip(
        h_c.local_addrs().transparent_v4.unwrap(),
        -2,
        None,
        media_msg,
    )
    .await;
    assert_eq!(fb_echo, media_msg);
    assert!(post_count_c.load(Ordering::SeqCst) >= 2);
    assert_eq!(fb_tcp_hits.load(Ordering::SeqCst), 1);
    assert_eq!(metrics_c.snapshot().tcp_fallback, 1);
    h_c.shutdown();
    h_c.join().await;
    cancel_srv_c.cancel();
    fb_tcp_cancel.cancel();
}

#[tokio::test]
async fn test_mobile_plain_mtproto_workerless_cascade_and_blackhole_ip_cooldown() {
    let (ws_addr, ws_records, ws_cancel) = spawn_mock_ws_server(MockWssOptions {
        tls_acceptor: None,
        force_status: None,
        retry_after: None,
        redirect_location: None,
        send_ping: false,
        fragment_reply: false,
    })
    .await;

    // Hanging TCP blackhole simulating TSPU dropping SYN/ClientHello to 149.154.167.220:443
    let blackhole_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let blackhole_addr = blackhole_listener.local_addr().unwrap();
    let blackhole_hits = Arc::new(AtomicUsize::new(0));
    let bh_hits_bg = blackhole_hits.clone();
    let bh_cancel = CancellationToken::new();
    let bh_cancel_bg = bh_cancel.clone();
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            tokio::select! {
                _ = bh_cancel_bg.cancelled() => break,
                res = blackhole_listener.accept() => {
                    if let Ok((sock, _)) = res {
                        bh_hits_bg.fetch_add(1, Ordering::SeqCst);
                        held.push(sock);
                    } else {
                        break;
                    }
                }
            }
        }
    });

    struct BlackholeWsRedirectConnector {
        blackhole: SocketAddr,
    }
    impl shum_tg_proxy::OutboundConnector for BlackholeWsRedirectConnector {
        fn connect<'a>(
            &'a self,
            addr: SocketAddr,
            _bypass_mark: u32,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<TcpStream>> + Send + 'a>>
        {
            let target = if addr.ip().to_string() == "149.154.167.220" {
                self.blackhole
            } else {
                addr
            };
            Box::pin(TcpStream::connect(target))
        }
        fn connect_host<'a>(
            &'a self,
            host: &'a str,
            port: u16,
            bypass_mark: u32,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<TcpStream>> + Send + 'a>>
        {
            let blackhole = self.blackhole;
            Box::pin(async move {
                if host == "149.154.167.220" {
                    return TcpStream::connect(blackhole).await;
                }
                let addr: SocketAddr = format!("{host}:{port}").parse().unwrap();
                let _ = bypass_mark;
                TcpStream::connect(addr).await
            })
        }
    }

    let resolver = Arc::new(DynamicOrigDstResolver::new(Some(
        "149.154.167.92:443".parse().unwrap(), // Specific DC4 IP
    )));
    let metrics = Arc::new(TgProxyMetrics::new(128));
    let cancel = CancellationToken::new();

    let cfg = TgProxyConfig {
        transparent_enabled: true,
        transparent_listen_v4: "127.0.0.1:0".to_string(),
        transparent_listen_v6: String::new(),
        explicit_enabled: false,
        cf_proxy_domain: "cf-ws.example.com".to_string(),
        fallback_cfproxy: true,
        tcp_fallback: false,
        bypass_mark: 0x0800_0000,
        ..TgProxyConfig::default()
    };

    let overrides = TgProxyRuntimeOverrides {
        orig_dst_resolver: Some(resolver.clone()),
        outbound_connector: Some(Arc::new(BlackholeWsRedirectConnector {
            blackhole: blackhole_addr,
        })),
        cf_ws_endpoint: Some(format!("ws://{ws_addr}")),
        connect_timeout_override: Some(Duration::from_millis(250)),
        ..TgProxyRuntimeOverrides::default()
    };

    let handle = start_with_overrides(cfg, metrics.clone(), cancel.clone(), overrides)
        .await
        .unwrap();
    let listen_addr = handle.local_addrs().transparent_v4.unwrap();

    // 1) Mobile plain Abridged MTProto to DC4:
    // WsPool tries 149.154.167.220 ONCE, marks IP blackholed on timeout, and falls through to CfWs!
    let start_ts = tokio::time::Instant::now();
    let mut payload_abr = vec![0u8; 40];
    payload_abr[8..16].copy_from_slice(&0x6600_0000_0000_0004u64.to_le_bytes());
    payload_abr[16..20].copy_from_slice(&20u32.to_le_bytes());
    payload_abr[20..40].copy_from_slice(b"REQ_PQ_MULTI_20BYTES");
    let mut plain_abr = vec![0xEF];
    plain_abr.extend_from_slice(&encode_abridged(&payload_abr, false));

    let mut s1 = TcpStream::connect(listen_addr).await.unwrap();
    s1.write_all(&plain_abr).await.unwrap();
    s1.flush().await.unwrap();

    let mut hdr1 = [0u8; 1];
    s1.read_exact(&mut hdr1).await.unwrap();
    assert_eq!(hdr1[0] & 0x7F, 10);
    let mut body1 = vec![0u8; 40];
    s1.read_exact(&mut body1).await.unwrap();
    assert_eq!(body1, payload_abr);
    assert!(
        start_ts.elapsed() < Duration::from_secs(2),
        "workerless mobile plain MTProto must recover fast without sequential blackhole hangs"
    );
    drop(s1);
    assert_eq!(
        blackhole_hits.load(Ordering::SeqCst),
        1,
        "blackholed WsPool IP must only be attempted once before IP cooldown"
    );

    // 2) Mobile plain Intermediate MTProto to DIFFERENT DC (DC3: 91.108.8.10):
    // Shared IP cooldown skips 149.154.167.220 in 0ms without hitting blackhole a second time!
    resolver.set(Some("91.108.8.10:443".parse().unwrap()));
    let start_dc3 = tokio::time::Instant::now();
    let mut payload_int = vec![0xAAu8; 56];
    payload_int[0..8].copy_from_slice(b"AUTHKEY!");
    let mut plain_int = vec![0xEE, 0xEE, 0xEE, 0xEE];
    plain_int.extend_from_slice(&encode_intermediate(&payload_int, false));

    let mut s2 = TcpStream::connect(listen_addr).await.unwrap();
    s2.write_all(&plain_int).await.unwrap();
    s2.flush().await.unwrap();

    let mut len_buf = [0u8; 4];
    s2.read_exact(&mut len_buf).await.unwrap();
    let rlen = (u32::from_le_bytes(len_buf) & 0x7FFF_FFFF) as usize;
    assert_eq!(rlen, payload_int.len());
    let mut body2 = vec![0u8; rlen];
    s2.read_exact(&mut body2).await.unwrap();
    assert_eq!(body2, payload_int);
    assert!(
        start_dc3.elapsed() < Duration::from_millis(200),
        "subsequent DCs sharing blackholed redirect IP must skip WsPool immediately"
    );
    assert_eq!(blackhole_hits.load(Ordering::SeqCst), 1);
    drop(s2);

    tokio::time::sleep(Duration::from_millis(50)).await;
    {
        let recs = ws_records.lock().unwrap();
        assert_eq!(recs.len(), 2);
        assert!(
            recs.iter()
                .any(|r| r.host_header == "kws4.cf-ws.example.com" && r.dc_idx == Some(4))
        );
        assert!(
            recs.iter()
                .any(|r| r.host_header == "kws3.cf-ws.example.com" && r.dc_idx == Some(3))
        );
    }
    assert_eq!(metrics.snapshot().cf_ws, 2);

    handle.shutdown();
    handle.join().await;
    bh_cancel.cancel();
    ws_cancel.cancel();
}

#[tokio::test]
async fn test_cf_h2_multi_lane_pipelining_preserves_seq_order_across_lanes() {
    run_local_lanes(0, 0, shum_core::MediaBoostMode::Balanced).await;
}

/// Opt in only. No public endpoints, filesystem payloads, or router reconfiguration.
#[tokio::test]
#[ignore = "loopback performance measurement"]
async fn local_media_transfer() {
    let mib = std::env::var("SHUM_TEST_MIB")
        .unwrap_or_else(|_| "10".into())
        .parse::<usize>()
        .unwrap();
    let rate = std::env::var("SHUM_TEST_MBPS")
        .unwrap_or_else(|_| "0".into())
        .parse::<u64>()
        .unwrap();
    let mode = std::env::var("SHUM_TEST_MODE")
        .unwrap_or_else(|_| "balanced".into())
        .parse()
        .unwrap();
    assert!((1..=200).contains(&mib));
    run_local_lanes(mib, rate, mode).await;
}

async fn run_local_lanes(mib: usize, rate: u64, mode: shum_core::MediaBoostMode) {
    use shum_tg_proxy::bridge::ClientBridgeContext;
    use shum_tg_proxy::transport::{MediaRoute, PoolKey, TransportManager};

    let cert = generate_test_cert(&["kws2.d1.co.uk", "kws2.d2.co.uk"]);
    let mut cfg_h2 = (*cert.server_cfg_h2).clone();
    cfg_h2.alpn_protocols = vec![b"h2".to_vec()];
    let h2_acc = TlsAcceptor::from(Arc::new(cfg_h2));

    async fn spawn_delayed_h2(
        acc: TlsAcceptor,
        delay_ms_even: u64,
        delay_ms_odd: u64,
    ) -> (SocketAddr, Arc<AtomicUsize>, CancellationToken) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let cancel = CancellationToken::new();
        let hits_bg = hits.clone();
        let c_bg = cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = c_bg.cancelled() => break,
                    res = l.accept() => {
                        let Ok((tcp, _)) = res else { break };
                        let acc = acc.clone();
                        let hits_bg = hits_bg.clone();
                        tokio::spawn(async move {
                            tcp.set_nodelay(true).unwrap();
                            let Ok(tls) = acc.accept(tcp).await else { return };
                            let Ok(mut conn) = h2::server::handshake(tls).await else { return };
                            while let Some(Ok((req, mut respond))) = conn.accept().await {
                                // The connection must keep polling while DATA frames arrive.
                                let hits_bg = hits_bg.clone();
                                tokio::spawn(async move {
                                    let method = req.method().clone();
                                    let mut bs = req.into_body();
                                    let mut body = Vec::new();
                                    while let Some(Ok(c)) = bs.data().await {
                                        let _ = bs.flow_control().release_capacity(c.len());
                                        body.extend_from_slice(&c);
                                    }
                                    if method == http::Method::HEAD {
                                        let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                                        let _ = respond.send_response(resp, true);
                                        return;
                                    }
                                    let n = hits_bg.fetch_add(1, Ordering::SeqCst);
                                    let d = if n % 2 == 0 { delay_ms_even } else { delay_ms_odd };
                                    if d > 0 {
                                        tokio::time::sleep(Duration::from_millis(d)).await;
                                    }
                                    let resp = Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "application/octet-stream")
                                        .body(())
                                        .unwrap();
                                    if let Ok(mut send) = respond.send_response(resp, false) {
                                        let _ = send.send_data(Bytes::from(body), true);
                                    }
                                });
                            }
                        });
                    }
                }
            }
        });
        (addr, hits, cancel)
    }

    // Lane 1 stalls even packets (90ms) while faster on odd (5ms) so H2 replies complete out of order!
    let (slow, fast) = if mib == 0 { (90, 5) } else { (0, 0) };
    let (addr1, hits1, c1) = spawn_delayed_h2(h2_acc.clone(), slow, fast).await;
    let (addr2, hits2, c2) = spawn_delayed_h2(h2_acc, fast, slow).await;

    struct DualHostConnector {
        a1: SocketAddr,
        a2: SocketAddr,
    }
    impl OutboundConnector for DualHostConnector {
        fn connect<'a>(
            &'a self,
            addr: SocketAddr,
            _bypass_mark: u32,
        ) -> Pin<Box<dyn Future<Output = std::io::Result<TcpStream>> + Send + 'a>> {
            Box::pin(TcpStream::connect(addr))
        }
        fn connect_host<'a>(
            &'a self,
            host: &'a str,
            _port: u16,
            _bypass_mark: u32,
        ) -> Pin<Box<dyn Future<Output = std::io::Result<TcpStream>> + Send + 'a>> {
            let target = if host.contains("d2.") {
                self.a2
            } else {
                self.a1
            };
            Box::pin(async move {
                let sock = TcpStream::connect(target).await?;
                sock.set_nodelay(true)?;
                Ok(sock)
            })
        }
    }

    let cfg = TgProxyConfig {
        cf_proxy_domain: "d1.co.uk,d2.co.uk".to_string(),
        fallback_cfproxy: true,
        tcp_fallback: false,
        media_boost_mode: mode,
        ..TgProxyConfig::default()
    };
    let ov = TgProxyRuntimeOverrides {
        custom_ca_pem: cert.ca_pem.clone(),
        ..TgProxyRuntimeOverrides::default()
    };
    let metrics = Arc::new(TgProxyMetrics::new(32));
    let tm = TransportManager::new(
        cfg,
        ov,
        Arc::new(DualHostConnector { a1: addr1, a2: addr2 }),
        shum_tg_proxy::TlsContexts::new(&cert.ca_pem).unwrap(),
        metrics.clone(),
    );
    // Warm both H2 lanes concurrently before starting the session, then verify media early-death bypasses direct WS.
    tm.spawn_h2_pool_warm(2, 2);
    for _ in 0..40 {
        if tm.cached_h2_lanes(2, 2).await.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(tm.cached_h2_lanes(2, 2).await.len(), 2);

    tm.note_ws_session_end(true, false, Duration::from_millis(120), true, &metrics)
        .await;
    let route = tm
        .acquire_media_route(PoolKey {
            dc: 2,
            is_media: true,
            is_test_dc: false,
        })
        .await;
    let pre_lanes = match route {
        MediaRoute::CfH2(lanes) => lanes,
        _ => panic!("expected MediaRoute::CfH2 directly after media early death"),
    };
    if mib == 0 {
        assert_eq!(pre_lanes.len(), 2);
    } else {
        assert!(!pre_lanes.is_empty());
    }

    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let mut client = TcpStream::connect(srv_addr).await.unwrap();
    let (server_stream, _) = srv_listener.accept().await.unwrap();
    client.set_nodelay(true).unwrap();
    server_stream.set_nodelay(true).unwrap();

    let ctx = ClientBridgeContext {
        stream: server_stream,
        initial_plain: Vec::new(),
        proto_tag: shum_tg_proxy::mtproto::ProtoTag::Intermediate,
        dc: shum_tg_proxy::mtproto::DecodedDc {
            dc_id: 2,
            is_media: true,
            is_test_dc: false,
        },
        orig_dst: None,
        clt_dec: None,
        clt_enc: None,
    };

    if mib != 0 {
        // Bound memory independently of the payload size. Every 16th block is
        // followed by a small message travelling through the same stream.
        let server = tokio::spawn(shum_tg_proxy::bridge::dispatch_and_bridge(tm, metrics, ctx));
        let (mut reader, mut writer) = client.into_split();
        let start = tokio::time::Instant::now();
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let upload = async move {
            for i in 0..mib * 32 {
                if rate != 0 {
                    let when = Duration::from_micros(i as u64 * 32768 * 8 / rate);
                    tokio::time::sleep_until(start + when).await;
                }
                let body = vec![(i % 250 + 1) as u8; 32768];
                writer
                    .write_all(&encode_intermediate(&body, false))
                    .await
                    .unwrap();
                if i % 16 == 15 {
                    tx.send(tokio::time::Instant::now()).await.unwrap();
                    writer
                        .write_all(&encode_intermediate(&[251; 40], false))
                        .await
                        .unwrap();
                }
            }
            writer.shutdown().await.unwrap();
        };
        let download = async move {
            let mut delays = Vec::new();
            let mut body = vec![0; 32768];
            for i in 0..mib * 32 {
                assert_eq!(reader.read_u32_le().await.unwrap(), 32768);
                reader.read_exact(&mut body).await.unwrap();
                assert!(body.iter().all(|v| *v == (i % 250 + 1) as u8));
                if i % 16 == 15 {
                    assert_eq!(reader.read_u32_le().await.unwrap(), 40);
                    reader.read_exact(&mut body[..40]).await.unwrap();
                    assert_eq!(&body[..40], &[251; 40]);
                    delays.push(rx.recv().await.unwrap().elapsed().as_millis());
                }
            }
            delays.sort_unstable();
            delays[(delays.len() * 95).div_ceil(100) - 1]
        };
        let (_, p95) = tokio::time::timeout(Duration::from_secs(180), async {
            tokio::join!(upload, download)
        })
        .await
        .unwrap();
        let elapsed = start.elapsed().as_secs_f64();
        server.await.unwrap().unwrap();
        println!(
            "transfer mib={mib} mbps={rate} mode={mode} seconds={elapsed:.4} small_p95_ms={p95}"
        );
        c1.cancel();
        c2.cancel();
        return;
    }

    let mut plain_stream = Vec::new();
    let mut expected_bodies = Vec::new();
    for idx in 0..8usize {
        let mut p = vec![0x11u8 + idx as u8; 40];
        p[0..8].copy_from_slice(b"MEDIAKEY");
        plain_stream.extend_from_slice(&encode_intermediate(&p, false));
        expected_bodies.push(p);
    }
    client.write_all(&plain_stream).await.unwrap();
    client.shutdown().await.unwrap();

    shum_tg_proxy::bridge::dispatch_and_bridge(tm.clone(), metrics.clone(), ctx)
        .await
        .unwrap();

    for expected in expected_bodies {
        let mut len_buf = [0u8; 4];
        client.read_exact(&mut len_buf).await.unwrap();
        let len = u32::from_le_bytes(len_buf) as usize;
        assert_eq!(len, expected.len());
        let mut got = vec![0u8; len];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(got, expected);
    }
    assert!(hits1.load(Ordering::SeqCst) >= 2 && hits2.load(Ordering::SeqCst) >= 2);
    c1.cancel();
    c2.cancel();
}

#[tokio::test]
async fn test_cf_h2_hol_bypass_flushes_ready_reply_when_head_seq_stalls() {
    let cert = generate_test_cert(&["kws2.hol.co.uk"]);
    let mut cfg_h2 = (*cert.server_cfg_h2).clone();
    cfg_h2.alpn_protocols = vec![b"h2".to_vec()];
    let h2_acc = TlsAcceptor::from(Arc::new(cfg_h2));

    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let cancel = CancellationToken::new();
    {
        let c_bg = cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = c_bg.cancelled() => break,
                    res = l.accept() => {
                        let Ok((tcp, _)) = res else { break };
                        let acc = h2_acc.clone();
                        tokio::spawn(async move {
                            let Ok(tls) = acc.accept(tcp).await else { return };
                            let Ok(mut conn) = h2::server::handshake(tls).await else { return };
                            while let Some(Ok((req, mut respond))) = conn.accept().await {
                                let method = req.method().clone();
                                let mut bs = req.into_body();
                                let mut body = Vec::new();
                                while let Some(Ok(c)) = bs.data().await {
                                    let _ = bs.flow_control().release_capacity(c.len());
                                    body.extend_from_slice(&c);
                                }
                                if method == http::Method::HEAD {
                                    let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                                    let _ = respond.send_response(resp, true);
                                    continue;
                                }
                                tokio::spawn(async move {
                                    // Stall p0 (and any replay of p0) for 2.4s so REORDER_HOL_BYPASS_TIMEOUT (1.5s) flushes p1 first.
                                    if body.starts_with(b"HOLKEY00") {
                                        tokio::time::sleep(Duration::from_millis(2400)).await;
                                    }
                                    let resp = Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "application/octet-stream")
                                        .body(())
                                        .unwrap();
                                    if let Ok(mut send) = respond.send_response(resp, false) {
                                        let _ = send.send_data(Bytes::from(body), true);
                                    }
                                });
                            }
                        });
                    }
                }
            }
        });
    }

    struct HolConnector(SocketAddr);
    impl OutboundConnector for HolConnector {
        fn connect<'a>(
            &'a self,
            _addr: SocketAddr,
            _bypass_mark: u32,
        ) -> Pin<Box<dyn Future<Output = std::io::Result<TcpStream>> + Send + 'a>> {
            Box::pin(TcpStream::connect(self.0))
        }
        fn connect_host<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
            _bypass_mark: u32,
        ) -> Pin<Box<dyn Future<Output = std::io::Result<TcpStream>> + Send + 'a>> {
            Box::pin(TcpStream::connect(self.0))
        }
    }

    let metrics = Arc::new(TgProxyMetrics::new(32));
    let cfg = TgProxyConfig {
        cf_proxy_domain: "hol.co.uk".to_string(),
        fallback_cfproxy: false,
        tcp_fallback: false,
        ..TgProxyConfig::default()
    };
    let ov = TgProxyRuntimeOverrides {
        custom_ca_pem: cert.ca_pem.clone(),
        cf_h2_endpoint: Some(format!("https://127.0.0.1:{}", addr.port())),
        ..TgProxyRuntimeOverrides::default()
    };
    let tm = shum_tg_proxy::transport::TransportManager::new(
        cfg,
        ov,
        Arc::new(HolConnector(addr)),
        shum_tg_proxy::TlsContexts::new(&cert.ca_pem).unwrap(),
        metrics.clone(),
    );
    tm.spawn_h2_pool_warm(2, 1);
    for _ in 0..40 {
        if !tm.cached_h2_lanes(2, 1).await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tm.note_ws_session_end(true, false, Duration::from_millis(120), true, &metrics)
        .await;

    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let mut stream = TcpStream::connect(srv_addr).await.unwrap();
    let (server_stream, _) = srv_listener.accept().await.unwrap();

    let mut p0 = vec![0xAAu8; 24];
    p0[0..8].copy_from_slice(b"HOLKEY00");
    let mut p1 = vec![0xBBu8; 24];
    p1[0..8].copy_from_slice(b"HOLKEY01");
    let mut wire = encode_intermediate(&p0, false);
    wire.extend_from_slice(&encode_intermediate(&p1, false));
    stream.write_all(&wire).await.unwrap();
    stream.flush().await.unwrap();

    let ctx = shum_tg_proxy::bridge::ClientBridgeContext {
        stream: server_stream,
        initial_plain: Vec::new(),
        proto_tag: shum_tg_proxy::mtproto::ProtoTag::Intermediate,
        dc: shum_tg_proxy::mtproto::DecodedDc {
            dc_id: 2,
            is_media: true,
            is_test_dc: false,
        },
        orig_dst: None,
        clt_dec: None,
        clt_enc: None,
    };
    let bridge_task = tokio::spawn(async move {
        shum_tg_proxy::bridge::dispatch_and_bridge(tm, metrics, ctx).await
    });

    // First reply delivered must be p1 (~1.5s, before p0 finishes at 2.4s).
    let t0 = std::time::Instant::now();
    let mut len_buf = [0u8; 4];
    tokio::time::timeout(Duration::from_millis(2200), stream.read_exact(&mut len_buf))
        .await
        .expect("p1 must flush before p0's 2.4s stall finishes")
        .unwrap();
    let len1 = (u32::from_le_bytes(len_buf) & 0x7FFF_FFFF) as usize;
    let mut got1 = vec![0u8; len1];
    stream.read_exact(&mut got1).await.unwrap();
    assert_eq!(got1, p1);
    assert!(t0.elapsed() >= Duration::from_millis(1300));

    // Delayed p0 must still arrive right after it completes at 2.4s.
    stream.read_exact(&mut len_buf).await.unwrap();
    let len0 = (u32::from_le_bytes(len_buf) & 0x7FFF_FFFF) as usize;
    let mut got0 = vec![0u8; len0];
    stream.read_exact(&mut got0).await.unwrap();
    assert_eq!(got0, p0);

    let _ = stream.shutdown().await;
    bridge_task.await.unwrap().unwrap();
    cancel.cancel();
}
