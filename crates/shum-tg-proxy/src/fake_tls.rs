use std::collections::{BTreeMap, HashSet, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use rand::{Rng, RngCore};
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::platform::OutboundConnector;

type HmacSha256 = Hmac<Sha256>;

pub const TLS_RECORD_CCS: u8 = 0x14;
pub const TLS_RECORD_ALERT: u8 = 0x15;
pub const TLS_RECORD_HANDSHAKE: u8 = 0x16;
pub const TLS_RECORD_APPDATA: u8 = 0x17;

pub const TLS_APPDATA_MAX: usize = 16384;
pub const APPDATA_MIN: usize = 64;
pub const TIMESTAMP_TOLERANCE_SECS: i64 = 120;
pub const REPLAY_CACHE_SIZE: usize = 65_536;
pub const REPLAY_WINDOW: Duration = Duration::from_secs(241);

#[derive(Debug, Clone)]
pub struct VerifiedClientHello {
    pub client_random: [u8; 32],
    pub session_id: Vec<u8>,
    pub timestamp: u32,
}

#[derive(Debug, Clone, Default)]
pub struct ClientHelloInfo {
    pub cipher_suites: Vec<u16>,
    pub key_shares: BTreeMap<u16, usize>,
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn verify_client_hello(
    client_hello: &[u8],
    secret: &[u8; 16],
    now_secs: i64,
) -> Option<VerifiedClientHello> {
    if client_hello.len() < 43 {
        return None;
    }
    if client_hello[0] != TLS_RECORD_HANDSHAKE || client_hello[5] != 0x01 {
        return None;
    }

    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&client_hello[11..43]);

    const ZERO_RANDOM: [u8; 32] = [0u8; 32];
    let mut mac = HmacSha256::new_from_slice(secret).ok()?;
    mac.update(&client_hello[..11]);
    mac.update(&ZERO_RANDOM);
    mac.update(&client_hello[43..]);
    let expected = mac.finalize().into_bytes();

    // Constant-time compare expected[0..28] vs client_random[0..28]
    let mut diff = 0u8;
    for i in 0..28 {
        diff |= expected[i] ^ client_random[i];
    }
    if diff != 0 {
        return None;
    }

    let ts_bytes = [
        client_random[28] ^ expected[28],
        client_random[29] ^ expected[29],
        client_random[30] ^ expected[30],
        client_random[31] ^ expected[31],
    ];
    let timestamp = u32::from_le_bytes(ts_bytes);
    if (now_secs - timestamp as i64).abs() > TIMESTAMP_TOLERANCE_SECS {
        return None;
    }

    let session_id = if client_hello.len() >= 76 && client_hello[43] == 0x20 {
        client_hello[44..76].to_vec()
    } else {
        vec![0u8; 32]
    };

    Some(VerifiedClientHello {
        client_random,
        session_id,
        timestamp,
    })
}

#[derive(Debug)]
struct ReplayState {
    order: VecDeque<([u8; 32], Instant)>,
    seen: HashSet<[u8; 32]>,
}

/// Bounded 65,536-entry FIFO anti-replay cache with 241s window.
#[derive(Debug)]
pub struct ReplayCache {
    state: Mutex<ReplayState>,
    capacity: usize,
    window: Duration,
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::new(REPLAY_CACHE_SIZE, REPLAY_WINDOW)
    }
}

impl ReplayCache {
    pub fn new(capacity: usize, window: Duration) -> Self {
        let cap = capacity.max(1);
        Self {
            state: Mutex::new(ReplayState {
                order: VecDeque::with_capacity(cap.min(4096)),
                seen: HashSet::with_capacity(cap.min(4096)),
            }),
            capacity: cap,
            window,
        }
    }

    pub fn check_and_insert(&self, client_random: [u8; 32]) -> bool {
        self.check_and_insert_at(client_random, Instant::now())
    }

    pub fn check_and_insert_at(&self, client_random: [u8; 32], now: Instant) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        while let Some((_, expiry)) = guard.order.front() {
            if *expiry <= now {
                if let Some((old, _)) = guard.order.pop_front() {
                    guard.seen.remove(&old);
                }
            } else {
                break;
            }
        }

        if guard.seen.contains(&client_random) {
            return false;
        }

        if guard.order.len() >= self.capacity {
            if let Some((old, _)) = guard.order.pop_front() {
                guard.seen.remove(&old);
            }
        }

        guard.order.push_back((client_random, now + self.window));
        guard.seen.insert(client_random);
        true
    }
}

pub fn parse_client_hello(client_hello: &[u8]) -> ClientHelloInfo {
    let mut info = ClientHelloInfo::default();
    let len = client_hello.len();
    let mut pos = 43usize; // 5 (record) + 4 (handshake) + 2 (version) + 32 (random)
    if pos >= len {
        return info;
    }

    let sid_len = client_hello[pos] as usize;
    pos = pos.saturating_add(1 + sid_len);
    if pos + 2 > len {
        return info;
    }

    let suites_len = u16::from_be_bytes([client_hello[pos], client_hello[pos + 1]]) as usize;
    pos += 2;
    if pos + suites_len > len {
        return info;
    }
    for chunk in client_hello[pos..pos + suites_len].as_chunks::<2>().0 {
        info.cipher_suites
            .push(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    pos += suites_len;

    if pos >= len {
        return info;
    }
    let comp_len = client_hello[pos] as usize;
    pos = pos.saturating_add(1 + comp_len);
    if pos + 2 > len {
        return info;
    }

    let ext_total = u16::from_be_bytes([client_hello[pos], client_hello[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos.saturating_add(ext_total).min(len);
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([client_hello[pos], client_hello[pos + 1]]);
        let ext_len = u16::from_be_bytes([client_hello[pos + 2], client_hello[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0033 && ext_len >= 2 {
            let ks_len = u16::from_be_bytes([client_hello[pos], client_hello[pos + 1]]) as usize;
            let mut ks_pos = pos + 2;
            let ks_end = ks_pos.saturating_add(ks_len).min(pos + ext_len);
            while ks_pos + 4 <= ks_end {
                let group = u16::from_be_bytes([client_hello[ks_pos], client_hello[ks_pos + 1]]);
                let key_len =
                    u16::from_be_bytes([client_hello[ks_pos + 2], client_hello[ks_pos + 3]])
                        as usize;
                ks_pos += 4;
                if ks_pos + key_len > ks_end {
                    break;
                }
                info.key_shares.entry(group).or_insert(key_len);
                ks_pos += key_len;
            }
        }
        pos += ext_len;
    }

    info
}

pub fn build_server_hello(
    info: &ClientHelloInfo,
    client_random: &[u8; 32],
    session_id: &[u8],
    secret: &[u8; 16],
    appdata_len: usize,
) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let app_len = appdata_len.clamp(APPDATA_MIN, TLS_APPDATA_MAX);

    let selected_cipher = [0x1301u16, 0x1303, 0x1302]
        .into_iter()
        .find(|c| info.cipher_suites.contains(c))
        .unwrap_or(0x1301);

    let mut x25519_pub = [0u8; 32];
    rng.fill_bytes(&mut x25519_pub);
    x25519_pub[31] &= 0x7F;

    let (group, key_exchange): (u16, Vec<u8>) = if info.key_shares.get(&0x11EC) == Some(&1216) {
        let mut buf = vec![0u8; 1088 + 32];
        rng.fill_bytes(&mut buf[..1088]);
        buf[1088..].copy_from_slice(&x25519_pub);
        (0x11EC, buf)
    } else {
        (0x001D, x25519_pub.to_vec())
    };

    let mut extensions = Vec::with_capacity(16 + key_exchange.len());
    // supported_versions (0x002b) -> TLS 1.3 (0x0304)
    extensions.extend_from_slice(&0x002Bu16.to_be_bytes());
    extensions.extend_from_slice(&2u16.to_be_bytes());
    extensions.extend_from_slice(&0x0304u16.to_be_bytes());
    // key_share (0x0033)
    extensions.extend_from_slice(&0x0033u16.to_be_bytes());
    extensions.extend_from_slice(&((4 + key_exchange.len()) as u16).to_be_bytes());
    extensions.extend_from_slice(&group.to_be_bytes());
    extensions.extend_from_slice(&(key_exchange.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&key_exchange);

    let sid = if session_id.len() > 255 {
        &session_id[..255]
    } else {
        session_id
    };
    let mut sh_body = Vec::with_capacity(64 + sid.len() + extensions.len());
    sh_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    sh_body.extend_from_slice(&[0u8; 32]); // placeholder random (offset 11..43 of full flight)
    sh_body.push(sid.len() as u8);
    sh_body.extend_from_slice(sid);
    sh_body.extend_from_slice(&selected_cipher.to_be_bytes());
    sh_body.push(0x00); // compression null
    sh_body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    sh_body.extend_from_slice(&extensions);

    let body_len = sh_body.len();
    let mut hs_msg = Vec::with_capacity(4 + body_len);
    hs_msg.push(0x02); // ServerHello
    hs_msg.push(((body_len >> 16) & 0xFF) as u8);
    hs_msg.push(((body_len >> 8) & 0xFF) as u8);
    hs_msg.push((body_len & 0xFF) as u8);
    hs_msg.extend_from_slice(&sh_body);

    let mut response = Vec::with_capacity(5 + hs_msg.len() + 6 + 5 + app_len);
    // Record 1: ServerHello
    response.extend_from_slice(&[TLS_RECORD_HANDSHAKE, 0x03, 0x03]);
    response.extend_from_slice(&(hs_msg.len() as u16).to_be_bytes());
    response.extend_from_slice(&hs_msg);
    // Record 2: ChangeCipherSpec
    response.extend_from_slice(&[TLS_RECORD_CCS, 0x03, 0x03, 0x00, 0x01, 0x01]);
    // Record 3: AppData
    response.extend_from_slice(&[TLS_RECORD_APPDATA, 0x03, 0x03]);
    response.extend_from_slice(&(app_len as u16).to_be_bytes());
    let app_start = response.len();
    response.resize(app_start + app_len, 0);
    rng.fill_bytes(&mut response[app_start..]);

    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC key");
    mac.update(client_random);
    mac.update(&response);
    let server_random = mac.finalize().into_bytes();
    response[11..43].copy_from_slice(&server_random);

    response
}

pub fn pick_appdata_len(profiled: Option<usize>) -> usize {
    match profiled {
        Some(len) => len.clamp(APPDATA_MIN, TLS_APPDATA_MAX),
        None => rand::thread_rng().gen_range(64..=160),
    }
}

/// Probes `fake_tls_domain:443` (or `mask_addr`) at startup to measure its first TLS 1.3
/// AppData record length for ServerHello flight mimicry.
pub async fn probe_appdata_len(
    domain: &str,
    mask_addr: Option<SocketAddr>,
    connector: &dyn OutboundConnector,
    bypass_mark: u32,
) -> Option<usize> {
    if domain.trim().is_empty() && mask_addr.is_none() {
        return None;
    }

    let deadline = Duration::from_secs(5);
    let fut = async {
        let mut stream = match mask_addr {
            Some(addr) => connector.connect(addr, bypass_mark).await.ok()?,
            None => connector
                .connect_host(domain, 443, bypass_mark)
                .await
                .ok()?,
        };
        let ch = build_probe_client_hello(domain);
        stream.write_all(&ch).await.ok()?;
        stream.flush().await.ok()?;

        loop {
            let mut hdr = [0u8; 5];
            stream.read_exact(&mut hdr).await.ok()?;
            let rtype = hdr[0];
            let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if rec_len > 18_432 {
                return None;
            }
            if rtype == TLS_RECORD_APPDATA {
                return Some(rec_len.clamp(APPDATA_MIN, TLS_APPDATA_MAX));
            }
            if rtype != TLS_RECORD_HANDSHAKE && rtype != TLS_RECORD_CCS {
                return None;
            }
            let mut discard = vec![0u8; rec_len];
            stream.read_exact(&mut discard).await.ok()?;
        }
    };

    tokio::time::timeout(deadline, fut).await.ok().flatten()
}

fn build_probe_client_hello(sni: &str) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut random = [0u8; 32];
    let mut sid = [0u8; 32];
    let mut x25519 = [0u8; 32];
    rng.fill_bytes(&mut random);
    rng.fill_bytes(&mut sid);
    rng.fill_bytes(&mut x25519);
    x25519[31] &= 0x7F;

    let mut exts = Vec::new();
    if !sni.is_empty() {
        let name = sni.as_bytes();
        let entry_len = 3 + name.len();
        let list_len = entry_len;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&((2 + list_len) as u16).to_be_bytes());
        exts.extend_from_slice(&(list_len as u16).to_be_bytes());
        exts.push(0x00); // host_name
        exts.extend_from_slice(&(name.len() as u16).to_be_bytes());
        exts.extend_from_slice(name);
    }
    // supported_versions: TLS 1.3 + 1.2
    exts.extend_from_slice(&0x002Bu16.to_be_bytes());
    exts.extend_from_slice(&5u16.to_be_bytes());
    exts.push(4);
    exts.extend_from_slice(&[0x03, 0x04, 0x03, 0x03]);
    // supported_groups: x25519
    exts.extend_from_slice(&0x000Au16.to_be_bytes());
    exts.extend_from_slice(&4u16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&0x001Du16.to_be_bytes());
    // signature_algorithms
    exts.extend_from_slice(&0x000Du16.to_be_bytes());
    exts.extend_from_slice(&6u16.to_be_bytes());
    exts.extend_from_slice(&4u16.to_be_bytes());
    exts.extend_from_slice(&[0x04, 0x03, 0x08, 0x04]);
    // alpn: h2, http/1.1
    let alpn_list = b"\x02h2\x08http/1.1";
    exts.extend_from_slice(&0x0010u16.to_be_bytes());
    exts.extend_from_slice(&((2 + alpn_list.len()) as u16).to_be_bytes());
    exts.extend_from_slice(&(alpn_list.len() as u16).to_be_bytes());
    exts.extend_from_slice(alpn_list);
    // key_share: x25519
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&((2 + 2 + 2 + 32) as u16).to_be_bytes());
    exts.extend_from_slice(&((2 + 2 + 32) as u16).to_be_bytes());
    exts.extend_from_slice(&0x001Du16.to_be_bytes());
    exts.extend_from_slice(&32u16.to_be_bytes());
    exts.extend_from_slice(&x25519);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(&sid);
    // Cipher suites: TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256, TLS_AES_256_GCM_SHA384
    body.extend_from_slice(&6u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01, 0x13, 0x03, 0x13, 0x02]);
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01);
    hs.push(((body.len() >> 16) & 0xFF) as u8);
    hs.push(((body.len() >> 8) & 0xFF) as u8);
    hs.push((body.len() & 0xFF) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[TLS_RECORD_HANDSHAKE, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// Builds a valid Fake-TLS `ee` ClientHello signed with `secret` and `timestamp` (for tests).
pub fn build_fake_tls_client_hello(
    secret: &[u8; 16],
    sni: &str,
    timestamp_unix: u32,
    use_mlkem: bool,
) -> (Vec<u8>, [u8; 32]) {
    let mut ch = if use_mlkem {
        build_probe_client_hello_mlkem(sni)
    } else {
        build_probe_client_hello(sni)
    };
    ch[11..43].fill(0);
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC");
    mac.update(&ch);
    let digest = mac.finalize().into_bytes();
    let ts_bytes = timestamp_unix.to_le_bytes();
    let mut random = [0u8; 32];
    random[..28].copy_from_slice(&digest[..28]);
    for i in 0..4 {
        random[28 + i] = digest[28 + i] ^ ts_bytes[i];
    }
    ch[11..43].copy_from_slice(&random);
    (ch, random)
}

fn build_probe_client_hello_mlkem(sni: &str) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut sid = [0u8; 32];
    let mut mlkem_key = vec![0u8; 1216];
    rng.fill_bytes(&mut sid);
    rng.fill_bytes(&mut mlkem_key);

    let mut exts = Vec::new();
    if !sni.is_empty() {
        let name = sni.as_bytes();
        let entry_len = 3 + name.len();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&((2 + entry_len) as u16).to_be_bytes());
        exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(name.len() as u16).to_be_bytes());
        exts.extend_from_slice(name);
    }
    // key_share with X25519MLKEM768 (0x11ec, 1216B)
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&((2 + 4 + 1216) as u16).to_be_bytes());
    exts.extend_from_slice(&((4 + 1216) as u16).to_be_bytes());
    exts.extend_from_slice(&0x11ECu16.to_be_bytes());
    exts.extend_from_slice(&1216u16.to_be_bytes());
    exts.extend_from_slice(&mlkem_key);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0u8; 32]);
    body.push(32);
    body.extend_from_slice(&sid);
    body.extend_from_slice(&4u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x02, 0x13, 0x01]);
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01);
    hs.push(((body.len() >> 16) & 0xFF) as u8);
    hs.push(((body.len() >> 8) & 0xFF) as u8);
    hs.push((body.len() & 0xFF) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[TLS_RECORD_HANDSHAKE, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[derive(Debug)]
enum ReadState {
    ReadingHeader { buf: [u8; 5], pos: usize },
    SkippingRecord { remaining: usize },
    ReadingPayload { remaining: usize },
    Eof,
}

/// AsyncRead + AsyncWrite wrapper stripping TLS `0x17` AppData headers (and skipping `0x14` CCS)
/// on read, and wrapping outgoing writes into `<= 16384B` `0x17 0x03 0x03` TLS records.
pub struct FakeTlsStream<S> {
    inner: S,
    read_state: ReadState,
    scratch: Vec<u8>,
    write_buf: Vec<u8>,
    write_pos: usize,
}

impl<S> FakeTlsStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            read_state: ReadState::ReadingHeader {
                buf: [0u8; 5],
                pos: 0,
            },
            scratch: Vec::new(),
            write_buf: Vec::new(),
            write_pos: 0,
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FakeTlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            match &mut this.read_state {
                ReadState::Eof => return Poll::Ready(Ok(())),
                ReadState::ReadingHeader { buf, pos } => {
                    while *pos < 5 {
                        let mut rb = ReadBuf::new(&mut buf[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    this.read_state = ReadState::Eof;
                                    return Poll::Ready(Ok(()));
                                }
                                *pos += n;
                            }
                        }
                    }
                    let rtype = buf[0];
                    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                    match rtype {
                        TLS_RECORD_CCS => {
                            this.read_state = if rec_len == 0 {
                                ReadState::ReadingHeader {
                                    buf: [0u8; 5],
                                    pos: 0,
                                }
                            } else {
                                ReadState::SkippingRecord { remaining: rec_len }
                            };
                        }
                        TLS_RECORD_APPDATA => {
                            this.read_state = if rec_len == 0 {
                                ReadState::ReadingHeader {
                                    buf: [0u8; 5],
                                    pos: 0,
                                }
                            } else {
                                ReadState::ReadingPayload { remaining: rec_len }
                            };
                        }
                        _ => {
                            this.read_state = ReadState::Eof;
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
                ReadState::SkippingRecord { remaining } => {
                    if this.scratch.is_empty() {
                        this.scratch.resize(4096, 0);
                    }
                    while *remaining > 0 {
                        let to_read = (*remaining).min(this.scratch.len());
                        let mut rb = ReadBuf::new(&mut this.scratch[..to_read]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    this.read_state = ReadState::Eof;
                                    return Poll::Ready(Ok(()));
                                }
                                *remaining -= n;
                            }
                        }
                    }
                    this.read_state = ReadState::ReadingHeader {
                        buf: [0u8; 5],
                        pos: 0,
                    };
                }
                ReadState::ReadingPayload { remaining } => {
                    if out.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    let max_read = (*remaining).min(out.remaining());
                    let before = out.filled().len();
                    let (n, initialized) = {
                        let mut sub = out.take(max_read);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = sub.filled().len();
                                if n == 0 {
                                    this.read_state = ReadState::Eof;
                                    return Poll::Ready(Ok(()));
                                }
                                (n, sub.initialized().len())
                            }
                        }
                    };
                    unsafe {
                        out.assume_init(before + initialized);
                    }
                    out.set_filled(before + n);
                    *remaining -= n;
                    if *remaining == 0 {
                        this.read_state = ReadState::ReadingHeader {
                            buf: [0u8; 5],
                            pos: 0,
                        };
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FakeTlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // First drain any buffered record from a prior partial write
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "inner FakeTlsStream closed during write",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.write_buf.clear();
        this.write_pos = 0;

        let chunk_len = buf.len().min(TLS_APPDATA_MAX);
        this.write_buf.reserve(5 + chunk_len);
        this.write_buf
            .extend_from_slice(&[TLS_RECORD_APPDATA, 0x03, 0x03]);
        this.write_buf
            .extend_from_slice(&(chunk_len as u16).to_be_bytes());
        this.write_buf.extend_from_slice(&buf[..chunk_len]);

        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => {
                    // We already consumed `chunk_len` into `write_buf` and will flush it on next write/flush.
                    return Poll::Ready(Ok(chunk_len));
                }
                Poll::Ready(Err(e)) => {
                    this.write_buf.clear();
                    this.write_pos = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "inner FakeTlsStream closed during write",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }

        this.write_buf.clear();
        this.write_pos = 0;
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "inner FakeTlsStream closed during flush",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.write_buf.clear();
        this.write_pos = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Active-probe masking: forwards the exact captured ClientHello bytes to `mask_addr` or
/// `fake_tls_domain:443` via `OutboundConnector` (`SO_MARK = bypass_mark`), then relays bidirectionally.
pub async fn mask_tls_probe(
    mut client: tokio::net::TcpStream,
    buffered_client_hello: &[u8],
    domain: &str,
    mask_addr: Option<SocketAddr>,
    connector: &dyn OutboundConnector,
    bypass_mark: u32,
) -> io::Result<()> {
    let connect_fut = async {
        match mask_addr {
            Some(addr) => connector.connect(addr, bypass_mark).await,
            None => connector.connect_host(domain, 443, bypass_mark).await,
        }
    };
    let mut upstream = tokio::time::timeout(Duration::from_secs(10), connect_fut)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "mask connect timed out"))??;

    upstream.write_all(buffered_client_hello).await?;
    upstream.flush().await?;

    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

pub async fn send_http_301_redirect(
    client: &mut tokio::net::TcpStream,
    domain: &str,
) -> io::Result<()> {
    let clean_domain = domain.trim();
    let resp = format!(
        "HTTP/1.1 301 Moved Permanently\r\nLocation: https://{clean_domain}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    client.write_all(resp.as_bytes()).await?;
    client.flush().await?;
    let _ = client.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[test]
    fn test_fake_tls_verify_client_hello_and_timestamp_window() {
        let secret = [0x42u8; 16];
        let now = 1_700_000_000i64;
        let (ch, random) =
            build_fake_tls_client_hello(&secret, "www.cloudflare.com", now as u32, false);

        let verified = verify_client_hello(&ch, &secret, now + 119).expect("within +120s");
        assert_eq!(verified.client_random, random);
        assert_eq!(verified.timestamp, now as u32);
        assert_eq!(verified.session_id.len(), 32);

        assert!(verify_client_hello(&ch, &secret, now + 121).is_none());
        assert!(verify_client_hello(&ch, &secret, now - 121).is_none());
        assert!(verify_client_hello(&ch, &[0x99u8; 16], now).is_none());

        // Tampered byte invalidates HMAC
        let mut bad = ch.clone();
        bad[45] ^= 0x01;
        assert!(verify_client_hello(&bad, &secret, now).is_none());
    }

    #[test]
    fn test_replay_cache_capacity_and_241s_expiry() {
        let cache = ReplayCache::new(2, Duration::from_secs(241));
        let t0 = Instant::now();
        let r1 = [1u8; 32];
        let r2 = [2u8; 32];
        let r3 = [3u8; 32];

        assert!(cache.check_and_insert_at(r1, t0));
        assert!(!cache.check_and_insert_at(r1, t0 + Duration::from_secs(240)));
        assert!(cache.check_and_insert_at(r2, t0 + Duration::from_secs(10)));
        // Evicts r1 when capacity=2 is exceeded
        assert!(cache.check_and_insert_at(r3, t0 + Duration::from_secs(11)));
        assert!(cache.check_and_insert_at(r1, t0 + Duration::from_secs(12)));
        // Expiry after 241s allows r2 again
        assert!(cache.check_and_insert_at(r2, t0 + Duration::from_secs(252)));
    }

    #[test]
    fn test_server_hello_mimicry_x25519_and_mlkem768() {
        let secret = [0x11u8; 16];
        let now = 1_700_000_000u32;

        // X25519
        let (ch, random) = build_fake_tls_client_hello(&secret, "example.com", now, false);
        let info = parse_client_hello(&ch);
        assert!(info.key_shares.contains_key(&0x001D));
        let resp = build_server_hello(&info, &random, &[0xAA; 32], &secret, 96);
        // Verify HMAC-SHA256 server_random at [11..43]
        let mut resp_zeroed = resp.clone();
        resp_zeroed[11..43].fill(0);
        let mut mac = HmacSha256::new_from_slice(&secret).unwrap();
        mac.update(&random);
        mac.update(&resp_zeroed);
        assert_eq!(&resp[11..43], mac.finalize().into_bytes().as_slice());

        // X25519MLKEM768
        let (ch_ml, random_ml) = build_fake_tls_client_hello(&secret, "example.com", now, true);
        let info_ml = parse_client_hello(&ch_ml);
        assert_eq!(info_ml.key_shares.get(&0x11EC), Some(&1216));
        let resp_ml = build_server_hello(&info_ml, &random_ml, &[0xBB; 32], &secret, 128);
        assert!(resp_ml.len() > 1120);
    }

    #[tokio::test]
    async fn test_fake_tls_stream_ccs_skip_and_chunking() {
        let (a, mut b) = duplex(65536);
        let mut wrapped = FakeTlsStream::new(a);

        // Send CCS + two AppData records from peer
        let mut wire = vec![TLS_RECORD_CCS, 0x03, 0x03, 0x00, 0x01, 0x01];
        wire.extend_from_slice(&[TLS_RECORD_APPDATA, 0x03, 0x03, 0x00, 0x05]);
        wire.extend_from_slice(b"HELLO");
        wire.extend_from_slice(&[TLS_RECORD_CCS, 0x03, 0x03, 0x00, 0x02, 0x01, 0x02]);
        wire.extend_from_slice(&[TLS_RECORD_APPDATA, 0x03, 0x03, 0x00, 0x06]);
        wire.extend_from_slice(b"_WORLD");
        b.write_all(&wire).await.unwrap();

        let mut got = [0u8; 11];
        wrapped.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"HELLO_WORLD");

        // Write > 16384 bytes -> must emit multiple <=16384 TLS records
        let big = vec![0x7Au8; 20000];
        wrapped.write_all(&big).await.unwrap();
        wrapped.flush().await.unwrap();
        drop(wrapped);

        let mut raw_out = Vec::new();
        b.read_to_end(&mut raw_out).await.unwrap();
        // Record 1: 5 + 16384; Record 2: 5 + 3616
        assert_eq!(raw_out.len(), 5 + 16384 + 5 + 3616);
        assert_eq!(&raw_out[0..5], &[0x17, 0x03, 0x03, 0x40, 0x00]);
        assert_eq!(&raw_out[5 + 16384..5 + 16384 + 3], &[0x17, 0x03, 0x03]);
    }
}
