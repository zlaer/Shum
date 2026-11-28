use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use aes::Aes256;
use aes::cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use ipnet::{Ipv4Net, Ipv6Net};
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::error::{Result, TgProxyError};

pub type Aes256Ctr = Ctr128BE<Aes256>;

pub const PROTO_ABRIDGED_INT: u32 = 0xEFEF_EFEF;
pub const PROTO_INTERMEDIATE_INT: u32 = 0xEEEE_EEEE;
pub const PROTO_PADDED_INTERMEDIATE_INT: u32 = 0xDDDD_DDDD;

pub const MAX_MTPROTO_FRAME_LEN: usize = 16 * 1024 * 1024;
pub const MAX_H2_PACKET_LEN: usize = 4 * 1024 * 1024;
pub const MAX_PLAIN_PADDING: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtoTag {
    Abridged,
    Intermediate,
    PaddedIntermediate,
}

impl ProtoTag {
    pub fn from_bytes(b: [u8; 4]) -> Option<Self> {
        match b {
            [0xEF, 0xEF, 0xEF, 0xEF] => Some(ProtoTag::Abridged),
            [0xEE, 0xEE, 0xEE, 0xEE] => Some(ProtoTag::Intermediate),
            [0xDD, 0xDD, 0xDD, 0xDD] => Some(ProtoTag::PaddedIntermediate),
            _ => None,
        }
    }

    pub fn to_bytes(self) -> [u8; 4] {
        match self {
            ProtoTag::Abridged => [0xEF, 0xEF, 0xEF, 0xEF],
            ProtoTag::Intermediate => [0xEE, 0xEE, 0xEE, 0xEE],
            ProtoTag::PaddedIntermediate => [0xDD, 0xDD, 0xDD, 0xDD],
        }
    }

    pub fn as_u32(self) -> u32 {
        match self {
            ProtoTag::Abridged => PROTO_ABRIDGED_INT,
            ProtoTag::Intermediate => PROTO_INTERMEDIATE_INT,
            ProtoTag::PaddedIntermediate => PROTO_PADDED_INTERMEDIATE_INT,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedSecret {
    Raw,
    Dd([u8; 16]),
    Ee { secret: [u8; 16], domain: String },
}

pub fn parse_secret(raw: &str, default_fake_tls_domain: &str) -> Result<ParsedSecret> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(ParsedSecret::Raw);
    }

    if s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        let secret = decode_hex_16(s)?;
        let domain = default_fake_tls_domain.trim().to_string();
        if !domain.is_empty() {
            return Ok(ParsedSecret::Ee { secret, domain });
        }
        return Ok(ParsedSecret::Dd(secret));
    }

    let lower = s.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("dd") {
        if rest.len() == 32 && rest.bytes().all(|b| b.is_ascii_hexdigit()) {
            let secret = decode_hex_16(rest)?;
            return Ok(ParsedSecret::Dd(secret));
        }
    }

    if let Some(rest) = lower.strip_prefix("ee") {
        if rest.len() >= 34 && rest.len() % 2 == 0 && rest.bytes().all(|b| b.is_ascii_hexdigit()) {
            let secret = decode_hex_16(&rest[..32])?;
            let domain_bytes = decode_hex_bytes(&rest[32..])?;
            let domain = String::from_utf8(domain_bytes)
                .map_err(|_| TgProxyError::Config("invalid UTF-8 domain in ee secret".into()))?;
            return Ok(ParsedSecret::Ee { secret, domain });
        }
    }

    Err(TgProxyError::Config(format!(
        "invalid MTProto secret '{s}' (expected empty, 32-hex, dd<32hex>, or ee<32hex><domainhex>)"
    )))
}

fn decode_hex_16(hex_str: &str) -> Result<[u8; 16]> {
    let bytes = decode_hex_bytes(hex_str)?;
    bytes
        .try_into()
        .map_err(|_| TgProxyError::Config("expected 16-byte secret".into()))
}

fn decode_hex_bytes(hex_str: &str) -> Result<Vec<u8>> {
    if !hex_str.len().is_multiple_of(2) {
        return Err(TgProxyError::Config("odd-length hex string".into()));
    }
    let mut out = Vec::with_capacity(hex_str.len() / 2);
    let b = hex_str.as_bytes();
    for pair in b.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(c: u8) -> Result<u8> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(TgProxyError::Config(format!(
            "invalid hex char '{}'",
            c as char
        ))),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedDc {
    pub dc_id: u16,
    pub is_media: bool,
    pub is_test_dc: bool,
}

impl DecodedDc {
    pub fn relay_dc_idx(self) -> i16 {
        let id = self.dc_id as i16;
        if self.is_media { -id } else { id }
    }
}

pub fn decode_dc_idx(dc_idx: i16, force_test_dc: bool) -> DecodedDc {
    let abs_dc = dc_idx.unsigned_abs();
    let is_media = dc_idx < 0;
    let is_test_dc = force_test_dc || abs_dc >= 10000;
    let dc_id = if abs_dc >= 10000 {
        abs_dc - 10000
    } else {
        abs_dc
    };
    DecodedDc {
        dc_id,
        is_media,
        is_test_dc,
    }
}

pub struct ParsedClientObfs2 {
    pub proto_tag: ProtoTag,
    pub dc_idx: i16,
    pub clt_dec: Aes256Ctr,
    pub clt_enc: Aes256Ctr,
}

/// Parses a 64-byte obfuscated2 client init header.
///
/// - `secret == None`: transparent unproxied client mode — uses RAW `handshake[8..40]` without SHA-256.
/// - `secret == Some(sec)`: explicit `dd`/`ee` proxy mode — uses `SHA256(handshake[8..40] || sec)`.
pub fn parse_client_obfs2(
    handshake: &[u8; 64],
    secret: Option<&[u8; 16]>,
) -> Option<ParsedClientObfs2> {
    let mut rev = [0u8; 48];
    rev.copy_from_slice(&handshake[8..56]);
    rev.reverse();

    let (dec_key, enc_key) = match secret {
        None => {
            let mut dk = [0u8; 32];
            dk.copy_from_slice(&handshake[8..40]);
            let mut ek = [0u8; 32];
            ek.copy_from_slice(&rev[0..32]);
            (dk, ek)
        }
        Some(sec) => {
            let mut h1 = Sha256::new();
            h1.update(&handshake[8..40]);
            h1.update(sec);
            let dk: [u8; 32] = h1.finalize().into();

            let mut h2 = Sha256::new();
            h2.update(&rev[0..32]);
            h2.update(sec);
            let ek: [u8; 32] = h2.finalize().into();
            (dk, ek)
        }
    };

    let dec_iv: [u8; 16] = handshake[40..56].try_into().ok()?;
    let enc_iv: [u8; 16] = rev[32..48].try_into().ok()?;

    let mut clt_dec = Aes256Ctr::new(&dec_key.into(), &dec_iv.into());
    let clt_enc = Aes256Ctr::new(&enc_key.into(), &enc_iv.into());

    let mut decrypted = *handshake;
    clt_dec.apply_keystream(&mut decrypted);

    let tag_bytes: [u8; 4] = decrypted[56..60].try_into().ok()?;
    let proto_tag = ProtoTag::from_bytes(tag_bytes)?;
    let dc_idx = i16::from_le_bytes([decrypted[60], decrypted[61]]);

    Some(ParsedClientObfs2 {
        proto_tag,
        dc_idx,
        clt_dec,
        clt_enc,
    })
}

pub fn is_reserved_obfs2_prefix(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    if buf[0] == 0xEF {
        return true;
    }
    if buf.len() >= 4 {
        let first4 = &buf[0..4];
        if matches!(
            first4,
            b"HEAD"
                | b"POST"
                | b"GET "
                | b"OPTI"
                | [0xEE, 0xEE, 0xEE, 0xEE]
                | [0xDD, 0xDD, 0xDD, 0xDD]
                | [0x16, 0x03, 0x01, 0x02]
        ) {
            return true;
        }
    }
    if buf.len() >= 8 && buf[4..8] == [0, 0, 0, 0] {
        return true;
    }
    false
}

/// Builds a 64-byte upstream `relay_init` handshake (unhashed raw obfuscated2) and returns
/// `(relay_init, tg_enc, tg_dec)` where `tg_enc` is fast-forwarded past the first 64 bytes
/// and `tg_dec` starts at offset 0.
pub fn build_relay_init(
    proto_tag: ProtoTag,
    relay_dc_idx: i16,
) -> ([u8; 64], Aes256Ctr, Aes256Ctr) {
    let mut rng = rand::thread_rng();
    let mut rnd = [0u8; 64];
    loop {
        rng.fill_bytes(&mut rnd);
        if !is_reserved_obfs2_prefix(&rnd) {
            break;
        }
    }

    let enc_key: [u8; 32] = rnd[8..40].try_into().expect("32B key");
    let enc_iv: [u8; 16] = rnd[40..56].try_into().expect("16B iv");
    let mut tg_enc = Aes256Ctr::new(&enc_key.into(), &enc_iv.into());

    let mut enc_full = rnd;
    tg_enc.apply_keystream(&mut enc_full);

    let tag_bytes = proto_tag.to_bytes();
    let dc_bytes = relay_dc_idx.to_le_bytes();
    let mut tail_plain = [0u8; 8];
    tail_plain[0..4].copy_from_slice(&tag_bytes);
    tail_plain[4..6].copy_from_slice(&dc_bytes);
    tail_plain[6..8].copy_from_slice(&rnd[62..64]);

    for i in 0..8 {
        let keystream = enc_full[56 + i] ^ rnd[56 + i];
        rnd[56 + i] = tail_plain[i] ^ keystream;
    }

    let mut rev = [0u8; 48];
    rev.copy_from_slice(&rnd[8..56]);
    rev.reverse();
    let dec_key: [u8; 32] = rev[0..32].try_into().expect("32B rev key");
    let dec_iv: [u8; 16] = rev[32..48].try_into().expect("16B rev iv");
    let tg_dec = Aes256Ctr::new(&dec_key.into(), &dec_iv.into());

    (rnd, tg_enc, tg_dec)
}

/// Builds a client-side obfuscated2 handshake (supports both raw `secret=None` and `dd`/`ee` `secret=Some`)
/// returning `(wire_init_64B, client_enc, client_dec)` for tests and verification.
pub fn build_client_obfs2(
    proto_tag: ProtoTag,
    dc_idx: i16,
    secret: Option<&[u8; 16]>,
) -> ([u8; 64], Aes256Ctr, Aes256Ctr) {
    let mut rng = rand::thread_rng();
    let mut rnd = [0u8; 64];
    loop {
        rng.fill_bytes(&mut rnd);
        if !is_reserved_obfs2_prefix(&rnd) {
            break;
        }
    }

    let mut rev = [0u8; 48];
    rev.copy_from_slice(&rnd[8..56]);
    rev.reverse();

    let (enc_key, dec_key) = match secret {
        None => {
            let ek: [u8; 32] = rnd[8..40].try_into().expect("32B key");
            let dk: [u8; 32] = rev[0..32].try_into().expect("32B key");
            (ek, dk)
        }
        Some(sec) => {
            let mut h1 = Sha256::new();
            h1.update(&rnd[8..40]);
            h1.update(sec);
            let ek: [u8; 32] = h1.finalize().into();

            let mut h2 = Sha256::new();
            h2.update(&rev[0..32]);
            h2.update(sec);
            let dk: [u8; 32] = h2.finalize().into();
            (ek, dk)
        }
    };

    let enc_iv: [u8; 16] = rnd[40..56].try_into().expect("16B iv");
    let dec_iv: [u8; 16] = rev[32..48].try_into().expect("16B iv");

    let mut clt_enc = Aes256Ctr::new(&enc_key.into(), &enc_iv.into());
    let clt_dec = Aes256Ctr::new(&dec_key.into(), &dec_iv.into());

    let mut enc_full = rnd;
    clt_enc.apply_keystream(&mut enc_full);

    let tag_bytes = proto_tag.to_bytes();
    let dc_bytes = dc_idx.to_le_bytes();
    let mut tail_plain = [0u8; 8];
    tail_plain[0..4].copy_from_slice(&tag_bytes);
    tail_plain[4..6].copy_from_slice(&dc_bytes);
    tail_plain[6..8].copy_from_slice(&rnd[62..64]);

    for i in 0..8 {
        let keystream = enc_full[56 + i] ^ rnd[56 + i];
        rnd[56 + i] = tail_plain[i] ^ keystream;
    }

    (rnd, clt_enc, clt_dec)
}

pub fn dc_default_ip(dc_id: u16, is_test_dc: bool) -> Option<Ipv4Addr> {
    if is_test_dc {
        match dc_id {
            1 => Some(Ipv4Addr::new(149, 154, 175, 10)),
            2 => Some(Ipv4Addr::new(149, 154, 167, 40)),
            3 => Some(Ipv4Addr::new(149, 154, 175, 117)),
            _ => None,
        }
    } else {
        match dc_id {
            1 => Some(Ipv4Addr::new(149, 154, 175, 50)),
            2 => Some(Ipv4Addr::new(149, 154, 167, 51)),
            3 => Some(Ipv4Addr::new(149, 154, 175, 100)),
            4 => Some(Ipv4Addr::new(149, 154, 167, 91)),
            5 => Some(Ipv4Addr::new(149, 154, 171, 5)),
            203 => Some(Ipv4Addr::new(91, 105, 192, 100)),
            _ => None,
        }
    }
}

pub const PRODUCTION_DC_IDS: &[u16] = &[1, 2, 3, 4, 5, 203];

/// Maps a destination Telegram IP address to `(dc_id, is_test_dc)` when `dc_idx == 0`
/// in transparent LAN mode. Unmapped/ambiguous IPs return `None` so callers passthrough safely.
pub fn ip_to_dc(ip: IpAddr) -> Option<(u16, bool)> {
    let norm = match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
        v4 => v4,
    };

    match norm {
        IpAddr::V4(v4) => ip4_to_dc(v4),
        IpAddr::V6(v6) => ip6_to_dc(v6),
    }
}

fn ip4_to_dc(ip: Ipv4Addr) -> Option<(u16, bool)> {
    let o = ip.octets();
    // 1. Exact Test DC IPs
    match o {
        [149, 154, 175, 10] => return Some((1, true)),
        [149, 154, 167, 40] => return Some((2, true)),
        [149, 154, 175, 117] => return Some((3, true)),
        _ => {}
    }

    // 2. Exact Production DC IPs
    match o {
        [149, 154, 175, 50] | [149, 154, 175, 53] => return Some((1, false)),
        [149, 154, 167, 50]
        | [149, 154, 167, 51]
        | [149, 154, 161, 144]
        | [149, 154, 161, 184]
        | [149, 154, 167, 220] => return Some((2, false)),
        [149, 154, 175, 100] => return Some((3, false)),
        [149, 154, 167, 91]
        | [149, 154, 165, 109]
        | [149, 154, 165, 250]
        | [149, 154, 166, 120] => return Some((4, false)),
        [149, 154, 171, 5] => return Some((5, false)),
        [91, 105, 192, 100] | [91, 105, 192, 110] => return Some((203, false)),
        _ => {}
    }

    // 3. Longest-prefix subnet fallbacks from core.telegram.org/getProxyConfig
    if in_v4(ip, "149.154.175.0/25") {
        return if o[3] < 100 {
            Some((1, false))
        } else {
            Some((3, false))
        };
    }
    if in_v4(ip, "91.105.192.0/23") {
        return Some((203, false));
    }
    if in_v4(ip, "91.108.56.0/22") || in_v4(ip, "149.154.168.0/22") {
        return Some((5, false));
    }
    if in_v4(ip, "91.108.4.0/22") || in_v4(ip, "149.154.164.0/22") {
        return Some((4, false));
    }
    if in_v4(ip, "149.154.160.0/22") {
        return Some((2, false));
    }

    None
}

fn ip6_to_dc(ip: Ipv6Addr) -> Option<(u16, bool)> {
    let table: &[(&str, u16)] = &[
        ("2001:b28:f23d:f001::/64", 1),
        ("2001:67c:4e8:f002::/64", 2),
        ("2001:b28:f23d:f003::/64", 3),
        ("2001:67c:4e8:f004::/64", 4),
        ("2001:b28:f23f:f005::/64", 5),
    ];
    for (cidr, dc) in table {
        if let Ok(net) = cidr.parse::<Ipv6Net>() {
            if net.contains(&ip) {
                return Some((*dc, false));
            }
        }
    }
    None
}

fn in_v4(ip: Ipv4Addr, cidr: &str) -> bool {
    cidr.parse::<Ipv4Net>()
        .map(|n| n.contains(&ip))
        .unwrap_or(false)
}

/// Stateful MTProto packet boundary splitter keeping encrypted (`tg_enc`) and plaintext (`clt_dec`)
/// buffers in byte-for-byte lockstep so each discrete MTProto packet becomes one WebSocket binary frame.
pub struct MsgSplitter {
    proto_tag: ProtoTag,
    cipher_buf: Vec<u8>,
    plain_buf: Vec<u8>,
    disabled: bool,
}

impl MsgSplitter {
    pub fn new(proto_tag: ProtoTag) -> Self {
        Self {
            proto_tag,
            cipher_buf: Vec::new(),
            plain_buf: Vec::new(),
            disabled: false,
        }
    }

    pub fn proto_tag(&self) -> ProtoTag {
        self.proto_tag
    }

    /// Feeds parallel encrypted (`cipher_chunk`, output of `tg_enc`) and plaintext (`plain_chunk`,
    /// output of `clt_dec`) bytes.
    ///
    /// Returns an error if a malformed/zero-length/oversized MTProto frame header is observed,
    /// allowing callers to drop invalid streams without forwarding garbage upstream.
    pub fn feed(&mut self, cipher_chunk: &[u8], plain_chunk: &[u8]) -> Result<Vec<Vec<u8>>> {
        debug_assert_eq!(cipher_chunk.len(), plain_chunk.len());
        if cipher_chunk.is_empty() {
            return Ok(Vec::new());
        }
        if self.disabled {
            if self.cipher_buf.is_empty() {
                return Ok(vec![cipher_chunk.to_vec()]);
            }
            self.plain_buf.clear();
            let mut out = std::mem::take(&mut self.cipher_buf);
            out.extend_from_slice(cipher_chunk);
            return Ok(vec![out]);
        }

        self.cipher_buf.extend_from_slice(cipher_chunk);
        self.plain_buf.extend_from_slice(plain_chunk);

        let mut packets = Vec::new();
        let mut offset = 0usize;
        let total = self.plain_buf.len();
        let mut loop_err: Option<TgProxyError> = None;

        while offset < total {
            let avail = total - offset;
            let (header_len, payload_len) = match self.proto_tag {
                ProtoTag::Abridged => {
                    let first = self.plain_buf[offset];
                    if first == 0x7F || first == 0xFF {
                        if avail < 4 {
                            break;
                        }
                        let words = u32::from_le_bytes([
                            self.plain_buf[offset + 1],
                            self.plain_buf[offset + 2],
                            self.plain_buf[offset + 3],
                            0,
                        ]) as usize;
                        (4usize, words.saturating_mul(4))
                    } else {
                        let words = (first & 0x7F) as usize;
                        (1usize, words.saturating_mul(4))
                    }
                }
                ProtoTag::Intermediate | ProtoTag::PaddedIntermediate => {
                    if avail < 4 {
                        break;
                    }
                    let raw_len = u32::from_le_bytes([
                        self.plain_buf[offset],
                        self.plain_buf[offset + 1],
                        self.plain_buf[offset + 2],
                        self.plain_buf[offset + 3],
                    ]);
                    let len = (raw_len & 0x7FFF_FFFF) as usize;
                    if len < 4 {
                        self.disabled = true;
                        loop_err = Some(TgProxyError::InvalidFrame(format!(
                            "invalid intermediate/padded frame length {len} (< 4)"
                        )));
                        break;
                    }
                    (4usize, len)
                }
            };

            if payload_len == 0 {
                self.disabled = true;
                loop_err = Some(TgProxyError::InvalidFrame(
                    "zero-length MTProto frame header".to_string(),
                ));
                break;
            }
            if payload_len > MAX_MTPROTO_FRAME_LEN {
                self.disabled = true;
                loop_err = Some(TgProxyError::InvalidFrame(format!(
                    "oversized MTProto frame length {payload_len} > {MAX_MTPROTO_FRAME_LEN}"
                )));
                break;
            }

            let packet_len = header_len + payload_len;
            if avail < packet_len {
                break;
            }

            packets.push(self.cipher_buf[offset..offset + packet_len].to_vec());
            offset += packet_len;
        }

        if offset > 0 {
            self.cipher_buf.drain(..offset);
            self.plain_buf.drain(..offset);
        }

        if let Some(err) = loop_err {
            return Err(err);
        }

        Ok(packets)
    }

    /// Flushes any trailing incomplete bytes when the client closes cleanly at EOF.
    pub fn flush(&mut self) -> Option<Vec<u8>> {
        if self.cipher_buf.is_empty() {
            return None;
        }
        self.plain_buf.clear();
        Some(std::mem::take(&mut self.cipher_buf))
    }

    pub fn has_pending(&self) -> bool {
        !self.cipher_buf.is_empty()
    }
}

/// Extracts a single plaintext MTProto body from `plain_buf` (stripping the transport header and
/// any `PaddedIntermediate` outer padding) for `CfH2Pool` HTTP/2 `POST /api`.
/// Returns `Ok(Some((body, consumed)))`, `Ok(None)` if incomplete, or `Err` on invalid framing.
pub fn pop_h2_packet(plain_buf: &[u8], proto_tag: ProtoTag) -> Result<Option<(Vec<u8>, usize)>> {
    if plain_buf.is_empty() {
        return Ok(None);
    }

    let (header_len, length) = match proto_tag {
        ProtoTag::Abridged => {
            let first = plain_buf[0];
            let words = first & 0x7F;
            if words == 0x7F {
                if plain_buf.len() < 4 {
                    return Ok(None);
                }
                let w = u32::from_le_bytes([plain_buf[1], plain_buf[2], plain_buf[3], 0]) as usize;
                (4usize, w.saturating_mul(4))
            } else {
                (1usize, (words as usize).saturating_mul(4))
            }
        }
        ProtoTag::Intermediate | ProtoTag::PaddedIntermediate => {
            if plain_buf.len() < 4 {
                return Ok(None);
            }
            let raw = u32::from_le_bytes([plain_buf[0], plain_buf[1], plain_buf[2], plain_buf[3]]);
            (4usize, (raw & 0x7FFF_FFFF) as usize)
        }
    };

    let max_allowed = MAX_H2_PACKET_LEN
        + if proto_tag == ProtoTag::PaddedIntermediate {
            MAX_PLAIN_PADDING
        } else {
            0
        };
    if length < 24 || length > max_allowed {
        return Err(TgProxyError::InvalidFrame(format!(
            "invalid H2 MTProto packet length {length} (allowed 24..={max_allowed})"
        )));
    }

    let total = header_len + length;
    if plain_buf.len() < total {
        return Ok(None);
    }

    let mut body = plain_buf[header_len..total].to_vec();
    if proto_tag == ProtoTag::PaddedIntermediate {
        let (packet_len, max_pad) = if body[0..8] == [0u8; 8] {
            let msg_len = u32::from_le_bytes([body[16], body[17], body[18], body[19]]) as usize;
            (20usize.saturating_add(msg_len), MAX_PLAIN_PADDING)
        } else {
            (24 + ((length - 24) / 16) * 16, 15usize)
        };
        if packet_len < 24 || packet_len > length || length - packet_len > max_pad {
            return Err(TgProxyError::InvalidFrame(format!(
                "invalid padded MTProto packet inner length {packet_len} for outer {length}"
            )));
        }
        body.truncate(packet_len);
    }

    if body.len() > MAX_H2_PACKET_LEN || !body.len().is_multiple_of(4) {
        return Err(TgProxyError::InvalidFrame(format!(
            "invalid H2 MTProto body length {} (must be <= {} and 4-byte aligned)",
            body.len(),
            MAX_H2_PACKET_LEN
        )));
    }

    Ok(Some((body, total)))
}

/// Frames a server reply body (or 4-byte negative MTProto transport error like `-404`)
/// back into client transport framing prior to `clt_enc` encryption.
pub fn encode_mtproto_reply(body: &[u8], proto_tag: ProtoTag) -> Result<Vec<u8>> {
    if body.is_empty() || body.len() > MAX_H2_PACKET_LEN || !body.len().is_multiple_of(4) {
        return Err(TgProxyError::InvalidFrame(format!(
            "invalid MTProto reply body length {}",
            body.len()
        )));
    }

    match proto_tag {
        ProtoTag::Abridged => {
            let words = body.len() / 4;
            if words < 0x7F {
                let mut out = Vec::with_capacity(1 + body.len());
                out.push(words as u8);
                out.extend_from_slice(body);
                Ok(out)
            } else {
                let mut out = Vec::with_capacity(4 + body.len());
                out.push(0x7F);
                let w_bytes = (words as u32).to_le_bytes();
                out.extend_from_slice(&w_bytes[0..3]);
                out.extend_from_slice(body);
                Ok(out)
            }
        }
        ProtoTag::Intermediate => {
            let mut out = Vec::with_capacity(4 + body.len());
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(body);
            Ok(out)
        }
        ProtoTag::PaddedIntermediate => {
            let mut pad_byte = [0u8; 1];
            rand::thread_rng().fill_bytes(&mut pad_byte);
            let pad_len = (pad_byte[0] % 4) as usize;
            let mut pad = vec![0u8; pad_len];
            if pad_len > 0 {
                rand::thread_rng().fill_bytes(&mut pad);
            }
            let total_len = (body.len() + pad_len) as u32;
            let mut out = Vec::with_capacity(4 + body.len() + pad_len);
            out.extend_from_slice(&total_len.to_le_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(&pad);
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_obfs2_raw_transparent_vs_dd_secret_roundtrip() {
        // Transparent raw mode (secret = None): NO SHA-256!
        let (init_raw, mut clt_enc, _clt_dec) = build_client_obfs2(ProtoTag::Abridged, 2, None);
        let parsed = parse_client_obfs2(&init_raw, None).expect("raw parse");
        assert_eq!(parsed.proto_tag, ProtoTag::Abridged);
        assert_eq!(parsed.dc_idx, 2);

        // Using SHA-256 with empty secret MUST NOT accidentally match raw mode unless secret=""
        assert!(parse_client_obfs2(&init_raw, Some(&[0u8; 16])).is_none());

        // Stream encryption parity check
        let mut msg = b"HELLO_RAW_OBFS2!".to_vec();
        clt_enc.apply_keystream(&mut msg);
        let mut srv_dec = parsed.clt_dec;
        srv_dec.apply_keystream(&mut msg);
        assert_eq!(&msg, b"HELLO_RAW_OBFS2!");

        // Explicit dd mode (secret = Some)
        let sec = [0xABu8; 16];
        let (init_dd, mut clt_enc2, mut clt_dec2) =
            build_client_obfs2(ProtoTag::Intermediate, -10004, Some(&sec));
        assert!(parse_client_obfs2(&init_dd, None).is_none());
        let mut parsed2 = parse_client_obfs2(&init_dd, Some(&sec)).expect("dd parse");
        assert_eq!(parsed2.proto_tag, ProtoTag::Intermediate);
        assert_eq!(parsed2.dc_idx, -10004);
        let dc = decode_dc_idx(parsed2.dc_idx, false);
        assert_eq!(
            dc,
            DecodedDc {
                dc_id: 4,
                is_media: true,
                is_test_dc: true
            }
        );
        assert_eq!(dc.relay_dc_idx(), -4);

        let mut reply = b"SERVER_TO_CLIENT".to_vec();
        parsed2.clt_enc.apply_keystream(&mut reply);
        clt_dec2.apply_keystream(&mut reply);
        assert_eq!(&reply, b"SERVER_TO_CLIENT");
        let _ = &mut clt_enc2;
    }

    #[test]
    fn test_relay_init_reserved_bytes_and_dc_encoding() {
        for i in 0..50 {
            let dc = if i % 2 == 0 { 2 } else { -4 };
            let (relay_init, mut tg_enc, mut tg_dec) =
                build_relay_init(ProtoTag::PaddedIntermediate, dc);
            assert!(!is_reserved_obfs2_prefix(&relay_init));
            let parsed = parse_client_obfs2(&relay_init, None).expect("upstream raw obfs2");
            assert_eq!(parsed.proto_tag, ProtoTag::PaddedIntermediate);
            assert_eq!(parsed.dc_idx, dc);

            let mut up = b"UPSTREAM_ECHO".to_vec();
            tg_enc.apply_keystream(&mut up);
            let mut srv_dec = parsed.clt_dec;
            srv_dec.apply_keystream(&mut up);
            assert_eq!(&up, b"UPSTREAM_ECHO");

            let mut down = b"DOWNSTREAM_OK".to_vec();
            let mut srv_enc = parsed.clt_enc;
            srv_enc.apply_keystream(&mut down);
            tg_dec.apply_keystream(&mut down);
            assert_eq!(&down, b"DOWNSTREAM_OK");
        }
    }

    #[test]
    fn test_ip_to_dc_mapping_and_passthrough_safety() {
        assert_eq!(
            ip_to_dc("149.154.167.51".parse().unwrap()),
            Some((2, false))
        );
        assert_eq!(
            ip_to_dc("149.154.167.91".parse().unwrap()),
            Some((4, false))
        );
        assert_eq!(
            ip_to_dc("149.154.175.53".parse().unwrap()),
            Some((1, false))
        );
        assert_eq!(
            ip_to_dc("149.154.175.100".parse().unwrap()),
            Some((3, false))
        );
        assert_eq!(ip_to_dc("149.154.171.5".parse().unwrap()), Some((5, false)));
        assert_eq!(
            ip_to_dc("91.105.192.100".parse().unwrap()),
            Some((203, false))
        );
        assert_eq!(ip_to_dc("149.154.167.40".parse().unwrap()), Some((2, true)));
        assert_eq!(
            ip_to_dc("::ffff:149.154.167.51".parse().unwrap()),
            Some((2, false))
        );
        assert_eq!(
            ip_to_dc("2001:67c:4e8:f004::1".parse().unwrap()),
            Some((4, false))
        );
        // Unmapped non-DC CIDR should return None (safe passthrough)
        assert_eq!(ip_to_dc("91.108.8.1".parse().unwrap()), None);
        assert_eq!(ip_to_dc("185.76.151.1".parse().unwrap()), None);
    }

    #[test]
    fn test_parse_secret_formats() {
        assert_eq!(
            parse_secret("", "www.cloudflare.com").unwrap(),
            ParsedSecret::Raw
        );
        assert_eq!(
            parse_secret("0123456789abcdef0123456789abcdef", "example.com").unwrap(),
            ParsedSecret::Ee {
                secret: [
                    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89,
                    0xab, 0xcd, 0xef
                ],
                domain: "example.com".to_string()
            }
        );
        assert_eq!(
            parse_secret("dd0123456789abcdef0123456789abcdef", "example.com").unwrap(),
            ParsedSecret::Dd([
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
                0xcd, 0xef
            ])
        );
        // ee + 32hex + hex("example.com")
        assert_eq!(
            parse_secret(
                "ee0123456789abcdef0123456789abcdef6578616d706c652e636f6d",
                "ignored.com"
            )
            .unwrap(),
            ParsedSecret::Ee {
                secret: [
                    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89,
                    0xab, 0xcd, 0xef
                ],
                domain: "example.com".to_string()
            }
        );
    }

    #[test]
    fn test_msg_splitter_abridged_intermediate_padded_and_invalid() {
        // Abridged short (with quickack 0x80 bit) + extended 508B (127 words)
        let mut s = MsgSplitter::new(ProtoTag::Abridged);
        let p1 = vec![0xAA; 8]; // 2 words -> header 0x82
        let mut pkt1 = vec![0x82];
        pkt1.extend_from_slice(&p1);
        let p2 = vec![0xBB; 508]; // 127 words -> extended 0xFF 0x7F 0x00 0x00
        let mut pkt2 = vec![0xFF, 0x7F, 0x00, 0x00];
        pkt2.extend_from_slice(&p2);
        let mut combined = pkt1.clone();
        combined.extend_from_slice(&pkt2);

        // Trickle 1 byte at a time
        let mut got = Vec::new();
        for b in &combined {
            got.extend(s.feed(&[*b], &[*b]).unwrap());
        }
        assert_eq!(got, vec![pkt1, pkt2]);

        // Reject 0-word abridged header
        let mut bad_a = MsgSplitter::new(ProtoTag::Abridged);
        assert!(
            bad_a
                .feed(&[0x00, 0x01, 0x02, 0x03], &[0x00, 0x01, 0x02, 0x03])
                .is_err()
        );

        // Intermediate quickack + oversized rejection
        let mut s_i = MsgSplitter::new(ProtoTag::Intermediate);
        let mut ipkt = Vec::new();
        ipkt.extend_from_slice(&(12u32 | 0x8000_0000).to_le_bytes());
        ipkt.extend_from_slice(&[0xCC; 12]);
        assert_eq!(s_i.feed(&ipkt, &ipkt).unwrap(), vec![ipkt]);

        let mut s_bad = MsgSplitter::new(ProtoTag::Intermediate);
        let bad_len = (MAX_MTPROTO_FRAME_LEN as u32 + 4).to_le_bytes();
        assert!(s_bad.feed(&bad_len, &bad_len).is_err());

        let mut s_small = MsgSplitter::new(ProtoTag::PaddedIntermediate);
        assert!(
            s_small
                .feed(&2u32.to_le_bytes(), &2u32.to_le_bytes())
                .is_err()
        );

        // Valid packet followed by invalid header in the same chunk must drain consumed bytes
        let mut s_mixed = MsgSplitter::new(ProtoTag::Intermediate);
        let mut good_pkt = Vec::new();
        good_pkt.extend_from_slice(&12u32.to_le_bytes());
        good_pkt.extend_from_slice(&[0x55; 12]);
        let bad_hdr = 2u32.to_le_bytes();
        let mut mixed = good_pkt.clone();
        mixed.extend_from_slice(&bad_hdr);
        assert!(s_mixed.feed(&mixed, &mixed).is_err());
        // Only the unconsumed invalid 4-byte header remains; good_pkt (16B) was drained
        assert_eq!(s_mixed.flush(), Some(bad_hdr.to_vec()));
        assert!(!s_mixed.has_pending());
    }

    #[test]
    fn test_encode_mtproto_error_reply_and_pop_h2_packet() {
        let err_bytes = (-404i32).to_le_bytes();
        let abr = encode_mtproto_reply(&err_bytes, ProtoTag::Abridged).unwrap();
        assert_eq!(abr, vec![0x01, 0x6c, 0xfe, 0xff, 0xff]);

        let inter = encode_mtproto_reply(&err_bytes, ProtoTag::Intermediate).unwrap();
        assert_eq!(inter, vec![0x04, 0x00, 0x00, 0x00, 0x6c, 0xfe, 0xff, 0xff]);

        // Padded intermediate unencrypted packet stripping (0..8 == 0, msg_len at 16..20)
        let mut inner = vec![0u8; 32];
        inner[16..20].copy_from_slice(&12u32.to_le_bytes());
        let mut wire = Vec::new();
        wire.extend_from_slice(&(32u32 + 9).to_le_bytes());
        wire.extend_from_slice(&inner);
        wire.extend_from_slice(&[0x55; 9]);
        let (body, consumed) = pop_h2_packet(&wire, ProtoTag::PaddedIntermediate)
            .unwrap()
            .unwrap();
        assert_eq!(body, inner);
        assert_eq!(consumed, wire.len());
    }
}
