"""Pure-Python opaque-box MTProto obfuscated2, Fake-TLS (ee), and frame codecs.

Wire-compatible with ``Flowseal/tg-ws-proxy`` and ``shum-tg-proxy``:
- Obfuscated2 raw mode (``secret=b""``) and ``dd`` 16-byte secret mode.
- Reserved prefix and continuation checks on 64-byte init headers.
- Signed ``dc_idx`` encoding/decoding (prod, media, raw 0, 203, test DCs >=10000).
- Fake-TLS (``ee``) ClientHello (HMAC-SHA256 + XOR timestamp at ``[11:43]``) and
  ServerHello + CCS + AppData flight verification, plus TLS AppData record framing.
- Abridged (``0xefefefef``), Intermediate (``0xeeeeeeee``), and Padded (``0xdddddddd``)
  packet codecs with AES-256-CTR stream ciphers.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import struct
import time
from dataclasses import dataclass
from typing import Callable, Optional

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# ---------------------------------------------------------------------------
# Protocol Constants
# ---------------------------------------------------------------------------

HANDSHAKE_LEN = 64
SKIP_LEN = 8
PREKEY_LEN = 32
IV_LEN = 16
PROTO_TAG_POS = 56
DC_IDX_POS = 60

PROTO_TAG_ABRIDGED = b"\xef\xef\xef\xef"
PROTO_TAG_INTERMEDIATE = b"\xee\xee\xee\xee"
PROTO_TAG_PADDED = b"\xdd\xdd\xdd\xdd"
PROTO_TAG_SECURE = PROTO_TAG_PADDED
PROTO_TAGS = frozenset({PROTO_TAG_ABRIDGED, PROTO_TAG_INTERMEDIATE, PROTO_TAG_PADDED})

RESERVED_FIRST_BYTES = frozenset({0xEF})
RESERVED_STARTS = frozenset(
    {
        b"\x48\x45\x41\x44",  # HEAD
        b"\x50\x4f\x53\x54",  # POST
        b"\x47\x45\x54\x20",  # GET 
        b"\x4f\x50\x54\x49",  # OPTI
        b"\xee\xee\xee\xee",  # intermediate tag
        b"\xdd\xdd\xdd\xdd",  # padded/secure tag
        b"\x16\x03\x01\x02",  # TLS ClientHello prefix
    }
)
RESERVED_CONTINUE = b"\x00\x00\x00\x00"  # init[4:8]

TLS_RECORD_CCS = 0x14
TLS_RECORD_HANDSHAKE = 0x16
TLS_RECORD_APPDATA = 0x17
TLS_VERSION_10 = b"\x03\x01"
TLS_VERSION_12 = b"\x03\x03"

CLIENT_RANDOM_OFFSET = 11
CLIENT_RANDOM_LEN = 32
SESSION_ID_OFFSET = 44
SESSION_ID_LEN = 32
TIMESTAMP_TOLERANCE = 120
TLS_APPDATA_MAX = 16384


# ---------------------------------------------------------------------------
# DC Index Encoding / Decoding
# ---------------------------------------------------------------------------

def encode_dc_idx(dc_id: int, *, is_media: bool = False, is_test_dc: bool = False) -> int:
    if dc_id == 0:
        if is_media or is_test_dc:
            raise ValueError("dc_id=0 (raw mode) cannot have is_media or is_test_dc set")
        return 0
    if not (1 <= dc_id < 10000):
        raise ValueError(f"dc_id must be in 1..9999 (or 0), got {dc_id}")
    base = dc_id + (10000 if is_test_dc else 0)
    val = -base if is_media else base
    if not (-32768 <= val <= 32767):
        raise ValueError(f"Encoded dc_idx {val} overflows signed 16-bit integer")
    return val


def decode_dc_idx(dc_idx: int) -> tuple[int, bool, bool]:
    """Return ``(dc_id, is_media, is_test_dc)`` from signed 16-bit ``dc_idx``."""
    if dc_idx == 0:
        return 0, False, False
    is_media = dc_idx < 0
    raw_dc = abs(dc_idx)
    is_test_dc = raw_dc >= 10000
    dc_id = raw_dc - 10000 if is_test_dc else raw_dc
    return dc_id, is_media, is_test_dc


# ---------------------------------------------------------------------------
# Obfuscated2 Key Derivation & Handshake
# ---------------------------------------------------------------------------

@dataclass
class Obfs2Ciphers:
    enc: object  # cryptography CipherContext
    dec: object  # cryptography CipherContext

    def encrypt(self, data: bytes) -> bytes:
        return self.enc.update(data)

    def decrypt(self, data: bytes) -> bytes:
        return self.dec.update(data)


@dataclass
class Obfs2InitResult:
    proto_tag: bytes
    dc_idx: int
    dc_id: int
    is_media: bool
    is_test_dc: bool
    ciphers: Obfs2Ciphers


def parse_secret(secret_hex_or_bytes: str | bytes) -> tuple[str, bytes, Optional[str]]:
    """Parse MTProto secret (raw/empty, ``dd`` 16-byte, or ``ee`` Fake-TLS with domain).

    Returns ``(mode, secret_16b, domain_or_none)`` where ``mode`` is one of
    ``"raw"``, ``"dd"``, ``"ee"``.
    """
    if isinstance(secret_hex_or_bytes, bytes):
        if not secret_hex_or_bytes:
            return "raw", b"", None
        if len(secret_hex_or_bytes) == 16:
            return "dd", secret_hex_or_bytes, None
        raise ValueError(f"Expected 0 or 16 secret bytes, got {len(secret_hex_or_bytes)}")

    s = secret_hex_or_bytes.strip()
    if not s:
        return "raw", b"", None
    lower = s.lower()
    if lower.startswith("ee") and len(s) > 34:
        secret = bytes.fromhex(s[2:34])
        domain_hex = s[34:]
        domain = bytes.fromhex(domain_hex).decode("utf-8")
        return "ee", secret, domain
    if lower.startswith("dd") and len(s) == 34:
        return "dd", bytes.fromhex(s[2:34]), None
    if len(s) == 32:
        return "dd", bytes.fromhex(s), None
    raise ValueError(f"Unsupported MTProto secret format (length={len(s)})")


def is_valid_obfs2_prefix(data: bytes) -> bool:
    if len(data) < 8:
        return False
    if data[0] in RESERVED_FIRST_BYTES:
        return False
    if data[:4] in RESERVED_STARTS:
        return False
    if data[4:8] == RESERVED_CONTINUE:
        return False
    return True


def derive_obfs2_key(prekey: bytes, secret: bytes = b"") -> bytes:
    if len(prekey) != PREKEY_LEN:
        raise ValueError(f"Expected {PREKEY_LEN}-byte prekey, got {len(prekey)}")
    if secret == b"":
        return prekey
    return hashlib.sha256(prekey + secret).digest()


def _make_aes_ctr(key: bytes, iv: bytes):
    return Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()


def build_obfs2_init(
    proto_tag: bytes,
    dc_idx: int = 0,
    secret: bytes = b"",
    *,
    rng: Optional[Callable[[int], bytes]] = None,
) -> tuple[bytes, Obfs2Ciphers]:
    if proto_tag not in PROTO_TAGS:
        raise ValueError(f"Invalid proto_tag {proto_tag!r}")
    if not (-32768 <= dc_idx <= 32767):
        raise ValueError(f"dc_idx out of signed 16-bit range: {dc_idx}")

    rand_fn = rng or os.urandom
    rnd = b""
    for _ in range(1024):
        candidate = rand_fn(HANDSHAKE_LEN)
        if len(candidate) != HANDSHAKE_LEN:
            raise ValueError(f"RNG must return {HANDSHAKE_LEN} bytes, got {len(candidate)}")
        if is_valid_obfs2_prefix(candidate):
            rnd = candidate
            break
    if not rnd:
        raise RuntimeError("RNG failed to produce non-reserved obfuscated2 prefix after 1024 attempts")

    buf = bytearray(rnd)
    buf[PROTO_TAG_POS : PROTO_TAG_POS + 4] = proto_tag
    struct.pack_into("<h", buf, DC_IDX_POS, dc_idx)
    buf[62:64] = rand_fn(2)

    enc_key = derive_obfs2_key(bytes(buf[8:40]), secret)
    enc_iv = bytes(buf[40:56])
    enc = _make_aes_ctr(enc_key, enc_iv)
    encrypted = enc.update(bytes(buf))

    init = bytes(buf[:PROTO_TAG_POS]) + encrypted[PROTO_TAG_POS:HANDSHAKE_LEN]

    rev = init[8:56][::-1]
    dec_key = derive_obfs2_key(rev[:32], secret)
    dec_iv = rev[32:48]
    dec = _make_aes_ctr(dec_key, dec_iv)

    return init, Obfs2Ciphers(enc=enc, dec=dec)


def parse_obfs2_init(handshake: bytes, secret: bytes = b"") -> Optional[Obfs2InitResult]:
    if len(handshake) != HANDSHAKE_LEN:
        return None
    if not is_valid_obfs2_prefix(handshake):
        return None

    dec_key = derive_obfs2_key(handshake[8:40], secret)
    dec_iv = handshake[40:56]
    dec = _make_aes_ctr(dec_key, dec_iv)
    decrypted = dec.update(handshake)

    proto_tag = decrypted[PROTO_TAG_POS : PROTO_TAG_POS + 4]
    if proto_tag not in PROTO_TAGS:
        return None

    dc_idx = struct.unpack_from("<h", decrypted, DC_IDX_POS)[0]
    dc_id, is_media, is_test_dc = decode_dc_idx(dc_idx)

    rev = handshake[8:56][::-1]
    enc_key = derive_obfs2_key(rev[:32], secret)
    enc_iv = rev[32:48]
    enc = _make_aes_ctr(enc_key, enc_iv)

    return Obfs2InitResult(
        proto_tag=proto_tag,
        dc_idx=dc_idx,
        dc_id=dc_id,
        is_media=is_media,
        is_test_dc=is_test_dc,
        ciphers=Obfs2Ciphers(enc=enc, dec=dec),
    )


# ---------------------------------------------------------------------------
# Fake-TLS (ee) ClientHello / ServerHello / Record Helpers
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FakeTlsClientHelloInfo:
    client_random: bytes
    session_id: bytes
    sni: Optional[str]
    timestamp: int


@dataclass(frozen=True)
class FakeTlsServerHelloInfo:
    server_random: bytes
    session_id: bytes
    cipher_suite: int
    appdata_len: int


def _u16be(val: int) -> bytes:
    return struct.pack(">H", val)


def _u24be(val: int) -> bytes:
    return struct.pack(">I", val)[1:]


def _ext(ext_type: int, body: bytes) -> bytes:
    return _u16be(ext_type) + _u16be(len(body)) + body


def _extract_sni_from_client_hello_body(body: bytes) -> Optional[str]:
    # body starts at version(2) + random(32) + sid_len(1)
    if len(body) < 35:
        return None
    pos = 34
    sid_len = body[pos]
    pos += 1 + sid_len
    if pos + 2 > len(body):
        return None
    cs_len = struct.unpack_from(">H", body, pos)[0]
    pos += 2 + cs_len
    if pos + 1 > len(body):
        return None
    comp_len = body[pos]
    pos += 1 + comp_len
    if pos + 2 > len(body):
        return None
    exts_len = struct.unpack_from(">H", body, pos)[0]
    pos += 2
    end = min(len(body), pos + exts_len)
    while pos + 4 <= end:
        etype, elen = struct.unpack_from(">HH", body, pos)
        pos += 4
        if pos + elen > end:
            break
        edata = body[pos : pos + elen]
        pos += elen
        if etype == 0x0000 and len(edata) >= 5:
            list_len = struct.unpack_from(">H", edata, 0)[0]
            p = 2
            list_end = min(len(edata), 2 + list_len)
            while p + 3 <= list_end:
                name_type = edata[p]
                name_len = struct.unpack_from(">H", edata, p + 1)[0]
                p += 3
                if p + name_len > list_end:
                    break
                if name_type == 0x00:
                    return edata[p : p + name_len].decode("ascii", errors="replace")
                p += name_len
    return None


def build_fake_tls_client_hello(
    secret: bytes,
    domain: str,
    *,
    timestamp: Optional[int] = None,
    timestamp_offset: int = 0,
    session_id: Optional[bytes] = None,
) -> tuple[bytes, bytes, bytes]:
    """Build Fake-TLS ClientHello with HMAC-SHA256 + XOR timestamp at ``[11:43]``."""
    if len(secret) != 16:
        raise ValueError(f"Fake-TLS secret must be 16 bytes, got {len(secret)}")
    sid = session_id if session_id is not None else os.urandom(SESSION_ID_LEN)
    if len(sid) != SESSION_ID_LEN:
        raise ValueError(f"session_id must be {SESSION_ID_LEN} bytes, got {len(sid)}")

    sni_host = domain.encode("ascii")
    sni_entry = b"\x00" + _u16be(len(sni_host)) + sni_host
    sni_ext = _ext(0x0000, _u16be(len(sni_entry)) + sni_entry)
    supp_ver_ext = _ext(0x002B, b"\x04\x03\x04\x03\x03")
    supp_grp_ext = _ext(0x000A, _u16be(2) + _u16be(0x001D))
    x25519_key = os.urandom(32)
    key_share_entry = _u16be(0x001D) + _u16be(len(x25519_key)) + x25519_key
    key_share_ext = _ext(0x0033, _u16be(len(key_share_entry)) + key_share_entry)

    extensions = sni_ext + supp_ver_ext + supp_grp_ext + key_share_ext
    cipher_suites = b"".join(_u16be(cs) for cs in (0x1301, 0x1302, 0x1303, 0xC02F, 0xC02B))

    ch_body = (
        TLS_VERSION_12
        + (b"\x00" * CLIENT_RANDOM_LEN)
        + bytes([SESSION_ID_LEN])
        + sid
        + _u16be(len(cipher_suites))
        + cipher_suites
        + b"\x01\x00"
        + _u16be(len(extensions))
        + extensions
    )
    hs = b"\x01" + _u24be(len(ch_body)) + ch_body
    buf = bytearray(bytes([TLS_RECORD_HANDSHAKE]) + TLS_VERSION_10 + _u16be(len(hs)) + hs)

    digest = hmac.new(secret, bytes(buf), hashlib.sha256).digest()
    ts = (int(time.time()) if timestamp is None else int(timestamp)) + timestamp_offset
    ts_bytes = struct.pack("<I", ts & 0xFFFFFFFF)
    client_random = digest[:28] + bytes(digest[28 + i] ^ ts_bytes[i] for i in range(4))
    buf[CLIENT_RANDOM_OFFSET : CLIENT_RANDOM_OFFSET + CLIENT_RANDOM_LEN] = client_random

    return bytes(buf), client_random, sid


def verify_fake_tls_client_hello(
    data: bytes,
    secret: bytes,
    *,
    now: Optional[int] = None,
    tolerance: int = TIMESTAMP_TOLERANCE,
) -> Optional[FakeTlsClientHelloInfo]:
    if len(secret) != 16:
        raise ValueError(f"Fake-TLS secret must be 16 bytes, got {len(secret)}")
    if len(data) < CLIENT_RANDOM_OFFSET + CLIENT_RANDOM_LEN + 2:
        return None
    if data[0] != TLS_RECORD_HANDSHAKE or data[5] != 0x01:
        return None
    rec_len = struct.unpack_from(">H", data, 3)[0]
    if 5 + rec_len != len(data):
        return None

    client_random = data[CLIENT_RANDOM_OFFSET : CLIENT_RANDOM_OFFSET + CLIENT_RANDOM_LEN]
    zeroed = bytearray(data)
    zeroed[CLIENT_RANDOM_OFFSET : CLIENT_RANDOM_OFFSET + CLIENT_RANDOM_LEN] = b"\x00" * CLIENT_RANDOM_LEN
    expected = hmac.new(secret, bytes(zeroed), hashlib.sha256).digest()
    if not hmac.compare_digest(expected[:28], client_random[:28]):
        return None

    ts_bytes = bytes(client_random[28 + i] ^ expected[28 + i] for i in range(4))
    timestamp = struct.unpack("<I", ts_bytes)[0]
    ref_now = int(time.time()) if now is None else int(now)
    if abs(ref_now - timestamp) > tolerance:
        return None

    sid = b""
    if len(data) > SESSION_ID_OFFSET and data[SESSION_ID_OFFSET - 1] == SESSION_ID_LEN:
        sid = data[SESSION_ID_OFFSET : SESSION_ID_OFFSET + SESSION_ID_LEN]

    sni = _extract_sni_from_client_hello_body(data[9:])
    return FakeTlsClientHelloInfo(
        client_random=client_random,
        session_id=sid,
        sni=sni,
        timestamp=timestamp,
    )


def build_fake_tls_server_hello(
    secret: bytes,
    client_random: bytes,
    session_id: bytes,
    *,
    appdata_len: int = 96,
    cipher_suite: int = 0x1301,
) -> bytes:
    if len(secret) != 16:
        raise ValueError(f"Fake-TLS secret must be 16 bytes, got {len(secret)}")
    if len(client_random) != CLIENT_RANDOM_LEN:
        raise ValueError(f"client_random must be {CLIENT_RANDOM_LEN} bytes")
    if len(session_id) != SESSION_ID_LEN:
        raise ValueError(f"session_id must be {SESSION_ID_LEN} bytes")

    x25519_key = os.urandom(32)
    extensions = _ext(0x002B, b"\x03\x04") + _ext(
        0x0033, _u16be(0x001D) + _u16be(len(x25519_key)) + x25519_key
    )
    sh_body = (
        TLS_VERSION_12
        + (b"\x00" * CLIENT_RANDOM_LEN)
        + bytes([len(session_id)])
        + session_id
        + _u16be(cipher_suite)
        + b"\x00"
        + _u16be(len(extensions))
        + extensions
    )
    hs = b"\x02" + _u24be(len(sh_body)) + sh_body
    sh_rec = bytes([TLS_RECORD_HANDSHAKE]) + TLS_VERSION_12 + _u16be(len(hs)) + hs
    ccs_rec = bytes([TLS_RECORD_CCS]) + TLS_VERSION_12 + _u16be(1) + b"\x01"
    appdata_rec = (
        bytes([TLS_RECORD_APPDATA])
        + TLS_VERSION_12
        + _u16be(appdata_len)
        + os.urandom(appdata_len)
    )

    flight = bytearray(sh_rec + ccs_rec + appdata_rec)
    server_random = hmac.new(secret, client_random + bytes(flight), hashlib.sha256).digest()
    flight[CLIENT_RANDOM_OFFSET : CLIENT_RANDOM_OFFSET + CLIENT_RANDOM_LEN] = server_random
    return bytes(flight)


def verify_fake_tls_server_hello(
    data: bytes,
    secret: bytes,
    client_random: bytes,
    *,
    expected_session_id: Optional[bytes] = None,
) -> FakeTlsServerHelloInfo:
    if len(secret) != 16:
        raise ValueError(f"Fake-TLS secret must be 16 bytes, got {len(secret)}")
    if len(client_random) != CLIENT_RANDOM_LEN:
        raise ValueError(f"client_random must be {CLIENT_RANDOM_LEN} bytes")

    records: list[tuple[int, bytes, bytes]] = []
    pos = 0
    while pos < len(data):
        if pos + 5 > len(data):
            raise ValueError("Truncated TLS record header in ServerHello flight")
        rtype = data[pos]
        ver = data[pos + 1 : pos + 3]
        rlen = struct.unpack_from(">H", data, pos + 3)[0]
        if pos + 5 + rlen > len(data):
            raise ValueError("Truncated TLS record payload in ServerHello flight")
        records.append((rtype, ver, data[pos + 5 : pos + 5 + rlen]))
        pos += 5 + rlen

    if len(records) < 3:
        raise ValueError(f"Expected >=3 TLS records in Fake-TLS ServerHello flight, got {len(records)}")
    sh_type, _, sh_payload = records[0]
    ccs_type, _, _ = records[1]
    app_type, _, app_payload = records[2]
    if sh_type != TLS_RECORD_HANDSHAKE or ccs_type != TLS_RECORD_CCS or app_type != TLS_RECORD_APPDATA:
        raise ValueError("Unexpected TLS record sequence in Fake-TLS ServerHello flight")
    if len(sh_payload) < 40 or sh_payload[0] != 0x02:
        raise ValueError("First record is not a TLS ServerHello handshake message")

    server_random = data[CLIENT_RANDOM_OFFSET : CLIENT_RANDOM_OFFSET + CLIENT_RANDOM_LEN]
    zeroed = bytearray(data)
    zeroed[CLIENT_RANDOM_OFFSET : CLIENT_RANDOM_OFFSET + CLIENT_RANDOM_LEN] = b"\x00" * CLIENT_RANDOM_LEN
    expected = hmac.new(secret, client_random + bytes(zeroed), hashlib.sha256).digest()
    if not hmac.compare_digest(expected, server_random):
        raise ValueError("Fake-TLS ServerHello HMAC verification failed")

    sid_len = sh_payload[38]
    if 39 + sid_len + 2 > len(sh_payload):
        raise ValueError("Truncated ServerHello session_id")
    sid = sh_payload[39 : 39 + sid_len]
    if expected_session_id is not None and sid != expected_session_id:
        raise ValueError("ServerHello session_id did not echo ClientHello session_id")
    cipher_suite = struct.unpack_from(">H", sh_payload, 39 + sid_len)[0]

    return FakeTlsServerHelloInfo(
        server_random=server_random,
        session_id=sid,
        cipher_suite=cipher_suite,
        appdata_len=len(app_payload),
    )


def wrap_tls_appdata(data: bytes, *, max_record: int = TLS_APPDATA_MAX) -> bytes:
    if not data:
        return b""
    out = bytearray()
    for off in range(0, len(data), max_record):
        chunk = data[off : off + max_record]
        out.extend(bytes([TLS_RECORD_APPDATA]) + TLS_VERSION_12 + _u16be(len(chunk)) + chunk)
    return bytes(out)


def extract_tls_appdata(buf: bytearray) -> list[bytes]:
    chunks: list[bytes] = []
    pos = 0
    total = len(buf)
    while pos + 5 <= total:
        rtype = buf[pos]
        rlen = struct.unpack_from(">H", buf, pos + 3)[0]
        if pos + 5 + rlen > total:
            break
        payload = bytes(buf[pos + 5 : pos + 5 + rlen])
        pos += 5 + rlen
        if rtype == TLS_RECORD_CCS:
            continue
        if rtype != TLS_RECORD_APPDATA:
            raise ValueError(f"Unexpected TLS record type 0x{rtype:02x} in AppData stream")
        chunks.append(payload)
    if pos:
        del buf[:pos]
    return chunks


# ---------------------------------------------------------------------------
# MTProto Packet Codecs (Abridged / Intermediate / Padded)
# ---------------------------------------------------------------------------

def encode_abridged(payload: bytes, *, quick_ack: bool = False) -> bytes:
    if not payload or len(payload) % 4 != 0:
        raise ValueError(f"Abridged payload length must be positive and 4-byte aligned, got {len(payload)}")
    words = len(payload) // 4
    if words < 0x7F:
        hdr = bytes([(0x80 if quick_ack else 0x00) | words])
    else:
        if words >= (1 << 24):
            raise ValueError(f"Abridged payload too large ({words} words)")
        hdr = bytes([0xFF if quick_ack else 0x7F]) + words.to_bytes(3, "little")
    return hdr + payload


def decode_abridged(buf: bytes | bytearray) -> Optional[tuple[bytes, bool, int]]:
    if not buf:
        return None
    first = buf[0]
    quick_ack = bool(first & 0x80)
    short_len = first & 0x7F
    if short_len == 0:
        raise ValueError("Invalid abridged 0-word length header")
    if short_len < 0x7F:
        hdr_len = 1
        byte_len = short_len * 4
    else:
        if len(buf) < 4:
            return None
        hdr_len = 4
        words = int.from_bytes(buf[1:4], "little")
        if words == 0:
            raise ValueError("Invalid abridged extended 0-word length header")
        byte_len = words * 4

    total = hdr_len + byte_len
    if len(buf) < total:
        return None
    return bytes(buf[hdr_len:total]), quick_ack, total


def encode_intermediate(payload: bytes, *, quick_ack: bool = False) -> bytes:
    if not payload or len(payload) % 4 != 0:
        raise ValueError(f"Intermediate payload length must be positive and 4-byte aligned, got {len(payload)}")
    val = len(payload) | (0x80000000 if quick_ack else 0)
    return struct.pack("<I", val) + payload


def decode_intermediate(buf: bytes | bytearray) -> Optional[tuple[bytes, bool, int]]:
    if len(buf) < 4:
        return None
    raw_len = struct.unpack_from("<I", buf, 0)[0]
    quick_ack = bool(raw_len & 0x80000000)
    byte_len = raw_len & 0x7FFFFFFF
    if byte_len == 0 or byte_len % 4 != 0:
        raise ValueError(f"Invalid intermediate packet length {byte_len}")
    total = 4 + byte_len
    if len(buf) < total:
        return None
    return bytes(buf[4:total]), quick_ack, total


def encode_padded(
    payload: bytes,
    *,
    pad_len: Optional[int] = None,
    quick_ack: bool = False,
) -> bytes:
    if not payload or len(payload) % 4 != 0:
        raise ValueError(f"Padded payload length must be positive and 4-byte aligned, got {len(payload)}")
    plen = secrets.randbelow(4) if pad_len is None else pad_len
    if not (0 <= plen <= 255):
        raise ValueError(f"pad_len must be 0..255, got {plen}")
    total_len = len(payload) + plen
    val = total_len | (0x80000000 if quick_ack else 0)
    return struct.pack("<I", val) + payload + os.urandom(plen)


def decode_padded(
    buf: bytes | bytearray,
    *,
    strip_mode: str = "mod4",
) -> Optional[tuple[bytes, bool, int]]:
    if len(buf) < 4:
        return None
    raw_len = struct.unpack_from("<I", buf, 0)[0]
    quick_ack = bool(raw_len & 0x80000000)
    wire_len = raw_len & 0x7FFFFFFF
    if wire_len < 4:
        raise ValueError(f"Invalid padded packet length {wire_len}")
    total = 4 + wire_len
    if len(buf) < total:
        return None
    raw_payload = bytes(buf[4:total])

    if strip_mode == "raw":
        payload = raw_payload
    elif strip_mode == "mod4":
        trim = len(raw_payload) % 4
        payload = raw_payload[: len(raw_payload) - trim] if trim else raw_payload
    elif strip_mode == "mtproto":
        # Encrypted MTProto message: 8B auth_key_id + 16B msg_key + 16*k encrypted_data + 0..15 pad.
        # Unencrypted MTProto (auth_key_id == 0): 8B + 8B msg_id + 4B msg_len + body.
        if len(raw_payload) >= 20 and raw_payload[:8] == b"\x00" * 8:
            msg_len = struct.unpack_from("<I", raw_payload, 16)[0]
            if 20 + msg_len <= len(raw_payload):
                payload = raw_payload[: 20 + msg_len]
            else:
                trim = len(raw_payload) % 4
                payload = raw_payload[: len(raw_payload) - trim]
        elif len(raw_payload) >= 24:
            enc_len = ((len(raw_payload) - 24) // 16) * 16
            payload = raw_payload[: 24 + enc_len]
        else:
            trim = len(raw_payload) % 4
            payload = raw_payload[: len(raw_payload) - trim]
    else:
        raise ValueError(f"Unknown strip_mode {strip_mode!r}")

    return payload, quick_ack, total


def encode_frame(proto_tag: bytes, payload: bytes, **kwargs) -> bytes:
    if proto_tag == PROTO_TAG_ABRIDGED:
        return encode_abridged(payload, **kwargs)
    if proto_tag == PROTO_TAG_INTERMEDIATE:
        return encode_intermediate(payload, **kwargs)
    if proto_tag == PROTO_TAG_PADDED:
        return encode_padded(payload, **kwargs)
    raise ValueError(f"Unknown proto_tag {proto_tag!r}")


def decode_frame(
    proto_tag: bytes,
    buf: bytes | bytearray,
    *,
    strip_mode: str = "mod4",
) -> Optional[tuple[bytes, bool, int]]:
    if proto_tag == PROTO_TAG_ABRIDGED:
        return decode_abridged(buf)
    if proto_tag == PROTO_TAG_INTERMEDIATE:
        return decode_intermediate(buf)
    if proto_tag == PROTO_TAG_PADDED:
        return decode_padded(buf, strip_mode=strip_mode)
    raise ValueError(f"Unknown proto_tag {proto_tag!r}")
