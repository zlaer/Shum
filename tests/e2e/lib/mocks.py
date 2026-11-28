"""Ephemeral localhost mock endpoints for opaque-box E2E and self-tests.

Includes:
- ``EphemeralCert``: Self-signed ECDSA P-256 X.509 cert/key with SANs.
- ``MockTelegramDcServer``: TCP MTProto DC (obfuscated2 + abridged/intermediate/padded).
- ``MockWssServer``: TLS/HTTP RFC 6455 WebSocket ``/apiws`` & ``/apiws_test`` + SNI capture.
- ``MockCfWorkerServer``: ``/apiws?dst=...&dc=...`` WS tunnel + configurable HTTP 429.
- ``MockCfH2Server`` & ``MinimalH2Client``: Pure-Python RFC 9113 HTTP/2 + RFC 7541 HPACK
  (static + dynamic table + Appendix B Huffman) over TLS ALPN ``h2``.
- ``MockOriginServer``: TLS (with SNI capture) & plain HTTP origin for masking/passthrough.
- ``MockFactory``: Managed server lifecycle with automatic teardown.
"""

from __future__ import annotations

import asyncio
import base64
import datetime
import hashlib
import ipaddress
import shutil
import socket
import ssl
import struct
import tempfile
import threading
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from . import mtproto

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


# ---------------------------------------------------------------------------
# Ephemeral TLS Certificate Generator
# ---------------------------------------------------------------------------

class EphemeralCert:
    def __init__(self, extra_domains: tuple[str, ...] = ()) -> None:
        self._tmp_dir = Path(tempfile.mkdtemp(prefix="shum_e2e_cert_"))
        self.cert_path = self._tmp_dir / "cert.pem"
        self.key_path = self._tmp_dir / "key.pem"

        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.timezone.utc)
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])

        sans: list[x509.GeneralName] = [
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            x509.DNSName("*.web.telegram.org"),
            x509.DNSName("sprinthost.ru"),
            x509.DNSName("example.com"),
        ]
        for dom in extra_domains:
            sans.append(x509.DNSName(dom))

        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .sign(key, hashes.SHA256())
        )

        self.cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        self.key_path.write_bytes(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    def create_server_ssl_context(
        self,
        *,
        alpn_protocols: Optional[list[str]] = None,
        sni_store: Optional[dict[int, Optional[str]]] = None,
    ) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(self.cert_path), str(self.key_path))
        if alpn_protocols:
            ctx.set_alpn_protocols(alpn_protocols)
        if sni_store is not None:
            def _on_sni(ssl_obj: ssl.SSLObject, server_name: Optional[str], _ctx: ssl.SSLContext) -> None:
                sni_store[id(ssl_obj)] = server_name

            ctx.sni_callback = _on_sni
        return ctx

    def create_client_ssl_context(
        self,
        *,
        verify: bool = True,
        alpn_protocols: Optional[list[str]] = None,
    ) -> ssl.SSLContext:
        ctx = ssl.create_default_context(cafile=str(self.cert_path) if verify else None)
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        if alpn_protocols:
            ctx.set_alpn_protocols(alpn_protocols)
        return ctx

    def cleanup(self) -> None:
        shutil.rmtree(self._tmp_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Threaded Asyncio Mock Server Base
# ---------------------------------------------------------------------------

class _AsyncMockServer:
    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.host = host
        self._bind_port = port
        self.port: int = 0
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._ready = threading.Event()
        self._start_error: Optional[BaseException] = None
        self._server: Optional[asyncio.AbstractServer] = None
        self._tasks: set[asyncio.Task[Any]] = set()
        self._cert: Optional[EphemeralCert] = None

    def _create_ssl_context(self) -> Optional[ssl.SSLContext]:
        return None

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        raise NotImplementedError

    def _client_wrapper(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        assert self._loop is not None
        task = self._loop.create_task(self._run_client(reader, writer))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _run_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await self._handle_client(reader, writer)
        except (asyncio.CancelledError, ConnectionResetError, BrokenPipeError, EOFError):
            pass
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    def start(self, timeout: float = 5.0) -> "_AsyncMockServer":
        if self._thread is not None:
            return self

        def _runner() -> None:
            loop = asyncio.new_event_loop()
            self._loop = loop
            asyncio.set_event_loop(loop)
            try:
                ssl_ctx = self._create_ssl_context()
                server = loop.run_until_complete(
                    asyncio.start_server(
                        self._client_wrapper,
                        self.host,
                        self._bind_port,
                        ssl=ssl_ctx,
                    )
                )
                self._server = server
                sock = server.sockets[0]
                self.port = int(sock.getsockname()[1])
                self._ready.set()
                loop.run_forever()
            except BaseException as exc:  # pragma: no cover
                self._start_error = exc
                self._ready.set()
            finally:
                for t in list(self._tasks):
                    t.cancel()
                if self._tasks:
                    loop.run_until_complete(asyncio.gather(*self._tasks, return_exceptions=True))
                if self._server is not None:
                    self._server.close()
                    loop.run_until_complete(self._server.wait_closed())
                loop.close()

        self._thread = threading.Thread(target=_runner, daemon=True, name=f"mock-{type(self).__name__}")
        self._thread.start()
        if not self._ready.wait(timeout=timeout):
            raise TimeoutError(f"Mock server {type(self).__name__} failed to start within {timeout}s")
        if self._start_error is not None:
            raise self._start_error
        return self

    def stop(self) -> None:
        loop = self._loop
        thread = self._thread
        if loop is not None and loop.is_running():
            loop.call_soon_threadsafe(loop.stop)
        if thread is not None:
            thread.join(timeout=3.0)
        self._thread = None
        self._loop = None
        if self._cert is not None:
            self._cert.cleanup()
            self._cert = None

    def __enter__(self) -> "_AsyncMockServer":
        return self.start()

    def __exit__(self, *args: Any) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# 1. MockTelegramDcServer (TCP MTProto obfuscated2)
# ---------------------------------------------------------------------------

@dataclass
class DcConnectionRecord:
    peer: str
    proto_tag: bytes
    dc_idx: int
    dc_id: int
    is_media: bool
    is_test_dc: bool
    valid: bool
    packets_in: list[bytes] = field(default_factory=list)
    bytes_in: int = 0


class MockTelegramDcServer(_AsyncMockServer):
    def __init__(
        self,
        *,
        secret: bytes = b"",
        response_mode: str = "echo",
        handler: Optional[Callable[[bytes, DcConnectionRecord], bytes]] = None,
    ) -> None:
        super().__init__()
        self.secret = secret
        self.response_mode = response_mode
        self.handler = handler
        self.connections: list[DcConnectionRecord] = []

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = str(writer.get_extra_info("peername"))
        init = await reader.readexactly(mtproto.HANDSHAKE_LEN)
        parsed = mtproto.parse_obfs2_init(init, secret=self.secret)
        if parsed is None:
            self.connections.append(
                DcConnectionRecord(
                    peer=peer,
                    proto_tag=b"",
                    dc_idx=0,
                    dc_id=0,
                    is_media=False,
                    is_test_dc=False,
                    valid=False,
                )
            )
            return

        rec = DcConnectionRecord(
            peer=peer,
            proto_tag=parsed.proto_tag,
            dc_idx=parsed.dc_idx,
            dc_id=parsed.dc_id,
            is_media=parsed.is_media,
            is_test_dc=parsed.is_test_dc,
            valid=True,
        )
        self.connections.append(rec)

        buf = bytearray()
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            rec.bytes_in += len(chunk)
            buf.extend(parsed.ciphers.decrypt(chunk))
            while True:
                decoded = mtproto.decode_frame(parsed.proto_tag, buf)
                if decoded is None:
                    break
                payload, quick_ack, consumed = decoded
                del buf[:consumed]
                rec.packets_in.append(payload)
                if self.handler is not None:
                    reply = self.handler(payload, rec)
                elif self.response_mode == "pong":
                    reply = b"PONG" + payload[4:] if len(payload) >= 4 else b"PONG"
                else:
                    reply = payload
                framed = mtproto.encode_frame(parsed.proto_tag, reply, quick_ack=quick_ack)
                writer.write(parsed.ciphers.encrypt(framed))
                await writer.drain()


# ---------------------------------------------------------------------------
# 2. MockWssServer & MockCfWorkerServer (RFC 6455 WebSocket over TLS / HTTP)
# ---------------------------------------------------------------------------

OP_CONT = 0x0
OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA


async def _read_ws_frame(reader: asyncio.StreamReader) -> tuple[bool, int, bytes]:
    hdr = await reader.readexactly(2)
    b1, b2 = hdr[0], hdr[1]
    fin = bool(b1 & 0x80)
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    length = b2 & 0x7F
    if length == 126:
        length = struct.unpack(">H", await reader.readexactly(2))[0]
    elif length == 127:
        length = struct.unpack(">Q", await reader.readexactly(8))[0]
    mask_key = await reader.readexactly(4) if masked else b""
    payload = bytearray(await reader.readexactly(length)) if length else bytearray()
    if masked and length:
        for i in range(length):
            payload[i] ^= mask_key[i & 3]
    return fin, opcode, bytes(payload)


def _build_ws_frame(opcode: int, payload: bytes, *, fin: bool = True) -> bytes:
    b1 = (0x80 if fin else 0x00) | (opcode & 0x0F)
    n = len(payload)
    if n < 126:
        hdr = bytes([b1, n])
    elif n < 65536:
        hdr = struct.pack(">BBH", b1, 126, n)
    else:
        hdr = struct.pack(">BBQ", b1, 127, n)
    return hdr + payload


@dataclass
class WssConnectionRecord:
    sni: Optional[str]
    method: str
    path: str
    query: dict[str, list[str]]
    host_header: str
    headers: dict[str, str]
    status_returned: int
    proto_tag: Optional[bytes] = None
    dc_idx: Optional[int] = None
    dc_id: Optional[int] = None
    is_media: Optional[bool] = None
    is_test_dc: Optional[bool] = None
    frames_in: list[bytes] = field(default_factory=list)
    pings_received: int = 0


_HTTP_REASONS: dict[int, str] = {
    200: "OK",
    201: "Created",
    204: "No Content",
    301: "Moved Permanently",
    302: "Found",
    400: "Bad Request",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    429: "Too Many Requests",
    500: "Internal Server Error",
    502: "Bad Gateway",
    503: "Service Unavailable",
}


class MockWssServer(_AsyncMockServer):
    def __init__(
        self,
        *,
        use_tls: bool = True,
        paths: Optional[set[str]] = None,
        mtproto_mode: bool = True,
        force_http_status: Optional[int] = None,
        redirect_location: Optional[str] = None,
        extra_domains: tuple[str, ...] = (),
    ) -> None:
        super().__init__()
        self.use_tls = use_tls
        self.paths = set(paths) if paths is not None else {"/apiws", "/apiws_test"}
        self.mtproto_mode = mtproto_mode
        self.force_http_status = force_http_status
        self.redirect_location = redirect_location
        self.extra_domains = extra_domains
        self._sni_map: dict[int, Optional[str]] = {}
        self.connections: list[WssConnectionRecord] = []

    def _create_ssl_context(self) -> Optional[ssl.SSLContext]:
        if not self.use_tls:
            return None
        self._cert = EphemeralCert(extra_domains=self.extra_domains)
        return self._cert.create_server_ssl_context(sni_store=self._sni_map)

    def create_client_ssl_context(self, *, verify: bool = True) -> ssl.SSLContext:
        if self._cert is None:
            raise RuntimeError("Server not started with TLS")
        return self._cert.create_client_ssl_context(verify=verify)

    def _check_override_status(
        self, rec: WssConnectionRecord
    ) -> Optional[tuple[int, dict[str, str], bytes]]:
        if self.force_http_status is not None:
            hdrs: dict[str, str] = {}
            if self.redirect_location:
                hdrs["Location"] = self.redirect_location
            return self.force_http_status, hdrs, b""
        return None

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ssl_obj = writer.get_extra_info("ssl_object")
        sni = self._sni_map.pop(id(ssl_obj), None) if ssl_obj is not None else None

        raw_req = await reader.readuntil(b"\r\n\r\n")
        lines = raw_req.decode("latin-1").split("\r\n")
        req_parts = lines[0].split(" ")
        method = req_parts[0] if len(req_parts) >= 1 else ""
        target = req_parts[1] if len(req_parts) >= 2 else "/"
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        parsed_url = urllib.parse.urlsplit(target)
        query = urllib.parse.parse_qs(parsed_url.query)
        rec = WssConnectionRecord(
            sni=sni,
            method=method,
            path=parsed_url.path,
            query=query,
            host_header=headers.get("host", ""),
            headers=headers,
            status_returned=0,
        )
        self.connections.append(rec)

        override = self._check_override_status(rec)
        if override is not None:
            st, extra_hdrs, body = override
            rec.status_returned = st
            reason = _HTTP_REASONS.get(st, "Status")
            resp = [f"HTTP/1.1 {st} {reason}", f"Content-Length: {len(body)}", "Connection: close"]
            for hk, hv in extra_hdrs.items():
                resp.append(f"{hk}: {hv}")
            writer.write(("\r\n".join(resp) + "\r\n\r\n").encode("latin-1") + body)
            await writer.drain()
            return

        if parsed_url.path not in self.paths:
            rec.status_returned = 404
            writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
            return

        ws_key = headers.get("sec-websocket-key")
        if headers.get("upgrade", "").lower() != "websocket" or not ws_key:
            rec.status_returned = 400
            writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
            return

        accept = base64.b64encode(hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
        resp_lines = [
            "HTTP/1.1 101 Switching Protocols",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Accept: {accept}",
        ]
        if "binary" in headers.get("sec-websocket-protocol", "").lower():
            resp_lines.append("Sec-WebSocket-Protocol: binary")
        rec.status_returned = 101
        writer.write(("\r\n".join(resp_lines) + "\r\n\r\n").encode("ascii"))
        await writer.drain()

        obfs_state: Optional[mtproto.Obfs2InitResult] = None
        mt_buf = bytearray()
        frag_buf = bytearray()
        frag_opcode: Optional[int] = None

        while True:
            try:
                fin, opcode, payload = await _read_ws_frame(reader)
            except asyncio.IncompleteReadError:
                break

            if opcode == OP_PING:
                rec.pings_received += 1
                writer.write(_build_ws_frame(OP_PONG, payload))
                await writer.drain()
                continue
            if opcode == OP_PONG:
                continue
            if opcode == OP_CLOSE:
                writer.write(_build_ws_frame(OP_CLOSE, payload[:2]))
                await writer.drain()
                break

            if opcode == OP_CONT:
                frag_buf.extend(payload)
                if not fin:
                    continue
                opcode = frag_opcode if frag_opcode is not None else OP_BINARY
                payload = bytes(frag_buf)
                frag_buf.clear()
                frag_opcode = None
            elif not fin:
                frag_opcode = opcode
                frag_buf.clear()
                frag_buf.extend(payload)
                continue

            rec.frames_in.append(payload)

            if not self.mtproto_mode:
                writer.write(_build_ws_frame(opcode, payload))
                await writer.drain()
                continue

            if obfs_state is None:
                if len(payload) != mtproto.HANDSHAKE_LEN:
                    writer.write(_build_ws_frame(OP_CLOSE, struct.pack(">H", 1002)))
                    await writer.drain()
                    break
                obfs_state = mtproto.parse_obfs2_init(payload, secret=b"")
                if obfs_state is None:
                    writer.write(_build_ws_frame(OP_CLOSE, struct.pack(">H", 1002)))
                    await writer.drain()
                    break
                rec.proto_tag = obfs_state.proto_tag
                rec.dc_idx = obfs_state.dc_idx
                rec.dc_id = obfs_state.dc_id
                rec.is_media = obfs_state.is_media
                rec.is_test_dc = obfs_state.is_test_dc
                continue

            mt_buf.extend(obfs_state.ciphers.decrypt(payload))
            while True:
                decoded = mtproto.decode_frame(obfs_state.proto_tag, mt_buf)
                if decoded is None:
                    break
                pkt, quick_ack, consumed = decoded
                del mt_buf[:consumed]
                reply = mtproto.encode_frame(obfs_state.proto_tag, pkt, quick_ack=quick_ack)
                writer.write(_build_ws_frame(OP_BINARY, obfs_state.ciphers.encrypt(reply)))
                await writer.drain()


class MockCfWorkerServer(MockWssServer):
    def __init__(
        self,
        *,
        use_tls: bool = True,
        rate_limit_429_count: int = 0,
        always_429: bool = False,
        retry_after: str = "3600",
        mtproto_mode: bool = True,
        extra_domains: tuple[str, ...] = (),
    ) -> None:
        super().__init__(
            use_tls=use_tls,
            paths={"/apiws"},
            mtproto_mode=mtproto_mode,
            extra_domains=extra_domains,
        )
        self.rate_limit_429_count = rate_limit_429_count
        self.always_429 = always_429
        self.retry_after = retry_after
        self._remaining_429 = rate_limit_429_count

    def _check_override_status(
        self, rec: WssConnectionRecord
    ) -> Optional[tuple[int, dict[str, str], bytes]]:
        if self.always_429 or self._remaining_429 > 0:
            if self._remaining_429 > 0:
                self._remaining_429 -= 1
            return 429, {"Retry-After": self.retry_after}, b""
        return super()._check_override_status(rec)


# ---------------------------------------------------------------------------
# 3. RFC 7541 HPACK + RFC 9113 HTTP/2 (MockCfH2Server & MinimalH2Client)
# ---------------------------------------------------------------------------

_HPACK_STATIC_TABLE: tuple[tuple[str, str], ...] = (
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
)

# RFC 7541 Appendix B Huffman table (symbols 0..255 + EOS 256)
_HPACK_HUFFMAN_CODES: tuple[tuple[int, int], ...] = (
    (0x1FF8, 13), (0x7FFFDB, 23), (0xFFFFFE2, 28), (0xFFFFFE3, 28),
    (0xFFFFFE4, 28), (0xFFFFFE5, 28), (0xFFFFFE6, 28), (0xFFFFFE7, 28),
    (0xFFFFFE8, 28), (0xFFFFEA, 24), (0x3FFFFFFC, 30), (0xFFFFFE9, 28),
    (0xFFFFFEA, 28), (0x3FFFFFFD, 30), (0xFFFFFEB, 28), (0xFFFFFEC, 28),
    (0xFFFFFED, 28), (0xFFFFFEE, 28), (0xFFFFFEF, 28), (0xFFFFFF0, 28),
    (0xFFFFFF1, 28), (0xFFFFFF2, 28), (0x3FFFFFFE, 30), (0xFFFFFF3, 28),
    (0xFFFFFF4, 28), (0xFFFFFF5, 28), (0xFFFFFF6, 28), (0xFFFFFF7, 28),
    (0xFFFFFF8, 28), (0xFFFFFF9, 28), (0xFFFFFFA, 28), (0xFFFFFFB, 28),
    (0x14, 6), (0x3F8, 10), (0x3F9, 10), (0xFFA, 12),
    (0x1FF9, 13), (0x15, 6), (0xF8, 8), (0x7FA, 11),
    (0x3FA, 10), (0x3FB, 10), (0xF9, 8), (0x7FB, 11),
    (0xFA, 8), (0x16, 6), (0x17, 6), (0x18, 6),
    (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6),
    (0x1A, 6), (0x1B, 6), (0x1C, 6), (0x1D, 6),
    (0x1E, 6), (0x1F, 6), (0x5C, 7), (0xFB, 8),
    (0x7FFC, 15), (0x20, 6), (0xFFB, 12), (0x3FC, 10),
    (0x1FFA, 13), (0x21, 6), (0x5D, 7), (0x5E, 7),
    (0x5F, 7), (0x60, 7), (0x61, 7), (0x62, 7),
    (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7),
    (0x67, 7), (0x68, 7), (0x69, 7), (0x6A, 7),
    (0x6B, 7), (0x6C, 7), (0x6D, 7), (0x6E, 7),
    (0x6F, 7), (0x70, 7), (0x71, 7), (0x72, 7),
    (0xFC, 8), (0x73, 7), (0xFD, 8), (0x1FFB, 13),
    (0x7FFF0, 19), (0x1FFC, 13), (0x3FFC, 14), (0x22, 6),
    (0x7FFD, 15), (0x3, 5), (0x23, 6), (0x4, 5),
    (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6),
    (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7),
    (0x28, 6), (0x29, 6), (0x2A, 6), (0x7, 5),
    (0x2B, 6), (0x76, 7), (0x2C, 6), (0x8, 5),
    (0x9, 5), (0x2D, 6), (0x77, 7), (0x78, 7),
    (0x79, 7), (0x7A, 7), (0x7B, 7), (0x7FFE, 15),
    (0x7FC, 11), (0x3FFD, 14), (0x1FFD, 13), (0xFFFFFFC, 28),
    (0xFFFE6, 20), (0x3FFFD2, 22), (0xFFFE7, 20), (0xFFFE8, 20),
    (0x3FFFD3, 22), (0x3FFFD4, 22), (0x3FFFD5, 22), (0x7FFFD9, 23),
    (0x3FFFD6, 22), (0x7FFFDA, 23), (0x7FFFDB, 23), (0x7FFFDC, 23),
    (0x7FFFDD, 23), (0x7FFFDE, 23), (0xFFFFEB, 24), (0x7FFFDF, 23),
    (0xFFFFEC, 24), (0xFFFFED, 24), (0x3FFFD7, 22), (0x7FFFE0, 23),
    (0xFFFFEE, 24), (0x7FFFE1, 23), (0x7FFFE2, 23), (0x7FFFE3, 23),
    (0x7FFFE4, 23), (0x1FFFDC, 21), (0x3FFFD8, 22), (0x7FFFE5, 23),
    (0x3FFFD9, 22), (0x7FFFE6, 23), (0x7FFFE7, 23), (0xFFFFEF, 24),
    (0x3FFFDA, 22), (0x1FFFDD, 21), (0xFFFE9, 20), (0x3FFFDB, 22),
    (0x3FFFDC, 22), (0x7FFFE8, 23), (0x7FFFE9, 23), (0x1FFFDE, 21),
    (0x7FFFEA, 23), (0x3FFFDD, 22), (0x3FFFDE, 22), (0xFFFFF0, 24),
    (0x1FFFDF, 21), (0x3FFFDF, 22), (0x7FFFEB, 23), (0x7FFFEC, 23),
    (0x1FFFE0, 21), (0x1FFFE1, 21), (0x3FFFE0, 22), (0x1FFFE2, 21),
    (0x7FFFED, 23), (0x3FFFE1, 22), (0x7FFFEE, 23), (0x7FFFEF, 23),
    (0xFFFEA, 20), (0x3FFFE2, 22), (0x3FFFE3, 22), (0x3FFFE4, 22),
    (0x7FFFF0, 23), (0x3FFFE5, 22), (0x3FFFE6, 22), (0x7FFFF1, 23),
    (0x3FFFFE0, 26), (0x3FFFFE1, 26), (0xFFFEB, 20), (0x7FFF1, 19),
    (0x3FFFE7, 22), (0x7FFFF2, 23), (0x3FFFE8, 22), (0x1FFFFEC, 25),
    (0x3FFFFE2, 26), (0x3FFFFE3, 26), (0x3FFFFE4, 26), (0x7FFFFDE, 27),
    (0x7FFFFDF, 27), (0x3FFFFE5, 26), (0xFFFFF1, 24), (0x1FFFFED, 25),
    (0x7FFF2, 19), (0x1FFFE3, 21), (0x3FFFFE6, 26), (0x7FFFFE0, 27),
    (0x7FFFFE1, 27), (0x3FFFFE7, 26), (0x7FFFFE2, 27), (0xFFFFF2, 24),
    (0x1FFFE4, 21), (0x1FFFE5, 21), (0x3FFFFE8, 26), (0x3FFFFE9, 26),
    (0xFFFFFFD, 28), (0x7FFFFE3, 27), (0x7FFFFE4, 27), (0x7FFFFE5, 27),
    (0xFFFEC, 20), (0xFFFFF3, 24), (0xFFFED, 20), (0x1FFFE6, 21),
    (0x3FFFE9, 22), (0x1FFFE7, 21), (0x1FFFE8, 21), (0x7FFFF3, 23),
    (0x3FFFEA, 22), (0x3FFFEB, 22), (0x1FFFFEE, 25), (0x1FFFFEF, 25),
    (0xFFFFF4, 24), (0xFFFFF5, 24), (0x3FFFFEA, 26), (0x7FFFF4, 23),
    (0x3FFFFEB, 26), (0x7FFFFE6, 27), (0x3FFFFEC, 26), (0x3FFFFED, 26),
    (0x7FFFFE7, 27), (0x7FFFFE8, 27), (0x7FFFFE9, 27), (0x7FFFFEA, 27),
    (0x7FFFFEB, 27), (0xFFFFFFE, 28), (0x7FFFFEC, 27), (0x7FFFFED, 27),
    (0x7FFFFEE, 27), (0x7FFFFEF, 27), (0x7FFFFF0, 27), (0x3FFFFEE, 26),
    (0x3FFFFFFF, 30),
)


def _build_huffman_tree() -> dict[int, Any]:
    root: dict[int, Any] = {}
    for sym, (code, nbits) in enumerate(_HPACK_HUFFMAN_CODES):
        node = root
        for shift in range(nbits - 1, -1, -1):
            bit = (code >> shift) & 1
            if shift == 0:
                node[bit] = sym
            else:
                nxt = node.get(bit)
                if not isinstance(nxt, dict):
                    nxt = {}
                    node[bit] = nxt
                node = nxt
    return root


_HUFFMAN_TREE = _build_huffman_tree()


def hpack_huffman_encode(data: bytes) -> bytes:
    acc = 0
    bits = 0
    out = bytearray()
    for b in data:
        code, nbits = _HPACK_HUFFMAN_CODES[b]
        acc = (acc << nbits) | code
        bits += nbits
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    if bits > 0:
        pad = 8 - bits
        acc = (acc << pad) | ((1 << pad) - 1)
        out.append(acc & 0xFF)
    return bytes(out)


def hpack_huffman_decode(data: bytes) -> bytes:
    out = bytearray()
    node: Any = _HUFFMAN_TREE
    cur_bits = 0
    cur_val = 0
    for byte in data:
        for shift in range(7, -1, -1):
            bit = (byte >> shift) & 1
            if not isinstance(node, dict) or bit not in node:
                raise ValueError("Invalid HPACK Huffman sequence")
            nxt = node[bit]
            cur_bits += 1
            cur_val = (cur_val << 1) | bit
            if isinstance(nxt, int):
                if nxt == 256:
                    raise ValueError("HPACK Huffman EOS symbol encountered in payload")
                out.append(nxt)
                node = _HUFFMAN_TREE
                cur_bits = 0
                cur_val = 0
            else:
                node = nxt
    if cur_bits > 7:
        raise ValueError("Incomplete HPACK Huffman trailing symbol")
    if cur_bits > 0 and cur_val != (1 << cur_bits) - 1:
        raise ValueError("Invalid non-EOS HPACK Huffman padding")
    return bytes(out)


def _hpack_encode_int(value: int, prefix_bits: int, first_byte_mask: int = 0) -> bytes:
    max_prefix = (1 << prefix_bits) - 1
    if value < max_prefix:
        return bytes([first_byte_mask | value])
    out = bytearray([first_byte_mask | max_prefix])
    value -= max_prefix
    while value >= 128:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _hpack_decode_int(buf: bytes, pos: int, prefix_bits: int) -> tuple[int, int]:
    if pos >= len(buf):
        raise ValueError("Truncated HPACK integer")
    max_prefix = (1 << prefix_bits) - 1
    val = buf[pos] & max_prefix
    pos += 1
    if val < max_prefix:
        return val, pos
    m = 0
    while True:
        if pos >= len(buf):
            raise ValueError("Truncated HPACK integer continuation")
        b = buf[pos]
        pos += 1
        val += (b & 0x7F) << m
        if not (b & 0x80):
            return val, pos
        m += 7


def _hpack_encode_str(text: str, *, huffman: bool = False) -> bytes:
    raw = text.encode("utf-8")
    if huffman:
        enc = hpack_huffman_encode(raw)
        return _hpack_encode_int(len(enc), 7, 0x80) + enc
    return _hpack_encode_int(len(raw), 7, 0x00) + raw


def _hpack_decode_str(buf: bytes, pos: int) -> tuple[str, int]:
    if pos >= len(buf):
        raise ValueError("Truncated HPACK string")
    is_huff = bool(buf[pos] & 0x80)
    length, pos = _hpack_decode_int(buf, pos, 7)
    if pos + length > len(buf):
        raise ValueError("Truncated HPACK string payload")
    raw = buf[pos : pos + length]
    pos += length
    if is_huff:
        raw = hpack_huffman_decode(raw)
    return raw.decode("utf-8", errors="replace"), pos


class HpackContext:
    def __init__(self, max_size: int = 4096) -> None:
        self.max_size = max_size
        self.dynamic_table: list[tuple[str, str]] = []
        self.dynamic_bytes = 0

    def _entry_size(self, name: str, val: str) -> int:
        return len(name.encode("utf-8")) + len(val.encode("utf-8")) + 32

    def _evict(self) -> None:
        while self.dynamic_bytes > self.max_size and self.dynamic_table:
            n, v = self.dynamic_table.pop()
            self.dynamic_bytes -= self._entry_size(n, v)

    def set_max_size(self, new_max: int) -> None:
        self.max_size = new_max
        self._evict()

    def _add_dynamic(self, name: str, val: str) -> None:
        sz = self._entry_size(name, val)
        if sz > self.max_size:
            self.dynamic_table.clear()
            self.dynamic_bytes = 0
            return
        self.dynamic_table.insert(0, (name, val))
        self.dynamic_bytes += sz
        self._evict()

    def _lookup(self, idx: int) -> tuple[str, str]:
        if idx <= 0:
            raise ValueError(f"Invalid HPACK index {idx}")
        if idx <= len(_HPACK_STATIC_TABLE):
            return _HPACK_STATIC_TABLE[idx - 1]
        dyn_idx = idx - len(_HPACK_STATIC_TABLE) - 1
        if dyn_idx >= len(self.dynamic_table):
            raise ValueError(f"HPACK index {idx} out of dynamic table bounds")
        return self.dynamic_table[dyn_idx]

    def decode(self, block: bytes) -> list[tuple[str, str]]:
        headers: list[tuple[str, str]] = []
        pos = 0
        while pos < len(block):
            b = block[pos]
            if b & 0x80:
                idx, pos = _hpack_decode_int(block, pos, 7)
                headers.append(self._lookup(idx))
            elif b & 0x40:
                idx, pos = _hpack_decode_int(block, pos, 6)
                if idx > 0:
                    name = self._lookup(idx)[0]
                else:
                    name, pos = _hpack_decode_str(block, pos)
                val, pos = _hpack_decode_str(block, pos)
                self._add_dynamic(name, val)
                headers.append((name, val))
            elif b & 0x20:
                new_sz, pos = _hpack_decode_int(block, pos, 5)
                self.set_max_size(new_sz)
            else:
                # 0000xxxx without indexing or 0001xxxx never indexed
                idx, pos = _hpack_decode_int(block, pos, 4)
                if idx > 0:
                    name = self._lookup(idx)[0]
                else:
                    name, pos = _hpack_decode_str(block, pos)
                val, pos = _hpack_decode_str(block, pos)
                headers.append((name, val))
        return headers

    def encode(self, headers: list[tuple[str, str]], *, huffman: bool = False) -> bytes:
        out = bytearray()
        static_exact: dict[tuple[str, str], int] = {}
        static_name: dict[str, int] = {}
        for i, (sn, sv) in enumerate(_HPACK_STATIC_TABLE, start=1):
            static_exact.setdefault((sn, sv), i)
            static_name.setdefault(sn, i)

        for name, val in headers:
            lname = name.lower()
            if (lname, val) in static_exact:
                out.extend(_hpack_encode_int(static_exact[(lname, val)], 7, 0x80))
            elif lname in static_name:
                out.extend(_hpack_encode_int(static_name[lname], 4, 0x00))
                out.extend(_hpack_encode_str(val, huffman=huffman))
            else:
                out.append(0x00)
                out.extend(_hpack_encode_str(lname, huffman=huffman))
                out.extend(_hpack_encode_str(val, huffman=huffman))
        return bytes(out)


# RFC 9113 Frame Types & Flags
H2_DATA = 0x0
H2_HEADERS = 0x1
H2_PRIORITY = 0x2
H2_RST_STREAM = 0x3
H2_SETTINGS = 0x4
H2_PUSH_PROMISE = 0x5
H2_PING = 0x6
H2_GOAWAY = 0x7
H2_WINDOW_UPDATE = 0x8
H2_CONTINUATION = 0x9

H2_FLAG_ACK = 0x1
H2_FLAG_END_STREAM = 0x1
H2_FLAG_END_HEADERS = 0x4
H2_FLAG_PADDED = 0x8
H2_FLAG_PRIORITY = 0x20


H2_DEFAULT_MAX_FRAME_SIZE = 16384
H2_DEFAULT_INITIAL_WINDOW_SIZE = 65535


def build_h2_frame(ftype: int, flags: int, stream_id: int, payload: bytes = b"") -> bytes:
    length = len(payload)
    hdr = struct.pack(">I", length)[1:] + bytes([ftype, flags]) + struct.pack(">I", stream_id & 0x7FFFFFFF)
    return hdr + payload


def _parse_h2_settings(payload: bytes) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    usable = len(payload) - (len(payload) % 6)
    for i in range(0, usable, 6):
        sid_key, val = struct.unpack(">HI", payload[i : i + 6])
        out.append((sid_key, val))
    return out


def _build_h2_header_frames(
    stream_id: int,
    encoded_hdrs: bytes,
    *,
    end_stream: bool,
    max_frame_size: int = H2_DEFAULT_MAX_FRAME_SIZE,
) -> list[bytes]:
    limit = max(1, max_frame_size)
    if len(encoded_hdrs) <= limit:
        flags = H2_FLAG_END_HEADERS | (H2_FLAG_END_STREAM if end_stream else 0)
        return [build_h2_frame(H2_HEADERS, flags, stream_id, encoded_hdrs)]
    chunks = [encoded_hdrs[i : i + limit] for i in range(0, len(encoded_hdrs), limit)]
    frames: list[bytes] = []
    first_flags = H2_FLAG_END_STREAM if end_stream else 0
    frames.append(build_h2_frame(H2_HEADERS, first_flags, stream_id, chunks[0]))
    for idx in range(1, len(chunks)):
        cflags = H2_FLAG_END_HEADERS if idx == len(chunks) - 1 else 0
        frames.append(build_h2_frame(H2_CONTINUATION, cflags, stream_id, chunks[idx]))
    return frames


async def _read_h2_frame_async(reader: asyncio.StreamReader) -> tuple[int, int, int, bytes]:
    hdr = await reader.readexactly(9)
    length = int.from_bytes(hdr[:3], "big")
    ftype = hdr[3]
    flags = hdr[4]
    stream_id = struct.unpack(">I", hdr[5:9])[0] & 0x7FFFFFFF
    payload = await reader.readexactly(length) if length else b""
    return ftype, flags, stream_id, payload


def _read_h2_frame_sync(sock: ssl.SSLSocket | socket.socket) -> tuple[int, int, int, bytes]:
    def _recv_exact(n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise EOFError("Unexpected EOF reading HTTP/2 frame")
            buf.extend(chunk)
        return bytes(buf)

    hdr = _recv_exact(9)
    length = int.from_bytes(hdr[:3], "big")
    ftype = hdr[3]
    flags = hdr[4]
    stream_id = struct.unpack(">I", hdr[5:9])[0] & 0x7FFFFFFF
    payload = _recv_exact(length) if length else b""
    return ftype, flags, stream_id, payload


@dataclass
class H2RequestRecord:
    sni: Optional[str]
    stream_id: int
    method: str
    path: str
    headers: dict[str, str]
    body: bytes
    status: int


class MockCfH2Server(_AsyncMockServer):
    def __init__(
        self,
        *,
        force_status: Optional[int] = None,
        mtproto_error_code: Optional[int] = None,
        handler: Optional[Callable[[str, str, dict[str, str], bytes], tuple[int, dict[str, str], bytes]]] = None,
        huffman_responses: bool = True,
        extra_domains: tuple[str, ...] = (),
    ) -> None:
        super().__init__()
        self.force_status = force_status
        self.mtproto_error_code = mtproto_error_code
        self.handler = handler
        self.huffman_responses = huffman_responses
        self.extra_domains = extra_domains
        self._sni_map: dict[int, Optional[str]] = {}
        self.requests: list[H2RequestRecord] = []

    def _create_ssl_context(self) -> Optional[ssl.SSLContext]:
        self._cert = EphemeralCert(extra_domains=self.extra_domains)
        return self._cert.create_server_ssl_context(alpn_protocols=["h2"], sni_store=self._sni_map)

    def create_client_ssl_context(self, *, verify: bool = True) -> ssl.SSLContext:
        if self._cert is None:
            raise RuntimeError("Server not started")
        return self._cert.create_client_ssl_context(verify=verify, alpn_protocols=["h2"])

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ssl_obj = writer.get_extra_info("ssl_object")
        sni = self._sni_map.pop(id(ssl_obj), None) if ssl_obj is not None else None

        preface = await reader.readexactly(len(H2_PREFACE))
        if preface != H2_PREFACE:
            return

        # Send server SETTINGS (max concurrent streams = 100, initial window = 1MB)
        settings_payload = struct.pack(">HIHI", 0x3, 100, 0x4, 1048576)
        writer.write(build_h2_frame(H2_SETTINGS, 0, 0, settings_payload))
        await writer.drain()

        dec_hpack = HpackContext()
        enc_hpack = HpackContext()
        streams: dict[int, dict[str, Any]] = {}
        send_queues: dict[int, dict[str, Any]] = {}
        pending_header_sid: Optional[int] = None

        peer_max_frame_size = H2_DEFAULT_MAX_FRAME_SIZE
        peer_initial_window_size = H2_DEFAULT_INITIAL_WINDOW_SIZE
        conn_send_window = H2_DEFAULT_INITIAL_WINDOW_SIZE

        async def _flush_send_queues() -> None:
            nonlocal conn_send_window
            if not send_queues:
                return
            wrote_any = False
            while conn_send_window > 0 and send_queues:
                progressed = False
                for q_sid in list(send_queues.keys()):
                    sq = send_queues.get(q_sid)
                    if sq is None or conn_send_window <= 0:
                        continue
                    rem = len(sq["buf"]) - sq["offset"]
                    if rem <= 0:
                        send_queues.pop(q_sid, None)
                        continue
                    avail = min(conn_send_window, sq["window"], peer_max_frame_size, rem)
                    if avail <= 0:
                        continue
                    chunk = sq["buf"][sq["offset"] : sq["offset"] + avail]
                    sq["offset"] += avail
                    conn_send_window -= avail
                    sq["window"] -= avail
                    is_last = sq["offset"] >= len(sq["buf"])
                    d_flags = H2_FLAG_END_STREAM if is_last else 0
                    writer.write(build_h2_frame(H2_DATA, d_flags, q_sid, chunk))
                    wrote_any = True
                    progressed = True
                    if is_last:
                        send_queues.pop(q_sid, None)
                if not progressed:
                    break
            if wrote_any:
                await writer.drain()

        def _decode_stream_headers(st: dict[str, Any]) -> None:
            hdr_list = dec_hpack.decode(bytes(st["hdr_block"]))
            st["hdr_block"].clear()
            hdrs: dict[str, str] = st.setdefault("headers", {})
            for k, v in hdr_list:
                hdrs[k] = v

        async def _dispatch_stream(sid: int) -> None:
            st = streams.pop(sid, None)
            if st is None:
                return
            hdrs: dict[str, str] = st.get("headers", {})
            method = hdrs.get(":method", "")
            path = hdrs.get(":path", "")
            body = bytes(st["body"])

            resp_headers: dict[str, str] = {}
            if self.handler is not None:
                status, resp_headers, resp_body = self.handler(method, path, hdrs, body)
            elif self.force_status is not None:
                status = self.force_status
                resp_body = b""
            elif self.mtproto_error_code is not None:
                status = 200
                resp_headers["content-type"] = "application/octet-stream"
                resp_body = struct.pack("<i", self.mtproto_error_code)
            elif path != "/api":
                status = 404
                resp_body = b""
            elif method == "HEAD":
                status = 200
                resp_headers["content-type"] = "application/octet-stream"
                resp_body = b""
            elif method == "POST":
                if len(body) > 0 and len(body) % 4 != 0:
                    status = 400
                    resp_body = b"unaligned"
                else:
                    status = 200
                    resp_headers["content-type"] = "application/octet-stream"
                    resp_headers["content-length"] = str(len(body))
                    resp_body = body
            else:
                status = 405
                resp_body = b""

            self.requests.append(
                H2RequestRecord(
                    sni=sni,
                    stream_id=sid,
                    method=method,
                    path=path,
                    headers=hdrs,
                    body=body,
                    status=status,
                )
            )

            hp_pairs = [(":status", str(status))]
            for rk, rv in resp_headers.items():
                hp_pairs.append((rk.lower(), rv))
            encoded_hdrs = enc_hpack.encode(hp_pairs, huffman=self.huffman_responses)

            for hf in _build_h2_header_frames(
                sid,
                encoded_hdrs,
                end_stream=(not resp_body),
                max_frame_size=peer_max_frame_size,
            ):
                writer.write(hf)
            await writer.drain()

            if resp_body:
                send_queues[sid] = {
                    "buf": resp_body,
                    "offset": 0,
                    "window": st["send_window"],
                }
                await _flush_send_queues()

        while True:
            try:
                ftype, flags, sid, payload = await _read_h2_frame_async(reader)
            except asyncio.IncompleteReadError:
                break

            if ftype == H2_SETTINGS:
                if not (flags & H2_FLAG_ACK):
                    for s_id, s_val in _parse_h2_settings(payload):
                        if s_id == 0x1:
                            enc_hpack.set_max_size(s_val)
                        elif s_id == 0x4 and 0 <= s_val <= 0x7FFFFFFF:
                            delta = s_val - peer_initial_window_size
                            peer_initial_window_size = s_val
                            for s_obj in streams.values():
                                s_obj["send_window"] += delta
                            for sq_obj in send_queues.values():
                                sq_obj["window"] += delta
                        elif s_id == 0x5 and 16384 <= s_val <= 16777215:
                            peer_max_frame_size = s_val
                    writer.write(build_h2_frame(H2_SETTINGS, H2_FLAG_ACK, 0, b""))
                    await writer.drain()
                    await _flush_send_queues()
            elif ftype == H2_PING:
                if not (flags & H2_FLAG_ACK):
                    writer.write(build_h2_frame(H2_PING, H2_FLAG_ACK, 0, payload[:8]))
                    await writer.drain()
            elif ftype == H2_WINDOW_UPDATE:
                if len(payload) >= 4:
                    inc = struct.unpack(">I", payload[:4])[0] & 0x7FFFFFFF
                    if inc == 0:
                        writer.write(build_h2_frame(H2_GOAWAY, 0, 0, struct.pack(">II", 0, 1)))
                        await writer.drain()
                        break
                    if sid == 0:
                        conn_send_window += inc
                    else:
                        if sid in send_queues:
                            send_queues[sid]["window"] += inc
                        if sid in streams:
                            streams[sid]["send_window"] += inc
                    await _flush_send_queues()
            elif ftype == H2_PRIORITY:
                continue
            elif ftype == H2_RST_STREAM:
                streams.pop(sid, None)
                send_queues.pop(sid, None)
                if pending_header_sid == sid:
                    pending_header_sid = None
            elif ftype == H2_GOAWAY:
                break
            elif ftype == H2_HEADERS:
                if pending_header_sid is not None and pending_header_sid != sid:
                    writer.write(build_h2_frame(H2_GOAWAY, 0, 0, struct.pack(">II", 0, 1)))
                    await writer.drain()
                    break
                pos = 0
                pad_len = 0
                if flags & H2_FLAG_PADDED:
                    if pos >= len(payload):
                        break
                    pad_len = payload[pos]
                    pos += 1
                if flags & H2_FLAG_PRIORITY:
                    pos += 5
                end = len(payload) - pad_len
                if pos > end:
                    writer.write(build_h2_frame(H2_GOAWAY, 0, 0, struct.pack(">II", 0, 1)))
                    await writer.drain()
                    break
                frag = payload[pos:end]
                st = streams.setdefault(
                    sid,
                    {
                        "hdr_block": bytearray(),
                        "headers": {},
                        "body": bytearray(),
                        "end_headers": False,
                        "end_stream": False,
                        "send_window": peer_initial_window_size,
                    },
                )
                st["hdr_block"].extend(frag)
                if flags & H2_FLAG_END_STREAM:
                    st["end_stream"] = True
                if flags & H2_FLAG_END_HEADERS:
                    st["end_headers"] = True
                    pending_header_sid = None
                    try:
                        _decode_stream_headers(st)
                    except ValueError:
                        writer.write(build_h2_frame(H2_GOAWAY, 0, 0, struct.pack(">II", 0, 9)))
                        await writer.drain()
                        break
                    if st["end_stream"]:
                        await _dispatch_stream(sid)
                else:
                    pending_header_sid = sid
            elif ftype == H2_CONTINUATION:
                if pending_header_sid == sid and sid in streams:
                    st = streams[sid]
                    st["hdr_block"].extend(payload)
                    if flags & H2_FLAG_END_HEADERS:
                        st["end_headers"] = True
                        pending_header_sid = None
                        try:
                            _decode_stream_headers(st)
                        except ValueError:
                            writer.write(build_h2_frame(H2_GOAWAY, 0, 0, struct.pack(">II", 0, 9)))
                            await writer.drain()
                            break
                        if st["end_stream"]:
                            await _dispatch_stream(sid)
            elif ftype == H2_DATA:
                pos = 0
                pad_len = 0
                if flags & H2_FLAG_PADDED:
                    if pos >= len(payload):
                        break
                    pad_len = payload[pos]
                    pos += 1
                end = len(payload) - pad_len
                if pos > end:
                    writer.write(build_h2_frame(H2_GOAWAY, 0, 0, struct.pack(">II", 0, 1)))
                    await writer.drain()
                    break
                data_chunk = payload[pos:end]
                st = streams.get(sid)
                if data_chunk:
                    writer.write(build_h2_frame(H2_WINDOW_UPDATE, 0, 0, struct.pack(">I", len(data_chunk))))
                    if st is not None and not (flags & H2_FLAG_END_STREAM):
                        writer.write(build_h2_frame(H2_WINDOW_UPDATE, 0, sid, struct.pack(">I", len(data_chunk))))
                    await writer.drain()
                if st is not None:
                    st["body"].extend(data_chunk)
                    if flags & H2_FLAG_END_STREAM:
                        st["end_stream"] = True
                    if st["end_headers"] and st["end_stream"]:
                        await _dispatch_stream(sid)


class MinimalH2Client:
    """Synchronous pure-Python HTTP/2 client supporting multiplexed requests over TLS ALPN ``h2``."""

    def __init__(
        self,
        host: str,
        port: int,
        ssl_ctx: ssl.SSLContext,
        *,
        server_hostname: str = "localhost",
        timeout: float = 5.0,
    ) -> None:
        raw = socket.create_connection((host, port), timeout=timeout)
        self._sock = ssl_ctx.wrap_socket(raw, server_hostname=server_hostname)
        self._sock.settimeout(timeout)
        self.negotiated_alpn = self._sock.selected_alpn_protocol()
        self._enc_hpack = HpackContext()
        self._dec_hpack = HpackContext()
        self._next_sid = 1
        self._peer_max_frame_size = H2_DEFAULT_MAX_FRAME_SIZE
        self._peer_initial_window_size = H2_DEFAULT_INITIAL_WINDOW_SIZE
        self._conn_send_window = H2_DEFAULT_INITIAL_WINDOW_SIZE

        self._sock.sendall(H2_PREFACE + build_h2_frame(H2_SETTINGS, 0, 0, b""))
        # Read initial server SETTINGS
        while True:
            ftype, flags, sid, payload = _read_h2_frame_sync(self._sock)
            if ftype == H2_SETTINGS and not (flags & H2_FLAG_ACK):
                self._apply_peer_settings(payload, {})
                self._sock.sendall(build_h2_frame(H2_SETTINGS, H2_FLAG_ACK, 0, b""))
                break
            elif ftype == H2_WINDOW_UPDATE and sid == 0 and len(payload) >= 4:
                self._conn_send_window += struct.unpack(">I", payload[:4])[0] & 0x7FFFFFFF
            elif ftype == H2_PING and not (flags & H2_FLAG_ACK):
                self._sock.sendall(build_h2_frame(H2_PING, H2_FLAG_ACK, 0, payload[:8]))

    def _apply_peer_settings(self, payload: bytes, streams: dict[int, dict[str, Any]]) -> None:
        for s_id, s_val in _parse_h2_settings(payload):
            if s_id == 0x1:
                self._enc_hpack.set_max_size(s_val)
            elif s_id == 0x4 and 0 <= s_val <= 0x7FFFFFFF:
                delta = s_val - self._peer_initial_window_size
                self._peer_initial_window_size = s_val
                for st in streams.values():
                    st["send_window"] += delta
            elif s_id == 0x5 and 16384 <= s_val <= 16777215:
                self._peer_max_frame_size = s_val

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: Optional[dict[str, str]] = None,
        body: bytes = b"",
        authority: str = "localhost",
        huffman: bool = True,
    ) -> tuple[int, dict[str, str], bytes]:
        results = self.request_many(
            [(method, path, headers or {}, body)],
            authority=authority,
            huffman=huffman,
        )
        return results[0]

    def request_many(
        self,
        reqs: list[tuple[str, str, dict[str, str], bytes]],
        *,
        authority: str = "localhost",
        huffman: bool = True,
    ) -> list[tuple[int, dict[str, str], bytes]]:
        stream_order: list[int] = []
        pending: dict[int, dict[str, Any]] = {}
        pending_header_sid: Optional[int] = None

        for method, path, hdrs, body in reqs:
            sid = self._next_sid
            self._next_sid += 2
            stream_order.append(sid)
            pending[sid] = {
                "hdr_block": bytearray(),
                "headers": {},
                "body": bytearray(),
                "end_headers": False,
                "end_stream": False,
                "done": False,
                "send_body": body,
                "send_offset": 0,
                "send_done": (len(body) == 0),
                "send_window": self._peer_initial_window_size,
            }

            pairs = [
                (":method", method),
                (":path", path),
                (":scheme", "https"),
                (":authority", authority),
            ]
            for k, v in hdrs.items():
                pairs.append((k.lower(), v))
            encoded = self._enc_hpack.encode(pairs, huffman=huffman)
            for hf in _build_h2_header_frames(
                sid,
                encoded,
                end_stream=(len(body) == 0),
                max_frame_size=self._peer_max_frame_size,
            ):
                self._sock.sendall(hf)

        def _flush_client_data() -> None:
            while self._conn_send_window > 0:
                progressed = False
                for c_sid in stream_order:
                    st = pending[c_sid]
                    if st["send_done"] or self._conn_send_window <= 0 or st["send_window"] <= 0:
                        continue
                    rem = len(st["send_body"]) - st["send_offset"]
                    if rem <= 0:
                        st["send_done"] = True
                        continue
                    avail = min(self._conn_send_window, st["send_window"], self._peer_max_frame_size, rem)
                    if avail <= 0:
                        continue
                    chunk = st["send_body"][st["send_offset"] : st["send_offset"] + avail]
                    st["send_offset"] += avail
                    self._conn_send_window -= avail
                    st["send_window"] -= avail
                    is_last = st["send_offset"] >= len(st["send_body"])
                    d_flags = H2_FLAG_END_STREAM if is_last else 0
                    self._sock.sendall(build_h2_frame(H2_DATA, d_flags, c_sid, chunk))
                    if is_last:
                        st["send_done"] = True
                    progressed = True
                if not progressed:
                    break

        def _decode_client_headers(st: dict[str, Any]) -> None:
            decoded = self._dec_hpack.decode(bytes(st["hdr_block"]))
            st["hdr_block"].clear()
            hdr_dict: dict[str, str] = st["headers"]
            for k, v in decoded:
                hdr_dict[k] = v

        _flush_client_data()

        while not all(pending[sid]["done"] for sid in stream_order):
            _flush_client_data()
            ftype, flags, sid, payload = _read_h2_frame_sync(self._sock)
            if ftype == H2_SETTINGS:
                if not (flags & H2_FLAG_ACK):
                    self._apply_peer_settings(payload, pending)
                    self._sock.sendall(build_h2_frame(H2_SETTINGS, H2_FLAG_ACK, 0, b""))
                    _flush_client_data()
            elif ftype == H2_PING and not (flags & H2_FLAG_ACK):
                self._sock.sendall(build_h2_frame(H2_PING, H2_FLAG_ACK, 0, payload[:8]))
            elif ftype == H2_WINDOW_UPDATE:
                if len(payload) >= 4:
                    inc = struct.unpack(">I", payload[:4])[0] & 0x7FFFFFFF
                    if sid == 0:
                        self._conn_send_window += inc
                    elif sid in pending:
                        pending[sid]["send_window"] += inc
                    _flush_client_data()
            elif ftype == H2_RST_STREAM:
                err_code = struct.unpack(">I", payload[:4])[0] if len(payload) >= 4 else 0
                if sid in pending:
                    pending[sid]["done"] = True
                    pending[sid]["send_done"] = True
                if pending_header_sid == sid:
                    pending_header_sid = None
                raise RuntimeError(f"HTTP/2 stream {sid} reset by peer (RST_STREAM error_code={err_code})")
            elif ftype == H2_GOAWAY:
                last_sid, err_code = struct.unpack(">II", payload[:8]) if len(payload) >= 8 else (0, 0)
                raise RuntimeError(
                    f"HTTP/2 connection closed by peer GOAWAY (last_stream_id={last_sid}, error_code={err_code})"
                )
            elif ftype == H2_HEADERS and sid in pending:
                if pending_header_sid is not None and pending_header_sid != sid:
                    raise RuntimeError(
                        f"Unexpected H2_HEADERS on stream {sid} while stream {pending_header_sid} awaiting CONTINUATION"
                    )
                pos = 0
                pad_len = 0
                if flags & H2_FLAG_PADDED:
                    pad_len = payload[0]
                    pos += 1
                if flags & H2_FLAG_PRIORITY:
                    pos += 5
                end = len(payload) - pad_len
                if pos > end:
                    raise RuntimeError(f"Invalid padded H2_HEADERS frame on stream {sid}")
                st = pending[sid]
                st["hdr_block"].extend(payload[pos:end])
                if flags & H2_FLAG_END_STREAM:
                    st["end_stream"] = True
                if flags & H2_FLAG_END_HEADERS:
                    st["end_headers"] = True
                    pending_header_sid = None
                    _decode_client_headers(st)
                else:
                    pending_header_sid = sid
                if st["end_headers"] and st["end_stream"]:
                    st["done"] = True
            elif ftype == H2_CONTINUATION and sid in pending:
                if pending_header_sid == sid:
                    st = pending[sid]
                    st["hdr_block"].extend(payload)
                    if flags & H2_FLAG_END_HEADERS:
                        st["end_headers"] = True
                        pending_header_sid = None
                        _decode_client_headers(st)
                        if st["end_stream"]:
                            st["done"] = True
            elif ftype == H2_DATA and sid in pending:
                pos = 0
                pad_len = 0
                if flags & H2_FLAG_PADDED:
                    pad_len = payload[0]
                    pos += 1
                end = len(payload) - pad_len
                if pos > end:
                    raise RuntimeError(f"Invalid padded H2_DATA frame on stream {sid}")
                data_chunk = payload[pos:end]
                st = pending[sid]
                st["body"].extend(data_chunk)
                if data_chunk:
                    self._sock.sendall(build_h2_frame(H2_WINDOW_UPDATE, 0, 0, struct.pack(">I", len(data_chunk))))
                    if not (flags & H2_FLAG_END_STREAM):
                        self._sock.sendall(build_h2_frame(H2_WINDOW_UPDATE, 0, sid, struct.pack(">I", len(data_chunk))))
                if flags & H2_FLAG_END_STREAM:
                    st["end_stream"] = True
                if st["end_headers"] and st["end_stream"]:
                    st["done"] = True

        out: list[tuple[int, dict[str, str], bytes]] = []
        for sid in stream_order:
            hdr_dict = pending[sid]["headers"]
            status = int(hdr_dict.get(":status", "0"))
            out.append((status, hdr_dict, bytes(pending[sid]["body"])))
        return out

    def close(self) -> None:
        try:
            self._sock.sendall(build_h2_frame(H2_GOAWAY, 0, 0, struct.pack(">II", 0, 0)))
        except Exception:
            pass
        try:
            self._sock.close()
        except Exception:
            pass

    def __enter__(self) -> "MinimalH2Client":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()


# ---------------------------------------------------------------------------
# 4. MockOriginServer (TLS SNI capture & plain HTTP)
# ---------------------------------------------------------------------------

@dataclass
class OriginRequestRecord:
    sni: Optional[str]
    method: str
    path: str
    headers: dict[str, str]
    body: bytes
    status: int


class MockOriginServer(_AsyncMockServer):
    def __init__(
        self,
        *,
        use_tls: bool = True,
        handler: Optional[Callable[[str, str, dict[str, str], bytes], tuple[int, dict[str, str], bytes]]] = None,
        extra_domains: tuple[str, ...] = (),
    ) -> None:
        super().__init__()
        self.use_tls = use_tls
        self.handler = handler
        self.extra_domains = extra_domains
        self._sni_map: dict[int, Optional[str]] = {}
        self.requests: list[OriginRequestRecord] = []

    def _create_ssl_context(self) -> Optional[ssl.SSLContext]:
        if not self.use_tls:
            return None
        self._cert = EphemeralCert(extra_domains=self.extra_domains)
        return self._cert.create_server_ssl_context(sni_store=self._sni_map)

    def create_client_ssl_context(self, *, verify: bool = True) -> ssl.SSLContext:
        if self._cert is None:
            raise RuntimeError("Server not started with TLS")
        return self._cert.create_client_ssl_context(verify=verify)

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ssl_obj = writer.get_extra_info("ssl_object")
        sni = self._sni_map.pop(id(ssl_obj), None) if ssl_obj is not None else None

        raw_hdr = await reader.readuntil(b"\r\n\r\n")
        lines = raw_hdr.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        method = parts[0] if len(parts) >= 1 else ""
        path = parts[1] if len(parts) >= 2 else "/"
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        clen = int(headers.get("content-length", "0") or "0")
        body = await reader.readexactly(clen) if clen > 0 else b""

        if self.handler is not None:
            status, resp_hdrs, resp_body = self.handler(method, path, headers, body)
        else:
            status = 200
            resp_hdrs = {
                "Content-Type": "text/plain; charset=utf-8",
                "X-Mock-Origin": "shum-e2e",
            }
            resp_body = f"OK {method} {path} sni={sni or 'none'}\n".encode("utf-8")

        self.requests.append(
            OriginRequestRecord(
                sni=sni,
                method=method,
                path=path,
                headers=headers,
                body=body,
                status=status,
            )
        )

        reason = _HTTP_REASONS.get(status, "OK")
        resp_lines = [
            f"HTTP/1.1 {status} {reason}",
            f"Content-Length: {len(resp_body)}",
            "Connection: close",
        ]
        for hk, hv in resp_hdrs.items():
            resp_lines.append(f"{hk}: {hv}")
        writer.write(("\r\n".join(resp_lines) + "\r\n\r\n").encode("latin-1") + resp_body)
        await writer.drain()


# ---------------------------------------------------------------------------
# 5. MockFactory (Lifecycle Manager)
# ---------------------------------------------------------------------------

class MockFactory:
    def __init__(self) -> None:
        self._servers: list[_AsyncMockServer] = []

    def start_dc_server(self, **kwargs: Any) -> MockTelegramDcServer:
        srv = MockTelegramDcServer(**kwargs).start()
        assert isinstance(srv, MockTelegramDcServer)
        self._servers.append(srv)
        return srv

    def start_wss_server(self, **kwargs: Any) -> MockWssServer:
        srv = MockWssServer(**kwargs).start()
        assert isinstance(srv, MockWssServer)
        self._servers.append(srv)
        return srv

    def start_cf_worker(self, **kwargs: Any) -> MockCfWorkerServer:
        srv = MockCfWorkerServer(**kwargs).start()
        assert isinstance(srv, MockCfWorkerServer)
        self._servers.append(srv)
        return srv

    def start_cf_h2(self, **kwargs: Any) -> MockCfH2Server:
        srv = MockCfH2Server(**kwargs).start()
        assert isinstance(srv, MockCfH2Server)
        self._servers.append(srv)
        return srv

    def start_origin(self, **kwargs: Any) -> MockOriginServer:
        srv = MockOriginServer(**kwargs).start()
        assert isinstance(srv, MockOriginServer)
        self._servers.append(srv)
        return srv

    def stop_all(self) -> None:
        while self._servers:
            srv = self._servers.pop()
            try:
                srv.stop()
            except Exception:
                pass
