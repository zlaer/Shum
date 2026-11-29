"""Opaque-box Tier 4 Real-World Application Scenarios (9 scenarios: T4-01..T4-09).

Aligned 1-to-1 with TEST_INFRA.md § Real-World Application Scenarios #1-#9:
- T4-01..T4-06: mode="live" (Cudy WR3000S with mandatory RouterSession.safe_transaction())
- T4-07..T4-09: mode="offline" (host end-to-end multi-component scenarios)
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional, Sequence

from lib import mocks, mtproto
from lib.framework import (
    MissingImplementationError,
    TestCase,
    TestContext,
    TestFailure,
    assert_cmd_ok,
    assert_eq,
    assert_false,
    assert_in,
    assert_not_in,
    assert_true,
)


# ---------------------------------------------------------------------------
# Constants & Shared Helpers
# ---------------------------------------------------------------------------

BYPASS_MARK = 0x08000000
ZAPRET_FWMARK = 0x40000000
MAX_NFQWS2_CONF_BYTES = 16381
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA

LUCI_VIEWS: tuple[str, ...] = ("overview.js", "status.js", "settings.js", "lists.js", "logs.js")
_HELP_CACHE: dict[Path, str] = {}


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_host_executable(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        with path.open("rb") as fh:
            magic = fh.read(4)
    except OSError:
        return False
    if os.name == "nt":
        return path.suffix.lower() == ".exe" and magic[:2] == b"MZ"
    if magic[:2] == b"MZ" or not os.access(path, os.X_OK):
        return False
    if magic == b"\x7fELF":
        try:
            from lib.artifacts import inspect_elf

            info = inspect_elf(path)
            host_arch = platform.machine().lower()
            if info.is_aarch64 and host_arch not in ("aarch64", "arm64"):
                return False
            if info.e_machine == 62 and host_arch not in ("x86_64", "amd64"):
                return False
        except Exception:
            return False
    return True


def _find_host_bin(ctx: TestContext, name: str) -> Path:
    search_dirs = [
        ctx.repo_root / "target" / "release",
        ctx.repo_root / "target" / "debug",
        ctx.dist_dir / "host",
        ctx.dist_dir,
        ctx.repo_root / "dist" / "host",
        ctx.repo_root / "dist",
    ]
    for sdir in search_dirs:
        if not sdir.is_dir():
            continue
        cnames = [f"{name}.exe", name] if os.name == "nt" else [name]
        for cn in cnames:
            cand = sdir / cn
            if _is_host_executable(cand):
                return cand
    raise MissingImplementationError(f"Host-executable {name!r} binary not found for {os.name}")


def _find_proxy_binary(ctx: TestContext) -> Path:
    for base in ("shumd", "shum-tg-proxy"):
        try:
            return _find_host_bin(ctx, base)
        except MissingImplementationError:
            continue
    raise MissingImplementationError("Host-executable shumd / shum-tg-proxy binary not found")


def _find_shum_apk(ctx: TestContext) -> Path:
    """Locate the main `shum` .apk without matching `luci-app-shum-*.apk`."""
    for pat in ("shum-*.apk", "shum_*.apk", "shum.apk"):
        try:
            return ctx.find_package("apk", pattern=pat)
        except MissingImplementationError:
            continue
    for sdir in (ctx.dist_dir, ctx.repo_root / "dist"):
        if sdir.is_dir():
            cands = sorted(
                p for p in sdir.rglob("*shum*.apk")
                if not p.name.startswith("luci-")
            )
            if cands:
                return cands[0]
    return ctx.find_package("apk", pattern="shum-*.apk")


def _find_luci_file(ctx: TestContext, candidates: Sequence[str], rglob_pattern: Optional[str], desc: str) -> Path:
    luci_dir = ctx.require_dir("openwrt/luci-app-shum", "openwrt/luci-app-shum LuCI package")
    for rel in candidates:
        p = ctx.repo_root / rel
        if p.is_file():
            return p
    if rglob_pattern:
        matches = sorted(p for p in luci_dir.rglob(rglob_pattern) if p.is_file())
        if matches:
            return matches[0]
    raise MissingImplementationError(f"LuCI {desc} missing; checked: {', '.join(candidates)}")


def _stage_assets_into(ctx: TestContext, bin_dir: Path, lua_dir: Path) -> None:
    bin_dir.mkdir(parents=True, exist_ok=True)
    lua_dir.mkdir(parents=True, exist_ok=True)

    src_bin_dirs = [
        ctx.dist_dir / "aarch64" / "bin",
        ctx.repo_root / "dist" / "aarch64" / "bin",
        ctx.repo_root / "vendor" / "zapret-discord-youtube" / "bin",
    ]
    src_bin = next((d for d in src_bin_dirs if d.is_dir() and any(d.glob("*.bin"))), None)
    if src_bin is None:
        raise MissingImplementationError("Staged .bin payload directory not found")
    for f in src_bin.glob("*.bin"):
        shutil.copy2(f, bin_dir / f.name)

    src_lua_dirs = [
        ctx.dist_dir / "aarch64" / "lua",
        ctx.repo_root / "dist" / "aarch64" / "lua",
    ]
    src_lua = next((d for d in src_lua_dirs if d.is_dir() and (d / "zapret-lib.lua").is_file()), None)
    if src_lua is not None:
        for f in src_lua.glob("*.lua"):
            shutil.copy2(f, lua_dir / f.name)
    else:
        vendor_lua = ctx.require_dir("vendor/zapret2/lua", "upstream zapret2 Lua dir")
        for f in vendor_lua.glob("*.lua"):
            shutil.copy2(f, lua_dir / f.name)
        extras = ctx.require_file("lua/shum-extras.lua", "shum-extras.lua")
        shutil.copy2(extras, lua_dir / "shum-extras.lua")


def _write_uci_env(
    ctx: TestContext,
    name: str,
    *,
    preset: str = "general",
    game_filter: str = "disabled",
    game_filter_tcp_ports: str = "1024-65535",
    game_filter_udp_ports: str = "1024-65535",
    ipset_mode: str = "none",
    discord_udp_fake: str = "quic_initial_steamcommunity_com.bin",
    game_udp_fake: str = "quic_initial_4pda_to.bin",
    fwmark: str = "0x40000000",
    bypass_mark: str = "0x08000000",
    zapret_enabled: int = 1,
    transparent_enabled: int = 1,
    transparent_listen_v4: str = "0.0.0.0:1443",
    transparent_listen_v6: str = "[::]:1443",
    explicit_enabled: int = 0,
    explicit_listen: str = "0.0.0.0:1080",
    secret_hex: str = "",
    fake_tls_domain: str = "cloudflare.com",
    pool_size: int = 2,
    cf_worker_domains: Sequence[str] = (),
    cf_proxy_domain: str = "",
    fallback_cfproxy: int = 1,
    tcp_fallback: int = 1,
) -> tuple[Path, dict[str, Path]]:
    base = ctx.tmp_dir / name
    run_dir = base / "run"
    lists_dir = base / "lists"
    bin_dir = base / "bin"
    lua_dir = base / "lua"
    for d in (run_dir, lists_dir, bin_dir, lua_dir):
        d.mkdir(parents=True, exist_ok=True)
    _stage_assets_into(ctx, bin_dir, lua_dir)

    lines = [
        "config main 'global'",
        "\toption enabled '1'",
        "\toption log_level 'info'",
        f"\toption run_dir '{run_dir.as_posix()}'",
        f"\toption lists_dir '{lists_dir.as_posix()}'",
        f"\toption bin_dir '{bin_dir.as_posix()}'",
        f"\toption lua_dir '{lua_dir.as_posix()}'",
        "",
        "config zapret 'zapret'",
        f"\toption enabled '{zapret_enabled}'",
        f"\toption preset '{preset}'",
        f"\toption game_filter '{game_filter}'",
        f"\toption game_filter_tcp_ports '{game_filter_tcp_ports}'",
        f"\toption game_filter_udp_ports '{game_filter_udp_ports}'",
        f"\toption ipset_mode '{ipset_mode}'",
        f"\toption discord_udp_fake '{discord_udp_fake}'",
        f"\toption game_udp_fake '{game_udp_fake}'",
        "\toption qnum '200'",
        f"\toption fwmark '{fwmark}'",
        "\toption bind_fix4 '1'",
        "\toption bind_fix6 '0'",
        "\toption flow_offload_exempt '1'",
        "\toption debug '0'",
        "\toption extra_args ''",
        "",
        "config tg_proxy 'tg_proxy'",
        f"\toption transparent_enabled '{transparent_enabled}'",
        f"\toption transparent_listen_v4 '{transparent_listen_v4}'",
        f"\toption transparent_listen_v6 '{transparent_listen_v6}'",
        f"\toption explicit_enabled '{explicit_enabled}'",
        f"\toption explicit_listen '{explicit_listen}'",
        f"\toption secret_hex '{secret_hex}'",
        f"\toption fake_tls_domain '{fake_tls_domain}'",
        "\tlist dc_redirects ''",
        f"\toption pool_size '{pool_size}'",
        "\toption max_age_secs '120'",
        f"\toption fallback_cfproxy '{fallback_cfproxy}'",
        f"\toption tcp_fallback '{tcp_fallback}'",
        f"\toption bypass_mark '{bypass_mark}'",
    ]
    for c in cf_worker_domains:
        lines.append(f"\tlist cf_worker_domains '{c}'")
    if cf_proxy_domain:
        lines.append(f"\toption cf_proxy_domain '{cf_proxy_domain}'")
    lines.append("")

    uci_path = base / "shum.uci"
    uci_path.write_text("\n".join(lines), encoding="utf-8")
    return uci_path, {"base": base, "run_dir": run_dir, "lists_dir": lists_dir, "bin_dir": bin_dir, "lua_dir": lua_dir}


def _alloc_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, 0))
        return int(s.getsockname()[1])


def _probe_help(ctx: TestContext, binary: Path) -> str:
    resolved = binary.resolve()
    cached = _HELP_CACHE.get(resolved)
    if cached is not None:
        return cached
    res = ctx.run_cmd([resolved, "--help"], timeout=5.0)
    txt = (res.stdout or "") + "\n" + (res.stderr or "")
    _HELP_CACHE[resolved] = txt
    return txt


def _pick_flag(help_text: str, candidates: Sequence[str]) -> Optional[str]:
    for flag in candidates:
        if re.search(rf"(?<![A-Za-z0-9_-]){re.escape(flag)}(?![A-Za-z0-9_-])", help_text):
            return flag
    return None


def _wait_tcp_ready(host: str, port: int, proc: subprocess.Popen[str], timeout: float = 4.0) -> None:
    deadline = time.monotonic() + timeout
    last_err: Optional[Exception] = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=1.0)
            combined = f"{out}\n{err}".strip()
            if any(k in combined.lower() for k in ("unimplemented", "not implemented", "unknown flag", "unrecognized", "unexpected argument")):
                raise MissingImplementationError(f"Proxy exited lacking required CLI option: {combined}")
            raise TestFailure(f"Proxy exited early (rc={proc.returncode}): {combined}")
        try:
            with socket.create_connection((host, port), timeout=0.25):
                return
        except OSError as exc:
            last_err = exc
            time.sleep(0.03)
    raise TestFailure(f"Timed out waiting for {host}:{port} ({last_err})")


@dataclass
class _ProxyProc:
    binary: Path
    proc: subprocess.Popen[str]
    uci_path: Path
    run_dir: Path
    transparent_v4: tuple[str, int]
    explicit: tuple[str, int]

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=2.0)


def _start_proxy(
    ctx: TestContext,
    name: str,
    *,
    transparent_enabled: bool = True,
    explicit_enabled: bool = False,
    secret_hex: str = "",
    fake_tls_domain: str = "cloudflare.com",
    pool_size: int = 2,
    cf_worker_domains: Sequence[str] = (),
    cf_proxy_domain: str = "",
    fallback_cfproxy: bool = True,
    tcp_fallback: bool = True,
    wss_endpoint: Optional[str] = None,
    cf_worker_endpoints: Optional[Sequence[str]] = None,
    cf_ws_endpoint: Optional[str] = None,
    mask_addr: Optional[str] = None,
    orig_dst_override: Optional[str] = None,
    ca_certs: Sequence[Path] = (),
    require_orig_dst_override: bool = False,
) -> _ProxyProc:
    binary = _find_proxy_binary(ctx)
    help_text = _probe_help(ctx, binary)

    t_port = _alloc_port()
    e_port = _alloc_port()
    t_str = f"127.0.0.1:{t_port}"
    e_str = f"127.0.0.1:{e_port}"

    uci_path, dirs = _write_uci_env(
        ctx,
        name,
        zapret_enabled=0,
        transparent_enabled=1 if transparent_enabled else 0,
        transparent_listen_v4=t_str,
        transparent_listen_v6=f"[::1]:{_alloc_port()}",
        explicit_enabled=1 if explicit_enabled else 0,
        explicit_listen=e_str,
        secret_hex=secret_hex,
        fake_tls_domain=fake_tls_domain,
        pool_size=pool_size,
        cf_worker_domains=cf_worker_domains,
        cf_proxy_domain=cf_proxy_domain,
        fallback_cfproxy=1 if fallback_cfproxy else 0,
        tcp_fallback=1 if tcp_fallback else 0,
    )

    ca_bundle: Optional[Path] = None
    existing_certs = [p for p in ca_certs if p and p.is_file()]
    if existing_certs:
        ca_bundle = dirs["base"] / "ca_bundle.pem"
        ca_bundle.write_text("\n".join(p.read_text(encoding="utf-8") for p in existing_certs), encoding="utf-8")

    cmd: list[str] = [str(binary)]
    cfg_flag = _pick_flag(help_text, ("--config", "--uci", "-c"))
    if cfg_flag:
        cmd.extend([cfg_flag, str(uci_path)])
    if _pick_flag(help_text, ("--tg-proxy-only",)):
        cmd.append("--tg-proxy-only")

    bindings = [
        (("--listen-transparent", "--transparent-listen"), t_str if transparent_enabled else None),
        (("--listen-explicit", "--explicit-listen"), e_str if explicit_enabled else None),
        (("--tg-ca-cert", "--ca-cert", "--wss-ca-cert"), str(ca_bundle) if ca_bundle else None),
        (("--tg-wss-endpoint", "--wss-endpoint", "--ws-endpoint"), wss_endpoint),
        (("--tg-cf-ws-endpoint", "--cf-ws-endpoint"), cf_ws_endpoint),
        (("--tg-mask-addr", "--mask-addr"), mask_addr),
        (("--tg-orig-dst-override", "--orig-dst-override", "--test-orig-dst"), orig_dst_override),
    ]
    orig_supported = False
    for cands, val in bindings:
        if val is None:
            continue
        f = _pick_flag(help_text, cands)
        if f:
            cmd.extend([f, val])
            if cands[0] == "--tg-orig-dst-override":
                orig_supported = True

    if cf_worker_endpoints:
        wf = _pick_flag(help_text, ("--tg-cf-worker-endpoint", "--cf-worker-endpoint"))
        if wf:
            for ep in cf_worker_endpoints:
                cmd.extend([wf, ep])

    if require_orig_dst_override and not orig_supported and not re.search(r"\bSHUM_TG_TEST_ORIG_DST\b", help_text):
        raise MissingImplementationError("Proxy binary lacks --tg-orig-dst-override / SHUM_TG_TEST_ORIG_DST")

    env = os.environ.copy()
    env["SHUM_CONFIG"] = str(uci_path)
    env["SHUM_RUN_DIR"] = str(dirs["run_dir"])
    env["SHUM_TG_DISABLE_STARTUP_MASK_PROBE"] = "1"
    if ca_bundle:
        env["SHUM_TG_CA_CERT"] = str(ca_bundle)
        env["SSL_CERT_FILE"] = str(ca_bundle)
    if wss_endpoint:
        env["SHUM_TG_WSS_ENDPOINT"] = wss_endpoint
    if cf_worker_endpoints:
        env["SHUM_TG_CF_WORKER_ENDPOINTS"] = ",".join(cf_worker_endpoints)
    if cf_ws_endpoint:
        env["SHUM_TG_CF_WS_ENDPOINT"] = cf_ws_endpoint
    if mask_addr:
        env["SHUM_TG_MASK_ADDR"] = mask_addr
    if orig_dst_override:
        env["SHUM_TG_TEST_ORIG_DST"] = orig_dst_override

    proc = subprocess.Popen(
        cmd,
        cwd=str(ctx.repo_root),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    inst = _ProxyProc(
        binary=binary,
        proc=proc,
        uci_path=uci_path,
        run_dir=dirs["run_dir"],
        transparent_v4=("127.0.0.1", t_port),
        explicit=("127.0.0.1", e_port),
    )
    ctx.add_cleanup(inst.stop)
    if transparent_enabled:
        _wait_tcp_ready("127.0.0.1", t_port, proc)
    if explicit_enabled:
        _wait_tcp_ready("127.0.0.1", e_port, proc)
    return inst


@dataclass
class _InspectingWsRecord:
    sni: Optional[str]
    host_header: str
    raw_frames: list[tuple[bool, int, bytes]] = field(default_factory=list)


class _InspectingWssServer:
    def __init__(self, *, extra_domains: tuple[str, ...] = ()) -> None:
        self.host = "127.0.0.1"
        self.port = 0
        self.extra_domains = extra_domains
        self._sni_map: dict[int, Optional[str]] = {}
        self.connections: list[_InspectingWsRecord] = []
        self._cert: Optional[mocks.EphemeralCert] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._ready = threading.Event()

    @property
    def cert_path(self) -> Optional[Path]:
        return self._cert.cert_path if self._cert else None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ssl_obj = writer.get_extra_info("ssl_object")
        sni = self._sni_map.pop(id(ssl_obj), None) if ssl_obj is not None else None
        raw_req = await reader.readuntil(b"\r\n\r\n")
        lines = raw_req.decode("latin-1").split("\r\n")
        headers: dict[str, str] = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        rec = _InspectingWsRecord(sni=sni, host_header=headers.get("host", ""))
        self.connections.append(rec)

        ws_key = headers.get("sec-websocket-key", "")
        accept = base64.b64encode(hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
        resp = [
            "HTTP/1.1 101 Switching Protocols",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Accept: {accept}",
            "Sec-WebSocket-Protocol: binary",
        ]
        writer.write(("\r\n".join(resp) + "\r\n\r\n").encode("ascii"))
        await writer.drain()

        obfs: Optional[mtproto.Obfs2InitResult] = None
        mt_buf = bytearray()
        while True:
            try:
                fin, op, payload = await mocks._read_ws_frame(reader)
            except asyncio.IncompleteReadError:
                break
            if op == OP_PING:
                writer.write(mocks._build_ws_frame(OP_PONG, payload))
                await writer.drain()
                continue
            if op == OP_CLOSE:
                break
            rec.raw_frames.append((fin, op, payload))
            if obfs is None:
                obfs = mtproto.parse_obfs2_init(payload, secret=b"")
                if obfs is None:
                    break
                continue
            mt_buf.extend(obfs.ciphers.decrypt(payload))
            while True:
                strip_mode = "mtproto" if obfs.proto_tag == mtproto.PROTO_TAG_PADDED else "mod4"
                dec = mtproto.decode_frame(obfs.proto_tag, mt_buf, strip_mode=strip_mode)
                if dec is None:
                    break
                pkt, qa, consumed = dec
                del mt_buf[:consumed]
                writer.write(mocks._build_ws_frame(OP_BINARY, obfs.ciphers.encrypt(mtproto.encode_frame(obfs.proto_tag, pkt, quick_ack=qa))))
                await writer.drain()

    def start(self) -> "_InspectingWssServer":
        def _run() -> None:
            loop = asyncio.new_event_loop()
            self._loop = loop
            asyncio.set_event_loop(loop)
            self._cert = mocks.EphemeralCert(extra_domains=self.extra_domains)
            ssl_ctx = self._cert.create_server_ssl_context(sni_store=self._sni_map)
            srv = loop.run_until_complete(asyncio.start_server(self._handle, self.host, 0, ssl=ssl_ctx))
            self.port = int(srv.sockets[0].getsockname()[1])
            self._ready.set()
            try:
                loop.run_forever()
            finally:
                srv.close()
                loop.run_until_complete(srv.wait_closed())
                loop.close()

        self._thread = threading.Thread(target=_run, daemon=True)
        self._thread.start()
        self._ready.wait(timeout=5.0)
        return self

    def stop(self) -> None:
        if self._loop and self._loop.is_running():
            self._loop.call_soon_threadsafe(self._loop.stop)
        if self._thread:
            self._thread.join(timeout=2.0)
        if self._cert:
            self._cert.cleanup()


def _obfs2_burst_roundtrip_tcp(
    host: str,
    port: int,
    *,
    proto_tag: bytes,
    dc_idx: int,
    packets: Sequence[bytes],
    secret: bytes = b"",
) -> list[bytes]:
    init, ciphers = mtproto.build_obfs2_init(proto_tag, dc_idx=dc_idx, secret=secret)
    framed = b"".join(mtproto.encode_frame(proto_tag, p) for p in packets)
    with socket.create_connection((host, port), timeout=5.0) as sock:
        sock.settimeout(5.0)
        sock.sendall(init + ciphers.encrypt(framed))
        dec_buf = bytearray()
        out: list[bytes] = []
        strip_mode = "mtproto" if proto_tag == mtproto.PROTO_TAG_PADDED else "mod4"
        while len(out) < len(packets):
            chunk = sock.recv(65536)
            if not chunk:
                raise EOFError(f"Unexpected EOF after {len(out)}/{len(packets)} packets")
            dec_buf.extend(ciphers.decrypt(chunk))
            while True:
                dec = mtproto.decode_frame(proto_tag, dec_buf, strip_mode=strip_mode)
                if dec is None:
                    break
                out.append(dec[0])
                del dec_buf[: dec[2]]
        return out


def _ee_burst_roundtrip(
    host: str,
    port: int,
    *,
    secret: bytes,
    domain: str,
    proto_tag: bytes,
    dc_idx: int,
    packets: Sequence[bytes],
) -> tuple[list[bytes], bytes]:
    ch, cr, sid = mtproto.build_fake_tls_client_hello(secret, domain)
    init, ciphers = mtproto.build_obfs2_init(proto_tag, dc_idx=dc_idx, secret=secret)
    framed = b"".join(mtproto.encode_frame(proto_tag, p) for p in packets)
    ccs = bytes([mtproto.TLS_RECORD_CCS]) + mtproto.TLS_VERSION_12 + b"\x00\x01\x01"
    appdata = mtproto.wrap_tls_appdata(init + ciphers.encrypt(framed))

    with socket.create_connection((host, port), timeout=5.0) as sock:
        sock.settimeout(5.0)
        sock.sendall(ch)
        raw_buf = bytearray()
        flight = bytearray()
        for _ in range(3):
            while len(raw_buf) < 5:
                c = sock.recv(4096)
                if not c:
                    raise EOFError("EOF reading Fake-TLS ServerHello")
                raw_buf.extend(c)
            rlen = struct.unpack_from(">H", raw_buf, 3)[0]
            while len(raw_buf) < 5 + rlen:
                c = sock.recv(4096)
                if not c:
                    raise EOFError("EOF reading Fake-TLS ServerHello body")
                raw_buf.extend(c)
            flight.extend(raw_buf[: 5 + rlen])
            del raw_buf[: 5 + rlen]
        mtproto.verify_fake_tls_server_hello(bytes(flight), secret, cr, expected_session_id=sid)
        sock.sendall(ccs + appdata)

        dec_buf = bytearray()
        out: list[bytes] = []
        strip_mode = "mtproto" if proto_tag == mtproto.PROTO_TAG_PADDED else "mod4"
        while len(out) < len(packets):
            if raw_buf:
                for chunk in mtproto.extract_tls_appdata(raw_buf):
                    dec_buf.extend(ciphers.decrypt(chunk))
                while True:
                    dec = mtproto.decode_frame(proto_tag, dec_buf, strip_mode=strip_mode)
                    if dec is None:
                        break
                    out.append(dec[0])
                    del dec_buf[: dec[2]]
            if len(out) >= len(packets):
                break
            more = sock.recv(65536)
            if not more:
                raise EOFError(f"EOF waiting for ee burst ({len(out)}/{len(packets)})")
            raw_buf.extend(more)
        return out, ch


def _poll_shumctl_json(
    ctx: TestContext,
    shumctl: Path,
    args: Sequence[str],
    *,
    run_dir: Path,
    uci_path: Path,
    predicate: Callable[[dict[str, Any]], bool],
    timeout: float = 3.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    env = {"SHUM_RUN_DIR": str(run_dir), "SHUM_CONFIG": str(uci_path)}
    last_data: Optional[dict[str, Any]] = None
    while time.monotonic() < deadline:
        res = ctx.run_cmd([shumctl, "--config", uci_path, *args], env=env, timeout=10.0)
        if res.returncode == 0:
            try:
                data = json.loads(res.stdout)
                if isinstance(data, dict):
                    last_data = data
                    if predicate(data):
                        return data
            except json.JSONDecodeError:
                pass
        time.sleep(0.05)
    if last_data is not None:
        return last_data
    res = assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_path, *args], env=env, timeout=10.0))
    return json.loads(res.stdout)


def _http_get(url: str, *, ssl_ctx: Optional[ssl.SSLContext] = None) -> tuple[int, str]:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=8.0, context=ssl_ctx) as resp:
            return int(resp.status), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read().decode("utf-8", errors="replace")


def _http_post_json(url: str, body: Any) -> tuple[int, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8.0) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read().decode("utf-8", errors="replace")


def _live_install_apks(sess: Any, shum_apk: Path, luci_apk: Optional[Path] = None) -> None:
    ts = int(time.time() * 1000)
    remote_paths: list[str] = []

    remote_shum = f"/tmp/shum_t4_{ts}.apk"
    sess.track_temp_path(remote_shum)
    sess.track_package("shum")
    sess.transport.write_bytes(remote_shum, shum_apk.read_bytes(), mode=0o644)
    remote_paths.append(remote_shum)

    if luci_apk is not None:
        remote_luci = f"/tmp/luci_shum_t4_{ts}.apk"
        sess.track_temp_path(remote_luci)
        sess.track_package("luci-app-shum")
        sess.transport.write_bytes(remote_luci, luci_apk.read_bytes(), mode=0o644)
        remote_paths.append(remote_luci)

    quoted = " ".join(shlex.quote(p) for p in remote_paths)
    sess.exec(f"apk add --allow-untrusted {quoted}", timeout=60.0, check=True)


def _live_ubus_login(base_url: str, username: str, password: str) -> str:
    code, resp = _http_post_json(
        base_url + "/ubus",
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "call",
            "params": [
                "00000000000000000000000000000000",
                "session",
                "login",
                {"username": username, "password": password},
            ],
        },
    )
    assert_eq(code, 200, "Router /ubus session.login HTTP failure")
    return str(resp["result"][1]["ubus_rpc_session"])


# ===========================================================================
# Tier 4 Live Scenarios (T4-01 .. T4-06) [mode="live"]
# ===========================================================================

def test_t4_01_live_greenfield_build_all_apk_install_and_rollback(ctx: TestContext) -> None:
    ctx.require_file("scripts/build-all.ps1", "build-all.ps1")
    manifest = ctx.dist_dir / "SHA256SUMS"
    if not manifest.is_file():
        manifest = ctx.require_glob(ctx.dist_dir, "*.sha256", "SHA256SUMS manifest")[0]

    shum_apk = _find_shum_apk(ctx)
    luci_apk = ctx.find_package("apk", pattern="*luci-app-shum*.apk")
    ctx.artifacts.inspect_apk(shum_apk)
    ctx.artifacts.inspect_apk(luci_apk)

    manifest_text = manifest.read_text(encoding="utf-8")
    for pkg in (shum_apk, luci_apk):
        expected = _sha256_file(pkg)
        assert_in(expected, manifest_text.lower(), f"{pkg.name} SHA-256 missing from {manifest.name}")

    sess = ctx.get_router_session()
    with sess.safe_transaction() as snap:
        _, arch, _ = sess.exec("uname -m", check=True)
        assert_in("aarch64", arch)
        sess.exec("command -v apk", check=True)

        _live_install_apks(sess, shum_apk, luci_apk)

        _, doc_raw, _ = sess.exec("shumctl doctor --json", check=True)
        doc_json = ctx.artifacts.check_json_syntax(doc_raw)
        assert_eq(doc_json.get("ok"), True, f"shumctl doctor --json failed: {doc_json}")

        sess.exec("/etc/init.d/shum start", timeout=30.0, check=True)
        time.sleep(1.2)
        sess.exec("pgrep -x shumd", check=True)
        sess.exec("pgrep -x nfqws2", check=True)
        _, ztbl, _ = sess.exec("nft list table inet shum_zapret", check=True)
        assert_in("queue num", ztbl)
        _, dstnat, _ = sess.exec("nft list chain inet fw4 dstnat", check=True)
        assert_in("shum_tg_v4", dstnat)
        sess.exec("fw4 check", check=True)

        _, logs, _ = sess.exec("logread | grep -E 'shumd|nfqws2' | tail -n 50")
        assert_not_in("panic", logs.lower())
        assert_not_in("segfault", logs.lower())

    assert_true(snap.restored, "safe_transaction() must complete rollback")
    sess.exec("fw4 check", check=True)
    sess.exec("echo SHUM_SSH_OK", check=True)


def test_t4_02_live_lan_unproxied_mtproto_through_router(ctx: TestContext) -> None:
    shum_apk = _find_shum_apk(ctx)

    sess = ctx.get_router_session()
    with sess.safe_transaction():
        _live_install_apks(sess, shum_apk)
        sess.exec("uci set shum.tg_proxy.transparent_enabled='1' && uci commit shum", check=True)
        sess.exec("/etc/init.d/shum start", timeout=30.0, check=True)
        time.sleep(1.0)

        _, dstnat, _ = sess.exec("nft list chain inet fw4 dstnat", check=True)
        assert_in("shum_tg_v4", dstnat)
        assert_in("redirect to :", dstnat)

        _, st0_raw, _ = sess.exec("shumctl status --json", check=True)
        st0 = ctx.artifacts.check_json_syntax(st0_raw)
        tg0 = st0.get("tg_stats", {})
        base_int = int(tg0.get("intercepted", 0))
        base_bin = int(tg0.get("bytes_in", 0))

        # Unproxied LAN TCP obfuscated2 connection to Telegram DC IP (intercepted by dstnat SO_ORIGINAL_DST)
        init, ciphers = mtproto.build_obfs2_init(mtproto.PROTO_TAG_ABRIDGED, dc_idx=0, secret=b"")
        ping_pkt = mtproto.encode_abridged(b"\x7a\xe7\xbe\x7a" + os.urandom(8))
        try:
            with socket.create_connection(("149.154.167.51", 443), timeout=5.0) as sock:
                sock.settimeout(2.5)
                sock.sendall(init + ciphers.encrypt(ping_pkt))
                try:
                    _ = sock.recv(4096)
                except OSError:
                    pass
        except OSError:
            pass
        time.sleep(1.0)

        _, st1_raw, _ = sess.exec("shumctl status --json", check=True)
        st1 = ctx.artifacts.check_json_syntax(st1_raw)
        tg1 = st1.get("tg_stats", {})
        assert_true(int(tg1.get("intercepted", 0)) >= base_int + 1, f"Expected intercepted >= {base_int + 1}, got {tg1}")
        assert_true(int(tg1.get("bytes_in", 0)) > base_bin, f"Expected bytes_in > {base_bin}, got {tg1}")

        _, lg_raw, _ = sess.exec("shumctl logs --source tg --json", check=True)
        lg = ctx.artifacts.check_json_syntax(lg_raw)
        assert_in("lines", lg)


def test_t4_03_live_lan_https_telegram_passthrough_unaffected(ctx: TestContext) -> None:
    shum_apk = _find_shum_apk(ctx)

    sess = ctx.get_router_session()
    with sess.safe_transaction():
        _live_install_apks(sess, shum_apk)
        sess.exec("uci set shum.tg_proxy.transparent_enabled='1' && uci commit shum", check=True)
        sess.exec("/etc/init.d/shum start", timeout=30.0, check=True)
        time.sleep(1.0)

        _, dstnat, _ = sess.exec("nft list chain inet fw4 dstnat", check=True)
        assert_in("shum_tg_v4", dstnat)

        _, st0_raw, _ = sess.exec("shumctl status --json", check=True)
        st0 = ctx.artifacts.check_json_syntax(st0_raw)
        tg0 = st0.get("tg_stats", {})
        base_pt = int(tg0.get("passthrough", 0))
        base_err = int(tg0.get("errors", 0))

        # Send verified TLS ClientHello HTTPS request to api.telegram.org (and Telegram CIDR IP fallback)
        ssl_ctx = ssl.create_default_context()
        try:
            code_api, _ = _http_get("https://api.telegram.org/", ssl_ctx=ssl_ctx)
            assert_true(code_api in (200, 301, 302, 404), f"Unexpected HTTPS status from api.telegram.org: {code_api}")
        except urllib.error.URLError:
            with ssl_ctx.wrap_socket(
                socket.create_connection(("149.154.167.220", 443), timeout=5.0),
                server_hostname="api.telegram.org",
            ) as tls:
                tls.sendall(b"HEAD / HTTP/1.1\r\nHost: api.telegram.org\r\nConnection: close\r\n\r\n")
                resp = tls.recv(2048)
                assert_in(b"HTTP/1.", resp)

        time.sleep(0.8)
        _, st1_raw, _ = sess.exec("shumctl status --json", check=True)
        st1 = ctx.artifacts.check_json_syntax(st1_raw)
        tg1 = st1.get("tg_stats", {})
        assert_true(int(tg1.get("passthrough", 0)) >= base_pt + 1, f"Expected passthrough >= {base_pt + 1}, got {tg1}")
        assert_eq(int(tg1.get("errors", 0)), base_err, f"Unexpected tg_proxy errors during HTTPS passthrough: {tg1}")


def test_t4_04_live_luci_preset_switch_updates_nfqws2_and_logread_clean(ctx: TestContext) -> None:
    shum_apk = _find_shum_apk(ctx)
    luci_apk = ctx.find_package("apk", pattern="*luci-app-shum*.apk")

    sess = ctx.get_router_session()
    with sess.safe_transaction():
        _live_install_apks(sess, shum_apk, luci_apk)
        sess.exec("/etc/init.d/rpcd restart && /etc/init.d/shum start", timeout=30.0, check=True)
        time.sleep(1.0)

        base_url = f"http://{sess.cfg.host}"
        sid = _live_ubus_login(base_url, sess.cfg.username, sess.cfg.password)

        for preset, marker in (("alt3", "hostfakesplit_altorder"), ("fake_tls_auto", "tls_client_hello_clone")):
            c_set, _ = _http_post_json(
                base_url + "/ubus",
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "call",
                    "params": [sid, "uci", "set", {"config": "shum", "section": "zapret", "values": {"preset": preset}}],
                },
            )
            assert_eq(c_set, 200)
            c_com, _ = _http_post_json(
                base_url + "/ubus",
                {"jsonrpc": "2.0", "id": 3, "method": "call", "params": [sid, "uci", "commit", {"config": "shum"}]},
            )
            assert_eq(c_com, 200)
            c_act, act_res = _http_post_json(
                base_url + "/ubus",
                {"jsonrpc": "2.0", "id": 4, "method": "call", "params": [sid, "luci.shum", "action", {"op": "apply"}]},
            )
            assert_eq(c_act, 200)
            assert_true(act_res["result"][1].get("ok", True))

            time.sleep(0.8)
            _, conf, _ = sess.exec("cat /var/run/shum/nfqws2.conf", check=True)
            assert_in(marker, conf)
            _, st_raw, _ = sess.exec("shumctl status --json", check=True)
            assert_eq(ctx.artifacts.check_json_syntax(st_raw).get("preset"), preset)
            sess.exec("pgrep -x nfqws2", check=True)
            sess.exec("fw4 check", check=True)

        _, logs, _ = sess.exec("logread | grep -E 'shumd|nfqws2' | tail -n 50")
        assert_not_in("panic", logs.lower())
        assert_not_in("segfault", logs.lower())


def test_t4_05_live_luci_list_edit_atomic_save_sighup_and_nft_update(ctx: TestContext) -> None:
    shum_apk = _find_shum_apk(ctx)
    luci_apk = ctx.find_package("apk", pattern="*luci-app-shum*.apk")

    sess = ctx.get_router_session()
    with sess.safe_transaction():
        _live_install_apks(sess, shum_apk, luci_apk)
        sess.exec("/etc/init.d/rpcd restart && /etc/init.d/shum start", timeout=30.0, check=True)
        time.sleep(1.0)

        tracked_lists = (
            "/etc/shum/lists/list-general-user.txt",
            "/etc/shum/lists/ipset-exclude-user.txt",
            "/etc/shum/lists/tg-cidrs.txt",
        )
        saved_lists: dict[str, Optional[bytes]] = {
            lp: (sess.transport.read_bytes(lp) if sess.transport.exists(lp) else None)
            for lp in tracked_lists
        }
        try:
            base_url = f"http://{sess.cfg.host}"
            sid = _live_ubus_login(base_url, sess.cfg.username, sess.cfg.password)

            _, cur_dom = _http_post_json(
                base_url + "/ubus",
                {"jsonrpc": "2.0", "id": 10, "method": "call", "params": [sid, "luci.shum", "get_list", {"name": "list-general-user"}]},
            )
            dom_content = str(cur_dom["result"][1].get("content", ""))
            new_dom_content = (dom_content.rstrip("\n") + "\ne2e-live.example.com\n").lstrip("\n")
            c_sd, r_sd = _http_post_json(
                base_url + "/ubus",
                {"jsonrpc": "2.0", "id": 11, "method": "call", "params": [sid, "luci.shum", "save_list", {"name": "list-general-user", "content": new_dom_content}]},
            )
            assert_eq(c_sd, 200)
            assert_eq(r_sd["result"][1].get("ok"), True)

            _, cur_tg = _http_post_json(
                base_url + "/ubus",
                {"jsonrpc": "2.0", "id": 12, "method": "call", "params": [sid, "luci.shum", "get_list", {"name": "tg-cidrs"}]},
            )
            tg_content = str(cur_tg["result"][1].get("content", ""))
            new_tg_content = (tg_content.rstrip("\n") + "\n198.51.100.0/24\n").lstrip("\n")
            c_st, r_st = _http_post_json(
                base_url + "/ubus",
                {"jsonrpc": "2.0", "id": 13, "method": "call", "params": [sid, "luci.shum", "save_list", {"name": "tg-cidrs", "content": new_tg_content}]},
            )
            assert_eq(c_st, 200)
            assert_eq(r_st["result"][1].get("ok"), True)

            # Invalid CIDR must fail cleanly without corrupting file
            _, r_bad = _http_post_json(
                base_url + "/ubus",
                {"jsonrpc": "2.0", "id": 14, "method": "call", "params": [sid, "luci.shum", "save_list", {"name": "tg-cidrs", "content": "999.0.0.0/99\n"}]},
            )
            assert_eq(r_bad["result"][1].get("ok"), False)

            _, tmp_leftovers, _ = sess.exec("ls /etc/shum/lists/*.tmp* 2>/dev/null || true")
            assert_eq(tmp_leftovers.strip(), "", "Atomic temp files must not remain in /etc/shum/lists")

            _http_post_json(
                base_url + "/ubus",
                {"jsonrpc": "2.0", "id": 15, "method": "call", "params": [sid, "luci.shum", "action", {"op": "apply"}]},
            )
            time.sleep(0.8)
            sess.exec("pgrep -x nfqws2", check=True)
            _, ruleset, _ = sess.exec("nft list ruleset", check=True)
            assert_in("198.51.100.0/24", ruleset)
        finally:
            for lp, orig in saved_lists.items():
                if orig is not None:
                    sess.transport.write_bytes(lp, orig)
                elif sess.transport.exists(lp):
                    sess.transport.remove_file(lp)


def test_t4_06_live_luci_panel_browser_or_http_ubus_check(ctx: TestContext) -> None:
    shum_apk = _find_shum_apk(ctx)
    luci_apk = ctx.find_package("apk", pattern="*luci-app-shum*.apk")

    sess = ctx.get_router_session()
    with sess.safe_transaction():
        _live_install_apks(sess, shum_apk, luci_apk)
        sess.exec("/etc/init.d/rpcd restart && /etc/init.d/shum start", timeout=30.0, check=True)
        time.sleep(1.0)

        base_url = f"http://{sess.cfg.host}"
        code_panel, _ = _http_get(f"{base_url}/cgi-bin/luci/admin/services/shum")
        assert_true(code_panel < 500, f"LuCI Shum route returned HTTP {code_panel}")

        for fn in LUCI_VIEWS:
            code_js, body_js = _http_get(f"{base_url}/luci-static/resources/view/shum/{fn}")
            assert_eq(code_js, 200, f"HTTP 200 expected for {fn}, got {code_js}")
            ctx.artifacts.check_js_syntax(body_js)

        sid = _live_ubus_login(base_url, sess.cfg.username, sess.cfg.password)
        for idx, (m, params) in enumerate(
            (
                ("status", {}),
                ("presets", {}),
                ("get_list", {"name": "list-general-user"}),
                ("logs", {"source": "all", "limit": 20}),
            ),
            start=20,
        ):
            code_rpc, rpc_res = _http_post_json(
                base_url + "/ubus",
                {"jsonrpc": "2.0", "id": idx, "method": "call", "params": [sid, "luci.shum", m, params]},
            )
            assert_eq(code_rpc, 200)
            assert_in("result", rpc_res)

        if ctx.has_playwright():
            from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]

            with sync_playwright() as pw:
                browser = pw.chromium.launch(headless=True)
                try:
                    page = browser.new_page()
                    console_errs: list[str] = []
                    page_errs: list[str] = []
                    bad_http: list[int] = []
                    page.on("console", lambda m: console_errs.append(m.text) if m.type == "error" else None)
                    page.on("pageerror", lambda e: page_errs.append(str(e)))
                    page.on("response", lambda r: bad_http.append(r.status) if r.status >= 500 else None)

                    page.goto(f"{base_url}/cgi-bin/luci/", wait_until="networkidle")
                    if page.locator("input[name='luci_username']").count() > 0:
                        page.fill("input[name='luci_username']", sess.cfg.username)
                        page.fill("input[name='luci_password']", sess.cfg.password)
                        page.click("button[type='submit'], input[type='submit']")
                        page.wait_for_load_state("networkidle")

                    for tab in ("status", "settings", "lists", "logs"):
                        resp = page.goto(f"{base_url}/cgi-bin/luci/admin/services/shum/{tab}", wait_until="networkidle")
                        assert_true(resp is not None and resp.status == 200)

                    assert_eq(console_errs, [], f"Browser console errors: {console_errs}")
                    assert_eq(page_errs, [], f"Uncaught page errors: {page_errs}")
                    assert_eq(bad_http, [], f"HTTP >=500 responses: {bad_http}")
                finally:
                    browser.close()


# ===========================================================================
# Tier 4 Offline Scenarios (T4-07 .. T4-09) [mode="offline"]
# ===========================================================================

def test_t4_07_offline_concurrent_zapret2_and_tg_proxy_with_cf_fallback(ctx: TestContext) -> None:
    shumd = _find_host_bin(ctx, "shumd")
    shumctl = _find_host_bin(ctx, "shumctl")

    # 1. Verify combined zapret + tg_proxy UCI config, nfqws2.conf, and disjoint fw4 marks
    uci_comb, dirs = _write_uci_env(
        ctx,
        "t4_07_comb",
        preset="general",
        game_filter="all",
        fwmark="0x40000000",
        bypass_mark="0x08000000",
        zapret_enabled=1,
        transparent_enabled=1,
        cf_worker_domains=["w1.example.com"],
        cf_proxy_domain="cf-ws.example.com",
        fallback_cfproxy=1,
        tcp_fallback=1,
    )
    assert_cmd_ok(ctx.run_cmd([shumd, "--config", uci_comb, "--check"]))
    conf = (dirs["run_dir"] / "nfqws2.conf").read_text(encoding="utf-8")
    assert_in("--fwmark=0x40000000", conf)
    assert_true(len(conf.encode("utf-8")) <= MAX_NFQWS2_CONF_BYTES)

    nft_res = assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_comb, "nft-gen"]))
    ctx.artifacts.check_nft_syntax(nft_res.stdout)
    assert_in("table inet shum_zapret", nft_res.stdout)
    assert_in("0x40000000", nft_res.stdout)
    assert_in("0x08000000", nft_res.stdout)

    doc_res = assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_comb, "doctor", "--json"]))
    assert_eq(ctx.artifacts.check_json_syntax(doc_res.stdout).get("ok"), True)

    # 2. Live offline proxy cascade: dead direct WS -> 429 CF Worker -> healthy cf_ws + TLS passthrough
    dead_ws = _alloc_port()
    cfw = ctx.mocks.start_cf_worker(use_tls=True, always_429=True, retry_after="3600", extra_domains=("w1.example.com",))
    cf_wss = _InspectingWssServer(extra_domains=("cf-ws.example.com",)).start()
    ctx.add_cleanup(cf_wss.stop)
    origin = ctx.mocks.start_origin(use_tls=True, extra_domains=("api.telegram.org",))

    proxy = _start_proxy(
        ctx,
        "t4_07_proxy",
        transparent_enabled=True,
        cf_worker_domains=["w1.example.com"],
        cf_proxy_domain="cf-ws.example.com",
        fallback_cfproxy=True,
        tcp_fallback=True,
        wss_endpoint=f"https://127.0.0.1:{dead_ws}",
        cf_worker_endpoints=[f"https://127.0.0.1:{cfw.port}"],
        cf_ws_endpoint=f"https://127.0.0.1:{cf_wss.port}",
        orig_dst_override=f"{origin.host}:{origin.port}",
        ca_certs=[p for p in (cfw._cert.cert_path if cfw._cert else None, cf_wss.cert_path) if p],
        require_orig_dst_override=True,
    )

    def _run_abr() -> list[bytes]:
        return _obfs2_burst_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, packets=[b"T4_07_ABR_1_", b"T4_07_ABR_2_"])

    def _run_int() -> list[bytes]:
        return _obfs2_burst_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_INTERMEDIATE, dc_idx=2, packets=[b"T4_07_INT_1_", b"T4_07_INT_2_"])

    def _run_tls() -> bytes:
        cli_ctx = origin.create_client_ssl_context(verify=True)
        with socket.create_connection(proxy.transparent_v4, timeout=5.0) as raw:
            with cli_ctx.wrap_socket(raw, server_hostname="api.telegram.org") as tls:
                tls.sendall(b"GET /getMe HTTP/1.1\r\nHost: api.telegram.org\r\nConnection: close\r\n\r\n")
                return tls.recv(4096)

    with ThreadPoolExecutor(max_workers=3) as pool:
        f_abr = pool.submit(_run_abr)
        f_int = pool.submit(_run_int)
        f_tls = pool.submit(_run_tls)
        assert_eq(f_abr.result(), [b"T4_07_ABR_1_", b"T4_07_ABR_2_"])
        assert_eq(f_int.result(), [b"T4_07_INT_1_", b"T4_07_INT_2_"])
        assert_in(b"200 OK", f_tls.result())

    st = _poll_shumctl_json(
        ctx,
        shumctl,
        ["status", "--json"],
        run_dir=proxy.run_dir,
        uci_path=proxy.uci_path,
        predicate=lambda d: (
            d.get("tg_stats", d).get("cf_ws", 0) >= 2
            and d.get("tg_stats", d).get("passthrough", 0) >= 1
            and d.get("tg_stats", d).get("intercepted", 0) >= 2
            and d.get("tg_stats", d).get("active_connections", 0) == 0
        ),
    )
    tg = st.get("tg_stats", st)
    assert_true(tg.get("cf_ws", 0) >= 2, f"Expected cf_ws >= 2, got {tg}")
    assert_true(tg.get("passthrough", 0) >= 1, f"Expected passthrough >= 1, got {tg}")
    assert_true(tg.get("intercepted", 0) >= 2, f"Expected intercepted >= 2, got {tg}")
    assert_eq(tg.get("active_connections", 0), 0)


def test_t4_08_offline_explicit_ee_session_and_active_probe_masking(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    wss = _InspectingWssServer().start()
    ctx.add_cleanup(wss.stop)
    origin = ctx.mocks.start_origin(use_tls=True, extra_domains=("cloudflare.com",))

    secret = bytes.fromhex("0123456789abcdef0123456789abcdef")

    proxy = _start_proxy(
        ctx,
        "t4_08",
        transparent_enabled=False,
        explicit_enabled=True,
        secret_hex=secret.hex(),
        fake_tls_domain="cloudflare.com",
        pool_size=2,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        mask_addr=f"{origin.host}:{origin.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )

    # 1. Valid ee Fake-TLS session (abridged + intermediate)
    out_abr, captured_ch = _ee_burst_roundtrip(
        *proxy.explicit,
        secret=secret,
        domain="cloudflare.com",
        proto_tag=mtproto.PROTO_TAG_ABRIDGED,
        dc_idx=2,
        packets=[b"EE_T4_08_1__", b"EE_T4_08_2__"],
    )
    assert_eq(out_abr, [b"EE_T4_08_1__", b"EE_T4_08_2__"])
    out_int, _ = _ee_burst_roundtrip(
        *proxy.explicit,
        secret=secret,
        domain="cloudflare.com",
        proto_tag=mtproto.PROTO_TAG_INTERMEDIATE,
        dc_idx=2,
        packets=[b"EE_T4_08_INT"],
    )
    assert_eq(out_int, [b"EE_T4_08_INT"])
    assert_true(sum(len(c.raw_frames) for c in wss.connections) >= 4)

    # 2. Vector A: Real TLS ClientHello with SNI="cloudflare.com" -> masked to real TLS origin
    tls_ctx = origin.create_client_ssl_context(verify=True)
    with socket.create_connection(proxy.explicit, timeout=5.0) as raw:
        with tls_ctx.wrap_socket(raw, server_hostname="cloudflare.com") as tls:
            tls.sendall(b"GET /probe HTTP/1.1\r\nHost: cloudflare.com\r\nConnection: close\r\n\r\n")
            resp = tls.recv(4096)
    assert_in(b"200 OK", resp)
    assert_true(any(r.sni == "cloudflare.com" for r in origin.requests))

    # 3. Vector B: Wrong-secret ee ClientHello -> masked
    bad_ch, _, _ = mtproto.build_fake_tls_client_hello(b"\x99" * 16, "cloudflare.com")
    with socket.create_connection(proxy.explicit, timeout=4.0) as ps:
        ps.sendall(bad_ch)
        _ = ps.recv(4096)

    # 4. Vector C: Replay of captured valid ee ClientHello -> rejected by replay cache & masked
    with socket.create_connection(proxy.explicit, timeout=4.0) as rs:
        rs.sendall(captured_ch)
        _ = rs.recv(4096)

    st = _poll_shumctl_json(
        ctx,
        shumctl,
        ["status", "--json"],
        run_dir=proxy.run_dir,
        uci_path=proxy.uci_path,
        predicate=lambda d: (
            d.get("tg_stats", d).get("intercepted", 0) >= 2
            and d.get("tg_stats", d).get("masked", 0) >= 3
        ),
    )
    tg = st.get("tg_stats", st)
    assert_true(tg.get("intercepted", 0) >= 2)
    assert_true(tg.get("masked", 0) >= 3)
    assert_true(tg.get("ws_connections", 0) >= 1)
    assert_true(tg.get("bytes_in", 0) > 0 and tg.get("bytes_out", 0) > 0)

    logs_res = assert_cmd_ok(
        ctx.run_cmd(
            [shumctl, "--config", proxy.uci_path, "logs", "--source", "tg", "--json"],
            env={"SHUM_RUN_DIR": str(proxy.run_dir)},
        )
    )
    logs_json = ctx.artifacts.check_json_syntax(logs_res.stdout)
    assert_true(len(logs_json.get("lines", [])) >= 1)


def test_t4_09_offline_gamefilter_ipset_active_fake_lifecycle_cli_and_luci(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    rpcd = _find_luci_file(ctx, ["openwrt/luci-app-shum/root/usr/libexec/rpcd/luci.shum", "openwrt/luci-app-shum/files/usr/libexec/rpcd/luci.shum"], "luci.shum", "rpcd luci.shum")
    acl_p = _find_luci_file(ctx, ["openwrt/luci-app-shum/root/usr/share/rpcd/acl.d/luci-app-shum.json"], "*acl*.json", "acl.d JSON")
    menu_p = _find_luci_file(ctx, ["openwrt/luci-app-shum/root/usr/share/luci/menu.d/luci-app-shum.json"], "*menu*.json", "menu.d JSON")
    settings_js = _find_luci_file(ctx, ["openwrt/luci-app-shum/htdocs/luci-static/resources/view/shum/settings.js"], "settings.js", "LuCI settings.js")

    ctx.artifacts.check_json_syntax(acl_p)
    ctx.artifacts.check_json_syntax(menu_p)
    ctx.artifacts.check_js_syntax(settings_js)

    settings_txt = settings_js.read_text(encoding="utf-8")
    rpcd_txt = rpcd.read_text(encoding="utf-8")
    for tok in ("game_filter", "ipset_mode", "discord_udp_fake", "game_udp_fake"):
        assert_in(tok, settings_txt)
    assert_in("apply", rpcd_txt)

    pr_res = assert_cmd_ok(ctx.run_cmd([shumctl, "presets", "--json"]))
    pr_json = ctx.artifacts.check_json_syntax(pr_res.stdout)
    assert_eq(len(pr_json.get("presets", [])), 22)
    assert_true(len(pr_json.get("fakes", [])) >= 21)

    phases = [
        ("p1_disabled_none", "disabled", "none", "quic_initial_steamcommunity_com.bin", "quic_initial_4pda_to.bin", False),
        ("p2_all_loaded", "all", "loaded", "stun2.bin", "quic_initial_4pda_to.bin", True),
        ("p3_udp_any", "udp", "any", "stun2.bin", "quic_initial_4pda_to.bin", True),
    ]
    for name, gf, ipm, dfake, gfake, expect_gf_port in phases:
        uci_p, dirs = _write_uci_env(
            ctx,
            f"t4_09_{name}",
            preset="general",
            game_filter=gf,
            game_filter_tcp_ports="1024-65535",
            game_filter_udp_ports="27000-27100",
            ipset_mode=ipm,
            discord_udp_fake=dfake,
            game_udp_fake=gfake,
        )
        assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_p, "apply", "--dry-run"]))
        # Explicit list-management command applies the configured ipset mode.
        assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_p, "lists", "ipset-mode", ipm]))
        nft_res = assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_p, "nft-gen"]))
        ctx.artifacts.check_nft_syntax(nft_res.stdout)

        assert_eq(_sha256_file(dirs["bin_dir"] / "ACTIVE_DISCORD_UDP.bin"), _sha256_file(dirs["bin_dir"] / dfake))
        assert_eq(_sha256_file(dirs["bin_dir"] / "ACTIVE_GAME_UDP.bin"), _sha256_file(dirs["bin_dir"] / gfake))

        ipset_p = dirs["lists_dir"] / "ipset-all.txt"
        if ipm == "any":
            assert_eq(ipset_p.read_text(encoding="utf-8").strip(), "")
            assert_true((dirs["lists_dir"] / "ipset-all.txt.backup").is_file())
        elif ipm == "loaded":
            assert_true(len(ipset_p.read_text(encoding="utf-8").strip()) > 0)

        conf_txt = (dirs["run_dir"] / "nfqws2.conf").read_text(encoding="utf-8")
        assert_true(len(conf_txt.encode("utf-8")) <= MAX_NFQWS2_CONF_BYTES)
        if expect_gf_port:
            assert_in("27000-27100", nft_res.stdout)
        else:
            assert_not_in("27000-27100", nft_res.stdout)


# ===========================================================================
# Suite Registration (9 Tier 4 Scenarios: T4-01 .. T4-09)
# ===========================================================================

def get_tests() -> list[TestCase]:
    return [
        TestCase("T4-01", 4, "SCENARIO", "live", "Scenario #1: Greenfield build-all.ps1 -> .apk install & safe rollback", test_t4_01_live_greenfield_build_all_apk_install_and_rollback),
        TestCase("T4-02", 4, "SCENARIO", "live", "Scenario #2: LAN unproxied Telegram MTProto session through router", test_t4_02_live_lan_unproxied_mtproto_through_router),
        TestCase("T4-03", 4, "SCENARIO", "live", "Scenario #3: LAN HTTPS api.telegram.org/t.me passthrough unaffected", test_t4_03_live_lan_https_telegram_passthrough_unaffected),
        TestCase("T4-04", 4, "SCENARIO", "live", "Scenario #4: Switching zapret2 presets via LuCI RPC updates nfqws2", test_t4_04_live_luci_preset_switch_updates_nfqws2_and_logread_clean),
        TestCase("T4-05", 4, "SCENARIO", "live", "Scenario #5: Editing lists via LuCI -> atomic save -> SIGHUP -> nft rules", test_t4_05_live_luci_list_edit_atomic_save_sighup_and_nft_update),
        TestCase("T4-06", 4, "SCENARIO", "live", "Scenario #6: LuCI panel HTTP 200 & interactive/Playwright check", test_t4_06_live_luci_panel_browser_or_http_ubus_check),
        TestCase("T4-07", 4, "SCENARIO", "offline", "Scenario #7: Concurrent zapret2 (0x40000000) + tg-proxy (0x08000000) CF fallback", test_t4_07_offline_concurrent_zapret2_and_tg_proxy_with_cf_fallback),
        TestCase("T4-08", 4, "SCENARIO", "offline", "Scenario #8: Explicit ee Fake-TLS + active-probe masking against real TLS SNI", test_t4_08_offline_explicit_ee_session_and_active_probe_masking),
        TestCase("T4-09", 4, "SCENARIO", "offline", "Scenario #9: GameFilter + IPSet + Active Fake lifecycle via CLI & LuCI", test_t4_09_offline_gamefilter_ipset_active_fake_lifecycle_cli_and_luci),
    ]
