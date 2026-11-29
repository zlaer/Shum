"""Opaque-box Tier 3 Pairwise Combinatorial E2E tests (18 tests: T3-01..T3-18).

Covers pairwise cross-feature interactions across F1-F17 in offline mode.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional, Sequence

from lib import mocks, mtproto
from lib.framework import (
    CommandResult,
    MissingImplementationError,
    RouterConfig,
    TestCase,
    TestContext,
    TestFailure,
    assert_cmd_fails,
    assert_cmd_ok,
    assert_eq,
    assert_false,
    assert_in,
    assert_ne,
    assert_not_in,
    assert_raises,
    assert_true,
)
from lib.router_safety import RouterSession


# ---------------------------------------------------------------------------
# Constants & Discovery Helpers
# ---------------------------------------------------------------------------

BYPASS_MARK = 0x08000000
ZAPRET_FWMARK = 0x40000000
MAX_NFQWS2_CONF_BYTES = 16381
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

OP_CONT = 0x0
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA

EXPECTED_PRESET_IDS: tuple[str, ...] = (
    "general",
    "alt",
    "alt2",
    "alt3",
    "alt4",
    "alt5",
    "alt6",
    "alt7",
    "alt8",
    "alt9",
    "alt10",
    "alt11",
    "alt12",
    "alt13",
    "exp",
    "fake_tls_auto",
    "fake_tls_auto_alt",
    "fake_tls_auto_alt2",
    "fake_tls_auto_alt3",
    "simple_fake",
    "simple_fake_alt",
    "simple_fake_alt2",
)

_HELP_CACHE: dict[Path, str] = {}


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _find_target_elf(ctx: TestContext, name: str) -> Path:
    candidates = [
        ctx.dist_dir / name,
        ctx.dist_dir / "aarch64" / name,
        ctx.repo_root / "dist" / "aarch64" / name,
        ctx.repo_root / "dist" / name,
        ctx.repo_root / "dist" / "bin" / name,
        ctx.repo_root / "target" / "aarch64-unknown-linux-musl" / "release" / name,
        ctx.repo_root / "target" / "aarch64-unknown-linux-musl" / "debug" / name,
    ]
    for cand in candidates:
        if cand.is_file() and cand.suffix.lower() != ".exe":
            return cand
    raise MissingImplementationError(
        f"Target aarch64 ELF binary {name!r} not found in: {', '.join(str(c) for c in candidates)}"
    )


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


def _find_openwrt_file(ctx: TestContext, candidates: Sequence[str], desc: str, *, rglob_root: Optional[str] = None, rglob_pat: Optional[str] = None) -> Path:
    for rel in candidates:
        p = ctx.repo_root / rel
        if p.is_file():
            return p
    if rglob_root and rglob_pat:
        root_p = ctx.repo_root / rglob_root
        if root_p.is_dir():
            matches = sorted(p for p in root_p.rglob(rglob_pat) if p.is_file())
            if matches:
                return matches[0]
    raise MissingImplementationError(f"OpenWrt {desc} missing; checked: {', '.join(candidates)}")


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


def _write_temp_shum_env(
    ctx: TestContext,
    name: str = "t3_env",
    *,
    preset: str = "general",
    game_filter: str = "disabled",
    game_filter_tcp_ports: str = "1024-65535",
    game_filter_udp_ports: str = "1024-65535",
    ipset_mode: str = "none",
    discord_udp_fake: str = "quic_initial_steamcommunity_com.bin",
    game_udp_fake: str = "quic_initial_4pda_to.bin",
    qnum: str = "200",
    fwmark: str = "0x40000000",
    bind_fix4: str = "1",
    bind_fix6: str = "0",
    flow_offload_exempt: int = 1,
    debug: int = 0,
    extra_args: str = "",
    custom_profiles: Sequence[str] = (),
    global_enabled: int = 1,
    zapret_enabled: int = 1,
    transparent_enabled: int = 1,
    transparent_listen_v4: str = "0.0.0.0:1443",
    transparent_listen_v6: str = "[::]:1443",
    explicit_enabled: int = 0,
    explicit_listen: str = "0.0.0.0:1080",
    secret_hex: str = "",
    fake_tls_domain: str = "www.cloudflare.com",
    pool_size: int = 4,
    cf_worker_domains: Sequence[str] = (),
    cf_proxy_domain: str = "",
    fallback_cfproxy: int = 1,
    tcp_fallback: int = 1,
    bypass_mark: str = "0x08000000",
    telegram_cidrs_v4: Sequence[str] = (),
    telegram_cidrs_v6: Sequence[str] = (),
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
        f"\toption enabled '{global_enabled}'",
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
        f"\toption qnum '{qnum}'",
        f"\toption fwmark '{fwmark}'",
        f"\toption bind_fix4 '{bind_fix4}'",
        f"\toption bind_fix6 '{bind_fix6}'",
        f"\toption flow_offload_exempt '{flow_offload_exempt}'",
        f"\toption debug '{debug}'",
        f"\toption extra_args '{extra_args}'",
    ]
    for cp in custom_profiles:
        lines.append(f"\tlist custom_profiles '{cp}'")
    lines.extend(
        [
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
    )
    for c in cf_worker_domains:
        lines.append(f"\tlist cf_worker_domains '{c}'")
    if cf_proxy_domain:
        lines.append(f"\toption cf_proxy_domain '{cf_proxy_domain}'")
    for c in telegram_cidrs_v4:
        lines.append(f"\tlist telegram_cidrs_v4 '{c}'")
    for c in telegram_cidrs_v6:
        lines.append(f"\tlist telegram_cidrs_v6 '{c}'")
    lines.append("")

    uci_path = base / "shum.uci"
    uci_path.write_text("\n".join(lines), encoding="utf-8")
    return uci_path, {"base": base, "run_dir": run_dir, "lists_dir": lists_dir, "bin_dir": bin_dir, "lua_dir": lua_dir}


# ---------------------------------------------------------------------------
# Proxy / Networking / Protocol Helpers (aligned with test_tg_proxy.py)
# ---------------------------------------------------------------------------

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


def _read_text_retry_perm(path: Path, retries: int = 12, delay: float = 0.01) -> str:
    last_err: Optional[OSError] = None
    for i in range(retries):
        try:
            return path.read_text(encoding="utf-8")
        except PermissionError as exc:
            last_err = exc
            if i + 1 < retries:
                time.sleep(delay)
    assert last_err is not None
    raise last_err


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
    fake_tls_domain: str = "www.cloudflare.com",
    pool_size: int = 2,
    cf_worker_domains: Sequence[str] = (),
    cf_proxy_domain: str = "",
    fallback_cfproxy: bool = True,
    tcp_fallback: bool = True,
    wss_endpoint: Optional[str] = None,
    wss_sni: Optional[str] = None,
    wss_host: Optional[str] = None,
    cf_worker_endpoints: Optional[Sequence[str]] = None,
    cf_h2_endpoint: Optional[str] = None,
    cf_ws_endpoint: Optional[str] = None,
    dc_tcp_endpoint: Optional[str] = None,
    mask_addr: Optional[str] = None,
    orig_dst_override: Optional[str] = None,
    ca_certs: Sequence[Path] = (),
    require_orig_dst_override: bool = False,
) -> _ProxyProc:
    binary = _find_proxy_binary(ctx)
    help_text = _probe_help(ctx, binary)

    if transparent_enabled and orig_dst_override is None:
        # Host-only E2E has no SO_ORIGINAL_DST; use a stable mock DC address.
        orig_dst_override = "149.154.167.51:443"

    t_port = _alloc_port()
    e_port = _alloc_port()
    t_str = f"127.0.0.1:{t_port}"
    e_str = f"127.0.0.1:{e_port}"

    uci_path, dirs = _write_temp_shum_env(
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
        (("--tg-wss-sni", "--wss-sni"), wss_sni),
        (("--tg-wss-host", "--wss-host"), wss_host),
        (("--tg-cf-h2-endpoint", "--cf-h2-endpoint"), cf_h2_endpoint),
        (("--tg-cf-ws-endpoint", "--cf-ws-endpoint"), cf_ws_endpoint),
        (("--tg-dc-endpoint", "--dc-endpoint", "--dc-override"), dc_tcp_endpoint),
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
    if wss_sni:
        env["SHUM_TG_WSS_SNI"] = wss_sni
    if wss_host:
        env["SHUM_TG_WSS_HOST"] = wss_host
    if cf_worker_endpoints:
        env["SHUM_TG_CF_WORKER_ENDPOINTS"] = ",".join(cf_worker_endpoints)
    if cf_h2_endpoint:
        env["SHUM_TG_CF_H2_ENDPOINT"] = cf_h2_endpoint
    if cf_ws_endpoint:
        env["SHUM_TG_CF_WS_ENDPOINT"] = cf_ws_endpoint
    if dc_tcp_endpoint:
        env["SHUM_TG_DC_ENDPOINT"] = dc_tcp_endpoint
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
    inst = _ProxyProc(binary=binary, proc=proc, uci_path=uci_path, run_dir=dirs["run_dir"], transparent_v4=("127.0.0.1", t_port), explicit=("127.0.0.1", e_port))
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
    relay_init_raw: Optional[bytes] = None
    obfs_result: Optional[mtproto.Obfs2InitResult] = None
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
        self._server: Optional[asyncio.AbstractServer] = None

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
                rec.relay_init_raw = payload
                obfs = mtproto.parse_obfs2_init(payload, secret=b"")
                rec.obfs_result = obfs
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
            self._server = srv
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


class _RawProbeSink:
    def __init__(self, canned_reply: bytes = b"\x15\x03\x03\x00\x02\x02\x28") -> None:
        self.host = "127.0.0.1"
        self.port = 0
        self.canned_reply = canned_reply
        self.received: list[bytes] = []
        self._stop = threading.Event()
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> "_RawProbeSink":
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind((self.host, 0))
        s.listen(32)
        s.settimeout(0.2)
        self._sock = s
        self.port = int(s.getsockname()[1])

        def _loop() -> None:
            while not self._stop.is_set():
                try:
                    conn, _ = s.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    conn.settimeout(0.25)
                    data = conn.recv(65536)
                    if data:
                        self.received.append(data)
                    if self.canned_reply:
                        conn.sendall(self.canned_reply)
                finally:
                    conn.close()

        self._thread = threading.Thread(target=_loop, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            self._sock.close()
        if self._thread:
            self._thread.join(timeout=2.0)


def _make_h2_mtproto_handler() -> Callable[[str, str, dict[str, str], bytes], tuple[int, dict[str, str], bytes]]:
    """Echo POST /api handler for the plaintext MTProto body protocol.

    Upstream tg-ws-proxy posts one de-framed plaintext MTProto packet per HTTP/2
    request and expects the same plaintext body back; ``/api`` selects the DC
    from the Host header, so no obfuscated2 init is carried in the body.
    """

    def _handler(method: str, path: str, hdrs: dict[str, str], body: bytes) -> tuple[int, dict[str, str], bytes]:
        if path != "/api":
            return 404, {}, b""
        if method == "HEAD":
            return 200, {"content-type": "application/octet-stream"}, b""
        if method != "POST":
            return 405, {}, b""
        if not body:
            return 200, {"content-type": "application/octet-stream"}, b""
        if len(body) < 24 or len(body) % 4 != 0 or len(body) > 4 * 1024 * 1024:
            return 400, {}, b"invalid mtproto body"
        return (
            200,
            {"content-type": "application/octet-stream", "content-length": str(len(body))},
            body,
        )

    return _handler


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
    with socket.create_connection((host, port), timeout=4.0) as sock:
        sock.settimeout(4.0)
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
) -> list[bytes]:
    ch, cr, sid = mtproto.build_fake_tls_client_hello(secret, domain)
    init, ciphers = mtproto.build_obfs2_init(proto_tag, dc_idx=dc_idx, secret=secret)
    framed = b"".join(mtproto.encode_frame(proto_tag, p) for p in packets)
    ccs = bytes([mtproto.TLS_RECORD_CCS]) + mtproto.TLS_VERSION_12 + b"\x00\x01\x01"
    appdata = mtproto.wrap_tls_appdata(init + ciphers.encrypt(framed))

    with socket.create_connection((host, port), timeout=4.0) as sock:
        sock.settimeout(4.0)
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
        return out


def _poll_shumctl_json(
    ctx: TestContext,
    shumctl: Path,
    args: Sequence[str],
    *,
    run_dir: Path,
    uci_path: Path,
    predicate: Callable[[dict[str, Any]], bool],
    timeout: float = 2.5,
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


# ===========================================================================
# Tier 3 Pairwise Tests (T3-01 .. T3-18)
# ===========================================================================

def test_t3_01_f1_x_f3_uci_transport_options_and_presets(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    for preset in ("general", "alt3", "alt5", "exp", "fake_tls_auto"):
        uci_path, dirs = _write_temp_shum_env(
            ctx,
            f"t3_01_{preset}",
            preset=preset,
            qnum="201",
            fwmark="0x40000001",
            bind_fix4="1",
            bind_fix6="1",
            debug=1,
            extra_args="--debug=1",
            custom_profiles=["--filter-tcp=8443 --lua-desync=fake:blob=fake_default_tls"],
        )
        assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_path, "apply", "--dry-run"]))
        conf = (dirs["run_dir"] / "nfqws2.conf").read_text(encoding="utf-8")
        assert_true(len(conf.encode("utf-8")) <= MAX_NFQWS2_CONF_BYTES)
        assert_in("--qnum=201", conf)
        assert_in("--fwmark=0x40000001", conf)
        assert_in("--filter-tcp=8443", conf)
        assert_false(any(ln.lstrip().startswith("#") for ln in conf.splitlines()), "nfqws2.conf must not contain # comments")

    bad_uci, _ = _write_temp_shum_env(ctx, "t3_01_bad", preset="nonexistent_preset")
    assert_cmd_fails(ctx.run_cmd([shumctl, "--config", bad_uci, "apply", "--dry-run"]))


def test_t3_02_f2_x_f3_nfqws2_elf_lua_and_all_22_presets(ctx: TestContext) -> None:
    nfqws2 = _find_target_elf(ctx, "nfqws2")
    ctx.artifacts.assert_aarch64_musl_or_static(nfqws2)
    shumctl = _find_host_bin(ctx, "shumctl")

    uci_seed, dirs_seed = _write_temp_shum_env(ctx, "t3_02_seed")
    defined_fns: set[str] = set()
    for lua_f in sorted(dirs_seed["lua_dir"].glob("*.lua")):
        ctx.artifacts.check_lua_syntax(lua_f)
        for m in re.finditer(r"function\s+([A-Za-z0-9_]+)\s*\(", lua_f.read_text(encoding="utf-8", errors="replace")):
            defined_fns.add(m.group(1))

    for preset in EXPECTED_PRESET_IDS:
        uci_p, dirs = _write_temp_shum_env(ctx, f"t3_02_{preset}", preset=preset)
        assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_p, "apply", "--dry-run"]))
        conf = (dirs["run_dir"] / "nfqws2.conf").read_text(encoding="utf-8")
        assert_true(len(conf.encode("utf-8")) <= MAX_NFQWS2_CONF_BYTES)

        lua_inits = [ln for ln in conf.splitlines() if ln.startswith("--lua-init=@")]
        assert_true(len(lua_inits) >= 4, f"Expected >=4 --lua-init lines in {preset}")
        idx_lib = next(i for i, ln in enumerate(lua_inits) if "zapret-lib.lua" in ln)
        idx_anti = next(i for i, ln in enumerate(lua_inits) if "zapret-antidpi.lua" in ln)
        assert_true(idx_lib < idx_anti, "zapret-lib.lua must precede zapret-antidpi.lua")

        for m in re.finditer(r"--lua-desync=([A-Za-z0-9_]+)", conf):
            assert_in(m.group(1), defined_fns, f"Undefined Lua desync function {m.group(1)!r} in {preset}")
        for m in re.finditer(r"--blob=[^:@\s]+:@([^\s]+)", conf):
            bp = Path(m.group(1))
            assert_true(bp.is_file() and bp.stat().st_size > 0, f"Missing/empty blob {bp} in {preset}")


def test_t3_03_f4_x_f3_x_f5_gamefilter_ipset_fakes_presets(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    combos = [
        ("all", "loaded", "stun2.bin", "general"),
        ("udp", "none", "quic_initial_4pda_to.bin", "alt11"),
        ("tcp", "any", "tls_clienthello_www_google_com.bin", "exp"),
    ]
    for idx, (gf, ipm, fake, preset) in enumerate(combos):
        uci_p, dirs = _write_temp_shum_env(
            ctx,
            f"t3_03_{idx}",
            preset=preset,
            game_filter=gf,
            game_filter_tcp_ports="1024-65535",
            game_filter_udp_ports="50000-50100",
            ipset_mode=ipm,
            discord_udp_fake=fake,
            game_udp_fake=fake,
        )
        assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_p, "apply", "--dry-run"]))
        # The configured ipset mode is applied to the list files by the
        # explicit list-management command; --dry-run must not mutate lists.
        assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_p, "lists", "ipset-mode", ipm]))
        nft_res = assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_p, "nft-gen"]))
        ctx.artifacts.check_nft_syntax(nft_res.stdout)

        src_fake_sha = _sha256_file(dirs["bin_dir"] / fake)
        assert_eq(_sha256_file(dirs["bin_dir"] / "ACTIVE_DISCORD_UDP.bin"), src_fake_sha)
        assert_eq(_sha256_file(dirs["bin_dir"] / "ACTIVE_GAME_UDP.bin"), src_fake_sha)

        ipset_file = dirs["lists_dir"] / "ipset-all.txt"
        if ipm == "any":
            assert_true(ipset_file.is_file() and len(ipset_file.read_text(encoding="utf-8").strip()) == 0)
            assert_true((dirs["lists_dir"] / "ipset-all.txt.backup").is_file())
        elif ipm == "loaded":
            assert_true(ipset_file.is_file() and len(ipset_file.read_text(encoding="utf-8").strip()) > 0)

        if gf in ("all", "udp"):
            assert_in("50000-50100", nft_res.stdout)


def test_t3_04_f5_x_f11_x_f12_atomic_lists_and_reload(ctx: TestContext) -> None:
    shumd = _find_host_bin(ctx, "shumd")
    shumctl = _find_host_bin(ctx, "shumctl")
    init_file = _find_openwrt_file(
        ctx,
        ["openwrt/shum/files/shum.init", "openwrt/shum/files/etc/init.d/shum"],
        "init.d script",
    )
    assert_in("/etc/init.d/shum restart", init_file.read_text(encoding="utf-8"))

    uci_p, dirs = _write_temp_shum_env(ctx, "t3_04")
    assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_p, "apply", "--dry-run"]))

    new_dom = ctx.tmp_dir / "t3_04_dom.txt"
    new_dom.write_text("pairwise-domain.example\n", encoding="utf-8")
    assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_p, "lists", "set", "list-general-user", "--file", new_dom]))

    bad_ip = ctx.tmp_dir / "t3_04_bad.txt"
    bad_ip.write_text("999.999.999.999/99\n", encoding="utf-8")
    assert_cmd_fails(ctx.run_cmd([shumctl, "--config", uci_p, "lists", "set", "ipset-exclude-user", "--file", bad_ip]))
    assert_eq(list(dirs["lists_dir"].glob("*.tmp*")), [], "No atomic temp files may remain in lists_dir")

    assert_cmd_ok(ctx.run_cmd([shumd, "--config", uci_p, "--check"]))
    conf = (dirs["run_dir"] / "nfqws2.conf").read_text(encoding="utf-8")
    assert_in("list-general-user", conf)

    reload_res = ctx.run_cmd([shumctl, "--config", uci_p, "reload"])
    assert_not_in("panicked at", reload_res.stderr.lower())


def test_t3_05_f6_x_f11_x_f13_disjoint_marks_and_fw4_isolation(ctx: TestContext) -> None:
    shumd = _find_host_bin(ctx, "shumd")
    shumctl = _find_host_bin(ctx, "shumctl")
    assert_eq(ZAPRET_FWMARK & BYPASS_MARK, 0)

    uci_ok, dirs = _write_temp_shum_env(ctx, "t3_05_ok", fwmark="0x40000000", bypass_mark="0x08000000")
    assert_cmd_ok(ctx.run_cmd([shumd, "--config", uci_ok, "--check"]))
    nft_res = assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_ok, "nft-gen"]))
    ctx.artifacts.check_nft_syntax(nft_res.stdout)
    assert_in("table inet shum_zapret", nft_res.stdout)
    assert_in("0x40000000", nft_res.stdout)
    assert_in("0x08000000", nft_res.stdout)
    assert_in("redirect to :1443", nft_res.stdout)
    assert_true((dirs["run_dir"] / "shum.nft").is_file())

    uci_coll, _ = _write_temp_shum_env(ctx, "t3_05_coll", fwmark="0x40000000", bypass_mark="0x40000000")
    assert_cmd_fails(ctx.run_cmd([shumd, "--config", uci_coll, "--check"]), msg="fwmark == bypass_mark must fail")


def test_t3_06_f1_x_f6_x_f13_custom_tg_cidrs_uci_to_fw4_dstnat(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_p, _ = _write_temp_shum_env(
        ctx,
        "t3_06_on",
        transparent_enabled=1,
        transparent_listen_v4="0.0.0.0:1543",
        telegram_cidrs_v4=["198.51.100.0/24"],
        telegram_cidrs_v6=["2001:db8:1234::/48"],
    )
    assert_eq(ctx.artifacts.validate_shum_uci(uci_p), [])
    nft_on = assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_p, "nft-gen"]))
    ctx.artifacts.check_nft_syntax(nft_on.stdout)
    assert_in("198.51.100.0/24", nft_on.stdout)
    assert_in("redirect to :1543", nft_on.stdout)

    uci_off, _ = _write_temp_shum_env(ctx, "t3_06_off", transparent_enabled=0, zapret_enabled=1)
    nft_off = assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_off, "nft-gen"]))
    ctx.artifacts.check_nft_syntax(nft_off.stdout)
    assert_in("table inet shum_zapret", nft_off.stdout)
    assert_not_in("redirect to :", nft_off.stdout)


def test_t3_07_f7_x_f8_x_f9_explicit_ee_dd_msgsplitter_wspool_fronting(ctx: TestContext) -> None:
    wss = _InspectingWssServer(extra_domains=("sprinthost.ru", "kws2.web.telegram.org")).start()
    ctx.add_cleanup(wss.stop)
    shumctl = _find_host_bin(ctx, "shumctl")

    secret = bytes.fromhex("00112233445566778899aabbccddeeff")
    proxy_ee = _start_proxy(
        ctx,
        "t3_07_ee",
        transparent_enabled=False,
        explicit_enabled=True,
        secret_hex=secret.hex(),
        fake_tls_domain="cloudflare.com",
        pool_size=2,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        wss_sni="sprinthost.ru",
        wss_host="kws2.web.telegram.org",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )

    burst_abr = [b"A1_PKT__", b"A2_PKT_LONGER___", b"A3_PKT__", b"A4_PKT__"]
    echo_ee = _ee_burst_roundtrip(
        *proxy_ee.explicit,
        secret=secret,
        domain="cloudflare.com",
        proto_tag=mtproto.PROTO_TAG_ABRIDGED,
        dc_idx=2,
        packets=burst_abr,
    )
    assert_eq(echo_ee, burst_abr)

    # Second session exercises WsPool reuse
    echo_ee2 = _ee_burst_roundtrip(
        *proxy_ee.explicit,
        secret=secret,
        domain="cloudflare.com",
        proto_tag=mtproto.PROTO_TAG_INTERMEDIATE,
        dc_idx=2,
        packets=[b"POOL_REUSE_1", b"POOL_REUSE_2"],
    )
    assert_eq(echo_ee2, [b"POOL_REUSE_1", b"POOL_REUSE_2"])

    assert_true(len(wss.connections) >= 1)
    assert_eq(wss.connections[0].sni, "sprinthost.ru")
    assert_eq(wss.connections[0].host_header, "kws2.web.telegram.org")
    assert_true(wss.connections[0].relay_init_raw is not None and mtproto.is_valid_obfs2_prefix(wss.connections[0].relay_init_raw))
    assert_true(sum(len(c.raw_frames) for c in wss.connections) >= 5, "MsgSplitter must emit discrete WS frames")

    st = _poll_shumctl_json(
        ctx,
        shumctl,
        ["status", "--json"],
        run_dir=proxy_ee.run_dir,
        uci_path=proxy_ee.uci_path,
        predicate=lambda d: d.get("tg_stats", d).get("pool_hits", 0) >= 1,
    )
    assert_true(st.get("tg_stats", st).get("pool_hits", 0) >= 1)

    # Explicit dd mode sanity
    dd_hex = "dd" + secret.hex()
    proxy_dd = _start_proxy(
        ctx,
        "t3_07_dd",
        transparent_enabled=False,
        explicit_enabled=True,
        secret_hex=dd_hex,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    echo_dd = _obfs2_burst_roundtrip_tcp(
        *proxy_dd.explicit,
        proto_tag=mtproto.PROTO_TAG_PADDED,
        dc_idx=2,
        packets=[b"DD_PAD_1", b"DD_PAD_2"],
        secret=secret,
    )
    assert_eq(echo_dd, [b"DD_PAD_1", b"DD_PAD_2"])


def test_t3_08_f6_x_f8_x_f9_transparent_dc0_msgsplitter_and_cf_h2_media(ctx: TestContext) -> None:
    wss = _InspectingWssServer().start()
    ctx.add_cleanup(wss.stop)
    h2 = ctx.mocks.start_cf_h2(handler=_make_h2_mtproto_handler())
    proxy = _start_proxy(
        ctx,
        "t3_08",
        transparent_enabled=True,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        cf_h2_endpoint=f"https://127.0.0.1:{h2.port}",
        orig_dst_override="149.154.167.91:443",  # Telegram DC4 IP
        ca_certs=[p for p in (wss.cert_path, h2._cert.cert_path if h2._cert else None) if p],
        require_orig_dst_override=True,
    )

    p_ctrl = [b"DC0_C1__", b"DC0_C2__", b"DC0_C3__"]
    assert_eq(
        _obfs2_burst_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=0, packets=p_ctrl),
        p_ctrl,
    )
    assert_true(any(c.obfs_result and c.obfs_result.dc_id == 4 for c in wss.connections), "dc_idx=0 must resolve DC4 from SO_ORIGINAL_DST")

    p_med = [b"H2_MEDIA_1".ljust(24, b"_"), b"H2_MEDIA_2".ljust(24, b"_")]
    assert_eq(
        _obfs2_burst_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_INTERMEDIATE, dc_idx=mtproto.encode_dc_idx(4, is_media=True), packets=p_med),
        p_med,
    )
    assert_true(any(r.path == "/api" and r.status == 200 for r in h2.requests), "Media DC must use CfH2Pool POST /api")


def test_t3_09_f9_x_f6_x_f10_cf429_cooldown_tcp_fallback_and_telemetry(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    dead_ws = _alloc_port()
    cfw = ctx.mocks.start_cf_worker(use_tls=True, always_429=True, retry_after="3600", extra_domains=("w1.example.com",))
    dc = ctx.mocks.start_dc_server(secret=b"", response_mode="echo")

    proxy = _start_proxy(
        ctx,
        "t3_09",
        transparent_enabled=True,
        cf_worker_domains=["w1.example.com"],
        fallback_cfproxy=False,
        tcp_fallback=True,
        wss_endpoint=f"https://127.0.0.1:{dead_ws}",
        cf_worker_endpoints=[f"https://127.0.0.1:{cfw.port}"],
        dc_tcp_endpoint=f"{dc.host}:{dc.port}",
        ca_certs=[cfw._cert.cert_path] if cfw._cert else [],
    )
    for idx in range(3):
        pkt = f"T3_09_TCP_{idx}".encode("ascii").ljust(24, b"_")
        assert_eq(
            _obfs2_burst_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, packets=[pkt]),
            [pkt],
        )

    assert_eq(len(cfw.connections), 1, "429 Retry-After cooldown must prevent hammering CF Worker on sessions 2-3")
    assert_eq(len(dc.connections), 3)

    st = _poll_shumctl_json(
        ctx,
        shumctl,
        ["status", "--json"],
        run_dir=proxy.run_dir,
        uci_path=proxy.uci_path,
        predicate=lambda d: d.get("tg_stats", d).get("tcp_fallback", 0) >= 3,
    )
    tg = st.get("tg_stats", st)
    assert_true(tg.get("tcp_fallback", 0) >= 3)
    assert_true(tg.get("intercepted", 0) >= 3)
    assert_true(tg.get("bytes_in", 0) > 0 and tg.get("bytes_out", 0) > 0)
    assert_true(bool(tg.get("per_dc")))


def test_t3_10_f6_x_f7_x_f10_passthrough_masking_and_telemetry_separation(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    origin = ctx.mocks.start_origin(use_tls=True, extra_domains=("api.telegram.org",))
    sink = _RawProbeSink().start()
    ctx.add_cleanup(sink.stop)
    wss = _InspectingWssServer().start()
    ctx.add_cleanup(wss.stop)

    secret = bytes.fromhex("a1b2c3d4e5f60718293a4b5c6d7e8f90")
    proxy = _start_proxy(
        ctx,
        "t3_10",
        transparent_enabled=True,
        explicit_enabled=True,
        secret_hex=secret.hex(),
        fake_tls_domain="cloudflare.com",
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        mask_addr=f"{sink.host}:{sink.port}",
        orig_dst_override=f"{origin.host}:{origin.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
        require_orig_dst_override=True,
    )

    # (a) Transparent TLS passthrough
    cli_ctx = origin.create_client_ssl_context(verify=True)
    with socket.create_connection(proxy.transparent_v4, timeout=4.0) as raw:
        with cli_ctx.wrap_socket(raw, server_hostname="api.telegram.org") as tls:
            tls.sendall(b"GET /bot/getMe HTTP/1.1\r\nHost: api.telegram.org\r\nConnection: close\r\n\r\n")
            resp = tls.recv(4096)
    assert_in(b"200 OK", resp)
    assert_eq(origin.requests[0].sni, "api.telegram.org")

    # (b) Explicit wrong-secret probe -> masked
    bad_ch, _, _ = mtproto.build_fake_tls_client_hello(b"\xff" * 16, "cloudflare.com")
    with socket.create_connection(proxy.explicit, timeout=3.0) as psock:
        psock.sendall(bad_ch)
        _ = psock.recv(4096)
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and not sink.received:
        time.sleep(0.02)
    assert_true(len(sink.received) >= 1 and sink.received[0] == bad_ch)

    # (c) Valid explicit ee session -> intercepted
    assert_eq(
        _ee_burst_roundtrip(*proxy.explicit, secret=secret, domain="cloudflare.com", proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, packets=[b"VALID_EE_T3_10__"]),
        [b"VALID_EE_T3_10__"],
    )

    st = _poll_shumctl_json(
        ctx,
        shumctl,
        ["status", "--json"],
        run_dir=proxy.run_dir,
        uci_path=proxy.uci_path,
        predicate=lambda d: (
            d.get("tg_stats", d).get("passthrough", 0) >= 1
            and d.get("tg_stats", d).get("masked", 0) >= 1
            and d.get("tg_stats", d).get("intercepted", 0) >= 1
        ),
    )
    tg = st.get("tg_stats", st)
    assert_true(tg.get("passthrough", 0) >= 1 and tg.get("masked", 0) >= 1 and tg.get("intercepted", 0) >= 1)


def test_t3_11_f10_x_f12_x_f15_telemetry_shumctl_and_rpcd_parity(ctx: TestContext) -> None:
    rpcd = _find_openwrt_file(
        ctx,
        ["openwrt/luci-app-shum/root/usr/libexec/rpcd/luci.shum", "openwrt/luci-app-shum/files/usr/libexec/rpcd/luci.shum"],
        "rpcd luci.shum",
        rglob_root="openwrt/luci-app-shum",
        rglob_pat="luci.shum",
    )
    acl_p = _find_openwrt_file(
        ctx,
        ["openwrt/luci-app-shum/root/usr/share/rpcd/acl.d/luci-app-shum.json"],
        "acl.d JSON",
        rglob_root="openwrt/luci-app-shum",
        rglob_pat="*acl*.json",
    )
    menu_p = _find_openwrt_file(
        ctx,
        ["openwrt/luci-app-shum/root/usr/share/luci/menu.d/luci-app-shum.json"],
        "menu.d JSON",
        rglob_root="openwrt/luci-app-shum",
        rglob_pat="*menu*.json",
    )
    ctx.artifacts.check_json_syntax(acl_p)
    ctx.artifacts.check_json_syntax(menu_p)

    rpcd_txt = rpcd.read_text(encoding="utf-8")
    assert_not_in("nixio", rpcd_txt)
    for m in ("list", "status", "presets", "get_list", "save_list", "action", "logs"):
        assert_in(m, rpcd_txt)

    shumctl = _find_host_bin(ctx, "shumctl")
    wss = _InspectingWssServer().start()
    ctx.add_cleanup(wss.stop)
    proxy = _start_proxy(ctx, "t3_11", transparent_enabled=True, wss_endpoint=f"https://127.0.0.1:{wss.port}", ca_certs=[wss.cert_path] if wss.cert_path else [])
    _obfs2_burst_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, packets=[b"T3_11_LOG".ljust(24, b"_")])

    st = _poll_shumctl_json(
        ctx,
        shumctl,
        ["status", "--json"],
        run_dir=proxy.run_dir,
        uci_path=proxy.uci_path,
        predicate=lambda d: d.get("tg_stats", d).get("intercepted", 0) >= 1,
    )
    for k in ("running", "nfqws2_running", "tg_proxy_running", "preset", "tg_stats"):
        assert_in(k, st)
    logs_res = assert_cmd_ok(ctx.run_cmd([shumctl, "--config", proxy.uci_path, "logs", "--source", "tg", "--json"], env={"SHUM_RUN_DIR": str(proxy.run_dir)}))
    assert_in("lines", ctx.artifacts.check_json_syntax(logs_res.stdout))


def test_t3_12_f16_x_f1_x_f11_luci_js_uci_schema_and_shumd_check(ctx: TestContext) -> None:
    shumd = _find_host_bin(ctx, "shumd")
    uci_default = _find_openwrt_file(
        ctx,
        ["openwrt/shum/files/shum.config", "openwrt/shum/files/etc/config/shum"],
        "default OpenWrt UCI config",
    )
    assert_eq(ctx.artifacts.validate_shum_uci(uci_default), [])
    settings_js = _find_openwrt_file(
        ctx,
        ["openwrt/luci-app-shum/htdocs/luci-static/resources/view/shum/settings.js"],
        "LuCI settings.js",
        rglob_root="openwrt/luci-app-shum",
        rglob_pat="settings.js",
    )
    for fn in ("overview.js", "status.js", "settings.js", "lists.js", "logs.js"):
        p = _find_openwrt_file(
            ctx,
            [f"openwrt/luci-app-shum/htdocs/luci-static/resources/view/shum/{fn}"],
            f"LuCI {fn}",
            rglob_root="openwrt/luci-app-shum",
            rglob_pat=fn,
        )
        ctx.artifacts.check_js_syntax(p)

    js_txt = settings_js.read_text(encoding="utf-8")
    uci_txt = uci_default.read_text(encoding="utf-8")
    for key in ("global", "zapret", "tg_proxy", "preset", "game_filter", "ipset_mode", "discord_udp_fake", "game_udp_fake", "transparent_enabled", "explicit_enabled"):
        assert_in(key, js_txt)
        assert_in(key, uci_txt)

    # Stage temp env matching default UCI values and verify shumd --check succeeds
    uci_tmp, _ = _write_temp_shum_env(ctx, "t3_12")
    assert_cmd_ok(ctx.run_cmd([shumd, "--config", uci_tmp, "--check"]))


def test_t3_13_f15_x_f16_x_f5_lists_js_rpcd_and_shumctl_lists_validation(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    lists_js = _find_openwrt_file(
        ctx,
        ["openwrt/luci-app-shum/htdocs/luci-static/resources/view/shum/lists.js"],
        "LuCI lists.js",
        rglob_root="openwrt/luci-app-shum",
        rglob_pat="lists.js",
    )
    rpcd = _find_openwrt_file(
        ctx,
        ["openwrt/luci-app-shum/root/usr/libexec/rpcd/luci.shum"],
        "rpcd luci.shum",
        rglob_root="openwrt/luci-app-shum",
        rglob_pat="luci.shum",
    )
    acl_p = _find_openwrt_file(
        ctx,
        ["openwrt/luci-app-shum/root/usr/share/rpcd/acl.d/luci-app-shum.json"],
        "acl.d JSON",
        rglob_root="openwrt/luci-app-shum",
        rglob_pat="*acl*.json",
    )
    acl_txt = acl_p.read_text(encoding="utf-8")
    lists_txt = lists_js.read_text(encoding="utf-8")
    rpcd_txt = rpcd.read_text(encoding="utf-8")
    for tok in ("get_list", "save_list"):
        assert_in(tok, lists_txt)
        assert_in(tok, rpcd_txt)
        assert_in(tok, acl_txt)

    uci_p, _ = _write_temp_shum_env(ctx, "t3_13")
    bad_f = ctx.tmp_dir / "t3_13_bad.txt"
    bad_f.write_text("bad cidr line\n", encoding="utf-8")
    assert_cmd_fails(ctx.run_cmd([shumctl, "--config", uci_p, "lists", "set", "../escape", "--file", bad_f]))
    assert_cmd_fails(ctx.run_cmd([shumctl, "--config", uci_p, "lists", "set", "tg-cidrs", "--file", bad_f]))


def _find_shum_package(ctx: TestContext, kind: str) -> Path:
    ext = kind.lower().lstrip(".")
    for pat in (f"shum-*.{ext}", f"shum_*.{ext}", f"shum.{ext}"):
        try:
            return ctx.find_package(ext, pattern=pat)
        except MissingImplementationError:
            continue
    for sdir in (ctx.dist_dir, ctx.repo_root / "dist"):
        if sdir.is_dir():
            cands = sorted(
                p for p in sdir.rglob(f"*shum*.{ext}")
                if not p.name.startswith("luci-")
            )
            if cands:
                return cands[0]
    return ctx.find_package(ext, pattern=f"shum-*.{ext}")


def test_t3_14_f14_x_f13_x_f11_shum_packages_procd_hotplug_layout(ctx: TestContext) -> None:
    _ = _find_openwrt_file(ctx, ["openwrt/shum/Makefile"], "openwrt/shum/Makefile")
    apk_p = _find_shum_package(ctx, "apk")
    ipk_p = _find_shum_package(ctx, "ipk")

    apk_info = ctx.artifacts.inspect_apk(apk_p)
    for marker in ("shumd", "shumctl", "nfqws2", "shum"):
        assert_true(apk_info.contains_text(marker), f".apk missing {marker!r}")

    ipk_info = ctx.artifacts.inspect_ipk(ipk_p)
    names = [e.name for e in ipk_info.data_files]
    for req in ("/usr/bin/shumd", "/usr/bin/shumctl", "/usr/bin/nfqws2", "/etc/init.d/shum", "/etc/config/shum"):
        assert_true(any(n.endswith(req) for n in names), f".ipk missing {req}")
    init_entry = next(e for e in ipk_info.data_files if e.name.endswith("/etc/init.d/shum"))
    assert_true((init_entry.mode & 0o111) != 0)
    assert_true(any("90-shum" in n for n in names), ".ipk missing hotplug 90-shum")


def test_t3_15_f14_x_f15_x_f16_luci_package_rpcd_and_es6_js_layout(ctx: TestContext) -> None:
    mk = _find_openwrt_file(ctx, ["openwrt/luci-app-shum/Makefile"], "openwrt/luci-app-shum/Makefile")
    mk_txt = mk.read_text(encoding="utf-8")
    assert_not_in("luci-lua-runtime", mk_txt)
    assert_not_in("luci-compat", mk_txt)

    apk_p = ctx.find_package("apk", pattern="*luci-app-shum*.apk")
    ipk_p = ctx.find_package("ipk", pattern="*luci-app-shum*.ipk")

    apk_info = ctx.artifacts.inspect_apk(apk_p)
    for m in ("luci.shum", "overview.js", "status.js", "settings.js", "lists.js", "logs.js"):
        assert_true(apk_info.contains_text(m), f"luci-app-shum .apk missing {m}")

    ipk_info = ctx.artifacts.inspect_ipk(ipk_p)
    assert_not_in("luci-lua-runtime", ipk_info.control_fields.get("Depends", ""))
    names = [e.name for e in ipk_info.data_files]
    rpcd_entry = next((e for e in ipk_info.data_files if e.name.endswith("/usr/libexec/rpcd/luci.shum")), None)
    assert_true(rpcd_entry is not None and (rpcd_entry.mode & 0o111) != 0)
    assert_true(any("/usr/share/luci/menu.d/" in n for n in names))
    assert_true(any("/usr/share/rpcd/acl.d/" in n for n in names))
    for fn in ("overview.js", "status.js", "settings.js", "lists.js", "logs.js"):
        assert_true(any(n.endswith(f"/www/luci-static/resources/view/shum/{fn}") for n in names))


def test_t3_16_f11_x_f12_x_f13_shumd_check_shumctl_doctor_and_nft_toggles(ctx: TestContext) -> None:
    shumd = _find_host_bin(ctx, "shumd")
    shumctl = _find_host_bin(ctx, "shumctl")
    states = [
        ("all_on", {"global_enabled": 1, "zapret_enabled": 1, "transparent_enabled": 1}, True, True),
        ("z_off", {"global_enabled": 1, "zapret_enabled": 0, "transparent_enabled": 1}, False, True),
        ("g_off", {"global_enabled": 0, "zapret_enabled": 1, "transparent_enabled": 1}, False, False),
    ]
    for label, kw, expect_zapret, expect_tg in states:
        uci_p, dirs = _write_temp_shum_env(ctx, f"t3_16_{label}", **kw)
        assert_cmd_ok(ctx.run_cmd([shumd, "--config", uci_p, "--check"]))
        nft_res = assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_p, "nft-gen"]))
        ctx.artifacts.check_nft_syntax(nft_res.stdout)
        if expect_zapret:
            assert_in("table inet shum_zapret", nft_res.stdout)
        else:
            assert_not_in("table inet shum_zapret", nft_res.stdout)
        if expect_tg:
            assert_in("redirect to :", nft_res.stdout)
        else:
            assert_not_in("redirect to :", nft_res.stdout)

        doc_res = assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_p, "doctor", "--json"]))
        doc_json = ctx.artifacts.check_json_syntax(doc_res.stdout)
        assert_eq(doc_json.get("ok"), True, f"doctor --json not ok for {label}: {doc_json}")
        assert_true((dirs["run_dir"] / "shum.nft").exists() or not (expect_zapret or expect_tg))


class _PairwiseMockSSH:
    """In-memory SSHTransport simulator for offline T3-17 RouterSession rollback testing."""

    def __init__(self) -> None:
        self.files: dict[str, bytes] = {
            "/etc/config/firewall": b"config defaults\n\toption input 'REJECT'\n",
            "/etc/apk/world": b"base-files\nfirewall4\n",
            "/etc/nftables.d/10-existing.nft": b"# existing\n",
        }
        self.dirs: set[str] = {"/", "/etc", "/etc/config", "/etc/apk", "/etc/nftables.d", "/etc/init.d", "/tmp"}
        self.installed: set[str] = {"base-files", "firewall4"}

    def connect(self, host: str, port: int, username: str, password: str, timeout: float = 10.0) -> None:
        return None

    def close(self) -> None:
        return None

    def exec_command(self, cmd: str, timeout: float = 30.0) -> tuple[int, str, str]:
        if "echo SHUM_SSH_OK" in cmd:
            return 0, "SHUM_SSH_OK\n", ""
        if "nft list ruleset" in cmd:
            return 0, "table inet fw4 {\n}\n", ""
        if "nft list tables" in cmd:
            return 0, "table inet fw4\n", ""
        if cmd.strip() == "fw4 check":
            return 0, "Syntax OK\n", ""
        if cmd.strip() == "/etc/init.d/firewall reload":
            return 0, "Reloaded\n", ""
        if "apk info" in cmd:
            return 0, "\n".join(sorted(self.installed)) + "\n", ""
        if "apk del " in cmd:
            seg = cmd.split("apk del ", 1)[1].split("||", 1)[0].split(";", 1)[0].strip()
            for tok in seg.split():
                self.installed.discard(tok.strip("'\""))
            return 0, "", ""
        if cmd.startswith("rm -rf "):
            target = cmd[len("rm -rf ") :].strip().strip("'\"")
            for k in list(self.files):
                if k == target or k.startswith(target.rstrip("/") + "/"):
                    del self.files[k]
            return 0, "", ""
        return 0, "", ""

    def read_bytes(self, remote_path: str) -> bytes:
        if remote_path not in self.files:
            raise FileNotFoundError(remote_path)
        return self.files[remote_path]

    def write_bytes(self, remote_path: str, data: bytes, mode: int = 0o644) -> None:
        self.mkdir_p(str(Path(remote_path).parent).replace("\\", "/"))
        self.files[remote_path] = data

    def exists(self, remote_path: str) -> bool:
        return remote_path in self.files or remote_path in self.dirs

    def list_dir(self, remote_path: str) -> list[str]:
        prefix = remote_path.rstrip("/") + "/"
        return sorted({k[len(prefix) :] for k in self.files if k.startswith(prefix) and "/" not in k[len(prefix) :]})

    def remove_file(self, remote_path: str) -> None:
        self.files.pop(remote_path, None)

    def mkdir_p(self, remote_path: str) -> None:
        cur = ""
        for p in remote_path.strip("/").split("/"):
            cur += "/" + p
            self.dirs.add(cur)


def test_t3_17_f17_x_f13_x_f14_router_session_rollback_with_real_apk_and_nft(ctx: TestContext) -> None:
    apk_p = _find_shum_package(ctx, "apk")
    ctx.artifacts.inspect_apk(apk_p)
    shumctl = _find_host_bin(ctx, "shumctl")

    uci_p, _ = _write_temp_shum_env(ctx, "t3_17")
    nft_res = assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_p, "nft-gen"]))
    ctx.artifacts.check_nft_syntax(nft_res.stdout)

    # IMPORTANT: mode="offline", so instantiate RouterSession directly (do NOT call ctx.get_router_session())
    mock_ssh = _PairwiseMockSSH()
    sess = RouterSession(
        RouterConfig(host="192.168.1.1"),
        transport=mock_ssh,
        local_backup_root=ctx.tmp_dir / "t3_17_backups",
        allow_live=False,
    )

    def _abort_tx() -> None:
        with sess.safe_transaction() as snap:
            sess.track_package("shum")
            sess.track_temp_path("/tmp/shum_stage.apk")
            mock_ssh.write_bytes("/tmp/shum_stage.apk", apk_p.read_bytes())
            mock_ssh.installed.add("shum")
            mock_ssh.write_bytes("/etc/config/shum", uci_p.read_bytes())
            mock_ssh.write_bytes("/etc/nftables.d/shum.nft", nft_res.stdout.encode("utf-8"))
            raise RuntimeError("Simulated mid-deploy failure")

    assert_raises(RuntimeError, _abort_tx)
    assert_false("shum" in mock_ssh.installed)
    assert_false("/etc/nftables.d/shum.nft" in mock_ssh.files)
    assert_false("/etc/config/shum" in mock_ssh.files)
    assert_eq(mock_ssh.files["/etc/config/firewall"], b"config defaults\n\toption input 'REJECT'\n")
    assert_true(sess._active_snapshot is not None and sess._active_snapshot.restored)


def test_t3_18_f2_x_f4_x_f12_presets_json_and_active_udp_fake_swaps(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    pr_res = assert_cmd_ok(ctx.run_cmd([shumctl, "presets", "--json"]))
    pr_json = ctx.artifacts.check_json_syntax(pr_res.stdout)
    fakes = [f.get("name") if isinstance(f, dict) else f for f in pr_json.get("fakes", [])]
    assert_true(len(fakes) >= 21, f"Expected >=21 fakes, got {len(fakes)}")

    sample_fakes = [f for f in ("stun.bin", "stun2.bin", "quic_initial_4pda_to.bin", "tls_clienthello_max_ru.bin") if f in fakes]
    assert_true(len(sample_fakes) >= 3)

    for idx, fake_name in enumerate(sample_fakes):
        preset = "general" if idx % 2 == 0 else "exp"
        uci_p, dirs = _write_temp_shum_env(
            ctx,
            f"t3_18_{idx}",
            preset=preset,
            discord_udp_fake=fake_name,
            game_udp_fake=fake_name,
        )
        assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_p, "apply", "--dry-run"]))
        conf = (dirs["run_dir"] / "nfqws2.conf").read_text(encoding="utf-8")
        assert_true(len(conf.encode("utf-8")) <= MAX_NFQWS2_CONF_BYTES)
        expected_sha = _sha256_file(dirs["bin_dir"] / fake_name)
        assert_eq(_sha256_file(dirs["bin_dir"] / "ACTIVE_DISCORD_UDP.bin"), expected_sha)
        assert_eq(_sha256_file(dirs["bin_dir"] / "ACTIVE_GAME_UDP.bin"), expected_sha)


# ===========================================================================
# Suite Registration (18 Tier 3 Pairwise Tests)
# ===========================================================================

def get_tests() -> list[TestCase]:
    return [
        TestCase("T3-01", 3, "PAIRWISE", "offline", "F1xF3: UCI transport flags x preset compilation parity", test_t3_01_f1_x_f3_uci_transport_options_and_presets),
        TestCase("T3-02", 3, "PAIRWISE", "offline", "F2xF3: nfqws2 ELF + Lua engine x all 22 compiled presets", test_t3_02_f2_x_f3_nfqws2_elf_lua_and_all_22_presets),
        TestCase("T3-03", 3, "PAIRWISE", "offline", "F4xF3xF5: GameFilter x IPSet x ActiveFakes x Presets matrix", test_t3_03_f4_x_f3_x_f5_gamefilter_ipset_fakes_presets),
        TestCase("T3-04", 3, "PAIRWISE", "offline", "F5xF11xF12: Atomic list updates x shumd/shumctl reload", test_t3_04_f5_x_f11_x_f12_atomic_lists_and_reload),
        TestCase("T3-05", 3, "PAIRWISE", "offline", "F6xF11xF13: Disjoint SO_MARK/DESYNC_MARK x fw4 nftables", test_t3_05_f6_x_f11_x_f13_disjoint_marks_and_fw4_isolation),
        TestCase("T3-06", 3, "PAIRWISE", "offline", "F1xF6xF13: Custom telegram_cidrs UCI x fw4 dstnat redirect", test_t3_06_f1_x_f6_x_f13_custom_tg_cidrs_uci_to_fw4_dstnat),
        TestCase("T3-07", 3, "PAIRWISE", "offline", "F7xF8xF9: Explicit ee/dd x MsgSplitter x WsPool domain fronting", test_t3_07_f7_x_f8_x_f9_explicit_ee_dd_msgsplitter_wspool_fronting),
        TestCase("T3-08", 3, "PAIRWISE", "offline", "F6xF8xF9: Transparent dc_idx=0 fallback x MsgSplitter x CfH2Pool", test_t3_08_f6_x_f8_x_f9_transparent_dc0_msgsplitter_and_cf_h2_media),
        TestCase("T3-09", 3, "PAIRWISE", "offline", "F9xF6xF10: CF Worker 429 cooldown x TcpFallback x telemetry", test_t3_09_f9_x_f6_x_f10_cf429_cooldown_tcp_fallback_and_telemetry),
        TestCase("T3-10", 3, "PAIRWISE", "offline", "F6xF7xF10: Transparent TLS passthrough x ee masking x telemetry", test_t3_10_f6_x_f7_x_f10_passthrough_masking_and_telemetry_separation),
        TestCase("T3-11", 3, "PAIRWISE", "offline", "F10xF12xF15: Proxy telemetry/logs x shumctl JSON x rpcd parity", test_t3_11_f10_x_f12_x_f15_telemetry_shumctl_and_rpcd_parity),
        TestCase("T3-12", 3, "PAIRWISE", "offline", "F16xF1xF11: LuCI ES6 JS views x UCI schema x shumd --check", test_t3_12_f16_x_f1_x_f11_luci_js_uci_schema_and_shumd_check),
        TestCase("T3-13", 3, "PAIRWISE", "offline", "F15xF16xF5: LuCI lists.js x rpcd get/save_list x shumctl lists", test_t3_13_f15_x_f16_x_f5_lists_js_rpcd_and_shumctl_lists_validation),
        TestCase("T3-14", 3, "PAIRWISE", "offline", "F14xF13xF11: shum .apk/.ipk x procd init.d x hotplug layout", test_t3_14_f14_x_f13_x_f11_shum_packages_procd_hotplug_layout),
        TestCase("T3-15", 3, "PAIRWISE", "offline", "F14xF15xF16: luci-app-shum .apk/.ipk x rpcd x ES6 JS layout", test_t3_15_f14_x_f15_x_f16_luci_package_rpcd_and_es6_js_layout),
        TestCase("T3-16", 3, "PAIRWISE", "offline", "F11xF12xF13: shumd --check x shumctl doctor x fw4 nft toggles", test_t3_16_f11_x_f12_x_f13_shumd_check_shumctl_doctor_and_nft_toggles),
        TestCase("T3-17", 3, "PAIRWISE", "offline", "F17xF13xF14: RouterSession rollback x real .apk & nft contract", test_t3_17_f17_x_f13_x_f14_router_session_rollback_with_real_apk_and_nft),
        TestCase("T3-18", 3, "PAIRWISE", "offline", "F2xF4xF12: shumctl presets --json x Active UDP Fake swaps", test_t3_18_f2_x_f4_x_f12_presets_json_and_active_udp_fake_swaps),
    ]
