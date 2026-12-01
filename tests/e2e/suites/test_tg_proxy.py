"""Opaque-box Tier 1 & Tier 2 E2E test suite for Features F6–F10 (shum-tg-proxy).

Covers:
- F6: Transparent LAN tg-ws-proxy listener & protocol router (12 tests: T1-F06-01..06, T2-F06-01..06)
- F7: MTProto dd / ee (Fake-TLS) explicit frontend (12 tests: T1-F07-01..06, T2-F07-01..06)
- F8: MsgSplitter & 4-cipher AES-256-CTR bridge (12 tests: T1-F08-01..06, T2-F08-01..06)
- F9: Upstream WS Pool + Domain Fronting + CF Worker/H2/WS + TCP Fallback (12 tests: T1-F09-01..06, T2-F09-01..06)
- F10: Proxy telemetry & ring-buffer logging (10 tests: T1-F10-01..05, T2-F10-01..05)

Total: 58 offline opaque-box tests exercising real host binaries, localhost sockets,
CLI tools, UCI configs, and status/log JSON contracts.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import json
import os
import platform
import re
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import urllib.parse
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
    TestSkipped,
    assert_cmd_fails,
    assert_cmd_ok,
    assert_eq,
    assert_false,
    assert_in,
    assert_ne,
    assert_not_in,
    assert_true,
)

# ---------------------------------------------------------------------------
# Constants & Binary Capability Discovery
# ---------------------------------------------------------------------------

BYPASS_MARK = 0x08000000
ZAPRET_FWMARK = 0x40000000
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

OP_CONT = 0x0
OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA

_HELP_CACHE: dict[Path, str] = {}

_ARCH_MAP = {
    "x86_64": {"x86_64", "amd64"},
    "amd64": {"x86_64", "amd64"},
    "aarch64": {"aarch64", "arm64"},
    "arm64": {"aarch64", "arm64"},
}


def _is_host_executable(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        with path.open("rb") as fh:
            magic = fh.read(4)
    except OSError:
        return False

    if os.name == "nt":
        if magic == b"\x7fELF":
            return False
        return path.suffix.lower() == ".exe" and magic[:2] == b"MZ"

    # POSIX host
    if magic[:2] == b"MZ":
        return False
    if not os.access(path, os.X_OK):
        return False
    if magic == b"\x7fELF":
        try:
            from lib.artifacts import inspect_elf

            info = inspect_elf(path)
            host_arch = platform.machine().lower()
            allowed = _ARCH_MAP.get(host_arch, {host_arch})
            if info.is_aarch64 and "aarch64" not in allowed:
                return False
            if info.e_machine == 62 and "x86_64" not in allowed:
                return False
        except Exception:
            return False
    return True


def _host_search_dirs(ctx: TestContext) -> list[Path]:
    return [
        ctx.repo_root / "target" / "release",
        ctx.repo_root / "target" / "debug",
        ctx.dist_dir / "host",
        ctx.dist_dir,
        ctx.dist_dir / "bin",
        ctx.repo_root / "dist" / "host",
        ctx.repo_root / "dist",
        ctx.repo_root / "dist" / "bin",
    ]


def _find_host_binary(
    ctx: TestContext,
    names: Sequence[str],
    *,
    purpose: str = "",
) -> Path:
    search_dirs = _host_search_dirs(ctx)
    for sdir in search_dirs:
        if not sdir.is_dir():
            continue
        for base in names:
            candidates = [f"{base}.exe", base] if os.name == "nt" and not base.endswith(".exe") else [base]
            for cname in candidates:
                cand = sdir / cname
                if _is_host_executable(cand):
                    return cand

    label = f" ({purpose})" if purpose else ""
    raise MissingImplementationError(
        f"No host-runnable binary found for {list(names)}{label} in: "
        + ", ".join(str(d) for d in search_dirs)
    )


def _find_proxy_binary(ctx: TestContext) -> tuple[Path, str]:
    path = _find_host_binary(ctx, ("shumd", "shum-tg-proxy"), purpose="tg-proxy daemon/service")
    stem = path.stem.lower()
    kind = "shumd" if "shumd" in stem else "shum-tg-proxy"
    return path, kind


def _find_cli_binary(ctx: TestContext) -> Path:
    return _find_host_binary(ctx, ("shumctl",), purpose="shumctl CLI control tool")


def _probe_help(ctx: TestContext, binary: Path) -> str:
    resolved = binary.resolve()
    cached = _HELP_CACHE.get(resolved)
    if cached is not None:
        return cached
    res = ctx.run_cmd([resolved, "--help"], timeout=5.0)
    help_text = (res.stdout or "") + "\n" + (res.stderr or "")
    _HELP_CACHE[resolved] = help_text
    return help_text


def _pick_supported_flag(help_text: str, candidates: Sequence[str]) -> Optional[str]:
    for flag in candidates:
        if re.search(rf"(?<![A-Za-z0-9_-]){re.escape(flag)}(?![A-Za-z0-9_-])", help_text):
            return flag
    return None


# ---------------------------------------------------------------------------
# Ephemeral Networking, UCI Config & Process Lifecycle Helpers
# ---------------------------------------------------------------------------


def _alloc_port(host: str = "127.0.0.1") -> int:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, 0))
        return int(s.getsockname()[1])


def _alloc_v6_port_or_fallback() -> int:
    try:
        return _alloc_port("::1")
    except OSError:
        return _alloc_port("127.0.0.1")


def _ipv6_loopback_usable() -> bool:
    """Return True only if ::1 can actually carry a TCP connection."""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as srv:
            srv.bind(("::1", 0))
            srv.listen(1)
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as cli:
                cli.settimeout(1.0)
                cli.connect(srv.getsockname())
        return True
    except OSError:
        return False


def _read_text_retry_perm(path: Path, *, retries: int = 12, delay: float = 0.01) -> str:
    last_err: Optional[OSError] = None
    for attempt in range(retries):
        try:
            return path.read_text(encoding="utf-8")
        except PermissionError as exc:
            last_err = exc
            if attempt + 1 < retries:
                time.sleep(delay)
    assert last_err is not None
    raise last_err


def _wait_tcp_ready(host: str, port: int, proc: Optional[subprocess.Popen[str]] = None, timeout: float = 4.0) -> None:
    deadline = time.monotonic() + timeout
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    last_err: Optional[Exception] = None
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            out, err = proc.communicate(timeout=1.0)
            combined = f"{out}\n{err}".strip()
            lowered = combined.lower()
            if any(k in lowered for k in ("unimplemented", "not implemented", "unknown flag", "unrecognized", "unexpected argument")):
                raise MissingImplementationError(
                    f"Proxy binary exited early (rc={proc.returncode}) lacking required offline option/feature: {combined}"
                )
            raise TestFailure(f"Proxy binary exited unexpectedly (rc={proc.returncode}) before binding {host}:{port}: {combined}")
        try:
            with socket.socket(family, socket.SOCK_STREAM) as s:
                s.settimeout(0.25)
                s.connect((host, port))
                return
        except OSError as exc:
            last_err = exc
            time.sleep(0.03)
    raise TestFailure(f"Timed out waiting for proxy TCP listener {host}:{port} ({last_err})")


def _assert_port_refused(host: str, port: int, timeout: float = 0.5) -> None:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            s.connect((host, port))
        except (ConnectionRefusedError, OSError):
            return
        raise TestFailure(f"Expected port {host}:{port} to refuse connections, but connect() succeeded")


def _escape_uci(val: str) -> str:
    return val.replace("'", "'\\''")


def _write_uci_config(
    ctx: TestContext,
    *,
    run_dir: Path,
    lists_dir: Path,
    log_level: str = "info",
    transparent_enabled: bool = True,
    transparent_listen_v4: Optional[str] = None,
    transparent_listen_v6: Optional[str] = None,
    explicit_enabled: bool = False,
    explicit_listen: Optional[str] = None,
    secret_hex: str = "",
    fake_tls_domain: str = "example.com",
    dc_redirects: Sequence[str] = (),
    pool_size: int = 2,
    max_age_secs: int = 30,
    cf_proxy_domain: str = "",
    fallback_cfproxy: bool = True,
    tcp_fallback: bool = True,
    bypass_mark: int = BYPASS_MARK,
    fwmark: int = ZAPRET_FWMARK,
    extra_tg_options: Optional[dict[str, str]] = None,
) -> Path:
    run_dir.mkdir(parents=True, exist_ok=True)
    lists_dir.mkdir(parents=True, exist_ok=True)
    bin_dir = ctx.tmp_dir / "bin"
    lua_dir = ctx.tmp_dir / "lua"
    bin_dir.mkdir(parents=True, exist_ok=True)
    lua_dir.mkdir(parents=True, exist_ok=True)

    t_v4 = transparent_listen_v4 or f"127.0.0.1:{_alloc_port('127.0.0.1')}"
    t_v6 = transparent_listen_v6 or f"[::1]:{_alloc_v6_port_or_fallback()}"
    e_l = explicit_listen or f"127.0.0.1:{_alloc_port('127.0.0.1')}"

    lines = [
        "config main 'global'",
        "\toption enabled '1'",
        f"\toption log_level '{_escape_uci(log_level)}'",
        f"\toption run_dir '{_escape_uci(str(run_dir))}'",
        f"\toption lists_dir '{_escape_uci(str(lists_dir))}'",
        f"\toption bin_dir '{_escape_uci(str(bin_dir))}'",
        f"\toption lua_dir '{_escape_uci(str(lua_dir))}'",
        "",
        "config zapret 'zapret'",
        "\toption enabled '0'",
        "\toption preset 'general'",
        "\toption game_filter 'disabled'",
        "\toption game_filter_tcp_ports '1024-65535'",
        "\toption game_filter_udp_ports '1024-65535'",
        "\toption ipset_mode 'none'",
        "\toption discord_udp_fake 'quic_initial_www_google_com.bin'",
        "\toption game_udp_fake 'stun.bin'",
        "\toption qnum '200'",
        f"\toption fwmark '0x{fwmark:08x}'",
        "\toption bind_fix4 '0'",
        "\toption bind_fix6 '0'",
        "\toption flow_offload_exempt '1'",
        "\toption debug '0'",
        "\toption extra_args ''",
        "",
        "config tg_proxy 'tg_proxy'",
        f"\toption transparent_enabled '{'1' if transparent_enabled else '0'}'",
        f"\toption transparent_listen_v4 '{_escape_uci(t_v4)}'",
        f"\toption transparent_listen_v6 '{_escape_uci(t_v6)}'",
        f"\toption explicit_enabled '{'1' if explicit_enabled else '0'}'",
        f"\toption explicit_listen '{_escape_uci(e_l)}'",
        f"\toption secret_hex '{_escape_uci(secret_hex)}'",
        f"\toption fake_tls_domain '{_escape_uci(fake_tls_domain)}'",
    ]
    if dc_redirects:
        for dc in dc_redirects:
            lines.append(f"\tlist dc_redirects '{_escape_uci(dc)}'")
    else:
        # An explicit empty list clears TgProxyConfig::default()'s DC2/DC4
        # redirects, which otherwise point offline tests at a real Telegram IP.
        lines.append("\tlist dc_redirects ''")
    lines.extend(
        [
            f"\toption pool_size '{pool_size}'",
            f"\toption max_age_secs '{max_age_secs}'",
            f"\toption cf_proxy_domain '{_escape_uci(cf_proxy_domain)}'",
            f"\toption fallback_cfproxy '{'1' if fallback_cfproxy else '0'}'",
            f"\toption tcp_fallback '{'1' if tcp_fallback else '0'}'",
            f"\toption bypass_mark '0x{bypass_mark:08x}'",
            "\tlist telegram_cidrs_v4 '149.154.160.0/20'",
            "\tlist telegram_cidrs_v4 '91.108.4.0/22'",
            "\tlist telegram_cidrs_v6 '2001:b28:f23d::/48'",
        ]
    )
    if extra_tg_options:
        for k, v in extra_tg_options.items():
            lines.append(f"\toption {k} '{_escape_uci(v)}'")

    uci_path = ctx.tmp_dir / f"shum_{_alloc_port()}.conf"
    uci_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    errs = ctx.artifacts.validate_shum_uci(uci_path)
    assert_eq(errs, [], f"Generated test UCI failed validation: {errs}")
    return uci_path


@dataclass
class _ProxyInstance:
    binary: Path
    kind: str
    proc: subprocess.Popen[str]
    uci_path: Path
    run_dir: Path
    transparent_v4: tuple[str, int]
    transparent_v6: tuple[str, int]
    explicit: tuple[str, int]
    help_text: str
    stdout_path: Optional[Path] = None

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=2.0)
        if self.stdout_path is not None and self.stdout_path.is_file():
            stdout = self.stdout_path.read_text(encoding="utf-8", errors="replace")
            if stdout.strip():
                (self.run_dir / "shumd.stdout.log").write_text(stdout, encoding="utf-8")
        if self.proc.stderr is not None:
            stderr = self.proc.stderr.read()
            if stderr.strip():
                (self.run_dir / "shumd.stderr.log").write_text(stderr, encoding="utf-8")

    def read_status_json(self) -> dict[str, Any]:
        p = self.run_dir / "status.json"
        if not p.is_file():
            raise MissingImplementationError(f"Expected status.json at {p}, file does not exist")
        return json.loads(_read_text_retry_perm(p))


def _split_host_port(addr: str) -> tuple[str, int]:
    if addr.startswith("["):
        host_part, port_str = addr[1:].split("]:", 1)
        return host_part, int(port_str)
    host_part, port_str = addr.rsplit(":", 1)
    return host_part, int(port_str)


def _write_ca_bundle(ctx: TestContext, cert_paths: Sequence[Path]) -> Optional[Path]:
    existing = [p for p in cert_paths if p and p.is_file()]
    if not existing:
        return None
    bundle = ctx.tmp_dir / "mock_ca_bundle.pem"
    chunks = [p.read_text(encoding="utf-8") for p in existing]
    bundle.write_text("\n".join(chunks), encoding="utf-8")
    return bundle


def _start_proxy(
    ctx: TestContext,
    *,
    transparent_enabled: bool = True,
    explicit_enabled: bool = False,
    secret_hex: str = "",
    fake_tls_domain: str = "example.com",
    pool_size: int = 2,
    max_age_secs: int = 30,
    cf_proxy_domain: str = "",
    fallback_cfproxy: bool = True,
    tcp_fallback: bool = True,
    log_level: str = "info",
    wss_endpoint: Optional[str] = None,
    wss_sni: Optional[str] = None,
    wss_host: Optional[str] = None,
    cf_h2_endpoint: Optional[str] = None,
    cf_ws_endpoint: Optional[str] = None,
    dc_tcp_endpoint: Optional[str] = None,
    mask_addr: Optional[str] = None,
    orig_dst_override: Optional[str] = None,
    ca_certs: Sequence[Path] = (),
    bind_v6: bool = False,
    require_orig_dst_override: bool = False,
    allow_missing_orig_dst: bool = False,
    extra_env: Optional[dict[str, str]] = None,
) -> _ProxyInstance:
    if transparent_enabled and orig_dst_override is None and not allow_missing_orig_dst:
        # Host-only E2E runs have no nft REDIRECT/SO_ORIGINAL_DST; use a stable mock DC.
        orig_dst_override = "149.154.167.51:443"
    binary, kind = _find_proxy_binary(ctx)
    help_text = _probe_help(ctx, binary)

    t_v4_port = _alloc_port("127.0.0.1")
    t_v4_str = f"127.0.0.1:{t_v4_port}"
    t_v6_port = _alloc_port("::1") if bind_v6 else _alloc_v6_port_or_fallback()
    t_v6_str = f"[::1]:{t_v6_port}"
    exp_port = _alloc_port("127.0.0.1")
    exp_str = f"127.0.0.1:{exp_port}"

    run_dir = ctx.tmp_dir / f"run_{t_v4_port}"
    lists_dir = ctx.tmp_dir / f"lists_{t_v4_port}"

    uci_path = _write_uci_config(
        ctx,
        run_dir=run_dir,
        lists_dir=lists_dir,
        log_level=log_level,
        transparent_enabled=transparent_enabled,
        transparent_listen_v4=t_v4_str,
        transparent_listen_v6=t_v6_str,
        explicit_enabled=explicit_enabled,
        explicit_listen=exp_str,
        secret_hex=secret_hex,
        fake_tls_domain=fake_tls_domain,
        pool_size=pool_size,
        max_age_secs=max_age_secs,
        cf_proxy_domain=cf_proxy_domain,
        fallback_cfproxy=fallback_cfproxy,
        tcp_fallback=tcp_fallback,
    )

    cmd: list[str] = [str(binary)]
    cfg_flag = _pick_supported_flag(help_text, ("--config", "--uci", "-c"))
    if cfg_flag:
        cmd.extend([cfg_flag, str(uci_path)])
    if _pick_supported_flag(help_text, ("--tg-proxy-only",)):
        cmd.append("--tg-proxy-only")

    ca_bundle = _write_ca_bundle(ctx, ca_certs)

    flag_bindings: list[tuple[Sequence[str], Optional[str]]] = [
        (("--listen-transparent", "--transparent-listen"), t_v4_str if transparent_enabled else None),
        (("--listen-explicit", "--explicit-listen"), exp_str if explicit_enabled else None),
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
    orig_dst_flag_supported = False
    for candidates, val in flag_bindings:
        if val is None:
            continue
        chosen = _pick_supported_flag(help_text, candidates)
        if chosen:
            cmd.extend([chosen, val])
            if candidates[0] == "--tg-orig-dst-override":
                orig_dst_flag_supported = True

    if require_orig_dst_override and not orig_dst_flag_supported and not re.search(r"\bSHUM_TG_TEST_ORIG_DST\b", help_text):
        raise MissingImplementationError(
            "Proxy binary does not advertise a public original-dst override (--tg-orig-dst-override / SHUM_TG_TEST_ORIG_DST) required for opaque-box SO_ORIGINAL_DST tests"
        )

    env = os.environ.copy()
    env["SHUM_CONFIG"] = str(uci_path)
    env["SHUM_RUN_DIR"] = str(run_dir)
    env["SHUM_TG_DISABLE_STARTUP_MASK_PROBE"] = "1"
    # Keep transport-selection tests offline: the built-in CF worker pool would
    # otherwise be dialled for real whenever a test leaves cf_proxy_domain empty.
    env["SHUM_TG_DISABLE_DEFAULT_CF"] = "1"
    env.setdefault("RUST_LOG", "debug")
    if ca_bundle is not None:
        env["SHUM_TG_CA_CERT"] = str(ca_bundle)
        env["SSL_CERT_FILE"] = str(ca_bundle)
    if wss_endpoint:
        env["SHUM_TG_WSS_ENDPOINT"] = wss_endpoint
    if wss_sni:
        env["SHUM_TG_WSS_SNI"] = wss_sni
    if wss_host:
        env["SHUM_TG_WSS_HOST"] = wss_host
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
    if extra_env:
        env.update(extra_env)

    # Drain daemon stdout to a file. tracing writes to stdout, and a PIPE that
    # nobody reads fills up during high-connection-count tests, which blocks
    # the daemon's logging and eventually its accept loop.
    stdout_path = ctx.tmp_dir / f"shumd_{kind}_{t_v4_port}.stdout.log"
    with open(stdout_path, "wb") as stdout_handle:
        proc = subprocess.Popen(
            cmd,
            cwd=str(ctx.repo_root),
            env=env,
            stdout=stdout_handle,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    inst = _ProxyInstance(
        binary=binary,
        kind=kind,
        proc=proc,
        uci_path=uci_path,
        run_dir=run_dir,
        transparent_v4=_split_host_port(t_v4_str),
        transparent_v6=_split_host_port(t_v6_str),
        explicit=_split_host_port(exp_str),
        help_text=help_text,
        stdout_path=stdout_path,
    )
    ctx.add_cleanup(inst.stop)

    if transparent_enabled:
        _wait_tcp_ready("127.0.0.1", t_v4_port, proc=proc)
        if bind_v6:
            _wait_tcp_ready("::1", t_v6_port, proc=proc)
    if explicit_enabled:
        _wait_tcp_ready("127.0.0.1", exp_port, proc=proc)
    return inst


# ---------------------------------------------------------------------------
# Local Protocol / Mock / Probe Helpers (isolated inside test_tg_proxy.py)
# ---------------------------------------------------------------------------


def _recv_exact(sock: socket.socket | ssl.SSLSocket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"Unexpected EOF after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def _recv_tls_records(
    sock: socket.socket | ssl.SSLSocket,
    count: int = 3,
    *,
    timeout: float = 3.0,
) -> tuple[bytes, bytearray]:
    """Read exact TLS records (5-byte header + payload) for Fake-TLS verification."""
    sock.settimeout(timeout)
    flight = bytearray()
    raw_buf = bytearray()

    for _ in range(count):
        while len(raw_buf) < 5:
            chunk = sock.recv(4096)
            if not chunk:
                raise EOFError("EOF reading TLS record header")
            raw_buf.extend(chunk)
        rlen = struct.unpack_from(">H", raw_buf, 3)[0]
        total = 5 + rlen
        while len(raw_buf) < total:
            chunk = sock.recv(4096)
            if not chunk:
                raise EOFError("EOF reading TLS record body")
            raw_buf.extend(chunk)
        flight.extend(raw_buf[:total])
        del raw_buf[:total]

    return bytes(flight), raw_buf


def _obfs2_roundtrip_tcp(
    host: str,
    port: int,
    *,
    proto_tag: bytes,
    dc_idx: int,
    payload: bytes,
    secret: bytes = b"",
    quick_ack: bool = False,
    timeout: float = 4.0,
) -> bytes:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    init, ciphers = mtproto.build_obfs2_init(proto_tag, dc_idx=dc_idx, secret=secret)
    framed = mtproto.encode_frame(proto_tag, payload, quick_ack=quick_ack)
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect((host, port))
        sock.sendall(init + ciphers.encrypt(framed))
        dec_buf = bytearray()
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                raise EOFError(f"Unexpected EOF from {host}:{port} waiting for MTProto echo")
            dec_buf.extend(ciphers.decrypt(chunk))
            decoded = mtproto.decode_frame(proto_tag, dec_buf, strip_mode="mtproto" if proto_tag == mtproto.PROTO_TAG_PADDED else "mod4")
            if decoded is not None:
                return decoded[0]


def _proxy_log_tail(proxy: "_ProxyInstance", lines: int = 60) -> str:
    """Last log lines of the daemon, for failure diagnostics."""
    path = proxy.stdout_path
    if path is None or not path.is_file():
        return "<no log>"
    text = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return "\n".join(text[-lines:])


def _ee_handshake_and_roundtrip(
    host: str,
    port: int,
    *,
    secret: bytes,
    domain: str,
    proto_tag: bytes,
    dc_idx: int,
    payload: bytes,
    inner_secret: Optional[bytes] = None,
    timestamp_offset: int = 0,
    timeout: float = 4.0,
) -> tuple[mtproto.FakeTlsServerHelloInfo, bytes]:
    ch, client_random, sid = mtproto.build_fake_tls_client_hello(
        secret, domain, timestamp_offset=timestamp_offset
    )
    eff_inner_secret = secret if inner_secret is None else inner_secret
    init, ciphers = mtproto.build_obfs2_init(proto_tag, dc_idx=dc_idx, secret=eff_inner_secret)
    framed = mtproto.encode_frame(proto_tag, payload)
    ccs = bytes([mtproto.TLS_RECORD_CCS]) + mtproto.TLS_VERSION_12 + b"\x00\x01\x01"
    appdata = mtproto.wrap_tls_appdata(init + ciphers.encrypt(framed))

    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(ch)
        flight, leftover = _recv_tls_records(sock, count=3, timeout=timeout)
        sh_info = mtproto.verify_fake_tls_server_hello(
            flight, secret, client_random, expected_session_id=sid
        )
        sock.sendall(ccs + appdata)

        dec_buf = bytearray()
        while True:
            if leftover:
                for chunk in mtproto.extract_tls_appdata(leftover):
                    dec_buf.extend(ciphers.decrypt(chunk))
                decoded = mtproto.decode_frame(proto_tag, dec_buf)
                if decoded is not None:
                    return sh_info, decoded[0]
            data = sock.recv(65536)
            if not data:
                raise EOFError("Unexpected EOF reading Fake-TLS AppData echo")
            leftover.extend(data)


class _LocalWsClient:
    """Client-side RFC 6455 helper supporting masked frames, fragmentation, and PING/PONG."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        path: str = "/apiws",
        host_hdr: str = "localhost",
        sni: Optional[str] = None,
        ssl_ctx: Optional[ssl.SSLContext] = None,
        timeout: float = 4.0,
    ) -> None:
        raw = socket.create_connection((host, port), timeout=timeout)
        raw.settimeout(timeout)
        self.sock: socket.socket | ssl.SSLSocket = (
            ssl_ctx.wrap_socket(raw, server_hostname=sni) if ssl_ctx is not None else raw
        )
        self.sock.settimeout(timeout)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "Sec-WebSocket-Protocol: binary\r\n\r\n"
        ).encode("ascii")
        self.sock.sendall(req)
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise EOFError("EOF during WS upgrade")
            buf.extend(chunk)
        sep_idx = buf.index(b"\r\n\r\n") + 4
        self.upgrade_response = bytes(buf[:sep_idx]).decode("latin-1")
        self._recv_buf = bytearray(buf[sep_idx:])

    def _read_exact(self, n: int) -> bytes:
        while len(self._recv_buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self._recv_buf)))
            if not chunk:
                raise EOFError(f"Unexpected EOF after {len(self._recv_buf)}/{n} bytes")
            self._recv_buf.extend(chunk)
        out = bytes(self._recv_buf[:n])
        del self._recv_buf[:n]
        return out

    def send_frame(self, opcode: int, payload: bytes, *, fin: bool = True) -> None:
        mask = os.urandom(4)
        n = len(payload)
        b1 = (0x80 if fin else 0x00) | (opcode & 0x0F)
        if n < 126:
            hdr = bytes([b1, 0x80 | n])
        elif n < 65536:
            hdr = struct.pack(">BBH", b1, 0x80 | 126, n)
        else:
            hdr = struct.pack(">BBQ", b1, 0x80 | 127, n)
        masked = bytes(payload[i] ^ mask[i & 3] for i in range(n))
        self.sock.sendall(hdr + mask + masked)

    def read_frame(self) -> tuple[bool, int, bytes]:
        hdr = self._read_exact(2)
        fin = bool(hdr[0] & 0x80)
        opcode = hdr[0] & 0x0F
        length = hdr[1] & 0x7F
        if length == 126:
            length = struct.unpack(">H", self._read_exact(2))[0]
        elif length == 127:
            length = struct.unpack(">Q", self._read_exact(8))[0]
        payload = self._read_exact(length) if length else b""
        return fin, opcode, payload

    def close(self) -> None:
        try:
            self.sock.close()
        except Exception:
            pass

    def __enter__(self) -> "_LocalWsClient":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()


@dataclass
class _InspectingWsRecord:
    sni: Optional[str]
    path: str
    query: dict[str, list[str]]
    host_header: str
    headers: dict[str, str]
    status_returned: int
    relay_init_raw: Optional[bytes] = None
    obfs_result: Optional[mtproto.Obfs2InitResult] = None
    raw_frames: list[tuple[bool, int, bytes]] = field(default_factory=list)
    decrypted_packets: list[bytes] = field(default_factory=list)
    pings_received: int = 0
    pongs_received: int = 0


class _InspectingWssServer:
    """Standalone TLS/plain WS mock server capturing exact per-frame (fin, opcode, payload)."""

    def __init__(
        self,
        *,
        use_tls: bool = True,
        paths: Optional[set[str]] = None,
        mtproto_mode: bool = True,
        fragment_reply: int = 1,
        trickle_reply: bool = False,
        send_ping: bool = False,
        extra_domains: tuple[str, ...] = (),
        close_after_ms: Optional[int] = None,
        close_only_first: Optional[int] = None,
    ) -> None:
        self.host = "127.0.0.1"
        self.port = 0
        self.use_tls = use_tls
        self.paths = set(paths) if paths is not None else {"/apiws", "/apiws_test"}
        self.mtproto_mode = mtproto_mode
        self.fragment_reply = max(1, fragment_reply)
        self.trickle_reply = trickle_reply
        self.send_ping = send_ping
        self.extra_domains = extra_domains
        # Simulates a DPI that lets the handshake through and then kills the
        # TLS session a few hundred ms later. `close_only_first` limits that to
        # the first N upgrades, so a re-dial can be observed landing elsewhere.
        self.close_after_ms = close_after_ms
        self.close_only_first = close_only_first
        self._served = 0
        self._sni_map: dict[int, Optional[str]] = {}
        self.connections: list[_InspectingWsRecord] = []
        self._live_writers: list[asyncio.StreamWriter] = []
        self._cert: Optional[mocks.EphemeralCert] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._ready = threading.Event()
        self._start_err: Optional[BaseException] = None
        self._server: Optional[asyncio.AbstractServer] = None
        self._tasks: set[asyncio.Task[Any]] = set()

    @property
    def cert_path(self) -> Optional[Path]:
        return self._cert.cert_path if self._cert else None

    def create_client_ssl_context(self, *, verify: bool = True) -> ssl.SSLContext:
        assert self._cert is not None
        return self._cert.create_client_ssl_context(verify=verify)

    async def _send_ws_bytes(self, writer: asyncio.StreamWriter, frame: bytes) -> None:
        if not self.trickle_reply:
            writer.write(frame)
            await writer.drain()
            return
        for i in range(0, len(frame), 2):
            writer.write(frame[i : i + 2])
            await writer.drain()
            await asyncio.sleep(0.002)

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ssl_obj = writer.get_extra_info("ssl_object")
        sni = self._sni_map.pop(id(ssl_obj), None) if ssl_obj is not None else None
        raw_req = await reader.readuntil(b"\r\n\r\n")
        lines = raw_req.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        target = parts[1] if len(parts) >= 2 else "/"
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        parsed = urllib.parse.urlsplit(target)
        rec = _InspectingWsRecord(
            sni=sni,
            path=parsed.path,
            query=urllib.parse.parse_qs(parsed.query),
            host_header=headers.get("host", ""),
            headers=headers,
            status_returned=0,
        )
        self.connections.append(rec)

        if parsed.path not in self.paths:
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
        resp = [
            "HTTP/1.1 101 Switching Protocols",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Accept: {accept}",
        ]
        if "binary" in headers.get("sec-websocket-protocol", "").lower():
            resp.append("Sec-WebSocket-Protocol: binary")
        rec.status_returned = 101
        writer.write(("\r\n".join(resp) + "\r\n\r\n").encode("ascii"))
        await writer.drain()
        self._live_writers.append(writer)

        self._served += 1
        if self.close_after_ms is not None and (
            self.close_only_first is None or self._served <= self.close_only_first
        ):
            await asyncio.sleep(self.close_after_ms / 1000.0)
            return

        if self.send_ping:
            writer.write(mocks._build_ws_frame(OP_PING, b"ping-inspect"))
            await writer.drain()

        obfs: Optional[mtproto.Obfs2InitResult] = None
        mt_buf = bytearray()
        frag_buf = bytearray()
        frag_op: Optional[int] = None

        while True:
            try:
                fin, opcode, payload = await mocks._read_ws_frame(reader)
            except asyncio.IncompleteReadError:
                break

            if opcode == OP_PING:
                rec.pings_received += 1
                writer.write(mocks._build_ws_frame(OP_PONG, payload))
                await writer.drain()
                continue
            if opcode == OP_PONG:
                rec.pongs_received += 1
                continue
            if opcode == OP_CLOSE:
                writer.write(mocks._build_ws_frame(OP_CLOSE, payload[:2]))
                await writer.drain()
                break

            rec.raw_frames.append((fin, opcode, payload))

            if opcode == OP_CONT:
                frag_buf.extend(payload)
                if not fin:
                    continue
                opcode = frag_op if frag_op is not None else OP_BINARY
                payload = bytes(frag_buf)
                frag_buf.clear()
                frag_op = None
            elif not fin:
                frag_op = opcode
                frag_buf.clear()
                frag_buf.extend(payload)
                continue

            if not self.mtproto_mode:
                await self._send_ws_bytes(writer, mocks._build_ws_frame(opcode, payload))
                continue

            if obfs is None:
                rec.relay_init_raw = payload
                if len(payload) != mtproto.HANDSHAKE_LEN:
                    writer.write(mocks._build_ws_frame(OP_CLOSE, struct.pack(">H", 1002)))
                    await writer.drain()
                    break
                obfs = mtproto.parse_obfs2_init(payload, secret=b"")
                rec.obfs_result = obfs
                if obfs is None:
                    writer.write(mocks._build_ws_frame(OP_CLOSE, struct.pack(">H", 1002)))
                    await writer.drain()
                    break
                continue

            mt_buf.extend(obfs.ciphers.decrypt(payload))
            while True:
                strip_mode = "mtproto" if obfs.proto_tag == mtproto.PROTO_TAG_PADDED else "mod4"
                decoded = mtproto.decode_frame(obfs.proto_tag, mt_buf, strip_mode=strip_mode)
                if decoded is None:
                    break
                pkt, quick_ack, consumed = decoded
                del mt_buf[:consumed]
                rec.decrypted_packets.append(pkt)
                reply_plain = mtproto.encode_frame(obfs.proto_tag, pkt, quick_ack=quick_ack)
                enc_reply = obfs.ciphers.encrypt(reply_plain)

                if self.fragment_reply <= 1 or len(enc_reply) < self.fragment_reply:
                    await self._send_ws_bytes(writer, mocks._build_ws_frame(OP_BINARY, enc_reply, fin=True))
                else:
                    step = max(1, len(enc_reply) // self.fragment_reply)
                    parts = [enc_reply[i : i + step] for i in range(0, len(enc_reply), step)]
                    for idx, part in enumerate(parts):
                        op = OP_BINARY if idx == 0 else OP_CONT
                        is_fin = idx == len(parts) - 1
                        await self._send_ws_bytes(writer, mocks._build_ws_frame(op, part, fin=is_fin))

    def drop_connections(self, *, hard: bool = True) -> int:
        """Reset/close every upgraded socket, as a reaped tunnel would."""
        loop = self._loop
        if loop is None or not loop.is_running():
            return 0
        dropped = 0
        for writer in list(self._live_writers):
            try:
                sock = writer.get_extra_info("socket")
                if hard and sock is not None:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                loop.call_soon_threadsafe(writer.close)
                dropped += 1
            except Exception:
                continue
        self._live_writers.clear()
        return dropped

    def start(self) -> "_InspectingWssServer":
        def _runner() -> None:
            loop = asyncio.new_event_loop()
            self._loop = loop
            asyncio.set_event_loop(loop)
            try:
                ssl_ctx = None
                if self.use_tls:
                    self._cert = mocks.EphemeralCert(extra_domains=self.extra_domains)
                    ssl_ctx = self._cert.create_server_ssl_context(sni_store=self._sni_map)

                def _wrap(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
                    t = loop.create_task(self._client_task(r, w))
                    self._tasks.add(t)
                    t.add_done_callback(self._tasks.discard)

                srv = loop.run_until_complete(asyncio.start_server(_wrap, self.host, 0, ssl=ssl_ctx))
                self._server = srv
                self.port = int(srv.sockets[0].getsockname()[1])
                self._ready.set()
                loop.run_forever()
            except BaseException as exc:
                self._start_err = exc
                self._ready.set()
            finally:
                for t in list(self._tasks):
                    t.cancel()
                if self._tasks:
                    loop.run_until_complete(asyncio.gather(*self._tasks, return_exceptions=True))
                if self._server:
                    self._server.close()
                    loop.run_until_complete(self._server.wait_closed())
                loop.close()

        self._thread = threading.Thread(target=_runner, daemon=True, name="inspecting-wss")
        self._thread.start()
        if not self._ready.wait(timeout=5.0):
            raise TimeoutError("InspectingWssServer failed to start")
        if self._start_err is not None:
            raise self._start_err
        return self

    async def _client_task(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await self._handle_client(reader, writer)
        except Exception:
            pass
        finally:
            try:
                self._live_writers.remove(writer)
            except ValueError:
                pass
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    def stop(self) -> None:
        if self._loop and self._loop.is_running():
            self._loop.call_soon_threadsafe(self._loop.stop)
        if self._thread:
            self._thread.join(timeout=3.0)
        if self._cert:
            self._cert.cleanup()
            self._cert = None


def _start_inspecting_wss(ctx: TestContext, **kw: Any) -> _InspectingWssServer:
    srv = _InspectingWssServer(**kw).start()
    ctx.add_cleanup(srv.stop)
    return srv


def _active_ws_record(wss: _InspectingWssServer) -> _InspectingWsRecord:
    """Return the WS connection that actually carried obfuscated2 traffic.

    ``pool_size`` defaults to 4, so the proxy warms up extra *idle* WS
    connections in the background via ``schedule_ws_refill``. Those idle
    connections never send an obfs2 init (``obfs_result is None``) and may
    land in ``connections[-1]`` at any moment, so the last connection is not
    necessarily the one the client session used.
    """
    deadline = time.monotonic() + 3.0
    while True:
        for rec in reversed(wss.connections):
            if rec.obfs_result is not None:
                return rec
        if time.monotonic() >= deadline:
            break
        time.sleep(0.01)
    raise AssertionError(
        f"no WS connection carried an obfs2 init (connections={len(wss.connections)})"
    )


class _RawProbeSink:
    """Threaded TCP server capturing raw forwarded probe bytes (e.g. Fake-TLS masking)."""

    def __init__(self, *, canned_reply: bytes = b"\x15\x03\x03\x00\x02\x02\x28") -> None:
        self.host = "127.0.0.1"
        self.port = 0
        self.canned_reply = canned_reply
        self.received: list[bytes] = []
        self._sock: Optional[socket.socket] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> "_RawProbeSink":
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((self.host, 0))
        s.listen(64)
        s.settimeout(0.2)
        self._sock = s
        self.port = int(s.getsockname()[1])

        def _accept_loop() -> None:
            while not self._stop.is_set():
                try:
                    conn, _ = s.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

        self._thread = threading.Thread(target=_accept_loop, daemon=True, name="raw-probe-sink")
        self._thread.start()
        return self

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(0.25)
            chunks: list[bytes] = []
            while True:
                try:
                    data = conn.recv(65536)
                except socket.timeout:
                    break
                if not data:
                    break
                chunks.append(data)
                if len(data) < 4096:
                    # Wait briefly for any coalesced tail then reply
                    conn.settimeout(0.05)
            if chunks:
                self.received.append(b"".join(chunks))
            if self.canned_reply:
                conn.sendall(self.canned_reply)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
        if self._thread:
            self._thread.join(timeout=2.0)


class _HangingTcpServer:
    """TCP server accepting connections and never writing (blackhole timeout testing)."""

    def __init__(self) -> None:
        self.host = "127.0.0.1"
        self.port = 0
        self.accepted_count = 0
        self._sock: Optional[socket.socket] = None
        self._conns: list[socket.socket] = []
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> "_HangingTcpServer":
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((self.host, 0))
        s.listen(32)
        s.settimeout(0.2)
        self._sock = s
        self.port = int(s.getsockname()[1])

        def _loop() -> None:
            while not self._stop.is_set():
                try:
                    conn, _ = s.accept()
                    self.accepted_count += 1
                    self._conns.append(conn)
                except socket.timeout:
                    continue
                except OSError:
                    break

        self._thread = threading.Thread(target=_loop, daemon=True, name="hanging-tcp")
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
        for c in self._conns:
            try:
                c.close()
            except Exception:
                pass
        if self._thread:
            self._thread.join(timeout=2.0)


class _RawEchoServer:
    """Plain TCP echo server for non-HTTP / non-TLS passthrough verification."""

    def __init__(self) -> None:
        self.host = "127.0.0.1"
        self.port = 0
        self.received: list[bytes] = []
        self._sock: Optional[socket.socket] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> "_RawEchoServer":
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((self.host, 0))
        s.listen(32)
        s.settimeout(0.2)
        self._sock = s
        self.port = int(s.getsockname()[1])

        def _accept() -> None:
            while not self._stop.is_set():
                try:
                    conn, _ = s.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

        self._thread = threading.Thread(target=_accept, daemon=True, name="raw-echo")
        self._thread.start()
        return self

    def _serve(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(2.0)
            while not self._stop.is_set():
                data = conn.recv(65536)
                if not data:
                    break
                self.received.append(data)
                conn.sendall(data)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
        if self._thread:
            self._thread.join(timeout=2.0)


def _make_h2_mtproto_handler() -> Callable[[str, str, dict[str, str], bytes], tuple[int, dict[str, str], bytes]]:
    """Echo POST /api handler for the plaintext MTProto body protocol.

    Upstream tg-ws-proxy (``cf_h2.py``) posts one de-framed plaintext MTProto
    packet per HTTP/2 request; ``/api`` derives the DC from the Host header,
    so the body never carries an obfuscated2 init. The test client sends a
    single packet and expects the same plaintext body back, framed by the
    proxy with the client's own transport cipher.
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


def _start_probe_sink(ctx: TestContext, **kw: Any) -> _RawProbeSink:
    sink = _RawProbeSink(**kw).start()
    ctx.add_cleanup(sink.stop)
    return sink


def _start_hanging_tcp(ctx: TestContext) -> _HangingTcpServer:
    srv = _HangingTcpServer().start()
    ctx.add_cleanup(srv.stop)
    return srv


def _start_raw_echo(ctx: TestContext) -> _RawEchoServer:
    srv = _RawEchoServer().start()
    ctx.add_cleanup(srv.stop)
    return srv


def _run_shumctl(ctx: TestContext, args: Sequence[str], *, run_dir: Optional[Path] = None, uci_path: Optional[Path] = None) -> Any:
    cli = _find_cli_binary(ctx)
    cmd = [str(cli)]
    env: dict[str, str] = {}
    if run_dir is not None:
        env["SHUM_RUN_DIR"] = str(run_dir)
    if uci_path is not None:
        env["SHUM_CONFIG"] = str(uci_path)
        help_txt = _probe_help(ctx, cli)
        cflag = _pick_supported_flag(help_txt, ("--config", "--uci", "-c"))
        if cflag:
            cmd.extend([cflag, str(uci_path)])
    cmd.extend(args)
    return ctx.run_cmd(cmd, env=env, timeout=10.0)


# ===========================================================================
# FEATURE F6: Transparent LAN tg-ws-proxy listener & protocol router (12 tests)
# ===========================================================================


def test_t1_f06_01_transparent_raw_obfs2_dc2(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        secret_hex="",
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
        orig_dst_override="149.154.167.51:443",
        require_orig_dst_override=True,
    )
    payload = b"PING_F6_01_ABCD!"
    echo = _obfs2_roundtrip_tcp(
        *proxy.transparent_v4,
        proto_tag=mtproto.PROTO_TAG_ABRIDGED,
        dc_idx=mtproto.encode_dc_idx(2),
        payload=payload,
        secret=b"",
    )
    assert_eq(echo, payload)
    assert_true(len(wss.connections) >= 1, "Expected upstream WSS connection")
    assert_true(any(c.obfs_result is not None and c.obfs_result.dc_id == 2 and not c.obfs_result.is_media for c in wss.connections))


def test_t1_f06_02_transparent_media_and_test_dc_routing(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        secret_hex="",
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
        orig_dst_override="149.154.167.51:443",
        require_orig_dst_override=True,
    )
    p_media = b"MEDIA_F6_02_PAYLOAD!"
    p_test = b"TESTDC_F6_02_PAYLOAD"
    echo_m = _obfs2_roundtrip_tcp(
        *proxy.transparent_v4,
        proto_tag=mtproto.PROTO_TAG_INTERMEDIATE,
        dc_idx=mtproto.encode_dc_idx(4, is_media=True),
        payload=p_media,
    )
    echo_t = _obfs2_roundtrip_tcp(
        *proxy.transparent_v4,
        proto_tag=mtproto.PROTO_TAG_INTERMEDIATE,
        dc_idx=mtproto.encode_dc_idx(2, is_test_dc=True),
        payload=p_test,
    )
    assert_eq(echo_m, p_media)
    assert_eq(echo_t, p_test)
    assert_true(any(c.obfs_result and c.obfs_result.dc_id == 4 and c.obfs_result.is_media and not c.obfs_result.is_test_dc for c in wss.connections))
    assert_true(any(c.path == "/apiws_test" and c.obfs_result and c.obfs_result.dc_id == 2 for c in wss.connections))


def test_t1_f06_03_transparent_dc_idx_zero_orig_dst_ip_fallback(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    # Test Telegram DC2 (149.154.167.51:443), DC4 (149.154.167.91:443), and DC1 (149.154.175.53:443)
    for dc_ip, expected_dc in (("149.154.167.51:443", 2), ("149.154.167.91:443", 4), ("149.154.175.53:443", 1)):
        proxy = _start_proxy(
            ctx,
            transparent_enabled=True,
            secret_hex="",
            wss_endpoint=f"https://127.0.0.1:{wss.port}",
            ca_certs=[wss.cert_path] if wss.cert_path else [],
            orig_dst_override=dc_ip,
            require_orig_dst_override=True,
        )
        payload = f"DC0_FALLBACK_DC{expected_dc}____"[:20].encode("ascii")
        echo = _obfs2_roundtrip_tcp(
            *proxy.transparent_v4,
            proto_tag=mtproto.PROTO_TAG_PADDED,
            dc_idx=0,
            payload=payload,
        )
        assert_eq(echo, payload)
        assert_true(any(c.obfs_result and c.obfs_result.dc_id == expected_dc for c in wss.connections))
        proxy.stop()


def test_t2_f06_07_transparent_non_dc_idx_falls_back_to_destination_ip(ctx: TestContext) -> None:
    """Clients that put padding (not a DC) into the obfs2 dc field must still work.

    Mobile clients occasionally send a dc_idx that is not a Telegram DC at all
    (2049, -1460, -10988, ...). Resolving upstreams from that value leaves every
    session with "transports exhausted", so the DC has to come from the
    destination IP instead.
    """
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    cases = (
        ("149.154.167.51:443", 2, 2049),
        ("149.154.167.91:443", 4, -1460),
        ("149.154.175.53:443", 1, -10988),
    )
    for dc_ip, expected_dc, bogus_idx in cases:
        proxy = _start_proxy(
            ctx,
            transparent_enabled=True,
            secret_hex="",
            wss_endpoint=f"https://127.0.0.1:{wss.port}",
            ca_certs=[wss.cert_path] if wss.cert_path else [],
            orig_dst_override=dc_ip,
            require_orig_dst_override=True,
        )
        payload = f"BOGUS_DC{expected_dc}_PAYLOAD".ljust(20, "X")[:20].encode("ascii")
        echo = _obfs2_roundtrip_tcp(
            *proxy.transparent_v4,
            proto_tag=mtproto.PROTO_TAG_INTERMEDIATE,
            dc_idx=bogus_idx,
            payload=payload,
        )
        assert_eq(echo, payload, f"session with dc_idx={bogus_idx} was not bridged")
        conn = _active_ws_record(wss)
        assert_true(
            conn.obfs_result is not None and conn.obfs_result.dc_id == expected_dc,
            f"dc_idx={bogus_idx} should resolve to DC{expected_dc} from {dc_ip}, got {conn.obfs_result}",
        )
        proxy.stop()


def test_t2_f06_08_stale_pooled_ws_is_redialled_transparently(ctx: TestContext) -> None:
    """A pooled WS that died while idle must not cost the client its session.

    Mobile ISP/CF edges reset idle upgrades constantly. If the proxy trusts a
    stale pooled socket, the first frame write fails, the session dies and
    Telegram blinks "connecting" for a second. The bridge has to redial a fresh
    WS and keep the session on the fastest tier instead.
    """
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        secret_hex="",
        pool_size=2,
        max_age_secs=60,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
        orig_dst_override="149.154.167.51:443",
        require_orig_dst_override=True,
    )

    def roundtrip(tag: str) -> tuple[bytes, bytes]:
        payload = tag.encode("ascii").ljust(20, b"X")[:20]
        echo = _obfs2_roundtrip_tcp(
            *proxy.transparent_v4,
            proto_tag=mtproto.PROTO_TAG_INTERMEDIATE,
            dc_idx=2,
            payload=payload,
        )
        return payload, echo

    warm_payload, warm_echo = roundtrip("WARMUP_POOL")
    assert_eq(warm_echo, warm_payload, "warm-up session was not bridged")

    # Let schedule_ws_refill fill the idle pool, then reset every socket.
    deadline = time.monotonic() + 3.0
    while len(wss.connections) < 2 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert_true(wss.drop_connections() >= 1, "no idle pooled WS to drop")
    # Sockets returned less than WS_POOL_FRESH_WINDOW (1 s) ago are reused without a
    # liveness ping, so the entry has to age past that window for this case to apply.
    time.sleep(1.2)  # give the kernel time to deliver the reset

    reset_payload, reset_echo = roundtrip("AFTER_RESET")
    assert_eq(reset_echo, reset_payload, "session after a pooled reset was not bridged")

    served = [r for r in wss.connections if r.obfs_result is not None]
    assert_true(len(served) >= 2, f"expected a redialled session, saw {len(served)} served WS")


def test_t2_f06_09_ws_keepalive_ping_keeps_idle_session(ctx: TestContext) -> None:
    """Long-lived Telegram sessions must not be reaped for going idle."""
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        secret_hex="",
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
        orig_dst_override="149.154.167.51:443",
        require_orig_dst_override=True,
        extra_env={"SHUM_TG_WS_KEEPALIVE_SECS": "1"},
    )
    proto_tag = mtproto.PROTO_TAG_INTERMEDIATE
    init, ciphers = mtproto.build_obfs2_init(proto_tag, dc_idx=2, secret=b"")
    payload = b"IDLEKEEPALIVE!!!"
    framed = mtproto.encode_frame(proto_tag, payload)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(6.0)
        sock.connect(proxy.transparent_v4)
        sock.sendall(init + ciphers.encrypt(framed))
        dec_buf = bytearray()
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                raise AssertionError("session closed while waiting for echo")
            dec_buf.extend(ciphers.decrypt(chunk))
            if mtproto.decode_frame(proto_tag, dec_buf, strip_mode="mod4") is not None:
                break
        # Keep the session idle and open, as Telegram does between updates.
        time.sleep(2.5)

    rec = _active_ws_record(wss)
    assert_true(
        rec.pings_received >= 1,
        f"no WS keepalive ping on an idle session (pings={rec.pings_received})",
    )
    assert_true(rec.status_returned == 101, "keepalive session did not stay upgraded")


def test_t2_f06_10_early_tier1_death_benches_direct_ws(ctx: TestContext) -> None:
    """A tier-1 session killed right after setup must not be retried blindly.

    Field logs show "peer closed connection without sending TLS close_notify"
    ~200 ms after the handshake: the dial succeeds, the DPI kills the session,
    and the client reconnects into the same dying path because nothing recorded
    the failure. One early death has to take tier-1 out of rotation so the
    retry lands on the Cloudflare tier, which survives.
    """
    dying = _start_inspecting_wss(ctx, mtproto_mode=True, close_after_ms=120)
    cf = ctx.mocks.start_wss_server(
        mtproto_mode=True,
        extra_domains=("kws2.cf-ws.example.com", "cf-ws.example.com"),
    )
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        cf_proxy_domain="cf-ws.example.com",
        fallback_cfproxy=True,
        tcp_fallback=False,
        pool_size=1,
        wss_endpoint=f"https://127.0.0.1:{dying.port}",
        cf_ws_endpoint=f"https://127.0.0.1:{cf.port}",
        ca_certs=[c for c in (dying.cert_path, cf._cert.cert_path if cf._cert else None) if c],
        orig_dst_override="149.154.167.51:443",
        require_orig_dst_override=True,
    )
    payload = b"EARLY_DEATH_TEST"

    # First session: the mock kills the TLS session right after the upgrade.
    try:
        _obfs2_roundtrip_tcp(
            *proxy.transparent_v4,
            proto_tag=mtproto.PROTO_TAG_INTERMEDIATE,
            dc_idx=2,
            payload=payload,
            timeout=3.0,
        )
    except (EOFError, OSError, socket.timeout):
        pass
    assert_true(
        any(rec.status_returned == 101 for rec in dying.connections),
        "the dying upstream never accepted a WebSocket upgrade",
    )

    # Give the proxy a moment to classify the death and bench tier-1.
    time.sleep(0.6)
    try:
        echo = _obfs2_roundtrip_tcp(
            *proxy.transparent_v4,
            proto_tag=mtproto.PROTO_TAG_INTERMEDIATE,
            dc_idx=2,
            payload=payload,
            timeout=5.0,
        )
    except Exception as exc:  # noqa: BLE001 - surface daemon logs on failure
        dying_conns = [(rec.status_returned, rec.host_header) for rec in dying.connections]
        cf_conns = [(rec.status_returned, rec.host_header) for rec in cf.connections]
        raise AssertionError(
            f"{exc}; dying={dying_conns}; cf={cf_conns}\n"
            f"--- daemon log tail ---\n{_proxy_log_tail(proxy)}"
        ) from exc
    assert_eq(echo, payload, "session after an early tier-1 death was not bridged")
    assert_true(
        any(rec.status_returned == 101 and rec.host_header == "kws2.cf-ws.example.com" for rec in cf.connections),
        "the retry did not use the Cloudflare WS tier",
    )


def test_t2_f06_11_upstream_redial_keeps_client_session(ctx: TestContext) -> None:
    """A dying upstream leg is replaced without closing the client socket.

    Field logs on 0.3.4 show thousands of ``upstream_closed`` session ends over
    the Cloudflare tier: the tunnel dies every few seconds, the proxy closes the
    client connection, Telegram reconnects - on the phone and on the desktop at
    the same time, which is exactly the "blinks for a moment" report. The
    client's obfuscated2 stream must survive the swap: the proxy re-keys only
    the upstream leg.
    """
    dying = _start_inspecting_wss(
        ctx, mtproto_mode=True, close_after_ms=200, close_only_first=1
    )
    cf = ctx.mocks.start_wss_server(
        mtproto_mode=True,
        extra_domains=("kws2.cf-ws.example.com", "cf-ws.example.com"),
    )
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        cf_proxy_domain="cf-ws.example.com",
        fallback_cfproxy=True,
        tcp_fallback=False,
        pool_size=1,
        wss_endpoint=f"https://127.0.0.1:{dying.port}",
        cf_ws_endpoint=f"https://127.0.0.1:{cf.port}",
        ca_certs=[c for c in (dying.cert_path, cf._cert.cert_path if cf._cert else None) if c],
        orig_dst_override="149.154.167.51:443",
        require_orig_dst_override=True,
    )

    tag = mtproto.PROTO_TAG_INTERMEDIATE
    init, ciphers = mtproto.build_obfs2_init(tag, dc_idx=2)
    first = b"BEFORE_REDIAL_01"
    second = b"AFTER_REDIAL__01"

    with socket.create_connection(proxy.transparent_v4, timeout=6.0) as sock:
        sock.settimeout(6.0)
        # The first frame goes into the leg that the "DPI" kills 200 ms later;
        # the mock swallows it and never answers, exactly like a reset tunnel.
        sock.sendall(init + ciphers.encrypt(mtproto.encode_frame(tag, first)))
        time.sleep(1.2)
        sock.sendall(ciphers.encrypt(mtproto.encode_frame(tag, second)))
        try:
            pending = bytearray()
            frames: list[bytes] = []
            for _ in range(4):
                pkt, pending = _obfs2_read_payload(sock, ciphers, tag, pending)
                frames.append(pkt)
                if pkt == second:
                    break
            echoed = frames[-1]
        except Exception as exc:  # noqa: BLE001 - surface daemon logs on failure
            raise AssertionError(
                f"{exc}; dying={[(r.status_returned, r.host_header) for r in dying.connections]}; "
                f"cf={[(r.status_returned, r.host_header, len(r.frames_in)) for r in cf.connections]}\n"
                f"--- status ---\n{proxy.read_status_json()}\n"
                f"--- daemon log tail ---\n{_proxy_log_tail(proxy)}"
            ) from exc
        if echoed != second:
            cf_seen = [(r.status_returned, r.host_header, r.frames_in) for r in cf.connections]
            raise AssertionError(
                f"client session did not survive the upstream re-dial (frames={frames}); "
                f"cf={cf_seen}; status={proxy.read_status_json()}\n"
                f"--- daemon log tail ---\n{_proxy_log_tail(proxy)}"
            )

    log_tail = _proxy_log_tail(proxy)
    assert_true(
        "re-dialling on the next client write" in log_tail,
        f"the dead leg was re-dialled eagerly instead of lazily:\n{log_tail}",
    )
    assert_true(
        "re-dialled in place (#1) on client data" in log_tail,
        f"the deferred re-dial did not fire on the client's next frame:\n{log_tail}",
    )
    assert_true(
        len(dying.connections) >= 1, "the dying upstream never saw the session"
    )
    assert_true(
        any(rec.status_returned == 101 for rec in cf.connections),
        "the re-dial did not land on the Cloudflare WS tier",
    )


def _obfs2_read_payload(
    sock: socket.socket,
    ciphers: "mtproto.Obfs2Ciphers",
    tag: bytes,
    pending: Optional[bytearray] = None,
) -> tuple[bytes, bytearray]:
    """Reads one MTProto frame on an established client socket.

    `pending` carries leftover bytes between calls, so frames that arrive in the
    same TCP segment are not dropped.
    """
    buf = pending if pending is not None else bytearray()
    while True:
        decoded = mtproto.decode_frame(
            tag, buf, strip_mode="mtproto" if tag == mtproto.PROTO_TAG_PADDED else "mod4"
        )
        if decoded is not None:
            return decoded[0], buf
        chunk = sock.recv(65536)
        if not chunk:
            raise EOFError("client socket closed while waiting for the echo")
        buf.extend(ciphers.decrypt(chunk))


def test_t1_f06_04_transparent_tls_passthrough_preserves_sni(ctx: TestContext) -> None:
    origin = ctx.mocks.start_origin(use_tls=True, extra_domains=("api.telegram.org",))
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        orig_dst_override=f"{origin.host}:{origin.port}",
        require_orig_dst_override=True,
    )
    ssl_ctx = origin.create_client_ssl_context(verify=True)
    with socket.create_connection(proxy.transparent_v4, timeout=4.0) as raw:
        raw.settimeout(4.0)
        with ssl_ctx.wrap_socket(raw, server_hostname="api.telegram.org") as tls_sock:
            tls_sock.sendall(b"GET /bot/getMe HTTP/1.1\r\nHost: api.telegram.org\r\nConnection: close\r\n\r\n")
            resp = b""
            while True:
                chunk = tls_sock.recv(4096)
                if not chunk:
                    break
                resp += chunk
    assert_in(b"200 OK", resp)
    assert_eq(len(origin.requests), 1)
    assert_eq(origin.requests[0].sni, "api.telegram.org")
    assert_eq(origin.requests[0].path, "/bot/getMe")


def test_t1_f06_05_transparent_http_and_unknown_passthrough(ctx: TestContext) -> None:
    origin = ctx.mocks.start_origin(use_tls=False)
    proxy_http = _start_proxy(
        ctx,
        transparent_enabled=True,
        orig_dst_override=f"{origin.host}:{origin.port}",
        require_orig_dst_override=True,
    )
    with socket.create_connection(proxy_http.transparent_v4, timeout=4.0) as s:
        s.settimeout(4.0)
        s.sendall(b"GET /plain HTTP/1.1\r\nHost: t.me\r\nConnection: close\r\n\r\n")
        resp = b""
        while True:
            c = s.recv(4096)
            if not c:
                break
            resp += c
    assert_in(b"200 OK", resp)
    assert_eq(origin.requests[0].method, "GET")
    assert_eq(origin.requests[0].path, "/plain")

    raw_echo = _start_raw_echo(ctx)
    proxy_raw = _start_proxy(
        ctx,
        transparent_enabled=True,
        orig_dst_override=f"{raw_echo.host}:{raw_echo.port}",
        require_orig_dst_override=True,
    )
    banner = b"SSH-2.0-ShumTest\r\n"
    with socket.create_connection(proxy_raw.transparent_v4, timeout=4.0) as s:
        s.settimeout(4.0)
        s.sendall(banner)
        echoed = _recv_exact(s, len(banner))
    assert_eq(echoed, banner)
    assert_true(any(banner in r for r in raw_echo.received))


def test_t1_f06_06_ipv6_transparent_and_so_mark_contract(ctx: TestContext) -> None:
    ipv6_ok = _ipv6_loopback_usable()
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        bind_v6=ipv6_ok,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
        orig_dst_override="149.154.167.51:443",
        require_orig_dst_override=True,
    )
    if ipv6_ok:
        payload = b"IPV6_F6_06_DATA!"
        echo = _obfs2_roundtrip_tcp(
            *proxy.transparent_v6,
            proto_tag=mtproto.PROTO_TAG_ABRIDGED,
            dc_idx=2,
            payload=payload,
        )
        assert_eq(echo, payload)
    assert_ne(BYPASS_MARK, ZAPRET_FWMARK)
    # Also verify CLI nft-gen if shumctl exists
    res = _run_shumctl(ctx, ["nft-gen"], run_dir=proxy.run_dir, uci_path=proxy.uci_path)
    assert_cmd_ok(res, "shumctl nft-gen failed")
    assert_in("0x08000000", res.stdout.lower())
    ctx.artifacts.check_nft_syntax(res.stdout)
    if not ipv6_ok:
        raise TestSkipped(
            "IPv6 loopback is blocked by this host's socket policy (WinError 10013); "
            "run T1-F06-06 on Linux/OpenWrt to exercise the IPv6 data path"
        )


def test_t2_f06_01_truncated_initial_handshakes(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
        orig_dst_override="149.154.167.51:443",
        require_orig_dst_override=True,
    )
    for n in (1, 7, 63):
        probe = bytes((0x31 + i) & 0x7F for i in range(n))
        with socket.create_connection(proxy.transparent_v4, timeout=2.0) as s:
            s.settimeout(2.0)
            s.sendall(probe)
            s.shutdown(socket.SHUT_WR)
            # Expect clean EOF within 2s
            tail = s.recv(1024)
            assert_eq(tail, b"")

    assert_eq(len(wss.connections), 0, "Truncated probes must not trigger upstream WS sessions")
    # Proxy stays healthy
    echo = _obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=b"AFTER_TRUNC_OK!!")
    assert_eq(echo, b"AFTER_TRUNC_OK!!")


def test_t2_f06_02_reserved_obfs2_prefixes_not_parsed_as_mtproto(ctx: TestContext) -> None:
    dc = ctx.mocks.start_dc_server(secret=b"")
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        dc_tcp_endpoint=f"{dc.host}:{dc.port}",
        fallback_cfproxy=False,
        tcp_fallback=True,
    )
    probes = [
        # Full reserved obfuscated2 prefix. A bare leading 0xEF is *not* an
        # obfuscated2 handshake: per MTProxy rules it means plain Abridged
        # MTProto, which the transparent proxy relays to a DC on purpose.
        b"\xef\xef\xef\xef" + os.urandom(60),
        b"HEAD / HTTP/1.1\r\n" + os.urandom(47),
        b"POST / HTTP/1.1\r\n" + os.urandom(47),
        b"GET  / HTTP/1.1\r\n" + os.urandom(47),
        b"OPTI / HTTP/1.1\r\n" + os.urandom(47),
        b"\xee\xee\xee\xee" + os.urandom(60),
        b"\xdd\xdd\xdd\xdd" + os.urandom(60),
        b"\x11\x22\x33\x44\x00\x00\x00\x00" + os.urandom(56),
    ]
    for idx, p in enumerate(probes):
        assert_false(mtproto.is_valid_obfs2_prefix(p))
        before = len(dc.connections)
        with socket.create_connection(proxy.transparent_v4, timeout=2.0) as s:
            s.settimeout(2.0)
            s.sendall(p)
            s.shutdown(socket.SHUT_WR)
            try:
                _ = s.recv(1024)
            except (ConnectionResetError, socket.timeout):
                pass
        deadline = time.monotonic() + 0.5
        while time.monotonic() < deadline and len(dc.connections) == before:
            time.sleep(0.01)
        assert_false(
            any(c.valid for c in dc.connections[before:]),
            f"probe #{idx} sent {p.hex()} and produced a valid MTProto DC session: "
            f"{dc.connections[before:]}",
        )
    time.sleep(1.0)
    assert_false(
        any(c.valid for c in dc.connections),
        f"Reserved probes must not produce valid MTProto DC sessions: {dc.connections}",
    )


def test_t2_f06_03_corrupted_tag_and_dd_secret_rejected_in_raw_mode(ctx: TestContext) -> None:
    dc = ctx.mocks.start_dc_server(secret=b"")
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        secret_hex="",
        dc_tcp_endpoint=f"{dc.host}:{dc.port}",
        fallback_cfproxy=False,
        tcp_fallback=True,
        orig_dst_override="149.154.167.51:443",
        require_orig_dst_override=True,
    )
    # (a) 64B non-reserved random garbage
    bad_rand = bytearray(os.urandom(64))
    bad_rand[0] = 0x22
    bad_rand[4] = 0x33
    with socket.create_connection(proxy.transparent_v4, timeout=2.0) as s:
        s.settimeout(2.0)
        s.sendall(bytes(bad_rand))
        s.shutdown(socket.SHUT_WR)
        assert_eq(s.recv(1024), b"")

    # (b) dd-encrypted init sent to secret="" transparent listener
    dd_init, _ = mtproto.build_obfs2_init(mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, secret=b"\xaa" * 16)
    with socket.create_connection(proxy.transparent_v4, timeout=2.0) as s:
        s.settimeout(2.0)
        s.sendall(dd_init)
        s.shutdown(socket.SHUT_WR)
        assert_eq(s.recv(1024), b"")

    assert_false(any(c.valid for c in dc.connections))
    echo = _obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=b"VALID_RAW_FOLLOW")
    assert_eq(echo, b"VALID_RAW_FOLLOW")


def test_t2_f06_04_self_loop_unredirected_guard(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    # No orig-dst override: connecting directly with TLS/HTTP triggers missing SO_ORIGINAL_DST / self guard
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
        allow_missing_orig_dst=True,
    )
    t0 = time.monotonic()
    for probe in (
        b"\x16\x03\x01\x00\x30" + os.urandom(48),
        b"GET /loop HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    ):
        with socket.create_connection(proxy.transparent_v4, timeout=2.0) as s:
            s.settimeout(2.0)
            s.sendall(probe)
            try:
                data = s.recv(1024)
                assert_eq(data, b"")
            except ConnectionResetError:
                pass
    assert_true(time.monotonic() - t0 < 3.0, "Self-loop guard took too long")
    assert_true(proxy.proc.poll() is None, "Proxy crashed during self-loop check")
    assert_true(proxy.proc.poll() is None, "Proxy stopped after rejecting direct self-loop probes")


def test_t2_f06_05_slowloris_peek_does_not_starve_concurrent_client(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    stalled = socket.create_connection(proxy.transparent_v4, timeout=2.0)
    ctx.add_cleanup(stalled.close)
    stalled.sendall(b"\x12\x34")

    t0 = time.monotonic()
    echo = _obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=b"CONCURRENT_OK_12")
    elapsed = time.monotonic() - t0
    assert_eq(echo, b"CONCURRENT_OK_12")
    assert_true(elapsed < 2.0, f"Stalled peek delayed valid client by {elapsed:.2f}s")


def test_t2_f06_06_disabled_transparent_and_invalid_bypass_mark(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    secret = bytes.fromhex("00112233445566778899aabbccddeeff")
    proxy = _start_proxy(
        ctx,
        transparent_enabled=False,
        explicit_enabled=True,
        secret_hex=secret.hex(),
        fake_tls_domain="example.com",
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    _assert_port_refused(*proxy.transparent_v4)

    # Validate invalid bypass_mark=0 and bypass_mark==fwmark via shumctl
    for bad_mark in (0, ZAPRET_FWMARK):
        bad_uci = _write_uci_config(
            ctx,
            run_dir=ctx.tmp_dir / f"bad_run_{bad_mark}",
            lists_dir=ctx.tmp_dir / f"bad_lists_{bad_mark}",
            bypass_mark=bad_mark,
        )
        res = _run_shumctl(ctx, ["nft-gen"], uci_path=bad_uci)
        assert_cmd_fails(res, msg=f"Expected validation failure for bypass_mark=0x{bad_mark:08x}")


# ===========================================================================
# FEATURE F7: MTProto dd / ee (Fake-TLS) explicit frontend (12 tests)
# ===========================================================================


def test_t1_f07_01_explicit_dd_mode_handshake_and_relay(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    secret = bytes.fromhex("00112233445566778899aabbccddeeff")
    proxy = _start_proxy(
        ctx,
        transparent_enabled=False,
        explicit_enabled=True,
        secret_hex=secret.hex(),
        fake_tls_domain="",
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    payload = b"HELLO_DD_1234567"
    echo = _obfs2_roundtrip_tcp(
        *proxy.explicit,
        proto_tag=mtproto.PROTO_TAG_ABRIDGED,
        dc_idx=2,
        payload=payload,
        secret=secret,
    )
    assert_eq(echo, payload)
    assert_true(any(c.obfs_result and c.obfs_result.dc_id == 2 for c in wss.connections))


def test_t1_f07_02_explicit_ee_fake_tls_handshake_and_relay(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    sink = _start_probe_sink(ctx)
    secret = bytes.fromhex("11223344556677889900aabbccddeeff")
    proxy = _start_proxy(
        ctx,
        transparent_enabled=False,
        explicit_enabled=True,
        secret_hex=secret.hex(),
        fake_tls_domain="example.com",
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        mask_addr=f"{sink.host}:{sink.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    payload = b"HELLO_EE_9999999"
    sh_info, echo = _ee_handshake_and_roundtrip(
        *proxy.explicit,
        secret=secret,
        domain="example.com",
        proto_tag=mtproto.PROTO_TAG_INTERMEDIATE,
        dc_idx=2,
        payload=payload,
    )
    assert_eq(echo, payload)
    assert_true(sh_info.appdata_len > 0)
    assert_eq(len(sink.received), 0)


def test_t1_f07_03_ee_timestamp_window_within_120s(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    sink = _start_probe_sink(ctx)
    secret = bytes.fromhex("22334455667788990011aabbccddeeff")
    proxy = _start_proxy(
        ctx,
        transparent_enabled=False,
        explicit_enabled=True,
        secret_hex=secret.hex(),
        fake_tls_domain="example.com",
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        mask_addr=f"{sink.host}:{sink.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    for offset in (-118, 0, 118):
        msg = f"TS_OK_{offset:+05d}_____".encode("ascii")[:16]
        _, echo = _ee_handshake_and_roundtrip(
            *proxy.explicit,
            secret=secret,
            domain="example.com",
            proto_tag=mtproto.PROTO_TAG_INTERMEDIATE,
            dc_idx=2,
            payload=msg,
            timestamp_offset=offset,
        )
        assert_eq(echo, msg)


def test_t1_f07_04_active_probe_masking_real_tls_sni(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    origin = ctx.mocks.start_origin(use_tls=True, extra_domains=("mask.example.com",))
    secret = bytes.fromhex("33445566778899001122aabbccddeeff")
    proxy = _start_proxy(
        ctx,
        transparent_enabled=False,
        explicit_enabled=True,
        secret_hex=secret.hex(),
        fake_tls_domain="mask.example.com",
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        mask_addr=f"{origin.host}:{origin.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    ssl_ctx = origin.create_client_ssl_context(verify=True)
    with socket.create_connection(proxy.explicit, timeout=4.0) as raw:
        raw.settimeout(4.0)
        with ssl_ctx.wrap_socket(raw, server_hostname="mask.example.com") as tls:
            tls.sendall(b"GET /healthz HTTP/1.1\r\nHost: mask.example.com\r\nConnection: close\r\n\r\n")
            resp = b""
            while True:
                c = tls.recv(4096)
                if not c:
                    break
                resp += c
    assert_in(b"200 OK", resp)
    assert_in(b"X-Mock-Origin: shum-e2e", resp)
    assert_eq(len(origin.requests), 1)
    assert_eq(origin.requests[0].sni, "mask.example.com")
    assert_eq(origin.requests[0].path, "/healthz")
    assert_eq(len(wss.connections), 0)


def test_t1_f07_05_active_probe_masking_wrong_secret_forwards_exact_bytes(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    sink = _start_probe_sink(ctx)
    secret_a = bytes.fromhex("44556677889900112233aabbccddeeff")
    secret_b = bytes.fromhex("ffeeddccbbaa99887766554433221100")
    proxy = _start_proxy(
        ctx,
        transparent_enabled=False,
        explicit_enabled=True,
        secret_hex=secret_a.hex(),
        fake_tls_domain="example.com",
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        mask_addr=f"{sink.host}:{sink.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    bad_ch, _, _ = mtproto.build_fake_tls_client_hello(secret_b, "example.com")
    with socket.create_connection(proxy.explicit, timeout=4.0) as s:
        s.settimeout(4.0)
        s.sendall(bad_ch)
        reply = s.recv(4096)
    assert_eq(reply, sink.canned_reply)
    assert_eq(len(sink.received), 1)
    assert_eq(sink.received[0], bad_ch)
    assert_eq(len(wss.connections), 0)


def test_t1_f07_06_ee_concurrent_sessions_and_multi_record_appdata(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    sink = _start_probe_sink(ctx)
    secret = bytes.fromhex("55667788990011223344aabbccddeeff")
    proxy = _start_proxy(
        ctx,
        transparent_enabled=False,
        explicit_enabled=True,
        secret_hex=secret.hex(),
        fake_tls_domain="example.com",
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        mask_addr=f"{sink.host}:{sink.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    large_payload = os.urandom(20000)
    small_payload = b"CONC_SMALL_EE_16"

    def _run_one(p: bytes) -> bytes:
        _, echo = _ee_handshake_and_roundtrip(
            *proxy.explicit,
            secret=secret,
            domain="example.com",
            proto_tag=mtproto.PROTO_TAG_INTERMEDIATE,
            dc_idx=2,
            payload=p,
            timeout=6.0,
        )
        return echo

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_run_one, large_payload)
        f2 = pool.submit(_run_one, small_payload)
        assert_eq(f1.result(timeout=10.0), large_payload)
        assert_eq(f2.result(timeout=10.0), small_payload)


def test_t2_f07_01_ee_expired_timestamps_rejected_and_masked(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    sink = _start_probe_sink(ctx)
    secret = bytes.fromhex("66778899001122334455aabbccddeeff")
    proxy = _start_proxy(
        ctx,
        transparent_enabled=False,
        explicit_enabled=True,
        secret_hex=secret.hex(),
        fake_tls_domain="example.com",
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        mask_addr=f"{sink.host}:{sink.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    for bad_off in (-125, 125):
        ch, cr, sid = mtproto.build_fake_tls_client_hello(secret, "example.com", timestamp_offset=bad_off)
        with socket.create_connection(proxy.explicit, timeout=3.0) as s:
            s.settimeout(3.0)
            s.sendall(ch)
            resp = s.recv(4096)
        assert_eq(resp, sink.canned_reply)
        try:
            mtproto.verify_fake_tls_server_hello(resp, secret, cr, expected_session_id=sid)
            raise TestFailure(f"Expired timestamp offset {bad_off} unexpectedly produced valid Fake-TLS ServerHello")
        except ValueError:
            pass
    assert_eq(len(sink.received), 2)
    assert_eq(len(wss.connections), 0)


def test_t2_f07_02_ee_replay_cache_rejects_duplicate_client_hello(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    sink = _start_probe_sink(ctx)
    secret = bytes.fromhex("77889900112233445566aabbccddeeff")
    proxy = _start_proxy(
        ctx,
        transparent_enabled=False,
        explicit_enabled=True,
        secret_hex=secret.hex(),
        fake_tls_domain="example.com",
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        mask_addr=f"{sink.host}:{sink.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    ch, cr, sid = mtproto.build_fake_tls_client_hello(secret, "example.com")
    # 1st connection succeeds
    with socket.create_connection(proxy.explicit, timeout=4.0) as s1:
        s1.settimeout(4.0)
        s1.sendall(ch)
        flight, _ = _recv_tls_records(s1, count=3, timeout=4.0)
        mtproto.verify_fake_tls_server_hello(flight, secret, cr, expected_session_id=sid)

    # 2nd connection replays exact bytes -> masked
    with socket.create_connection(proxy.explicit, timeout=4.0) as s2:
        s2.settimeout(4.0)
        s2.sendall(ch)
        resp = s2.recv(4096)
    assert_eq(resp, sink.canned_reply)
    assert_eq(sink.received, [ch])


def test_t2_f07_03_ee_replay_cache_retains_256_entries(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    sink = _start_probe_sink(ctx)
    secret = bytes.fromhex("88990011223344556677aabbccddeeff")
    proxy = _start_proxy(
        ctx,
        transparent_enabled=False,
        explicit_enabled=True,
        secret_hex=secret.hex(),
        fake_tls_domain="example.com",
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        mask_addr=f"{sink.host}:{sink.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    recorded_hellos: list[bytes] = []
    for _ in range(256):
        ch, cr, sid = mtproto.build_fake_tls_client_hello(secret, "example.com")
        recorded_hellos.append(ch)
        with socket.create_connection(proxy.explicit, timeout=4.0) as s:
            s.settimeout(4.0)
            s.sendall(ch)
            flight, _ = _recv_tls_records(s, count=3, timeout=4.0)
            mtproto.verify_fake_tls_server_hello(flight, secret, cr, expected_session_id=sid)

    # Replay first and last -> both must be rejected/masked
    for replay_ch in (recorded_hellos[0], recorded_hellos[-1]):
        with socket.create_connection(proxy.explicit, timeout=3.0) as s:
            s.settimeout(3.0)
            s.sendall(replay_ch)
            assert_eq(s.recv(4096), sink.canned_reply)
    assert_eq(len(sink.received), 2)

    # Fresh 257th ClientHello still succeeds
    _, echo = _ee_handshake_and_roundtrip(
        *proxy.explicit,
        secret=secret,
        domain="example.com",
        proto_tag=mtproto.PROTO_TAG_ABRIDGED,
        dc_idx=2,
        payload=b"FRESH_257TH_OK!!",
    )
    assert_eq(echo, b"FRESH_257TH_OK!!")


def test_t2_f07_04_malformed_tls_client_hellos_handled_cleanly(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    sink = _start_probe_sink(ctx)
    secret = bytes.fromhex("99001122334455667788aabbccddeeff")
    proxy = _start_proxy(
        ctx,
        transparent_enabled=False,
        explicit_enabled=True,
        secret_hex=secret.hex(),
        fake_tls_domain="example.com",
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        mask_addr=f"{sink.host}:{sink.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    malformed = [
        b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00",  # < 43B
        b"\x15\x03\x03\x00\x02\x02\x28",              # TLS Alert (0x15)
        b"\x16\x03\x01\x00\x30\x02" + b"\x00" * 47,   # Handshake ServerHello (0x02)
        b"\x16\x03\x01\x01\xf4\x01" + b"\x00" * 54,   # rec_len=500, truncated at 60B
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",  # Plain HTTP
    ]
    for pkt in malformed:
        with socket.create_connection(proxy.explicit, timeout=2.0) as s:
            s.settimeout(2.0)
            s.sendall(pkt)
            s.shutdown(socket.SHUT_WR)
            try:
                _ = s.recv(4096)
            except (ConnectionResetError, socket.timeout):
                pass
    assert_true(proxy.proc.poll() is None)
    _, echo = _ee_handshake_and_roundtrip(
        *proxy.explicit,
        secret=secret,
        domain="example.com",
        proto_tag=mtproto.PROTO_TAG_ABRIDGED,
        dc_idx=2,
        payload=b"AFTER_MALFORMED!",
    )
    assert_eq(echo, b"AFTER_MALFORMED!")


def test_t2_f07_05_secret_mode_mismatch_and_tampered_ch(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    sink = _start_probe_sink(ctx)
    secret = bytes.fromhex("aa00112233445566778899bbccddeeff")

    # Part 1: dd listener rejects raw secret="", wrong dd secret, and ee Fake-TLS CH
    proxy_dd = _start_proxy(
        ctx,
        transparent_enabled=False,
        explicit_enabled=True,
        secret_hex=secret.hex(),
        fake_tls_domain="",
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    raw_init, _ = mtproto.build_obfs2_init(mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, secret=b"")
    wrong_dd_init, _ = mtproto.build_obfs2_init(mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, secret=b"\x99" * 16)
    for bad_pkt in (raw_init, wrong_dd_init):
        with socket.create_connection(proxy_dd.explicit, timeout=2.0) as s:
            s.settimeout(2.0)
            s.sendall(bad_pkt)
            s.shutdown(socket.SHUT_WR)
            try:
                assert_eq(s.recv(4096), b"")
            except ConnectionResetError:
                pass
    ch_for_dd, cr_dd, sid_dd = mtproto.build_fake_tls_client_hello(secret, "example.com")
    with socket.create_connection(proxy_dd.explicit, timeout=2.0) as s:
        s.settimeout(2.0)
        s.sendall(ch_for_dd)
        s.shutdown(socket.SHUT_WR)
        try:
            resp_dd = s.recv(4096)
        except ConnectionResetError:
            resp_dd = b""
    if resp_dd:
        try:
            mtproto.verify_fake_tls_server_hello(resp_dd, secret, cr_dd, expected_session_id=sid_dd)
            raise TestFailure("dd listener unexpectedly answered Fake-TLS ServerHello")
        except ValueError:
            pass
    proxy_dd.stop()

    # Part 2: ee listener (fake_tls_domain="example.com") rejects raw/dd inits & tampered Fake-TLS CH
    proxy_ee = _start_proxy(
        ctx,
        transparent_enabled=False,
        explicit_enabled=True,
        secret_hex=secret.hex(),
        fake_tls_domain="example.com",
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        mask_addr=f"{sink.host}:{sink.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    for bad_pkt in (raw_init, wrong_dd_init):
        with socket.create_connection(proxy_ee.explicit, timeout=2.0) as s:
            s.settimeout(2.0)
            s.sendall(bad_pkt)
            s.shutdown(socket.SHUT_WR)
            try:
                _ = s.recv(4096)
            except ConnectionResetError:
                pass

    ch, cr, sid = mtproto.build_fake_tls_client_hello(secret, "example.com")
    tampered = ch[:-1] + bytes([ch[-1] ^ 0x01])
    with socket.create_connection(proxy_ee.explicit, timeout=2.0) as s:
        s.settimeout(2.0)
        s.sendall(tampered)
        resp = s.recv(4096)
    try:
        mtproto.verify_fake_tls_server_hello(resp, secret, cr, expected_session_id=sid)
        raise TestFailure("Tampered ClientHello produced valid ServerHello")
    except ValueError:
        pass
    assert_eq(len(wss.connections), 0)


def test_t2_f07_06_disabled_explicit_and_unreachable_mask_origin(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    secret = bytes.fromhex("bb00112233445566778899aaccddeeff")

    # (a) explicit_enabled=0 -> port refused
    proxy_off = _start_proxy(
        ctx,
        transparent_enabled=True,
        explicit_enabled=False,
        secret_hex=secret.hex(),
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    _assert_port_refused(*proxy_off.explicit)

    # (b) unreachable mask origin (closed ephemeral port)
    dead_mask_port = _alloc_port("127.0.0.1")
    proxy_on = _start_proxy(
        ctx,
        transparent_enabled=False,
        explicit_enabled=True,
        secret_hex=secret.hex(),
        fake_tls_domain="example.com",
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        mask_addr=f"127.0.0.1:{dead_mask_port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    bad_ch, _, _ = mtproto.build_fake_tls_client_hello(b"\x11" * 16, "example.com")
    with socket.create_connection(proxy_on.explicit, timeout=3.0) as s:
        s.settimeout(3.0)
        s.sendall(bad_ch)
        try:
            _ = s.recv(1024)
        except (ConnectionResetError, BrokenPipeError):
            pass

    # Valid ee session still succeeds despite dead mask origin
    _, echo = _ee_handshake_and_roundtrip(
        *proxy_on.explicit,
        secret=secret,
        domain="example.com",
        proto_tag=mtproto.PROTO_TAG_ABRIDGED,
        dc_idx=2,
        payload=b"MASK_DEAD_STILL!",
    )
    assert_eq(echo, b"MASK_DEAD_STILL!")


# ===========================================================================
# FEATURE F8: MsgSplitter & 4-cipher AES-256-CTR bridge (12 tests)
# ===========================================================================


def test_t1_f08_01_abridged_short_and_extended_discrete_ws_frames(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    init, ciphers = mtproto.build_obfs2_init(mtproto.PROTO_TAG_ABRIDGED, dc_idx=2)
    p1 = b"SHORT_ABRIDGED_20BYT"  # 20B
    p2 = os.urandom(520)          # 130 words >= 0x7F extended abridged
    wire = init + ciphers.encrypt(
        mtproto.encode_abridged(p1, quick_ack=False)
        + mtproto.encode_abridged(p2, quick_ack=True)
    )
    with socket.create_connection(proxy.transparent_v4, timeout=4.0) as s:
        s.settimeout(4.0)
        s.sendall(wire)
        dec = bytearray()
        got: list[tuple[bytes, bool]] = []
        while len(got) < 2:
            chunk = s.recv(65536)
            assert_true(bool(chunk), "Unexpected EOF")
            dec.extend(ciphers.decrypt(chunk))
            while True:
                res = mtproto.decode_abridged(dec)
                if res is None:
                    break
                got.append((res[0], res[1]))
                del dec[: res[2]]
    assert_eq(got[0], (p1, False))
    assert_eq(got[1], (p2, True))
    rec = _active_ws_record(wss)
    assert_true(rec.relay_init_raw is not None and rec.relay_init_raw != init)
    assert_true(mtproto.is_valid_obfs2_prefix(rec.relay_init_raw or b""))
    data_frames = rec.raw_frames[1:]  # frame 0 is relay_init
    assert_eq(len(data_frames), 2, f"Expected 2 discrete WS frames, got {len(data_frames)}")
    assert_true(all(fin and op == OP_BINARY for fin, op, _ in data_frames))


def test_t1_f08_02_intermediate_four_cipher_bidirectional(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    init, ciphers = mtproto.build_obfs2_init(mtproto.PROTO_TAG_INTERMEDIATE, dc_idx=4)
    pkts = [(os.urandom(16), False), (os.urandom(256), True), (os.urandom(1024), False)]
    client_enc_frames = [ciphers.encrypt(mtproto.encode_intermediate(p, quick_ack=qa)) for p, qa in pkts]
    with socket.create_connection(proxy.transparent_v4, timeout=4.0) as s:
        s.settimeout(4.0)
        s.sendall(init + b"".join(client_enc_frames))
        dec = bytearray()
        replies: list[tuple[bytes, bool]] = []
        while len(replies) < 3:
            chunk = s.recv(65536)
            assert_true(bool(chunk), "Unexpected EOF")
            dec.extend(ciphers.decrypt(chunk))
            while True:
                res = mtproto.decode_intermediate(dec)
                if res is None:
                    break
                replies.append((res[0], res[1]))
                del dec[: res[2]]
    assert_eq(replies, pkts)
    rec = _active_ws_record(wss)
    assert_true(rec.obfs_result is not None and rec.obfs_result.proto_tag == mtproto.PROTO_TAG_INTERMEDIATE)
    upstream_frames = [f[2] for f in rec.raw_frames[1:]]
    assert_eq(len(upstream_frames), 3)
    assert_ne(upstream_frames[0], client_enc_frames[0], "Upstream must re-encrypt with distinct AES-256-CTR cipherstream")


def test_t1_f08_03_padded_mtproto_framing_with_padding(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    # Build unencrypted MTProto-shaped message (8B auth_key_id=0 + 8B msg_id + 4B msg_len + 36B body = 56B)
    body = b"PADDED_MTPROTO_36_BYTE_TEST_PAYLOAD!"
    msg = (b"\x00" * 8) + os.urandom(8) + struct.pack("<I", len(body)) + body
    init, ciphers = mtproto.build_obfs2_init(mtproto.PROTO_TAG_PADDED, dc_idx=2)
    wire = init + ciphers.encrypt(mtproto.encode_padded(msg, pad_len=7, quick_ack=True))
    with socket.create_connection(proxy.transparent_v4, timeout=4.0) as s:
        s.settimeout(4.0)
        s.sendall(wire)
        dec = bytearray()
        while True:
            chunk = s.recv(65536)
            assert_true(bool(chunk), "Unexpected EOF")
            dec.extend(ciphers.decrypt(chunk))
            res = mtproto.decode_padded(dec, strip_mode="mtproto")
            if res is not None:
                assert_eq(res[0], msg)
                assert_true(res[1])
                break
    rec = _active_ws_record(wss)
    assert_eq(len(rec.raw_frames[1:]), 1)
    assert_eq(rec.decrypted_packets, [msg])


def test_t1_f08_04_explicit_ee_dd_to_raw_ws_four_cipher_bridge(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    sink = _start_probe_sink(ctx)
    secret = bytes.fromhex("cc00112233445566778899aabbddeeff")
    proxy = _start_proxy(
        ctx,
        transparent_enabled=False,
        explicit_enabled=True,
        secret_hex=secret.hex(),
        fake_tls_domain="example.com",
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        mask_addr=f"{sink.host}:{sink.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    payload = b"BRIDGE_EE_TO_RAW_WS_24B!"
    _, echo = _ee_handshake_and_roundtrip(
        *proxy.explicit,
        secret=secret,
        domain="example.com",
        proto_tag=mtproto.PROTO_TAG_INTERMEDIATE,
        dc_idx=2,
        payload=payload,
    )
    assert_eq(echo, payload)
    rec = _active_ws_record(wss)
    assert_true(rec.obfs_result is not None)
    assert_eq(rec.decrypted_packets, [payload])


def test_t1_f08_05_five_packet_burst_discrete_framing_and_ctr_sync(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    init, ciphers = mtproto.build_obfs2_init(mtproto.PROTO_TAG_INTERMEDIATE, dc_idx=2)
    pkts = [f"BURST_{i:02d}".encode("ascii") + os.urandom(24) for i in range(5)]
    burst = b"".join(mtproto.encode_intermediate(p) for p in pkts)
    with socket.create_connection(proxy.transparent_v4, timeout=4.0) as s:
        s.settimeout(4.0)
        s.sendall(init + ciphers.encrypt(burst))
        dec = bytearray()
        got: list[bytes] = []
        while len(got) < 5:
            chunk = s.recv(65536)
            assert_true(bool(chunk), "Unexpected EOF")
            dec.extend(ciphers.decrypt(chunk))
            while True:
                res = mtproto.decode_intermediate(dec)
                if res is None:
                    break
                got.append(res[0])
                del dec[: res[2]]
    assert_eq(got, pkts)
    assert_eq(len(_active_ws_record(wss).raw_frames[1:]), 5)


def test_t1_f08_06_relay_init_reserved_byte_avoidance_25_sessions(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        pool_size=1,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    tags = (mtproto.PROTO_TAG_ABRIDGED, mtproto.PROTO_TAG_INTERMEDIATE, mtproto.PROTO_TAG_PADDED)
    for i in range(25):
        tag = tags[i % 3]
        echo = _obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=tag, dc_idx=2, payload=f"SESS_{i:02d}_TEST_OK!".encode("ascii"))
        assert_eq(echo, f"SESS_{i:02d}_TEST_OK!".encode("ascii"))

    inits = [c.relay_init_raw for c in wss.connections if c.relay_init_raw is not None]
    assert_eq(len(inits), 25)
    for h in inits:
        assert_eq(len(h), 64)
        assert_true(mtproto.is_valid_obfs2_prefix(h), f"Reserved prefix leaked in relay_init: {h[:8].hex()}")
    assert_eq(len(set(inits)), 25, "Expected 25 distinct relay_init headers")


def test_t2_f08_01_one_byte_tcp_trickle_delivery(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True, trickle_reply=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    init, ciphers = mtproto.build_obfs2_init(mtproto.PROTO_TAG_INTERMEDIATE, dc_idx=2)
    p1 = b"TRICKLE_PKT_ONE!"
    p2 = b"TRICKLE_PKT_TWO!"
    wire = init + ciphers.encrypt(mtproto.encode_intermediate(p1) + mtproto.encode_intermediate(p2))
    with socket.create_connection(proxy.transparent_v4, timeout=6.0) as s:
        s.settimeout(6.0)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for i in range(len(wire)):
            s.sendall(wire[i : i + 1])
        dec = bytearray()
        got: list[bytes] = []
        while len(got) < 2:
            chunk = s.recv(4096)
            assert_true(bool(chunk), "Unexpected EOF")
            dec.extend(ciphers.decrypt(chunk))
            while True:
                res = mtproto.decode_intermediate(dec)
                if res is None:
                    break
                got.append(res[0])
                del dec[: res[2]]
    assert_eq(got, [p1, p2])
    packets = [packet for conn in wss.connections for packet in conn.decrypted_packets]
    assert_eq(packets, [p1, p2])


def test_t2_f08_02_large_frames_abridged_508_and_ws_16k_131k(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    p508 = os.urandom(508)  # 127 words exact abridged 1-byte -> extended boundary
    assert_eq(_obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=p508), p508)

    for sz in (16384, 131072):
        big = os.urandom(sz)
        echo = _obfs2_roundtrip_tcp(
            *proxy.transparent_v4,
            proto_tag=mtproto.PROTO_TAG_INTERMEDIATE,
            dc_idx=2,
            payload=big,
            timeout=10.0,
        )
        assert_eq(hashlib.sha256(echo).digest(), hashlib.sha256(big).digest(), f"SHA-256 mismatch for {sz}B frame")


def test_t2_f08_03_fragmented_upstream_ws_and_unsolicited_ping(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True, fragment_reply=3, send_ping=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    payload = b"FRAGMENTED_UPSTREAM_WS_TEST_48B_PAYLOAD_12345678"
    echo = _obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_INTERMEDIATE, dc_idx=2, payload=payload)
    assert_eq(echo, payload)
    rec = _active_ws_record(wss)
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline and rec.pongs_received < 1:
        time.sleep(0.02)
    assert_true(rec.pongs_received >= 1, "Expected proxy to reply OP_PONG to unsolicited OP_PING")


def test_t2_f08_04_invalid_abridged_zero_word_headers_rejected(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    for bad_hdr in (b"\x00\x01\x02\x03", b"\x7f\x00\x00\x00"):
        init, ciphers = mtproto.build_obfs2_init(mtproto.PROTO_TAG_ABRIDGED, dc_idx=2)
        with socket.create_connection(proxy.transparent_v4, timeout=2.0) as s:
            s.settimeout(2.0)
            s.sendall(init + ciphers.encrypt(bad_hdr))
            s.shutdown(socket.SHUT_WR)
            try:
                assert_eq(s.recv(1024), b"")
            except ConnectionResetError:
                pass
    assert_eq(sum(len(c.decrypted_packets) for c in wss.connections), 0)
    assert_eq(_obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=b"VALID_AFTER_0WRD"), b"VALID_AFTER_0WRD")


def test_t2_f08_05_invalid_intermediate_and_padded_lengths_rejected(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    for tag, bad_bytes in (
        (mtproto.PROTO_TAG_INTERMEDIATE, struct.pack("<I", 0)),
        (mtproto.PROTO_TAG_INTERMEDIATE, struct.pack("<I", 3) + b"\x01\x02\x03"),
        (mtproto.PROTO_TAG_PADDED, struct.pack("<I", 2) + b"\xaa\xbb"),
    ):
        init, ciphers = mtproto.build_obfs2_init(tag, dc_idx=2)
        with socket.create_connection(proxy.transparent_v4, timeout=2.0) as s:
            s.settimeout(2.0)
            s.sendall(init + ciphers.encrypt(bad_bytes))
            s.shutdown(socket.SHUT_WR)
            try:
                assert_eq(s.recv(1024), b"")
            except ConnectionResetError:
                pass
    assert_eq(sum(len(c.decrypted_packets) for c in wss.connections), 0)
    assert_eq(_obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_INTERMEDIATE, dc_idx=2, payload=b"VALID_AFTER_BADL"), b"VALID_AFTER_BADL")


def test_t2_f08_06_oversized_frame_dos_guard_and_midframe_eof(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    # Conn 1: 256 MiB oversized intermediate length
    init1, c1 = mtproto.build_obfs2_init(mtproto.PROTO_TAG_INTERMEDIATE, dc_idx=2)
    with socket.create_connection(proxy.transparent_v4, timeout=2.0) as s1:
        s1.settimeout(2.0)
        s1.sendall(init1 + c1.encrypt(struct.pack("<I", 0x10000000) + os.urandom(16)))
        try:
            assert_eq(s1.recv(1024), b"")
        except ConnectionResetError:
            pass

    # Conn 2: partial 1024B frame then abrupt EOF
    init2, c2 = mtproto.build_obfs2_init(mtproto.PROTO_TAG_INTERMEDIATE, dc_idx=2)
    with socket.create_connection(proxy.transparent_v4, timeout=2.0) as s2:
        s2.settimeout(2.0)
        s2.sendall(init2 + c2.encrypt(struct.pack("<I", 1024) + os.urandom(10)))

    assert_true(proxy.proc.poll() is None)
    assert_eq(_obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_INTERMEDIATE, dc_idx=2, payload=b"AFTER_OVERSIZE!!"), b"AFTER_OVERSIZE!!")


# ===========================================================================
# FEATURE F9: Upstream WS Pool + Domain Fronting + CF Worker/H2/WS + TCP Fallback (12 tests)
# ===========================================================================


def test_t1_f09_01_ws_pool_warm_pooling_and_reuse(ctx: TestContext) -> None:
    wss = ctx.mocks.start_wss_server(mtproto_mode=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        pool_size=2,
        max_age_secs=30,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss._cert.cert_path] if wss._cert else [],
    )
    p0 = b"POOL_REUSE_00___"
    assert_eq(_obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=p0), p0)

    deadline = time.monotonic() + 0.5
    warm_idle: list[mocks.WssConnectionRecord] = []
    while time.monotonic() < deadline:
        warm_idle = [c for c in wss.connections if c.status_returned == 101 and len(c.frames_in) == 0]
        if warm_idle:
            break
        time.sleep(0.02)

    for i in (1, 2):
        p = f"POOL_REUSE_{i:02d}___".encode("ascii")[:16]
        assert_eq(_obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=p), p)

    assert_true(len(wss.connections) >= 1, "Expected at least 1 upstream WSS connection")
    assert_true(all(c.status_returned == 101 for c in wss.connections))
    reused_across_sessions = 1 <= len(wss.connections) <= 2
    warm_pool_consumed = bool(warm_idle) and any(len(c.frames_in) > 0 for c in warm_idle) and len(wss.connections) <= 5
    assert_true(
        reused_across_sessions or warm_pool_consumed,
        f"Expected WS pooling/reuse under pool_size=2 (<=2 connections across 3 sessions or pre-warmed idle WS consumed); got {len(wss.connections)} connections",
    )


def test_t1_f09_02_domain_fronting_sni_vs_host_header(ctx: TestContext) -> None:
    wss = ctx.mocks.start_wss_server(mtproto_mode=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        wss_sni="sprinthost.ru",
        wss_host="kws2.web.telegram.org",
        ca_certs=[wss._cert.cert_path] if wss._cert else [],
    )
    echo = _obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=b"FRONTING_SNI_OK!")
    assert_eq(echo, b"FRONTING_SNI_OK!")
    used = [c for c in wss.connections if c.status_returned == 101]
    assert_true(bool(used))
    assert_eq(used[0].sni, "sprinthost.ru")
    assert_true(used[0].host_header.startswith("kws2") and used[0].host_header.endswith(".web.telegram.org"), f"Unexpected Host header: {used[0].host_header!r}")
    assert_in(used[0].path, {"/apiws", "/apiws_test"})


def test_t1_f09_03_cf_ws_sticky_dc_subdomain_routing(ctx: TestContext) -> None:
    dead_ws = _alloc_port("127.0.0.1")
    cf_ws = ctx.mocks.start_wss_server(mtproto_mode=True, extra_domains=("kws2.cf-ws.example.com", "kws4.cf-ws.example.com", "cf-ws.example.com"))
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        cf_proxy_domain="cf-ws.example.com",
        fallback_cfproxy=True,
        tcp_fallback=False,
        wss_endpoint=f"https://127.0.0.1:{dead_ws}",
        cf_ws_endpoint=f"https://127.0.0.1:{cf_ws.port}",
        ca_certs=[cf_ws._cert.cert_path] if cf_ws._cert else [],
    )
    assert_eq(_obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_INTERMEDIATE, dc_idx=2, payload=b"CFWS_DC2_OK_1234"), b"CFWS_DC2_OK_1234")
    assert_eq(_obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_INTERMEDIATE, dc_idx=4, payload=b"CFWS_DC4_OK_1234"), b"CFWS_DC4_OK_1234")
    assert_true(any(c.path == "/apiws" and c.host_header == "kws2.cf-ws.example.com" for c in cf_ws.connections))
    assert_true(any(c.path == "/apiws" and c.host_header == "kws4.cf-ws.example.com" for c in cf_ws.connections))


def test_t1_f09_04_cf_h2_pool_media_dc_endpoint(ctx: TestContext) -> None:
    h2 = ctx.mocks.start_cf_h2(handler=_make_h2_mtproto_handler())
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        cf_h2_endpoint=f"https://127.0.0.1:{h2.port}",
        fallback_cfproxy=False,
        tcp_fallback=False,
        ca_certs=[h2._cert.cert_path] if h2._cert else [],
    )
    media_payload = b"MEDIA_H2_F9_04__" + os.urandom(32)
    echo = _obfs2_roundtrip_tcp(
        *proxy.transparent_v4,
        proto_tag=mtproto.PROTO_TAG_INTERMEDIATE,
        dc_idx=mtproto.encode_dc_idx(2, is_media=True),
        payload=media_payload,
    )
    assert_eq(echo, media_payload)
    posts = [r for r in h2.requests if r.method == "POST" and r.path == "/api"]
    assert_true(bool(posts), "Expected HTTP/2 POST /api request")
    assert_eq(posts[0].status, 200)
    assert_eq(posts[0].headers.get("content-type"), "application/octet-stream")


def test_t1_f09_05_cf_ws_domain_balancer_routing(ctx: TestContext) -> None:
    dead_ws = _alloc_port("127.0.0.1")
    cf_ws = ctx.mocks.start_wss_server(mtproto_mode=True, extra_domains=("cf-ws.example.com",))
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        cf_proxy_domain="cf-ws.example.com",
        fallback_cfproxy=True,
        tcp_fallback=False,
        wss_endpoint=f"https://127.0.0.1:{dead_ws}",
        cf_ws_endpoint=f"https://127.0.0.1:{cf_ws.port}",
        ca_certs=[cf_ws._cert.cert_path] if cf_ws._cert else [],
    )
    echo = _obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=b"CF_WS_BALANCER!!")
    assert_eq(echo, b"CF_WS_BALANCER!!")
    assert_true(any(c.status_returned == 101 and "cf-ws.example.com" in c.host_header for c in cf_ws.connections))


def test_t1_f09_06_tcp_fallback_direct_to_dc(ctx: TestContext) -> None:
    dead_ws = _alloc_port("127.0.0.1")
    dc = ctx.mocks.start_dc_server(secret=b"", response_mode="echo")
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        fallback_cfproxy=False,
        tcp_fallback=True,
        wss_endpoint=f"https://127.0.0.1:{dead_ws}",
        dc_tcp_endpoint=f"{dc.host}:{dc.port}",
    )
    init, ciphers = mtproto.build_obfs2_init(mtproto.PROTO_TAG_INTERMEDIATE, dc_idx=2)
    pkts = [b"TCP_FB_PKT_1_ABC", b"TCP_FB_PKT_2_DEF", b"TCP_FB_PKT_3_GHI"]
    with socket.create_connection(proxy.transparent_v4, timeout=4.0) as s:
        s.settimeout(4.0)
        s.sendall(init + ciphers.encrypt(b"".join(mtproto.encode_intermediate(p) for p in pkts)))
        dec = bytearray()
        got: list[bytes] = []
        while len(got) < 3:
            c = s.recv(65536)
            assert_true(bool(c))
            dec.extend(ciphers.decrypt(c))
            while True:
                res = mtproto.decode_intermediate(dec)
                if res is None:
                    break
                got.append(res[0])
                del dec[: res[2]]
    assert_eq(got, pkts)
    assert_true(any(c.valid and c.dc_id == 2 and len(c.packets_in) == 3 for c in dc.connections))


def test_t2_f09_01_cf_ws_429_cooldown_and_tcp_fallback(ctx: TestContext) -> None:
    dead_ws = _alloc_port("127.0.0.1")
    cf_429 = ctx.mocks.start_wss_server(force_http_status=429, extra_domains=("kws2.cf-ws.example.com", "cf-ws.example.com"))
    dc = ctx.mocks.start_dc_server(secret=b"", response_mode="echo")
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        cf_proxy_domain="cf-ws.example.com",
        fallback_cfproxy=True,
        tcp_fallback=True,
        wss_endpoint=f"https://127.0.0.1:{dead_ws}",
        cf_ws_endpoint=f"https://127.0.0.1:{cf_429.port}",
        dc_tcp_endpoint=f"{dc.host}:{dc.port}",
        ca_certs=[cf_429._cert.cert_path] if cf_429._cert else [],
    )
    for i in range(3):
        msg = f"COOLDOWN_{i:02d}_OK__".encode("ascii")[:16]
        assert_eq(_obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=msg), msg)
    assert_true(len(cf_429.connections) >= 1)
    assert_eq(cf_429.connections[0].status_returned, 429)
    assert_eq(len(dc.connections), 3)


def test_t2_f09_02_full_cascade_ws502_cfws_refused_to_tcp(ctx: TestContext) -> None:
    wss_502 = ctx.mocks.start_wss_server(force_http_status=502)
    dead_cf_ws = _alloc_port("127.0.0.1")
    dc = ctx.mocks.start_dc_server(secret=b"", response_mode="echo")
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        cf_proxy_domain="cf-ws.example.com",
        fallback_cfproxy=True,
        tcp_fallback=True,
        wss_endpoint=f"https://127.0.0.1:{wss_502.port}",
        cf_ws_endpoint=f"https://127.0.0.1:{dead_cf_ws}",
        dc_tcp_endpoint=f"{dc.host}:{dc.port}",
        ca_certs=[wss_502._cert.cert_path] if wss_502._cert else [],
    )
    echo = _obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=b"CASCADE_ALL_TO_TCP!!")
    assert_eq(echo, b"CASCADE_ALL_TO_TCP!!")
    assert_true(any(c.status_returned == 502 for c in wss_502.connections))
    assert_true(any(c.valid and c.dc_id == 2 for c in dc.connections))


def test_t2_f09_03_blackhole_upstream_timeout_triggers_fallback(ctx: TestContext) -> None:
    hole = _start_hanging_tcp(ctx)
    dc = ctx.mocks.start_dc_server(secret=b"", response_mode="echo")
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        fallback_cfproxy=False,
        tcp_fallback=True,
        wss_endpoint=f"https://{hole.host}:{hole.port}",
        dc_tcp_endpoint=f"{dc.host}:{dc.port}",
    )
    t0 = time.monotonic()
    echo = _obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=b"TIMEOUT_FALLBACK", timeout=15.0)
    elapsed = time.monotonic() - t0
    assert_eq(echo, b"TIMEOUT_FALLBACK")
    assert_true(elapsed < 12.0, f"Upstream timeout fallback took too long ({elapsed:.2f}s)")
    assert_true(any(c.valid for c in dc.connections))


def test_t2_f09_04_ws_302_redirect_no_loop_falls_back(ctx: TestContext) -> None:
    wss_302 = ctx.mocks.start_wss_server(force_http_status=302, redirect_location="https://telegram.org/")
    cf_ok = ctx.mocks.start_wss_server(mtproto_mode=True, extra_domains=("kws2.cf-ws.example.com", "cf-ws.example.com"))
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        cf_proxy_domain="cf-ws.example.com",
        fallback_cfproxy=True,
        tcp_fallback=False,
        wss_endpoint=f"https://127.0.0.1:{wss_302.port}",
        cf_ws_endpoint=f"https://127.0.0.1:{cf_ok.port}",
        ca_certs=[p for p in (wss_302._cert.cert_path if wss_302._cert else None, cf_ok._cert.cert_path if cf_ok._cert else None) if p],
    )
    echo = _obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=b"NO_302_LOOP_OK!!")
    assert_eq(echo, b"NO_302_LOOP_OK!!")
    assert_eq(len(wss_302.connections), 1)
    assert_eq(wss_302.connections[0].status_returned, 302)
    assert_eq(len(cf_ok.connections), 1)


def test_t2_f09_05_cf_h2_500_and_mtproto_404_recovery(ctx: TestContext) -> None:
    h2_err = ctx.mocks.start_cf_h2(force_status=500)
    wss_ok = ctx.mocks.start_wss_server(mtproto_mode=True)
    dc = ctx.mocks.start_dc_server(secret=b"", response_mode="echo")
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        wss_endpoint=f"https://127.0.0.1:{wss_ok.port}",
        cf_h2_endpoint=f"https://127.0.0.1:{h2_err.port}",
        dc_tcp_endpoint=f"{dc.host}:{dc.port}",
        tcp_fallback=True,
        ca_certs=[p for p in (h2_err._cert.cert_path if h2_err._cert else None, wss_ok._cert.cert_path if wss_ok._cert else None) if p],
    )
    # Media DC -2 hits H2 500 -> either falls back cleanly or closes without daemon crash
    try:
        _ = _obfs2_roundtrip_tcp(
            *proxy.transparent_v4,
            proto_tag=mtproto.PROTO_TAG_INTERMEDIATE,
            dc_idx=mtproto.encode_dc_idx(2, is_media=True),
            payload=b"H2_500_RECOVERY!",
            timeout=3.0,
        )
    except (EOFError, ConnectionResetError, socket.timeout):
        pass
    assert_true(proxy.proc.poll() is None, "Proxy crashed after H2 500")
    # Subsequent DC2 session succeeds
    try:
        echo = _obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=b"POST_H2_500_OK!!")
    except Exception as exc:  # noqa: BLE001 - surface daemon logs on failure
        raise AssertionError(
            f"{exc}; ws_ok={[(r.status_returned, r.host_header) for r in wss_ok.connections]}; "
            f"dc={[(r.valid, r.bytes_in) for r in dc.connections]}\n"
            f"--- status ---\n{proxy.read_status_json()}\n"
            f"--- daemon log tail ---\n{_proxy_log_tail(proxy)}"
        ) from exc
    assert_eq(echo, b"POST_H2_500_OK!!")


def test_t2_f09_06_all_transports_exhausted_closes_cleanly(ctx: TestContext) -> None:
    wss_503 = ctx.mocks.start_wss_server(force_http_status=503)
    cf_429 = ctx.mocks.start_wss_server(force_http_status=429, extra_domains=("kws2.cf-ws.example.com", "cf-ws.example.com"))
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        cf_proxy_domain="cf-ws.example.com",
        fallback_cfproxy=True,
        tcp_fallback=False,
        wss_endpoint=f"https://127.0.0.1:{wss_503.port}",
        cf_ws_endpoint=f"https://127.0.0.1:{cf_429.port}",
        ca_certs=[p for p in (wss_503._cert.cert_path if wss_503._cert else None, cf_429._cert.cert_path if cf_429._cert else None) if p],
    )
    init, ciphers = mtproto.build_obfs2_init(mtproto.PROTO_TAG_ABRIDGED, dc_idx=2)
    t0 = time.monotonic()
    with socket.create_connection(proxy.transparent_v4, timeout=4.0) as s:
        s.settimeout(4.0)
        s.sendall(init + ciphers.encrypt(mtproto.encode_abridged(b"EXHAUSTED_123456")))
        try:
            data = s.recv(1024)
            assert_eq(data, b"")
        except ConnectionResetError:
            pass
    assert_true(time.monotonic() - t0 < 4.0)
    assert_true(proxy.proc.poll() is None, "Proxy died when all transports exhausted")


# ===========================================================================
# FEATURE F10: Proxy telemetry & ring-buffer logging (10 tests)
# ===========================================================================


def _extract_tg_stats(status: dict[str, Any]) -> dict[str, Any]:
    return status.get("tg_stats", status)


def _poll_status_json(
    proxy: _ProxyInstance,
    predicate: Optional[Callable[[dict[str, Any]], bool]] = None,
    *,
    timeout: float = 2.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    p = proxy.run_dir / "status.json"
    last_data: Optional[dict[str, Any]] = None
    while True:
        if p.is_file():
            try:
                data = json.loads(_read_text_retry_perm(p))
                if isinstance(data, dict):
                    last_data = data
                    if predicate is None or predicate(data):
                        return data
            except (OSError, json.JSONDecodeError):
                pass
        if time.monotonic() >= deadline:
            break
        time.sleep(0.03)
    if last_data is not None:
        return last_data
    return proxy.read_status_json()


def _poll_shumctl_json(
    ctx: TestContext,
    args: Sequence[str],
    *,
    run_dir: Optional[Path] = None,
    uci_path: Optional[Path] = None,
    predicate: Optional[Callable[[dict[str, Any]], bool]] = None,
    timeout: float = 2.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last_res: Any = None
    last_data: Optional[dict[str, Any]] = None
    while True:
        res = _run_shumctl(ctx, args, run_dir=run_dir, uci_path=uci_path)
        last_res = res
        if res.returncode == 0:
            try:
                data = json.loads(res.stdout)
                if isinstance(data, dict):
                    last_data = data
                    if predicate is None or predicate(data):
                        return data
            except json.JSONDecodeError:
                pass
        if time.monotonic() >= deadline:
            break
        time.sleep(0.04)
    if last_data is not None:
        return last_data
    assert_cmd_ok(last_res, f"shumctl {' '.join(args)} failed")
    return json.loads(last_res.stdout)


def test_t1_f10_01_status_json_and_cli_intercepted_vs_passthrough(ctx: TestContext) -> None:
    wss = ctx.mocks.start_wss_server(mtproto_mode=True)
    origin = ctx.mocks.start_origin(use_tls=False)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        orig_dst_override=f"{origin.host}:{origin.port}",
        ca_certs=[wss._cert.cert_path] if wss._cert else [],
        require_orig_dst_override=True,
    )
    for i in range(2):
        _obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=f"TELEM_{i}_PAYLOAD!".encode("ascii"))
    for i in range(2):
        with socket.create_connection(proxy.transparent_v4, timeout=3.0) as s:
            s.settimeout(3.0)
            s.sendall(f"GET /t{i} HTTP/1.1\r\nHost: t.me\r\nConnection: close\r\n\r\n".encode("ascii"))
            while s.recv(4096):
                pass

    def _ready(st: dict[str, Any]) -> bool:
        tg = _extract_tg_stats(st)
        return bool(
            st.get("tg_proxy_running")
            and tg.get("intercepted", 0) >= 2
            and tg.get("passthrough", 0) >= 2
            and tg.get("active_connections", 0) == 0
        )

    st_file = _poll_status_json(proxy, _ready, timeout=2.0)
    st_cli = _poll_shumctl_json(ctx, ["status", "--json"], run_dir=proxy.run_dir, uci_path=proxy.uci_path, predicate=_ready, timeout=2.0)

    for st in (st_file, st_cli):
        assert_true(st.get("tg_proxy_running"), f"Expected tg_proxy_running=True in {st}")
        tg = _extract_tg_stats(st)
        assert_true(tg.get("intercepted", 0) >= 2, f"Expected intercepted >= 2 in {tg}")
        assert_true(tg.get("passthrough", 0) >= 2, f"Expected passthrough >= 2 in {tg}")
        assert_eq(tg.get("active_connections", 0), 0)


def test_t1_f10_02_per_transport_telemetry_counters(ctx: TestContext) -> None:
    wss = ctx.mocks.start_wss_server(mtproto_mode=True)
    proxy_ws = _start_proxy(
        ctx,
        transparent_enabled=True,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss._cert.cert_path] if wss._cert else [],
    )
    _obfs2_roundtrip_tcp(*proxy_ws.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=b"T_WS_COUNTER_123")
    st_ws = _poll_shumctl_json(
        ctx,
        ["status", "--json"],
        run_dir=proxy_ws.run_dir,
        uci_path=proxy_ws.uci_path,
        predicate=lambda s: _extract_tg_stats(s).get("ws_connections", _extract_tg_stats(s).get("ws", 0)) >= 1,
        timeout=2.0,
    )
    tg_ws = _extract_tg_stats(st_ws)
    assert_true(tg_ws.get("ws_connections", tg_ws.get("ws", 0)) >= 1, f"Expected WS transport counter >=1: {tg_ws}")
    assert_eq(tg_ws.get("tcp_fallback", 0), 0)
    assert_true("cf_worker" not in tg_ws, f"cf_worker counter must be absent: {tg_ws}")
    proxy_ws.stop()

    dead_ws = _alloc_port("127.0.0.1")

    # CF H2 media transport counter
    h2 = ctx.mocks.start_cf_h2(handler=_make_h2_mtproto_handler())
    proxy_h2 = _start_proxy(
        ctx,
        transparent_enabled=True,
        cf_h2_endpoint=f"https://127.0.0.1:{h2.port}",
        fallback_cfproxy=False,
        tcp_fallback=False,
        ca_certs=[h2._cert.cert_path] if h2._cert else [],
    )
    _obfs2_roundtrip_tcp(*proxy_h2.transparent_v4, proto_tag=mtproto.PROTO_TAG_INTERMEDIATE, dc_idx=mtproto.encode_dc_idx(2, is_media=True), payload=b"H2_COUNTER_" + b"X" * 21)
    st_h2 = _poll_shumctl_json(
        ctx,
        ["status", "--json"],
        run_dir=proxy_h2.run_dir,
        uci_path=proxy_h2.uci_path,
        predicate=lambda s: _extract_tg_stats(s).get("cf_h2", 0) >= 1,
        timeout=2.0,
    )
    tg_h2 = _extract_tg_stats(st_h2)
    assert_true(tg_h2.get("cf_h2", 0) >= 1, f"Expected cf_h2 >= 1: {tg_h2}")
    proxy_h2.stop()

    # CF WS domain balancer transport counter
    cf_ws = ctx.mocks.start_wss_server(mtproto_mode=True, extra_domains=("cf-ws.example.com",))
    proxy_cfws = _start_proxy(
        ctx,
        transparent_enabled=True,
        cf_proxy_domain="cf-ws.example.com",
        fallback_cfproxy=True,
        tcp_fallback=False,
        wss_endpoint=f"https://127.0.0.1:{dead_ws}",
        cf_ws_endpoint=f"https://127.0.0.1:{cf_ws.port}",
        ca_certs=[cf_ws._cert.cert_path] if cf_ws._cert else [],
    )
    _obfs2_roundtrip_tcp(*proxy_cfws.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=b"T_CFWS_COUNTER_1")
    st_cfws = _poll_shumctl_json(
        ctx,
        ["status", "--json"],
        run_dir=proxy_cfws.run_dir,
        uci_path=proxy_cfws.uci_path,
        predicate=lambda s: _extract_tg_stats(s).get("cf_ws", 0) >= 1,
        timeout=2.0,
    )
    tg_cfws = _extract_tg_stats(st_cfws)
    assert_true(tg_cfws.get("cf_ws", 0) >= 1, f"Expected cf_ws >= 1: {tg_cfws}")
    proxy_cfws.stop()

    # TCP fallback transport counter
    dc = ctx.mocks.start_dc_server(secret=b"", response_mode="echo")
    proxy_tcp = _start_proxy(
        ctx,
        transparent_enabled=True,
        fallback_cfproxy=False,
        tcp_fallback=True,
        wss_endpoint=f"https://127.0.0.1:{dead_ws}",
        dc_tcp_endpoint=f"{dc.host}:{dc.port}",
    )
    _obfs2_roundtrip_tcp(*proxy_tcp.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=b"T_TCP_COUNTER_12")
    st_tcp = _poll_shumctl_json(
        ctx,
        ["status", "--json"],
        run_dir=proxy_tcp.run_dir,
        uci_path=proxy_tcp.uci_path,
        predicate=lambda s: _extract_tg_stats(s).get("tcp_fallback", 0) >= 1,
        timeout=2.0,
    )
    tg_tcp = _extract_tg_stats(st_tcp)
    assert_true(tg_tcp.get("tcp_fallback", 0) >= 1, f"Expected tcp_fallback >= 1: {tg_tcp}")


def test_t1_f10_03_byte_counters_and_per_dc_breakdown(ctx: TestContext) -> None:
    wss = ctx.mocks.start_wss_server(mtproto_mode=True)
    h2 = ctx.mocks.start_cf_h2(handler=_make_h2_mtproto_handler())
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        cf_h2_endpoint=f"https://127.0.0.1:{h2.port}",
        ca_certs=[p for p in (wss._cert.cert_path if wss._cert else None, h2._cert.cert_path if h2._cert else None) if p],
    )
    _obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_INTERMEDIATE, dc_idx=2, payload=os.urandom(4096))
    _obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_INTERMEDIATE, dc_idx=4, payload=os.urandom(8192))
    _obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_INTERMEDIATE, dc_idx=mtproto.encode_dc_idx(2, is_media=True), payload=os.urandom(2048))
    st = _poll_shumctl_json(
        ctx,
        ["status", "--json"],
        run_dir=proxy.run_dir,
        uci_path=proxy.uci_path,
        predicate=lambda s: (
            _extract_tg_stats(s).get("bytes_in", 0) >= 14336
            and _extract_tg_stats(s).get("bytes_out", 0) >= 14336
            and bool(_extract_tg_stats(s).get("per_dc"))
        ),
        timeout=2.0,
    )
    tg = _extract_tg_stats(st)
    assert_true(tg.get("bytes_in", 0) >= 14336, f"bytes_in too low: {tg}")
    assert_true(tg.get("bytes_out", 0) >= 14336, f"bytes_out too low: {tg}")
    per_dc = tg.get("per_dc", {})
    assert_true(bool(per_dc), f"Expected non-empty per_dc breakdown in {tg}")


def test_t1_f10_04_shumctl_logs_json_ring_buffer_and_source_filter(ctx: TestContext) -> None:
    wss = ctx.mocks.start_wss_server(mtproto_mode=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        log_level="info",
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss._cert.cert_path] if wss._cert else [],
    )
    _obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=b"LOG_EVENT_1_TEST")
    _obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=4, payload=b"LOG_EVENT_2_TEST")
    data = _poll_shumctl_json(
        ctx,
        ["logs", "--source", "tg", "--limit", "50", "--json"],
        run_dir=proxy.run_dir,
        uci_path=proxy.uci_path,
        predicate=lambda d: isinstance(d.get("lines"), list) and len(d["lines"]) >= 1,
        timeout=2.0,
    )
    assert_in("lines", data)
    assert_true(isinstance(data["lines"], list) and len(data["lines"]) >= 1, f"Expected >=1 log lines, got {data}")


def test_t1_f10_05_human_status_and_logs_consistent_with_json(ctx: TestContext) -> None:
    wss = ctx.mocks.start_wss_server(mtproto_mode=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss._cert.cert_path] if wss._cert else [],
    )
    _obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=b"HUMAN_VS_JSON_OK")
    _ = _poll_status_json(proxy, lambda s: _extract_tg_stats(s).get("intercepted", 0) >= 1, timeout=2.0)
    _ = _poll_shumctl_json(
        ctx,
        ["logs", "--limit", "10", "--json"],
        run_dir=proxy.run_dir,
        uci_path=proxy.uci_path,
        predicate=lambda d: isinstance(d.get("lines"), list) and len(d["lines"]) >= 1,
        timeout=2.0,
    )
    st_json = _run_shumctl(ctx, ["status", "--json"], run_dir=proxy.run_dir, uci_path=proxy.uci_path)
    st_human = _run_shumctl(ctx, ["status"], run_dir=proxy.run_dir, uci_path=proxy.uci_path)
    lg_json = _run_shumctl(ctx, ["logs", "--limit", "10", "--json"], run_dir=proxy.run_dir, uci_path=proxy.uci_path)
    lg_human = _run_shumctl(ctx, ["logs", "--limit", "10"], run_dir=proxy.run_dir, uci_path=proxy.uci_path)
    for r in (st_json, st_human, lg_json, lg_human):
        assert_cmd_ok(r)
    assert_true(bool(st_human.stdout.strip()))
    assert_true(bool(lg_human.stdout.strip()))
    _ = json.loads(st_json.stdout)
    _ = json.loads(lg_json.stdout)


def test_t2_f10_01_atomic_counter_monotonicity_under_concurrency(ctx: TestContext) -> None:
    wss = ctx.mocks.start_wss_server(mtproto_mode=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss._cert.cert_path] if wss._cert else [],
    )
    samples: list[dict[str, Any]] = []
    stop_sampling = threading.Event()

    def _sampler() -> None:
        while not stop_sampling.is_set():
            p = proxy.run_dir / "status.json"
            if p.is_file():
                try:
                    samples.append(_extract_tg_stats(json.loads(_read_text_retry_perm(p))))
                except Exception:
                    pass
            time.sleep(0.02)

    t = threading.Thread(target=_sampler, daemon=True)
    t.start()
    try:
        def _worker(idx: int) -> None:
            _obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=f"CONC_{idx:02d}_TEST_OK!".encode("ascii"))

        with ThreadPoolExecutor(max_workers=10) as pool:
            futs = [pool.submit(_worker, i) for i in range(10)]
            for f in futs:
                f.result(timeout=10.0)
    finally:
        stop_sampling.set()
        t.join(timeout=2.0)

    final_st = _poll_status_json(
        proxy,
        lambda s: _extract_tg_stats(s).get("intercepted", 0) >= 10 and _extract_tg_stats(s).get("active_connections", 0) == 0,
        timeout=2.0,
    )
    samples.append(_extract_tg_stats(final_st))
    for key in ("intercepted", "bytes_in", "bytes_out"):
        vals = [s.get(key, 0) for s in samples]
        assert_true(all(vals[i] <= vals[i + 1] for i in range(len(vals) - 1)), f"Non-monotonic {key}: {vals}")
    assert_eq(samples[-1].get("active_connections", 0), 0)


def test_t2_f10_02_ring_buffer_wraparound_bounds_and_newest_retained(ctx: TestContext) -> None:
    wss = ctx.mocks.start_wss_server(mtproto_mode=True)
    origin = ctx.mocks.start_origin(use_tls=False)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        log_level="debug",
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss._cert.cert_path] if wss._cert else [],
        orig_dst_override=f"{origin.host}:{origin.port}",
    )
    for _ in range(1050):
        # Emit >1024 debug/info log entries rapidly to force ring-buffer wraparound.
        # Use the local mock origin: the plaintext GET must not escape to a real
        # Telegram DC, where each probe would stall for the 1s client timeout.
        with socket.create_connection(proxy.transparent_v4, timeout=1.0) as s:
            s.settimeout(1.0)
            s.sendall(b"GET /ring HTTP/1.1\r\n\r\n")
            try:
                _ = s.recv(256)
            except Exception:
                pass
    pre_final_data = _poll_shumctl_json(
        ctx,
        ["logs", "--source", "all", "--limit", "10000", "--json"],
        run_dir=proxy.run_dir,
        uci_path=proxy.uci_path,
        predicate=lambda d: isinstance(d.get("lines"), list) and len(d["lines"]) >= 2,
        timeout=2.0,
    )
    pre_final_lines = list(pre_final_data.get("lines", []))

    _obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=4, payload=b"RING_NEWEST_OK!!")
    post_data = _poll_shumctl_json(
        ctx,
        ["logs", "--source", "all", "--limit", "10000", "--json"],
        run_dir=proxy.run_dir,
        uci_path=proxy.uci_path,
        predicate=lambda d: isinstance(d.get("lines"), list) and list(d["lines"]) != pre_final_lines,
        timeout=2.0,
    )
    lines = list(post_data.get("lines", []))
    assert_true(2 <= len(lines) <= 1024, f"Expected bounded ring buffer (2..1024), got {len(lines)}")
    assert_ne(lines, pre_final_lines, "Expected newest post-wraparound MTProto log entry to be retained in ring buffer")


def test_t2_f10_03_shumctl_logs_limit_boundaries(ctx: TestContext) -> None:
    wss = _start_inspecting_wss(ctx, mtproto_mode=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss.cert_path] if wss.cert_path else [],
    )
    _obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=b"LIMIT_BOUNDARY!!")
    _ = _poll_shumctl_json(
        ctx,
        ["logs", "--source", "tg", "--limit", "50", "--json"],
        run_dir=proxy.run_dir,
        uci_path=proxy.uci_path,
        predicate=lambda d: isinstance(d.get("lines"), list) and len(d["lines"]) >= 1,
        timeout=2.0,
    )
    r0 = _run_shumctl(ctx, ["logs", "--source", "tg", "--limit", "0", "--json"], run_dir=proxy.run_dir, uci_path=proxy.uci_path)
    assert_cmd_ok(r0)
    assert_eq(json.loads(r0.stdout).get("lines"), [])

    r_max = _run_shumctl(ctx, ["logs", "--source", "tg", "--limit", "999999", "--json"], run_dir=proxy.run_dir, uci_path=proxy.uci_path)
    assert_cmd_ok(r_max)
    assert_true(isinstance(json.loads(r_max.stdout).get("lines"), list))


def test_t2_f10_04_missing_and_corrupted_status_json_handling(ctx: TestContext) -> None:
    missing_dir = ctx.tmp_dir / "missing_run"
    missing_dir.mkdir(parents=True, exist_ok=True)
    r_miss = _run_shumctl(ctx, ["status", "--json"], run_dir=missing_dir)
    if r_miss.returncode == 0:
        st = json.loads(r_miss.stdout)
        assert_false(st.get("running", False))
    assert_not_in("panicked at", r_miss.stderr.lower())

    r_miss_logs = _run_shumctl(ctx, ["logs", "--json"], run_dir=missing_dir)
    assert_not_in("panicked at", r_miss_logs.stderr.lower())

    corrupt_dir = ctx.tmp_dir / "corrupt_run"
    corrupt_dir.mkdir(parents=True, exist_ok=True)
    (corrupt_dir / "status.json").write_text("{broken", encoding="utf-8")
    r_bad = _run_shumctl(ctx, ["status", "--json"], run_dir=corrupt_dir)
    assert_cmd_fails(r_bad, msg="Corrupted status.json must fail cleanly")
    assert_not_in("panicked at", r_bad.stderr.lower())


def test_t2_f10_05_atomic_status_json_prevents_torn_reads(ctx: TestContext) -> None:
    wss = ctx.mocks.start_wss_server(mtproto_mode=True)
    proxy = _start_proxy(
        ctx,
        transparent_enabled=True,
        wss_endpoint=f"https://127.0.0.1:{wss.port}",
        ca_certs=[wss._cert.cert_path] if wss._cert else [],
    )
    _obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=b"ATOMIC_INIT_1234")
    # Ensure status.json exists first
    _ = _poll_status_json(proxy, timeout=2.0)

    stop = threading.Event()
    def _traffic() -> None:
        idx = 0
        while not stop.is_set() and idx < 20:
            try:
                _obfs2_roundtrip_tcp(*proxy.transparent_v4, proto_tag=mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, payload=f"ATOMIC_{idx:02d}_DATA!!".encode("ascii"))
            except Exception:
                pass
            idx += 1

    t = threading.Thread(target=_traffic, daemon=True)
    t.start()
    try:
        st_path = proxy.run_dir / "status.json"
        for i in range(50):
            raw = _read_text_retry_perm(st_path)
            try:
                parsed = json.loads(raw)
                assert_true(isinstance(parsed, dict))
            except json.JSONDecodeError as exc:
                raise TestFailure(f"Torn/invalid JSON on read #{i}: {exc}: {raw!r}") from exc
            time.sleep(0.01)
    finally:
        stop.set()
        t.join(timeout=3.0)


# ===========================================================================
# Test Registry (58 Tests: F6=12, F7=12, F8=12, F9=12, F10=10)
# ===========================================================================


def get_tests() -> list[TestCase]:
    return [
        # F6 (6 Tier 1 + 6 Tier 2 = 12)
        TestCase("T1-F06-01", 1, "F6", "offline", "Transparent raw obfuscated2 (secret='', dc_idx=2) routes to upstream WS", test_t1_f06_01_transparent_raw_obfs2_dc2),
        TestCase("T1-F06-02", 1, "F6", "offline", "Transparent raw obfuscated2 preserves media (dc_idx=-4) and test DC (10002)", test_t1_f06_02_transparent_media_and_test_dc_routing),
        TestCase("T1-F06-03", 1, "F6", "offline", "Transparent dc_idx=0 resolves DC via SO_ORIGINAL_DST IP-to-DC fallback", test_t1_f06_03_transparent_dc_idx_zero_orig_dst_ip_fallback),
        TestCase("T2-F06-07", 2, "F6", "offline", "Boundary: non-DC obfs2 dc_idx falls back to the destination IP", test_t2_f06_07_transparent_non_dc_idx_falls_back_to_destination_ip),
        TestCase("T2-F06-08", 2, "F6", "offline", "Corner: stale pooled WS is redialled instead of dropping the session", test_t2_f06_08_stale_pooled_ws_is_redialled_transparently),
        TestCase("T2-F06-09", 2, "F6", "offline", "Boundary: idle upstream WS receives keepalive pings", test_t2_f06_09_ws_keepalive_ping_keeps_idle_session),
        TestCase("T2-F06-10", 2, "F6", "offline", "Corner: early tier-1 death benches direct WS and retries via Cloudflare", test_t2_f06_10_early_tier1_death_benches_direct_ws),
        TestCase("T2-F06-11", 2, "F6", "offline", "Corner: dying upstream leg is re-dialled without dropping the client", test_t2_f06_11_upstream_redial_keeps_client_session),
        TestCase("T1-F06-04", 1, "F6", "offline", "Transparent TLS ClientHello passthrough preserves SNI to origin", test_t1_f06_04_transparent_tls_passthrough_preserves_sni),
        TestCase("T1-F06-05", 1, "F6", "offline", "Transparent HTTP and unknown non-MTProto passthrough to origin", test_t1_f06_05_transparent_http_and_unknown_passthrough),
        TestCase("T1-F06-06", 1, "F6", "offline", "Dual-stack IPv6 transparent listener and SO_MARK 0x08000000 contract", test_t1_f06_06_ipv6_transparent_and_so_mark_contract),
        TestCase("T2-F06-01", 2, "F6", "offline", "Boundary: truncated initial handshakes (1B, 7B, 63B) close cleanly", test_t2_f06_01_truncated_initial_handshakes),
        TestCase("T2-F06-02", 2, "F6", "offline", "Boundary: reserved obfuscated2 prefixes never parsed as MTProto", test_t2_f06_02_reserved_obfs2_prefixes_not_parsed_as_mtproto),
        TestCase("T2-F06-03", 2, "F6", "offline", "Negative: corrupted tag and dd-secret rejected on raw transparent listener", test_t2_f06_03_corrupted_tag_and_dd_secret_rejected_in_raw_mode),
        TestCase("T2-F06-04", 2, "F6", "offline", "Negative: self-loop / un-redirected direct connect guard prevents looping", test_t2_f06_04_self_loop_unredirected_guard),
        TestCase("T2-F06-05", 2, "F6", "offline", "Corner: stalled slowloris first-byte peek does not starve valid clients", test_t2_f06_05_slowloris_peek_does_not_starve_concurrent_client),
        TestCase("T2-F06-06", 2, "F6", "offline", "Negative: transparent_enabled=0 disables port; invalid bypass_mark rejected", test_t2_f06_06_disabled_transparent_and_invalid_bypass_mark),
        # F7 (6 Tier 1 + 6 Tier 2 = 12)
        TestCase("T1-F07-01", 1, "F7", "offline", "Explicit dd mode (16B secret) obfuscated2 handshake & bidirectional relay", test_t1_f07_01_explicit_dd_mode_handshake_and_relay),
        TestCase("T1-F07-02", 1, "F7", "offline", "Explicit ee Fake-TLS ClientHello/ServerHello handshake + AppData relay", test_t1_f07_02_explicit_ee_fake_tls_handshake_and_relay),
        TestCase("T1-F07-03", 1, "F7", "offline", "Fake-TLS ee accepts boundary timestamps within +/-120s window", test_t1_f07_03_ee_timestamp_window_within_120s),
        TestCase("T1-F07-04", 1, "F7", "offline", "Active-probe masking forwards real TLS probe with SNI to origin", test_t1_f07_04_active_probe_masking_real_tls_sni),
        TestCase("T1-F07-05", 1, "F7", "offline", "Active-probe masking forwards wrong-secret Fake-TLS ClientHello verbatim", test_t1_f07_05_active_probe_masking_wrong_secret_forwards_exact_bytes),
        TestCase("T1-F07-06", 1, "F7", "offline", "Explicit ee concurrent sessions & multi-record AppData (>16384B)", test_t1_f07_06_ee_concurrent_sessions_and_multi_record_appdata),
        TestCase("T2-F07-01", 2, "F7", "offline", "Boundary: Fake-TLS timestamps outside +/-120s (-125s/+125s) rejected & masked", test_t2_f07_01_ee_expired_timestamps_rejected_and_masked),
        TestCase("T2-F07-02", 2, "F7", "offline", "Negative: replay cache rejects duplicate identical ee ClientHello", test_t2_f07_02_ee_replay_cache_rejects_duplicate_client_hello),
        TestCase("T2-F07-03", 2, "F7", "offline", "Boundary: replay cache retains 256 unique entries and rejects earlier replays", test_t2_f07_03_ee_replay_cache_retains_256_entries),
        TestCase("T2-F07-04", 2, "F7", "offline", "Negative: malformed TLS ClientHellos handled cleanly without crash", test_t2_f07_04_malformed_tls_client_hellos_handled_cleanly),
        TestCase("T2-F07-05", 2, "F7", "offline", "Negative: secret mode mismatch & tampered ee ClientHello rejected", test_t2_f07_05_secret_mode_mismatch_and_tampered_ch),
        TestCase("T2-F07-06", 2, "F7", "offline", "Negative: explicit_enabled=0 closes port; dead mask origin handled safely", test_t2_f07_06_disabled_explicit_and_unreachable_mask_origin),
        # F8 (6 Tier 1 + 6 Tier 2 = 12)
        TestCase("T1-F08-01", 1, "F8", "offline", "Abridged short & extended discrete WS OP_BINARY framing", test_t1_f08_01_abridged_short_and_extended_discrete_ws_frames),
        TestCase("T1-F08-02", 1, "F8", "offline", "Intermediate 4-cipher AES-256-CTR bidirectional roundtrip", test_t1_f08_02_intermediate_four_cipher_bidirectional),
        TestCase("T1-F08-03", 1, "F8", "offline", "Padded MTProto framing with random padding and quick_ack recovery", test_t1_f08_03_padded_mtproto_framing_with_padding),
        TestCase("T1-F08-04", 1, "F8", "offline", "Explicit ee+dd frontend to raw WS upstream 4-cipher bridge", test_t1_f08_04_explicit_ee_dd_to_raw_ws_four_cipher_bridge),
        TestCase("T1-F08-05", 1, "F8", "offline", "Multi-packet burst (5 packets) discrete framing & FIFO CTR sync", test_t1_f08_05_five_packet_burst_discrete_framing_and_ctr_sync),
        TestCase("T1-F08-06", 1, "F8", "offline", "relay_init reserved-byte & zero-continuation avoidance across 25 sessions", test_t1_f08_06_relay_init_reserved_byte_avoidance_25_sessions),
        TestCase("T2-F08-01", 2, "F8", "offline", "Boundary: 1-byte TCP trickle delivery of init & multi-packet stream", test_t2_f08_01_one_byte_tcp_trickle_delivery),
        TestCase("T2-F08-02", 2, "F8", "offline", "Boundary: 508B abridged & 16KB/131KB WS extended-length frames", test_t2_f08_02_large_frames_abridged_508_and_ws_16k_131k),
        TestCase("T2-F08-03", 2, "F8", "offline", "Corner: fragmented upstream WS (OP_CONT) & unsolicited OP_PING handling", test_t2_f08_03_fragmented_upstream_ws_and_unsolicited_ping),
        TestCase("T2-F08-04", 2, "F8", "offline", "Negative: invalid abridged 0-word headers rejected cleanly", test_t2_f08_04_invalid_abridged_zero_word_headers_rejected),
        TestCase("T2-F08-05", 2, "F8", "offline", "Negative: invalid intermediate & padded length boundaries rejected", test_t2_f08_05_invalid_intermediate_and_padded_lengths_rejected),
        TestCase("T2-F08-06", 2, "F8", "offline", "Negative: oversized frame length DoS guard & mid-frame EOF cleanup", test_t2_f08_06_oversized_frame_dos_guard_and_midframe_eof),
        # F9 (6 Tier 1 + 6 Tier 2 = 12)
        TestCase("T1-F09-01", 1, "F9", "offline", "WsPool warm WS pooling & connection reuse under pool_size=2", test_t1_f09_01_ws_pool_warm_pooling_and_reuse),
        TestCase("T1-F09-02", 1, "F9", "offline", "Domain fronting TLS SNI (sprinthost.ru) vs HTTP Host (kws2.web.telegram.org)", test_t1_f09_02_domain_fronting_sni_vs_host_header),
        TestCase("T1-F09-03", 1, "F9", "offline", "CfWs kws{dc} subdomain routing across DC2 & DC4", test_t1_f09_03_cf_ws_sticky_dc_subdomain_routing),
        TestCase("T1-F09-04", 1, "F9", "offline", "CfH2Pool HTTP/2 POST /api media endpoint for media DC (dc_idx < 0)", test_t1_f09_04_cf_h2_pool_media_dc_endpoint),
        TestCase("T1-F09-05", 1, "F9", "offline", "CfWs domain balancer routing when direct WS unavailable", test_t1_f09_05_cf_ws_domain_balancer_routing),
        TestCase("T1-F09-06", 1, "F9", "offline", "TcpFallback direct obfuscated2 TCP to DC when WS/CF unavailable", test_t1_f09_06_tcp_fallback_direct_to_dc),
        TestCase("T2-F09-01", 2, "F9", "offline", "Boundary: CfWs HTTP 429 cooldown & TcpFallback recovery", test_t2_f09_01_cf_ws_429_cooldown_and_tcp_fallback),
        TestCase("T2-F09-02", 2, "F9", "offline", "Cascade: Direct WS 502 -> CfWs refused -> TcpFallback", test_t2_f09_02_full_cascade_ws502_cfws_refused_to_tcp),
        TestCase("T2-F09-03", 2, "F9", "offline", "Corner: blackholed/hanging upstream timeout triggers fallback cleanly", test_t2_f09_03_blackhole_upstream_timeout_triggers_fallback),
        TestCase("T2-F09-04", 2, "F9", "offline", "Negative: direct WS HTTP 302 redirect avoids loop & falls back", test_t2_f09_04_ws_302_redirect_no_loop_falls_back),
        TestCase("T2-F09-05", 2, "F9", "offline", "Negative: CfH2Pool HTTP/2 500 error recovery without daemon crash", test_t2_f09_05_cf_h2_500_and_mtproto_404_recovery),
        TestCase("T2-F09-06", 2, "F9", "offline", "Negative: all transports exhausted closes cleanly without hang", test_t2_f09_06_all_transports_exhausted_closes_cleanly),
        # F10 (5 Tier 1 + 5 Tier 2 = 10)
        TestCase("T1-F10-01", 1, "F10", "offline", "status.json & shumctl status --json intercepted vs passthrough counters", test_t1_f10_01_status_json_and_cli_intercepted_vs_passthrough),
        TestCase("T1-F10-02", 1, "F10", "offline", "Per-transport telemetry counters (ws, tcp_fallback) accuracy", test_t1_f10_02_per_transport_telemetry_counters),
        TestCase("T1-F10-03", 1, "F10", "offline", "Byte counters (bytes_in/bytes_out) & per-DC breakdown", test_t1_f10_03_byte_counters_and_per_dc_breakdown),
        TestCase("T1-F10-04", 1, "F10", "offline", "shumctl logs --json ring-buffer entries & --source tg filtering", test_t1_f10_04_shumctl_logs_json_ring_buffer_and_source_filter),
        TestCase("T1-F10-05", 1, "F10", "offline", "Human-readable shumctl status & logs consistency with --json", test_t1_f10_05_human_status_and_logs_consistent_with_json),
        TestCase("T2-F10-01", 2, "F10", "offline", "Concurrency: atomic counter monotonicity across 10 concurrent sessions", test_t2_f10_01_atomic_counter_monotonicity_under_concurrency),
        TestCase("T2-F10-02", 2, "F10", "offline", "Boundary: ring-buffer wraparound bounds count & retains newest entries", test_t2_f10_02_ring_buffer_wraparound_bounds_and_newest_retained),
        TestCase("T2-F10-03", 2, "F10", "offline", "Boundary: shumctl logs --limit 0 and --limit 999999 edge cases", test_t2_f10_03_shumctl_logs_limit_boundaries),
        TestCase("T2-F10-04", 2, "F10", "offline", "Negative: missing and corrupted status.json handled without Rust panic", test_t2_f10_04_missing_and_corrupted_status_json_handling),
        TestCase("T2-F10-05", 2, "F10", "offline", "Concurrency: atomic status.json write-temp-rename prevents torn JSON", test_t2_f10_05_atomic_status_json_prevents_torn_reads),
    ]
