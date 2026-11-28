"""Tier 0 self-tests validating the E2E harness, codecs, mocks, router safety, and inspectors."""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import os
import socket
import ssl
import struct
import sys
import tarfile
import threading
import time
from pathlib import Path
from typing import Optional

from compression import zstd

from lib import mtproto
from lib.framework import (
    CANONICAL_FEATURES,
    MissingImplementationError,
    RouterConfig,
    TestCase,
    TestContext,
    assert_cmd_fails,
    assert_cmd_ok,
    assert_eq,
    assert_false,
    assert_in,
    assert_raises,
    assert_true,
    audit_coverage,
    normalize_feature,
)
from lib.mocks import (
    H2_CONTINUATION,
    H2_DATA,
    H2_FLAG_ACK,
    H2_FLAG_END_HEADERS,
    H2_FLAG_END_STREAM,
    H2_GOAWAY,
    H2_HEADERS,
    H2_PREFACE,
    H2_RST_STREAM,
    H2_SETTINGS,
    H2_WINDOW_UPDATE,
    EphemeralCert,
    HpackContext,
    MinimalH2Client,
    _read_h2_frame_sync,
    build_h2_frame,
    hpack_huffman_decode,
    hpack_huffman_encode,
)
from lib.router_safety import RouterSafetyError, RouterSession


# ---------------------------------------------------------------------------
# Helpers for building synthetic ELF64 / .ipk / .apk / MockSSHTransport
# ---------------------------------------------------------------------------

def _build_synthetic_elf64(
    *,
    ei_class: int = 2,
    ei_data: int = 1,
    e_type: int = 2,
    e_machine: int = 183,
    interp: Optional[str] = None,
    has_dynamic: bool = False,
) -> bytes:
    e_ident = bytearray(16)
    e_ident[0:4] = b"\x7fELF"
    e_ident[4] = ei_class
    e_ident[5] = ei_data
    e_ident[6] = 1
    if ei_class != 2 or ei_data != 1:
        endian = "<" if ei_data == 1 else ">"
        hdr = bytes(e_ident) + struct.pack(f"{endian}HH", e_type, e_machine) + b"\x00" * 44
        return hdr

    phdrs: list[tuple[int, int, int, int, int, int, int, int]] = []
    payload = bytearray()
    phoff = 64
    phentsize = 56

    num_ph = (1 if interp is not None else 0) + (1 if has_dynamic else 0)
    data_offset = phoff + num_ph * phentsize

    if interp is not None:
        ibytes = interp.encode("utf-8") + b"\x00"
        ioff = data_offset + len(payload)
        payload.extend(ibytes)
        phdrs.append((3, 4, ioff, 0, 0, len(ibytes), len(ibytes), 1))
    if has_dynamic:
        doff = data_offset + len(payload)
        payload.extend(b"\x00" * 16)
        phdrs.append((2, 6, doff, 0, 0, 16, 16, 8))

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        bytes(e_ident),
        e_type,
        e_machine,
        1,
        0x400000,
        phoff if num_ph else 0,
        0,
        0,
        64,
        phentsize,
        num_ph,
        64,
        0,
        0,
    )
    out = bytearray(ehdr)
    for ph in phdrs:
        out.extend(struct.pack("<IIQQQQQQ", *ph))
    out.extend(payload)
    return bytes(out)


def _build_ar_member(name: str, payload: bytes) -> bytes:
    hdr = (
        f"{name:<16}"
        f"{0:<12}"
        f"{0:<6}"
        f"{0:<6}"
        f"{'100644':<8}"
        f"{len(payload):<10}"
        "`\n"
    ).encode("ascii")
    assert len(hdr) == 60
    out = hdr + payload
    if len(out) % 2 == 1:
        out += b"\n"
    return out


def _build_synthetic_ipk(pkg_name: str = "shum", *, use_zstd_data: bool = False) -> bytes:
    ctrl_buf = io.BytesIO()
    with tarfile.open(fileobj=ctrl_buf, mode="w:gz") as ctf:
        ctrl_text = (
            f"Package: {pkg_name}\n"
            "Version: 0.1.0-r1\n"
            "Architecture: aarch64_cortex-a53\n"
            "Description: Synthetic Shum test package\n"
        ).encode("utf-8")
        ti = tarfile.TarInfo("./control")
        ti.size = len(ctrl_text)
        ti.mode = 0o644
        ctf.addfile(ti, io.BytesIO(ctrl_text))

    raw_data_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_data_tar, mode="w:") as dtf:
        bin_bytes = b"#!/bin/sh\necho shum\n"
        ti = tarfile.TarInfo("./usr/bin/shumctl")
        ti.size = len(bin_bytes)
        ti.mode = 0o755
        dtf.addfile(ti, io.BytesIO(bin_bytes))

    if use_zstd_data:
        data_member_name = "data.tar.zst"
        data_member_bytes = zstd.compress(raw_data_tar.getvalue())
    else:
        data_member_name = "data.tar.gz"
        data_member_bytes = gzip.compress(raw_data_tar.getvalue())

    return (
        b"!<arch>\n"
        + _build_ar_member("debian-binary", b"2.0\n")
        + _build_ar_member("control.tar.gz", ctrl_buf.getvalue())
        + _build_ar_member(data_member_name, data_member_bytes)
    )


def _build_synthetic_apk(pkg_name: str = "shum", *, compressed: bool = False) -> bytes:
    # Minimal APKv3 ADB. container with schema + one ADB block containing metadata strings
    payload = f"P: {pkg_name}\nV: 0.1.0-r1\nA: aarch64\n/usr/bin/shumd\n".encode("utf-8")
    pad_len = (-len(payload)) & 7
    block_body = payload + (b"\x00" * pad_len)
    block_hdr = struct.pack("<I", (2 << 30) | (4 + len(block_body)))
    adb = b"ADB." + struct.pack("<I", 0x706B6731) + block_hdr + block_body
    if not compressed:
        return adb
    return b"ADBc\x02\x00" + zstd.compress(adb)


class _MockSSHTransport:
    """In-memory POSIX/OpenWrt filesystem + command simulator for RouterSession tests."""

    def __init__(self) -> None:
        self.connected = False
        self.files: dict[str, bytes] = {
            "/etc/config/firewall": b"config defaults\n\toption input 'REJECT'\n",
            "/etc/apk/world": b"base-files\nfirewall4\n",
            "/etc/nftables.d/10-existing.nft": b"# existing nft snippet\n",
        }
        self.dirs: set[str] = {
            "/",
            "/etc",
            "/etc/config",
            "/etc/apk",
            "/etc/nftables.d",
            "/etc/init.d",
            "/tmp",
        }
        self.installed_packages: set[str] = {"base-files", "firewall4"}
        self.commands_log: list[str] = []
        self.fail_fw4_check = False
        self.fail_apk_del = False
        self.sticky_packages: set[str] = set()
        self.shum_running = False
        self.reload_count = 0

    def connect(self, host: str, port: int, username: str, password: str, timeout: float = 10.0) -> None:
        self.connected = True

    def close(self) -> None:
        self.connected = False

    def exec_command(self, cmd: str, timeout: float = 30.0) -> tuple[int, str, str]:
        self.commands_log.append(cmd)
        if "echo SHUM_SSH_OK" in cmd:
            return 0, "SHUM_SSH_OK\n", ""
        if "nft list ruleset" in cmd:
            return 0, "table inet fw4 {\n  chain input {\n  }\n}\n", ""
        if "nft list tables" in cmd:
            return 0, "table inet fw4\n", ""
        if cmd.strip() == "fw4 check":
            if self.fail_fw4_check:
                return 1, "", "Error: syntax error in /etc/config/firewall"
            return 0, "Syntax OK\n", ""
        if cmd.strip() == "/etc/init.d/firewall reload":
            self.reload_count += 1
            return 0, "Reloaded\n", ""
        if "apk info" in cmd:
            return 0, "\n".join(sorted(self.installed_packages)) + "\n", ""
        if "apk list --installed" in cmd:
            lines = [
                f"{pkg}-0.1.0-r1 aarch64_cortex-a53 {{{pkg}}} (MIT) [installed]"
                for pkg in sorted(self.installed_packages)
            ]
            return 0, "\n".join(lines) + "\n", ""
        if "/etc/init.d/shum stop" in cmd:
            self.shum_running = False
            return 0, "", ""
        if "apk del " in cmd:
            if self.fail_apk_del:
                return 1, "", "ERROR: apk del failed"
            # Extract quoted/unquoted package names after 'apk del '; reject versioned tokens like real apk-tools
            seg = cmd.split("apk del ", 1)[1].split("||", 1)[0].split(";", 1)[0].strip()
            for tok in seg.split():
                pkg = tok.strip("'\"")
                if pkg not in self.installed_packages:
                    return 1, "", f"ERROR: No such package: {pkg}"
                if pkg not in self.sticky_packages:
                    self.installed_packages.discard(pkg)
            return 0, "", ""
        if cmd.startswith("rm -rf "):
            target = cmd[len("rm -rf ") :].strip().strip("'\"")
            for k in list(self.files.keys()):
                if k == target or k.startswith(target.rstrip("/") + "/"):
                    del self.files[k]
            return 0, "", ""
        return 0, "", ""

    def read_bytes(self, remote_path: str) -> bytes:
        if remote_path not in self.files:
            raise FileNotFoundError(remote_path)
        return self.files[remote_path]

    def write_bytes(self, remote_path: str, data: bytes, mode: int = 0o644) -> None:
        parent = str(Path(remote_path).parent).replace("\\", "/")
        self.mkdir_p(parent)
        self.files[remote_path] = data

    def exists(self, remote_path: str) -> bool:
        return remote_path in self.files or remote_path in self.dirs

    def list_dir(self, remote_path: str) -> list[str]:
        prefix = remote_path.rstrip("/") + "/"
        names = []
        for k in self.files:
            if k.startswith(prefix):
                rest = k[len(prefix) :]
                if "/" not in rest:
                    names.append(rest)
        return sorted(names)

    def remove_file(self, remote_path: str) -> None:
        self.files.pop(remote_path, None)

    def mkdir_p(self, remote_path: str) -> None:
        parts = remote_path.strip("/").split("/")
        cur = ""
        for p in parts:
            cur += "/" + p
            self.dirs.add(cur)


# ---------------------------------------------------------------------------
# SELF-01..SELF-12
# ---------------------------------------------------------------------------

def test_self_01_runner_and_framework(ctx: TestContext) -> None:
    runner = ctx.repo_root / "tests" / "e2e" / "run_e2e.py"
    assert_true(runner.is_file(), f"Missing runner at {runner}")

    # Feature normalization
    assert_eq(normalize_feature("1"), "F1")
    assert_eq(normalize_feature("f09"), "F9")
    assert_eq(normalize_feature("F17"), "F17")
    assert_eq(normalize_feature("infra"), "INFRA")
    assert_raises(ValueError, normalize_feature, "F18")
    assert_raises(ValueError, normalize_feature, "F0")

    # Coverage audit checks all F1..F17 + T3>=17 + T4>=9
    empty_cov = audit_coverage([])
    assert_false(empty_cov.passed)
    assert_eq(len(empty_cov.deficits), len(CANONICAL_FEATURES) * 2 + 2)

    full_tests: list[TestCase] = []
    for feat in CANONICAL_FEATURES:
        for i in range(5):
            full_tests.append(TestCase(f"T1-{feat}-{i}", 1, feat, "offline", "t", lambda _c: None))
            full_tests.append(TestCase(f"T2-{feat}-{i}", 2, feat, "offline", "t", lambda _c: None))
    for i in range(17):
        full_tests.append(TestCase(f"T3-{i}", 3, "PAIRWISE", "offline", "t", lambda _c: None))
    for i in range(8):
        full_tests.append(TestCase(f"T4-{i}", 4, "SCENARIO", "offline", "t", lambda _c: None))
    assert_false(audit_coverage(full_tests).passed, "8 T4 scenarios must fail min_t4=9")
    full_tests.append(TestCase("T4-8", 4, "SCENARIO", "offline", "t", lambda _c: None))
    assert_true(audit_coverage(full_tests).passed)

    # CLI --help & --list
    res_help = assert_cmd_ok(ctx.run_cmd([sys.executable, str(runner), "--help"]))
    assert_in("--allow-partial-coverage", res_help.stdout)

    res_list = assert_cmd_ok(
        ctx.run_cmd([sys.executable, str(runner), "--mode", "self-test", "--list"])
    )
    assert_in("SELF-01", res_list.stdout)

    # CLI --check-coverage emits valid audit output (exits 0 once full suite exists, 2 if partial)
    res_cov = ctx.run_cmd([sys.executable, str(runner), "--check-coverage"])
    assert_true(
        res_cov.returncode in (0, 2),
        f"Expected --check-coverage exit 0 or 2, got {res_cov.returncode}\n{res_cov.stdout}\n{res_cov.stderr}",
    )
    assert_in("=== E2E Coverage Audit ===", res_cov.stdout)
    if res_cov.returncode == 0:
        assert_in("Coverage status: PASSED", res_cov.stdout)
    else:
        assert_in("Coverage status: FAILED", res_cov.stdout)

    res_cov_allow = assert_cmd_ok(
        ctx.run_cmd([sys.executable, str(runner), "--check-coverage", "--allow-partial-coverage"])
    )
    assert_in("=== E2E Coverage Audit ===", res_cov_allow.stdout)

    # CLI 0 matched tests returns exit 3
    assert_cmd_fails(
        ctx.run_cmd([sys.executable, str(runner), "--mode", "self-test", "--tier", "4"]),
        expected_rc=3,
    )

    # Verify MissingImplementationError fails with MISSING_IMPL and exit code 1 in offline mode
    import contextlib
    import run_e2e  # type: ignore[import-not-found]
    from unittest import mock as _mock

    # Credential hygiene: --router-pass defaults to "" when SHUM_ROUTER_PASS is unset
    clean_env = {k: v for k, v in os.environ.items() if k != "SHUM_ROUTER_PASS"}
    with _mock.patch.dict(os.environ, clean_env, clear=True):
        parsed_default = run_e2e.parse_args([])
        assert_eq(parsed_default.router_pass, "", "Default --router-pass must be empty string")

    syn_e2e_dir = ctx.tmp_dir / "syn_e2e"
    syn_suites = syn_e2e_dir / "suites"
    syn_suites.mkdir(parents=True)
    (syn_suites / "test_synth_missing.py").write_text(
        "from lib.framework import TestCase\n"
        "def _t(ctx):\n"
        "    ctx.require_file('definitely_missing_impl.bin')\n"
        "def get_tests():\n"
        "    return [TestCase('T1-F01-99', 1, 'F1', 'offline', 'synth missing', _t)]\n",
        encoding="utf-8",
    )

    # Deterministic --check-coverage deficit detection on synthetic partial suite
    syn_cov_json = ctx.tmp_dir / "syn_cov.json"
    cov_stdout = io.StringIO()
    with _mock.patch.object(run_e2e, "E2E_DIR", syn_e2e_dir):
        with contextlib.redirect_stdout(cov_stdout):
            rc_syn_cov = run_e2e.main(["--check-coverage", "--json-out", str(syn_cov_json)])
    assert_eq(rc_syn_cov, 2, "Synthetic partial suite must fail --check-coverage with exit 2")
    cov_text = cov_stdout.getvalue()
    assert_in("=== E2E Coverage Audit ===", cov_text)
    assert_in("F1 Tier 1: 1/5 (missing 4)", cov_text)
    assert_in("F15 Tier 1: 0/5 (missing 5)", cov_text)
    assert_in("Coverage status: FAILED", cov_text)
    syn_cov_payload = json.loads(syn_cov_json.read_text(encoding="utf-8"))
    assert_false(syn_cov_payload["coverage"]["passed"])

    cov_allow_stdout = io.StringIO()
    with _mock.patch.object(run_e2e, "E2E_DIR", syn_e2e_dir):
        with contextlib.redirect_stdout(cov_allow_stdout):
            rc_syn_allow = run_e2e.main(["--check-coverage", "--allow-partial-coverage"])
    assert_eq(rc_syn_allow, 0, "--allow-partial-coverage must exit 0 on partial synthetic suite")
    assert_in("Coverage status: PARTIAL (allowed)", cov_allow_stdout.getvalue())

    miss_json = ctx.tmp_dir / "miss.json"
    with _mock.patch.object(run_e2e, "E2E_DIR", syn_e2e_dir):
        rc_miss = run_e2e.main(
            [
                "--mode",
                "offline",
                "--repo-root",
                str(ctx.tmp_dir),
                "--json-out",
                str(miss_json),
            ]
        )
    assert_eq(rc_miss, 1, "MissingImplementationError in offline mode must exit 1")
    miss_payload = json.loads(miss_json.read_text(encoding="utf-8"))
    assert_eq(miss_payload["summary"]["MISSING_IMPL"], 1)
    assert_eq(miss_payload["results"][0]["status"], "MISSING_IMPL")

    # MissingImplementationError & RouterSession guard & cleanup LIFO & timeout
    assert_raises(MissingImplementationError, ctx.require_file, "nonexistent_file_xyz.rs")
    assert_raises(MissingImplementationError, ctx.find_binary, "nonexistent_shum_bin")
    assert_raises(MissingImplementationError, ctx.find_package, "apk")
    assert_raises(RouterSafetyError, ctx.get_router_session)
    assert_eq(ctx.has_playwright(), False)  # lazy check without crash

    # Command timeout check
    t_res = ctx.run_cmd([sys.executable, "-c", "import time; time.sleep(2)"], timeout=0.25)
    assert_true(t_res.timed_out, "Expected timed_out=True on slow subprocess")

    # Verify LIFO cleanup runs
    events: list[str] = []
    with TestContext(
        repo_root=ctx.repo_root,
        dist_dir=ctx.dist_dir,
        router_cfg=RouterConfig(),
        mode="offline",
    ) as sub_ctx:
        sub_tmp = sub_ctx.tmp_dir
        assert_true(sub_tmp.is_dir())
        sub_ctx.add_cleanup(lambda: events.append("first"))
        sub_ctx.add_cleanup(lambda: events.append("second"))
    assert_eq(events, ["second", "first"])
    assert_false(sub_tmp.exists(), "TempDir should be cleaned up on exit")


def test_self_02_mtproto_dc_idx(ctx: TestContext) -> None:
    assert_eq(mtproto.encode_dc_idx(0), 0)
    assert_eq(mtproto.decode_dc_idx(0), (0, False, False))

    for dc in (1, 2, 3, 4, 5, 203):
        enc_prod = mtproto.encode_dc_idx(dc, is_media=False, is_test_dc=False)
        assert_eq(enc_prod, dc)
        assert_eq(mtproto.decode_dc_idx(enc_prod), (dc, False, False))

        enc_media = mtproto.encode_dc_idx(dc, is_media=True, is_test_dc=False)
        assert_eq(enc_media, -dc)
        assert_eq(mtproto.decode_dc_idx(enc_media), (dc, True, False))

        enc_test = mtproto.encode_dc_idx(dc, is_media=False, is_test_dc=True)
        assert_eq(enc_test, 10000 + dc)
        assert_eq(mtproto.decode_dc_idx(enc_test), (dc, False, True))

        enc_test_media = mtproto.encode_dc_idx(dc, is_media=True, is_test_dc=True)
        assert_eq(enc_test_media, -(10000 + dc))
        assert_eq(mtproto.decode_dc_idx(enc_test_media), (dc, True, True))

    assert_raises(ValueError, mtproto.encode_dc_idx, 0, is_media=True)
    assert_raises(ValueError, mtproto.encode_dc_idx, 10000)


def test_self_03_mtproto_obfuscated2(ctx: TestContext) -> None:
    secret_dd = bytes.fromhex("00112233445566778899aabbccddeeff")
    tags = (
        mtproto.PROTO_TAG_ABRIDGED,
        mtproto.PROTO_TAG_INTERMEDIATE,
        mtproto.PROTO_TAG_PADDED,
    )

    for secret in (b"", secret_dd):
        for tag in tags:
            dc_idx = mtproto.encode_dc_idx(2, is_media=True, is_test_dc=True)
            init, client_ciphers = mtproto.build_obfs2_init(tag, dc_idx=dc_idx, secret=secret)
            assert_eq(len(init), 64)
            assert_true(mtproto.is_valid_obfs2_prefix(init))

            parsed = mtproto.parse_obfs2_init(init, secret=secret)
            assert_true(parsed is not None, "Expected valid obfuscated2 handshake")
            assert parsed is not None
            assert_eq(parsed.proto_tag, tag)
            assert_eq(parsed.dc_idx, dc_idx)
            assert_eq(parsed.dc_id, 2)
            assert_eq(parsed.is_media, True)
            assert_eq(parsed.is_test_dc, True)

            # Bidirectional encrypted stream roundtrip
            c2s_plain = b"client->server payload 0123456789"
            c2s_enc = client_ciphers.encrypt(c2s_plain)
            assert_eq(parsed.ciphers.decrypt(c2s_enc), c2s_plain)

            s2c_plain = b"server->client payload abcdefghij"
            s2c_enc = parsed.ciphers.encrypt(s2c_plain)
            assert_eq(client_ciphers.decrypt(s2c_enc), s2c_plain)

            # Wrong secret must fail tag validation
            wrong_secret = b"\xff" * 16 if secret == b"" else b""
            assert_eq(mtproto.parse_obfs2_init(init, secret=wrong_secret), None)

    # Explicit negative checks for all reserved prefixes & continue bytes
    assert_false(mtproto.is_valid_obfs2_prefix(b"\xef" + b"\x11" * 63))
    for bad_start in (b"HEAD", b"POST", b"GET ", b"OPTI", b"\xee\xee\xee\xee", b"\xdd\xdd\xdd\xdd", b"\x16\x03\x01\x02"):
        assert_false(mtproto.is_valid_obfs2_prefix(bad_start + b"\x11" * 60))
    assert_false(mtproto.is_valid_obfs2_prefix(b"\x01\x02\x03\x04\x00\x00\x00\x00" + b"\x11" * 56))

    # Deterministic RNG test: first attempt has bad prefix, second succeeds
    bad_first = b"HEAD" + b"\x22" * 60
    good_second = b"\x01\x02\x03\x04\x05\x06\x07\x08" + os.urandom(56)
    seq = iter([bad_first, good_second, b"\xaa\xbb"])
    init_det, _ = mtproto.build_obfs2_init(
        mtproto.PROTO_TAG_INTERMEDIATE, 1, rng=lambda n: next(seq)[:n]
    )
    assert_true(mtproto.is_valid_obfs2_prefix(init_det))

    # 1,000-sample statistical check
    for _ in range(1000):
        sample, _ = mtproto.build_obfs2_init(mtproto.PROTO_TAG_ABRIDGED, 1)
        assert_true(mtproto.is_valid_obfs2_prefix(sample))


def test_self_04_mtproto_fake_tls(ctx: TestContext) -> None:
    secret = bytes.fromhex("a0b1c2d3e4f5061728394a5b6c7d8e9f")
    ee_hex = "ee" + secret.hex() + "example.com".encode("utf-8").hex()
    mode, parsed_sec, parsed_dom = mtproto.parse_secret(ee_hex)
    assert_eq((mode, parsed_sec, parsed_dom), ("ee", secret, "example.com"))

    now = 1_750_000_000
    ch, cr, sid = mtproto.build_fake_tls_client_hello(secret, "example.com", timestamp=now)
    info = mtproto.verify_fake_tls_client_hello(ch, secret, now=now)
    assert_true(info is not None)
    assert info is not None
    assert_eq(info.client_random, cr)
    assert_eq(info.session_id, sid)
    assert_eq(info.sni, "example.com")
    assert_eq(info.timestamp, now)

    # Boundary tolerance: +-120s pass, +-121s fail
    assert_true(mtproto.verify_fake_tls_client_hello(ch, secret, now=now + 120) is not None)
    assert_true(mtproto.verify_fake_tls_client_hello(ch, secret, now=now - 120) is not None)
    assert_eq(mtproto.verify_fake_tls_client_hello(ch, secret, now=now + 121), None)
    assert_eq(mtproto.verify_fake_tls_client_hello(ch, secret, now=now - 121), None)

    # Tampered ClientHello rejected
    tampered = bytearray(ch)
    tampered[-1] ^= 0xFF
    assert_eq(mtproto.verify_fake_tls_client_hello(bytes(tampered), secret, now=now), None)

    # ServerHello + CCS + AppData roundtrip & tampering
    sh_flight = mtproto.build_fake_tls_server_hello(secret, cr, sid, appdata_len=64)
    sh_info = mtproto.verify_fake_tls_server_hello(sh_flight, secret, cr, expected_session_id=sid)
    assert_eq(sh_info.session_id, sid)
    assert_eq(sh_info.appdata_len, 64)

    assert_raises(
        ValueError,
        mtproto.verify_fake_tls_server_hello,
        sh_flight,
        secret,
        cr,
        expected_session_id=b"\x00" * 32,
    )
    bad_sh = bytearray(sh_flight)
    bad_sh[-1] ^= 0x01
    assert_raises(ValueError, mtproto.verify_fake_tls_server_hello, bytes(bad_sh), secret, cr)

    # AppData wrapping >16384B + CCS skip + invalid record rejection
    big_data = os.urandom(20000)
    wrapped = b"\x14\x03\x03\x00\x01\x01" + mtproto.wrap_tls_appdata(big_data)
    buf = bytearray(wrapped)
    chunks = mtproto.extract_tls_appdata(buf)
    assert_eq(len(chunks), 2)
    assert_eq(b"".join(chunks), big_data)
    assert_eq(len(buf), 0)

    assert_raises(ValueError, mtproto.extract_tls_appdata, bytearray(b"\x15\x03\x03\x00\x02\x02\x28"))


def test_self_05_mtproto_frame_codecs(ctx: TestContext) -> None:
    # Abridged short (<127 words) & extended (>=127 words) & quick_ack
    short_p = b"ABCD" * 5
    enc_short = mtproto.encode_abridged(short_p, quick_ack=False)
    assert_eq(enc_short[0], 5)
    assert_eq(mtproto.decode_abridged(enc_short), (short_p, False, len(enc_short)))

    long_p = b"WXYZ" * 130  # 520 bytes = 130 words >= 127
    enc_long = mtproto.encode_abridged(long_p, quick_ack=True)
    assert_eq(enc_long[0], 0xFF)
    assert_eq(mtproto.decode_abridged(enc_long), (long_p, True, len(enc_long)))
    assert_eq(mtproto.decode_abridged(enc_long[:2]), None)  # partial
    assert_raises(ValueError, mtproto.decode_abridged, b"\x00\x01\x02\x03")

    # Intermediate
    enc_inter = mtproto.encode_intermediate(short_p, quick_ack=True)
    assert_eq(mtproto.decode_intermediate(enc_inter), (short_p, True, len(enc_inter)))
    assert_eq(mtproto.decode_intermediate(enc_inter[:3]), None)
    assert_raises(ValueError, mtproto.decode_intermediate, struct.pack("<I", 3))  # unaligned

    # Padded (mod4 & mtproto)
    enc_pad = mtproto.encode_padded(short_p, pad_len=3, quick_ack=True)
    assert_eq(mtproto.decode_padded(enc_pad, strip_mode="mod4"), (short_p, True, len(enc_pad)))

    mt_enc_msg = os.urandom(8 + 16 + 32)  # 56B (auth_key_id != 0, 24 + 16*2)
    if mt_enc_msg[:8] == b"\x00" * 8:
        mt_enc_msg = b"\x01" + mt_enc_msg[1:]
    wire_mt = mtproto.encode_padded(mt_enc_msg, pad_len=7)
    dec_mt = mtproto.decode_padded(wire_mt, strip_mode="mtproto")
    assert_true(dec_mt is not None)
    assert dec_mt is not None
    assert_eq(dec_mt[0], mt_enc_msg)


def test_self_06_mock_telegram_dc_server(ctx: TestContext) -> None:
    secret_dd = bytes.fromhex("102030405060708090a0b0c0d0e0f000")
    for secret in (b"", secret_dd):
        srv = ctx.mocks.start_dc_server(secret=secret, response_mode="echo")
        for tag in (mtproto.PROTO_TAG_ABRIDGED, mtproto.PROTO_TAG_INTERMEDIATE, mtproto.PROTO_TAG_PADDED):
            init, ciphers = mtproto.build_obfs2_init(tag, dc_idx=4, secret=secret)
            pkt = b"PING_MTPROTO_123"
            with socket.create_connection((srv.host, srv.port), timeout=3.0) as sock:
                sock.sendall(init + ciphers.encrypt(mtproto.encode_frame(tag, pkt)))
                dec_buf = bytearray()
                while True:
                    chunk = sock.recv(4096)
                    assert_true(bool(chunk), "Unexpected EOF from MockTelegramDcServer")
                    dec_buf.extend(ciphers.decrypt(chunk))
                    res = mtproto.decode_frame(tag, dec_buf)
                    if res is not None:
                        assert_eq(res[0], pkt)
                        break
    assert_true(len(srv.connections) >= 3)
    assert_true(all(c.valid for c in srv.connections))


def _ws_masked_frame(opcode: int, payload: bytes) -> bytes:
    mask = os.urandom(4)
    n = len(payload)
    b1 = 0x80 | opcode
    if n < 126:
        hdr = bytes([b1, 0x80 | n])
    elif n < 65536:
        hdr = struct.pack(">BBH", b1, 0x80 | 126, n)
    else:
        hdr = struct.pack(">BBQ", b1, 0x80 | 127, n)
    masked = bytes(payload[i] ^ mask[i & 3] for i in range(n))
    return hdr + mask + masked


def _ws_read_server_frame(sock: ssl.SSLSocket | socket.socket) -> tuple[int, bytes]:
    def _exact(n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            c = sock.recv(n - len(buf))
            if not c:
                raise EOFError("EOF reading WS frame")
            buf.extend(c)
        return bytes(buf)

    hdr = _exact(2)
    opcode = hdr[0] & 0x0F
    length = hdr[1] & 0x7F
    if length == 126:
        length = struct.unpack(">H", _exact(2))[0]
    elif length == 127:
        length = struct.unpack(">Q", _exact(8))[0]
    return opcode, _exact(length) if length else b""


def _ws_handshake(
    host: str,
    port: int,
    *,
    path: str,
    host_hdr: str,
    sni: Optional[str],
    ssl_ctx: Optional[ssl.SSLContext],
) -> tuple[ssl.SSLSocket | socket.socket, str]:
    raw = socket.create_connection((host, port), timeout=3.0)
    sock: ssl.SSLSocket | socket.socket = (
        ssl_ctx.wrap_socket(raw, server_hostname=sni) if ssl_ctx is not None else raw
    )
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
    sock.sendall(req)
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
    return sock, buf.decode("latin-1")


def test_self_07_mock_wss_server_and_fronting(ctx: TestContext) -> None:
    wss = ctx.mocks.start_wss_server()
    ssl_ctx = wss.create_client_ssl_context(verify=True)

    # Domain fronting: SNI="sprinthost.ru", Host="kws2.web.telegram.org", path="/apiws"
    sock, resp = _ws_handshake(
        wss.host,
        wss.port,
        path="/apiws",
        host_hdr="kws2.web.telegram.org",
        sni="sprinthost.ru",
        ssl_ctx=ssl_ctx,
    )
    try:
        assert_in("101 Switching Protocols", resp)
        assert_in("Sec-WebSocket-Protocol: binary", resp)

        # PING -> PONG
        sock.sendall(_ws_masked_frame(0x9, b"hb"))
        op, pong_p = _ws_read_server_frame(sock)
        assert_eq((op, pong_p), (0xA, b"hb"))

        # MTProto relay_init + encrypted packet
        init, ciphers = mtproto.build_obfs2_init(mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, secret=b"")
        sock.sendall(_ws_masked_frame(0x2, init))
        msg = b"TG_WSS_PAYLOAD_1"
        sock.sendall(_ws_masked_frame(0x2, ciphers.encrypt(mtproto.encode_abridged(msg))))
        op, frame = _ws_read_server_frame(sock)
        assert_eq(op, 0x2)
        dec = mtproto.decode_abridged(ciphers.decrypt(frame))
        assert_true(dec is not None)
        assert dec is not None
        assert_eq(dec[0], msg)
    finally:
        sock.close()

    assert_eq(wss.connections[0].sni, "sprinthost.ru")
    assert_eq(wss.connections[0].host_header, "kws2.web.telegram.org")
    assert_eq(wss.connections[0].dc_id, 2)
    assert_eq(wss.connections[0].pings_received, 1)

    # /apiws_test and unknown /nope -> 404
    sock2, resp2 = _ws_handshake(
        wss.host, wss.port, path="/apiws_test", host_hdr="kws2-1.web.telegram.org", sni="localhost", ssl_ctx=ssl_ctx
    )
    sock2.close()
    assert_in("101 Switching Protocols", resp2)

    sock3, resp3 = _ws_handshake(
        wss.host, wss.port, path="/nope", host_hdr="localhost", sni="localhost", ssl_ctx=ssl_ctx
    )
    sock3.close()
    assert_in("404 Not Found", resp3)


def test_self_08_mock_cf_worker_server(ctx: TestContext) -> None:
    cf = ctx.mocks.start_cf_worker(use_tls=True, rate_limit_429_count=1, retry_after="3600")
    ssl_ctx = cf.create_client_ssl_context(verify=True)

    # First connection gets 429 + Retry-After
    s1, r1 = _ws_handshake(
        cf.host, cf.port, path="/apiws?dst=149.154.167.51&dc=2", host_hdr="worker.example.com", sni="localhost", ssl_ctx=ssl_ctx
    )
    s1.close()
    assert_in("429 Too Many Requests", r1)
    assert_in("Retry-After: 3600", r1)

    # Second connection succeeds with 101 and records dst/dc query params
    s2, r2 = _ws_handshake(
        cf.host, cf.port, path="/apiws?dst=149.154.167.51&dc=2", host_hdr="worker.example.com", sni="localhost", ssl_ctx=ssl_ctx
    )
    s2.close()
    assert_in("101 Switching Protocols", r2)
    assert_eq(cf.connections[1].query["dst"], ["149.154.167.51"])
    assert_eq(cf.connections[1].query["dc"], ["2"])


def test_self_09_mock_cf_h2_server(ctx: TestContext) -> None:
    # Verify HPACK Huffman roundtrip on full ASCII + binary bytes
    sample = b"application/octet-stream; custom-token-!#$%&*+"
    assert_eq(hpack_huffman_decode(hpack_huffman_encode(sample)), sample)

    h2 = ctx.mocks.start_cf_h2()
    ssl_ctx = h2.create_client_ssl_context(verify=True)

    with MinimalH2Client(h2.host, h2.port, ssl_ctx, server_hostname="localhost") as cli:
        assert_eq(cli.negotiated_alpn, "h2")

        st_head, hdr_head, body_head = cli.request("HEAD", "/api")
        assert_eq(st_head, 200)
        assert_eq(hdr_head.get("content-type"), "application/octet-stream")
        assert_eq(body_head, b"")

        # Concurrent multiplexed POST /api streams + 404 stream + unaligned 400 stream
        p1 = b"AAAA" * 16
        p2 = b"BBBB" * 32
        res_many = cli.request_many(
            [
                ("POST", "/api", {"content-type": "application/octet-stream", "x-test": "stream-one"}, p1),
                ("POST", "/api", {"content-type": "application/octet-stream", "x-test": "stream-two"}, p2),
                ("POST", "/unknown", {"content-type": "application/octet-stream"}, b""),
                ("POST", "/api", {"content-type": "application/octet-stream"}, b"123"),  # unaligned
            ]
        )
        assert_eq(res_many[0][0], 200)
        assert_eq(res_many[0][2], p1)
        assert_eq(res_many[1][0], 200)
        assert_eq(res_many[1][2], p2)
        assert_eq(res_many[2][0], 404)
        assert_eq(res_many[3][0], 400)

    # Error code & force_status
    h2_err = ctx.mocks.start_cf_h2(mtproto_error_code=-404)
    with MinimalH2Client(h2_err.host, h2_err.port, h2_err.create_client_ssl_context()) as cli2:
        st, _h, b = cli2.request("POST", "/api", body=b"TEST")
        assert_eq(st, 200)
        assert_eq(struct.unpack("<i", b)[0], -404)


def test_self_10_mock_origin_server(ctx: TestContext) -> None:
    tls_origin = ctx.mocks.start_origin(use_tls=True)
    plain_origin = ctx.mocks.start_origin(use_tls=False)

    ssl_ctx = tls_origin.create_client_ssl_context(verify=True)
    with ssl_ctx.wrap_socket(socket.create_connection((tls_origin.host, tls_origin.port)), server_hostname="example.com") as s:
        s.sendall(b"GET /hello HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        resp = b""
        while chunk := s.recv(4096):
            resp += chunk
    assert_in(b"200 OK", resp)
    assert_in(b"sni=example.com", resp)
    assert_eq(tls_origin.requests[0].sni, "example.com")

    with socket.create_connection((plain_origin.host, plain_origin.port)) as ps:
        ps.sendall(b"GET /plain HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        presp = b""
        while chunk := ps.recv(4096):
            presp += chunk
    assert_in(b"200 OK", presp)
    assert_eq(plain_origin.requests[0].sni, None)


def test_self_11_router_safety_snapshot_and_rollback(ctx: TestContext) -> None:
    # Live 192.168.1.1 blocked without allow_live=True
    live_guard = RouterSession(RouterConfig(host="192.168.1.1"), allow_live=False)
    assert_raises(RouterSafetyError, live_guard.connect)

    # Full snapshot + exception rollback + idempotent restore via MockSSHTransport
    mock_ssh = _MockSSHTransport()
    backup_root = ctx.tmp_dir / "local_backups"
    sess = RouterSession(
        RouterConfig(host="192.168.1.1"),
        transport=mock_ssh,
        local_backup_root=backup_root,
        allow_live=False,
    )

    with sess:
        assert_raises(
            RuntimeError,
            lambda: _run_failing_router_tx(sess, mock_ssh),
        )
        # Verify complete rollback after exception
        assert_eq(mock_ssh.files["/etc/config/firewall"], b"config defaults\n\toption input 'REJECT'\n")
        assert_eq(mock_ssh.files["/etc/apk/world"], b"base-files\nfirewall4\n")
        assert_false("/etc/config/shum" in mock_ssh.files, "/etc/config/shum should be removed on rollback")
        assert_false("/etc/nftables.d/99-shum.nft" in mock_ssh.files)
        assert_true("/etc/nftables.d/10-existing.nft" in mock_ssh.files)
        assert_false("shum" in mock_ssh.installed_packages)
        assert_false("/tmp/shum_e2e_stage" in mock_ssh.files)
        assert_false(mock_ssh.shum_running)
        assert_true(mock_ssh.reload_count >= 1)

        # Verify local & remote backups were created
        local_dirs = list(backup_root.glob("backup_*"))
        assert_eq(len(local_dirs), 1)
        assert_true((local_dirs[0] / "firewall").is_file())
        assert_true((local_dirs[0] / "nft_ruleset.txt").is_file())

        # Verify restore() is idempotent
        snap = sess._active_snapshot
        assert snap is not None
        sess.restore(snap)
        assert_true(snap.restored)

        # Verify fw4 check failure aborts BEFORE firewall reload
        reloads_before = mock_ssh.reload_count
        mock_ssh.fail_fw4_check = True
        assert_raises(RouterSafetyError, sess.restore, snap, match="fw4 check failed")
        assert_eq(mock_ssh.reload_count, reloads_before)


def _run_failing_router_tx(sess: RouterSession, mock_ssh: _MockSSHTransport) -> None:
    with sess.safe_transaction():
        sess.track_temp_path("/tmp/shum_e2e_stage")
        sess.track_package("shum")
        mock_ssh.write_bytes("/tmp/shum_e2e_stage", b"temp")
        mock_ssh.write_bytes("/etc/config/firewall", b"MUTATED")
        mock_ssh.write_bytes("/etc/config/shum", b"config main 'global'\n")
        mock_ssh.write_bytes("/etc/nftables.d/99-shum.nft", b"table inet shum_zapret {}")
        mock_ssh.write_bytes("/etc/init.d/shum", b"#!/bin/sh /etc/rc.common\n")
        mock_ssh.installed_packages.add("shum")
        mock_ssh.shum_running = True
        raise RuntimeError("Simulated mid-test crash")


def test_self_12_artifact_inspectors(ctx: TestContext) -> None:
    # 1. ELF64 aarch64 static & musl dynamic + negative checks
    elf_static = ctx.tmp_dir / "shumd_static"
    elf_static.write_bytes(_build_synthetic_elf64(e_machine=183, interp=None))
    info_st = ctx.artifacts.assert_aarch64_musl_or_static(elf_static)
    assert_true(info_st.is_aarch64 and info_st.is_static)

    elf_musl = ctx.tmp_dir / "nfqws2_musl"
    elf_musl.write_bytes(
        _build_synthetic_elf64(e_machine=183, interp="/lib/ld-musl-aarch64.so.1", has_dynamic=True)
    )
    info_mu = ctx.artifacts.assert_aarch64_musl_or_static(elf_musl)
    assert_eq(info_mu.interp, "/lib/ld-musl-aarch64.so.1")

    elf_x86 = ctx.tmp_dir / "bad_x86"
    elf_x86.write_bytes(_build_synthetic_elf64(e_machine=62))
    assert_raises(ValueError, ctx.artifacts.assert_aarch64_musl_or_static, elf_x86)

    elf_glibc = ctx.tmp_dir / "bad_glibc"
    elf_glibc.write_bytes(_build_synthetic_elf64(e_machine=183, interp="/lib/ld-linux-aarch64.so.1"))
    assert_raises(ValueError, ctx.artifacts.assert_aarch64_musl_or_static, elf_glibc)

    # 2. .ipk (ar + tar.gz and tar.zst)
    ipk_gz = ctx.tmp_dir / "shum_0.1.0_aarch64.ipk"
    ipk_gz.write_bytes(_build_synthetic_ipk("shum", use_zstd_data=False))
    ipk_info = ctx.artifacts.inspect_ipk(ipk_gz)
    assert_eq(ipk_info.control_fields["Package"], "shum")
    assert_in("/usr/bin/shumctl", [e.name for e in ipk_info.data_files])

    ipk_zst = ctx.tmp_dir / "shum_zst.ipk"
    ipk_zst.write_bytes(_build_synthetic_ipk("shum-zst", use_zstd_data=True))
    assert_eq(ctx.artifacts.inspect_ipk(ipk_zst).control_fields["Package"], "shum-zst")

    # 3. .apk (APKv3 ADB. & ADBc) + negative Zip/tar.gz rejection
    apk_raw = ctx.tmp_dir / "shum.apk"
    apk_raw.write_bytes(_build_synthetic_apk("shum", compressed=False))
    apk_info = ctx.artifacts.inspect_apk(apk_raw)
    assert_eq(apk_info.magic, "ADB.")
    assert_true(apk_info.contains_text("shum"))

    apk_comp = ctx.tmp_dir / "shum_comp.apk"
    apk_comp.write_bytes(_build_synthetic_apk("shum-comp", compressed=True))
    apk_cinfo = ctx.artifacts.inspect_apk(apk_comp)
    assert_eq(apk_cinfo.magic, "ADBc")
    assert_eq(apk_cinfo.compression_alg, "zstd")
    assert_true(apk_cinfo.contains_text("shum-comp"))

    bad_zip = ctx.tmp_dir / "android.apk"
    bad_zip.write_bytes(b"PK\x03\x04not_apkv3")
    assert_raises(ValueError, ctx.artifacts.inspect_apk, bad_zip)

    # 4. nft syntax
    good_nft = """
    table inet shum_zapret {
        chain postnat_hook {
            type filter hook postrouting priority mangle; policy accept;
            meta mark & 0x40000000 == 0 tcp dport { 80, 443 } queue num 200 bypass
        }
    }
    """
    ctx.artifacts.check_nft_syntax(good_nft)
    assert_raises(ValueError, ctx.artifacts.check_nft_syntax, "table inet bad { queue num 99999 bypass }")
    assert_raises(ValueError, ctx.artifacts.check_nft_syntax, "table inet unclosed {")

    # 5. UCI parser & Shum validator
    good_uci = """
    package shum
    config main 'global'
        option enabled '1'
    config zapret 'zapret'
        option enabled '1'
        option preset 'general'
        option qnum '200'
        option fwmark '0x40000000'
        option game_filter 'udp'
        option ipset_mode 'loaded'
    config tg_proxy 'tg_proxy'
        option enabled '1'
        option transparent_port '1443'
        option bypass_mark '0x08000000'
        list telegram_cidrs_v4 '149.154.160.0/20'
    """
    assert_eq(ctx.artifacts.validate_shum_uci(good_uci), [])
    bad_uci = good_uci.replace("149.154.160.0/20", "999.999.0.0/99").replace("udp", "bogus_gf")
    errs = ctx.artifacts.validate_shum_uci(bad_uci)
    assert_true(len(errs) >= 2, f"Expected >=2 UCI errors, got {errs}")

    # 6. JSON / JS / Lua syntax
    assert_eq(ctx.artifacts.check_json_syntax('{"ok": true}')["ok"], True)
    assert_raises(ValueError, ctx.artifacts.check_json_syntax, '{"broken": ')

    ctx.artifacts.check_js_syntax("'use strict'; return { extend() {} };")
    ctx.artifacts.check_js_syntax("export default { name: 'shum', init() { return 1; } };")
    assert_raises(ValueError, ctx.artifacts.check_js_syntax, "function broken( { return 1;")

    good_lua = """
    -- Comment with [=[ ignored
    local M = {}
    function M.desync(ctx, arg)
        local s = [=[ multi
        line end ]=]
        if arg and #s > 0 then
            for i = 1, 3 do
                repeat
                    i = i + 1
                until i > 3
            end
        elseif not arg then
            do
                return false
            end
        end
        return M.end == nil
    end
    return M
    """
    ctx.artifacts.check_lua_syntax(good_lua)
    assert_raises(ValueError, ctx.artifacts.check_lua_syntax, "function f()\n  if x then\nend")
    assert_raises(ValueError, ctx.artifacts.check_lua_syntax, "if then end")
    assert_raises(ValueError, ctx.artifacts.check_lua_syntax, "local s = 'unclosed")


def _encode_hpack_lit_inc(name: str, val: str) -> bytes:
    nb = name.encode("utf-8")
    vb = val.encode("utf-8")
    return bytes([0x40, len(nb)]) + nb + bytes([len(vb)]) + vb


def test_self_13_router_safety_apk_info_and_verify(ctx: TestContext) -> None:
    # 1. Bare package recording via `apk info` before `apk list --installed`
    mock_ssh = _MockSSHTransport()
    sess = RouterSession(
        RouterConfig(host="192.168.1.1"),
        transport=mock_ssh,
        local_backup_root=ctx.tmp_dir / "backups",
        allow_live=False,
    )
    with sess:
        def _tx_install() -> None:
            with sess.safe_transaction():
                # Intentionally do NOT call track_package() so snapshot diff must use bare names
                mock_ssh.installed_packages.add("shum")
                mock_ssh.installed_packages.add("kmod-dummy")
                raise RuntimeError("abort")

        assert_raises(RuntimeError, _tx_install)
        assert_false("shum" in mock_ssh.installed_packages, "shum must be removed by bare name")
        assert_false("kmod-dummy" in mock_ssh.installed_packages)
        apk_del_cmds = [c for c in mock_ssh.commands_log if "apk del " in c]
        assert_true(len(apk_del_cmds) == 1, f"Expected 1 apk del command, got {apk_del_cmds}")
        assert_in("shum", apk_del_cmds[0])
        assert_false("shum-0.1.0-r1" in apk_del_cmds[0], f"apk del must not receive versioned name: {apk_del_cmds[0]}")

        # 2. Failure of `apk del` must raise RouterSafetyError (never masked by || true)
        mock_ssh.fail_apk_del = True
        def _tx_fail_del() -> None:
            with sess.safe_transaction():
                mock_ssh.installed_packages.add("shum-fail")

        assert_raises(RouterSafetyError, _tx_fail_del, match="Failed to remove newly installed packages")
        mock_ssh.fail_apk_del = False
        mock_ssh.installed_packages.discard("shum-fail")

        # 3. Silent non-removal (apk del exits 0 but package still present) must raise RouterSafetyError
        mock_ssh.sticky_packages.add("shum-sticky")
        def _tx_sticky() -> None:
            with sess.safe_transaction():
                mock_ssh.installed_packages.add("shum-sticky")

        assert_raises(RouterSafetyError, _tx_sticky, match="remain after removal")


def test_self_14_h2_chunking_and_flow_control(ctx: TestContext) -> None:
    h2 = ctx.mocks.start_cf_h2()
    ssl_ctx = h2.create_client_ssl_context(verify=True)

    # 1. MinimalH2Client > 16384B (20KB) and > 65535B (80KB) + concurrent > 65535B streams
    body_20k = (b"ABCD" * 5000)
    body_80k = (b"WXYZ" * 20000)
    body_50k_a = (b"1234" * 12500)
    body_50k_b = (b"5678" * 12500)
    with MinimalH2Client(h2.host, h2.port, ssl_ctx, server_hostname="localhost", timeout=5.0) as cli:
        st20, _h20, echo20 = cli.request("POST", "/api", body=body_20k)
        assert_eq(st20, 200)
        assert_eq(echo20, body_20k)

        st80, _h80, echo80 = cli.request("POST", "/api", body=body_80k)
        assert_eq(st80, 200)
        assert_eq(echo80, body_80k)

        res_conc = cli.request_many(
            [
                ("POST", "/api", {}, body_50k_a),
                ("POST", "/api", {}, body_50k_b),
            ]
        )
        assert_eq(res_conc[0][0], 200)
        assert_eq(res_conc[0][2], body_50k_a)
        assert_eq(res_conc[1][0], 200)
        assert_eq(res_conc[1][2], body_50k_b)

    # 2. Raw TLS H2 frame inspection against MockCfH2Server for 20KB & 80KB payloads
    raw_sock = ssl_ctx.wrap_socket(socket.create_connection((h2.host, h2.port), timeout=5.0), server_hostname="localhost")
    try:
        raw_sock.settimeout(5.0)
        raw_sock.sendall(H2_PREFACE + build_h2_frame(H2_SETTINGS, 0, 0, b""))
        while True:
            ft, fl, _sid, _pl = _read_h2_frame_sync(raw_sock)
            if ft == H2_SETTINGS and not (fl & H2_FLAG_ACK):
                raw_sock.sendall(build_h2_frame(H2_SETTINGS, H2_FLAG_ACK, 0, b""))
                break

        enc = HpackContext()
        hdr_bytes = enc.encode([
            (":method", "POST"),
            (":path", "/api"),
            (":scheme", "https"),
            (":authority", "localhost"),
        ])

        # Stream 1: 20,000B body
        raw_sock.sendall(build_h2_frame(H2_HEADERS, H2_FLAG_END_HEADERS, 1, hdr_bytes))
        raw_sock.sendall(build_h2_frame(H2_DATA, 0, 1, body_20k[:16384]))
        raw_sock.sendall(build_h2_frame(H2_DATA, H2_FLAG_END_STREAM, 1, body_20k[16384:]))

        s1_chunks: list[bytes] = []
        s1_done = False
        while not s1_done:
            ft, fl, sid, pl = _read_h2_frame_sync(raw_sock)
            if ft == H2_DATA and sid == 1:
                assert_true(len(pl) <= 16384, f"Server H2_DATA frame exceeded 16384B: {len(pl)}")
                s1_chunks.append(pl)
                if fl & H2_FLAG_END_STREAM:
                    s1_done = True
            elif ft == H2_HEADERS and sid == 1 and (fl & H2_FLAG_END_STREAM):
                s1_done = True
        assert_eq(b"".join(s1_chunks), body_20k)
        assert_true(len(s1_chunks) >= 2, f"Expected >=2 DATA frames for 20KB, got {len(s1_chunks)}")

        # Stream 3: 80,000B body with explicit connection/stream flow-control WINDOW_UPDATE
        raw_sock.sendall(build_h2_frame(H2_HEADERS, H2_FLAG_END_HEADERS, 3, hdr_bytes))
        offset = 0
        # Send first 64KB in 16384B chunks, wait for server WINDOW_UPDATE(0), then send remainder
        while offset < 65536 and offset < len(body_80k):
            end = min(offset + 16384, len(body_80k), 49152 if offset == 32768 else offset + 16384)
            # Keep total <= 65535 initially: 16384 * 3 = 49152
            if offset >= 49152:
                break
            raw_sock.sendall(build_h2_frame(H2_DATA, 0, 3, body_80k[offset:end]))
            offset = end
        # Wait for server WINDOW_UPDATE(0) before sending remaining 30848B
        while offset < len(body_80k):
            ft, fl, sid, pl = _read_h2_frame_sync(raw_sock)
            if ft == H2_WINDOW_UPDATE and sid == 0:
                while offset < len(body_80k):
                    nxt = min(offset + 16384, len(body_80k))
                    dfl = H2_FLAG_END_STREAM if nxt == len(body_80k) else 0
                    raw_sock.sendall(build_h2_frame(H2_DATA, dfl, 3, body_80k[offset:nxt]))
                    offset = nxt
                break

        s3_chunks: list[bytes] = []
        s3_done = False
        while not s3_done:
            ft, fl, sid, pl = _read_h2_frame_sync(raw_sock)
            if ft == H2_DATA and sid == 3:
                assert_true(len(pl) <= 16384, f"Server H2_DATA frame exceeded 16384B: {len(pl)}")
                s3_chunks.append(pl)
                if pl:
                    raw_sock.sendall(build_h2_frame(H2_WINDOW_UPDATE, 0, 0, struct.pack(">I", len(pl))))
                    if not (fl & H2_FLAG_END_STREAM):
                        raw_sock.sendall(build_h2_frame(H2_WINDOW_UPDATE, 0, 3, struct.pack(">I", len(pl))))
                if fl & H2_FLAG_END_STREAM:
                    s3_done = True
        assert_eq(b"".join(s3_chunks), body_80k)
        assert_true(len(s3_chunks) >= 5, f"Expected >=5 DATA frames for 80KB, got {len(s3_chunks)}")
    finally:
        raw_sock.close()

    # 3. Verify MinimalH2Client chunks outbound H2_DATA <= 16384B and obeys 65535B window
    cert = EphemeralCert()
    srv_sock = socket.create_server(("127.0.0.1", 0))
    port = srv_sock.getsockname()[1]
    srv_ctx = cert.create_server_ssl_context(alpn_protocols=["h2"])
    cli_ctx = cert.create_client_ssl_context(verify=True, alpn_protocols=["h2"])
    observed_sizes: list[int] = []
    window_violation: list[str] = []

    def _raw_server() -> None:
        conn, _ = srv_sock.accept()
        with srv_ctx.wrap_socket(conn, server_side=True) as tls:
            tls.settimeout(5.0)
            pre = b""
            while len(pre) < len(H2_PREFACE):
                pre += tls.recv(len(H2_PREFACE) - len(pre))
            tls.sendall(build_h2_frame(H2_SETTINGS, 0, 0, b""))
            recv_bytes = bytearray()
            conn_win = 65535
            while True:
                ft, fl, sid, pl = _read_h2_frame_sync(tls)
                if ft == H2_SETTINGS and not (fl & H2_FLAG_ACK):
                    tls.sendall(build_h2_frame(H2_SETTINGS, H2_FLAG_ACK, 0, b""))
                elif ft == H2_DATA and sid == 1:
                    observed_sizes.append(len(pl))
                    conn_win -= len(pl)
                    if conn_win < 0:
                        window_violation.append(f"conn_win went negative: {conn_win}")
                    recv_bytes.extend(pl)
                    if pl and not (fl & H2_FLAG_END_STREAM):
                        conn_win += len(pl)
                        tls.sendall(build_h2_frame(H2_WINDOW_UPDATE, 0, 0, struct.pack(">I", len(pl))))
                        tls.sendall(build_h2_frame(H2_WINDOW_UPDATE, 0, 1, struct.pack(">I", len(pl))))
                    if fl & H2_FLAG_END_STREAM:
                        resp_h = HpackContext().encode([(":status", "200")])
                        tls.sendall(build_h2_frame(H2_HEADERS, H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM, 1, resp_h))
                        break

    t = threading.Thread(target=_raw_server, daemon=True)
    t.start()
    try:
        with MinimalH2Client("127.0.0.1", port, cli_ctx, server_hostname="localhost", timeout=5.0) as cli2:
            st, _h, _b = cli2.request("POST", "/api", body=body_80k)
            assert_eq(st, 200)
        t.join(timeout=3.0)
        assert_eq(window_violation, [])
        assert_true(len(observed_sizes) >= 5)
        assert_true(all(sz <= 16384 for sz in observed_sizes), f"Client frame exceeded 16384B: {observed_sizes}")
    finally:
        srv_sock.close()
        cert.cleanup()


def test_self_15_h2_hpack_ordering_rst_and_origin_reason(ctx: TestContext) -> None:
    # 1. MockCfH2Server interleaved HPACK dynamic-table decode on END_HEADERS + CONTINUATION + RST_STREAM
    h2 = ctx.mocks.start_cf_h2()
    ssl_ctx = h2.create_client_ssl_context(verify=True)
    raw = ssl_ctx.wrap_socket(socket.create_connection((h2.host, h2.port), timeout=5.0), server_hostname="localhost")
    try:
        raw.settimeout(5.0)
        raw.sendall(H2_PREFACE + build_h2_frame(H2_SETTINGS, 0, 0, b""))
        while True:
            ft, fl, _sid, _pl = _read_h2_frame_sync(raw)
            if ft == H2_SETTINGS and not (fl & H2_FLAG_ACK):
                raw.sendall(build_h2_frame(H2_SETTINGS, H2_FLAG_ACK, 0, b""))
                break

        enc = HpackContext()
        # Stream 1 HEADERS: inserts ("x-dyn-test", "alpha") at dynamic index 62, no END_STREAM
        s1_hdrs = enc.encode([
            (":method", "POST"),
            (":path", "/api"),
            (":scheme", "https"),
            (":authority", "localhost"),
        ]) + _encode_hpack_lit_inc("x-dyn-test", "alpha")
        raw.sendall(build_h2_frame(H2_HEADERS, H2_FLAG_END_HEADERS, 1, s1_hdrs))

        # Stream 3 HEADERS: references dynamic index 62 (0x80 | 62), WITH END_STREAM
        s3_hdrs = enc.encode([
            (":method", "HEAD"),
            (":path", "/api"),
            (":scheme", "https"),
            (":authority", "localhost"),
        ]) + bytes([0x80 | 62])
        raw.sendall(build_h2_frame(H2_HEADERS, H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM, 3, s3_hdrs))

        # Stream 3 must complete immediately with 200 (skip server SETTINGS ACK / WINDOW_UPDATE frames)
        def _next_stream_frame() -> tuple[int, int, int, bytes]:
            while True:
                ft, fl, sid, pl = _read_h2_frame_sync(raw)
                if ft in (H2_SETTINGS, H2_WINDOW_UPDATE) and sid == 0:
                    continue
                return ft, fl, sid, pl

        dec = HpackContext()
        ft3, fl3, sid3, pl3 = _next_stream_frame()
        assert_eq((ft3, sid3), (H2_HEADERS, 3))
        assert_true(bool(fl3 & H2_FLAG_END_STREAM))
        h3 = dict(dec.decode(pl3))
        assert_eq(h3.get(":status"), "200")

        # Now finish Stream 1 DATA (END_STREAM)
        raw.sendall(build_h2_frame(H2_DATA, H2_FLAG_END_STREAM, 1, b"TEST"))
        ft1, fl1, sid1, pl1 = _next_stream_frame()
        assert_eq((ft1, sid1), (H2_HEADERS, 1))
        assert_eq(dict(dec.decode(pl1)).get(":status"), "200")
        ft1d, fl1d, sid1d, pl1d = _next_stream_frame()
        assert_eq((ft1d, sid1d, pl1d), (H2_DATA, 1, b"TEST"))
        assert_true(bool(fl1d & H2_FLAG_END_STREAM))

        req_by_sid = {r.stream_id: r for r in h2.requests}
        assert_eq(req_by_sid[1].headers.get("x-dyn-test"), "alpha")
        assert_eq(req_by_sid[3].headers.get("x-dyn-test"), "alpha")

        # CONTINUATION + END_STREAM ordering on Stream 5, plus RST_STREAM on Stream 7 -> Stream 9 succeeds
        s5_full = enc.encode([
            (":method", "HEAD"),
            (":path", "/api"),
            (":scheme", "https"),
            (":authority", "localhost"),
        ])
        mid = len(s5_full) // 2
        raw.sendall(build_h2_frame(H2_HEADERS, H2_FLAG_END_STREAM, 5, s5_full[:mid]))
        raw.sendall(build_h2_frame(H2_CONTINUATION, H2_FLAG_END_HEADERS, 5, s5_full[mid:]))
        ft5, fl5, sid5, pl5 = _next_stream_frame()
        assert_eq((ft5, sid5), (H2_HEADERS, 5))
        assert_eq(dict(dec.decode(pl5)).get(":status"), "200")

        raw.sendall(build_h2_frame(H2_HEADERS, H2_FLAG_END_HEADERS, 7, s5_full))
        raw.sendall(build_h2_frame(H2_RST_STREAM, 0, 7, struct.pack(">I", 8)))
        s9_full = enc.encode([
            (":method", "POST"),
            (":path", "/api"),
            (":scheme", "https"),
            (":authority", "localhost"),
        ])
        raw.sendall(build_h2_frame(H2_HEADERS, H2_FLAG_END_HEADERS, 9, s9_full))
        raw.sendall(build_h2_frame(H2_DATA, H2_FLAG_END_STREAM, 9, b"OKAY"))
        ft9, _fl9, sid9, pl9 = _next_stream_frame()
        assert_eq((ft9, sid9), (H2_HEADERS, 9))
        assert_eq(dict(dec.decode(pl9)).get(":status"), "200")
        ft9d, fl9d, sid9d, pl9d = _next_stream_frame()
        assert_eq((ft9d, sid9d, pl9d), (H2_DATA, 9, b"OKAY"))
        assert_true(bool(fl9d & H2_FLAG_END_STREAM))
    finally:
        raw.close()

    # 2. MinimalH2Client interleaved HPACK + CONTINUATION/END_STREAM + RST_STREAM/GOAWAY fail-fast
    cert = EphemeralCert()
    srv_sock = socket.create_server(("127.0.0.1", 0))
    port = srv_sock.getsockname()[1]
    srv_ctx = cert.create_server_ssl_context(alpn_protocols=["h2"])
    cli_ctx = cert.create_client_ssl_context(verify=True, alpn_protocols=["h2"])

    def _client_interop_server() -> None:
        # Conn 1: interleaved HPACK dynamic table + CONTINUATION with END_STREAM
        c1, _ = srv_sock.accept()
        with srv_ctx.wrap_socket(c1, server_side=True) as tls:
            tls.settimeout(5.0)
            pre = b""
            while len(pre) < len(H2_PREFACE):
                pre += tls.recv(len(H2_PREFACE) - len(pre))
            tls.sendall(build_h2_frame(H2_SETTINGS, 0, 0, b""))
            end_streams = 0
            while end_streams < 2:
                ft, fl, _sid, _pl = _read_h2_frame_sync(tls)
                if ft == H2_SETTINGS and not (fl & H2_FLAG_ACK):
                    tls.sendall(build_h2_frame(H2_SETTINGS, H2_FLAG_ACK, 0, b""))
                elif ft in (H2_HEADERS, H2_DATA) and (fl & H2_FLAG_END_STREAM):
                    end_streams += 1
            s_enc = HpackContext()
            # Stream 1 HEADERS inserts x-srv-dyn=beta (index 62), no END_STREAM
            h1 = s_enc.encode([(":status", "200")]) + _encode_hpack_lit_inc("x-srv-dyn", "beta")
            tls.sendall(build_h2_frame(H2_HEADERS, H2_FLAG_END_HEADERS, 1, h1))
            # Stream 3 HEADERS (END_STREAM, NO END_HEADERS) + CONTINUATION (END_HEADERS) referencing index 62
            h3_part1 = s_enc.encode([(":status", "200")])
            h3_part2 = bytes([0x80 | 62])
            tls.sendall(build_h2_frame(H2_HEADERS, H2_FLAG_END_STREAM, 3, h3_part1))
            tls.sendall(build_h2_frame(H2_CONTINUATION, H2_FLAG_END_HEADERS, 3, h3_part2))
            # Stream 1 DATA (END_STREAM)
            tls.sendall(build_h2_frame(H2_DATA, H2_FLAG_END_STREAM, 1, b"DONE"))

        # Conn 2: immediate RST_STREAM
        c2, _ = srv_sock.accept()
        with srv_ctx.wrap_socket(c2, server_side=True) as tls:
            tls.settimeout(5.0)
            pre = b""
            while len(pre) < len(H2_PREFACE):
                pre += tls.recv(len(H2_PREFACE) - len(pre))
            tls.sendall(build_h2_frame(H2_SETTINGS, 0, 0, b""))
            while True:
                ft, fl, sid, _pl = _read_h2_frame_sync(tls)
                if ft == H2_SETTINGS and not (fl & H2_FLAG_ACK):
                    tls.sendall(build_h2_frame(H2_SETTINGS, H2_FLAG_ACK, 0, b""))
                elif ft == H2_HEADERS:
                    tls.sendall(build_h2_frame(H2_RST_STREAM, 0, sid, struct.pack(">I", 8)))
                    break

        # Conn 3: immediate GOAWAY
        c3, _ = srv_sock.accept()
        with srv_ctx.wrap_socket(c3, server_side=True) as tls:
            tls.settimeout(5.0)
            pre = b""
            while len(pre) < len(H2_PREFACE):
                pre += tls.recv(len(H2_PREFACE) - len(pre))
            tls.sendall(build_h2_frame(H2_SETTINGS, 0, 0, b""))
            while True:
                ft, fl, sid, _pl = _read_h2_frame_sync(tls)
                if ft == H2_SETTINGS and not (fl & H2_FLAG_ACK):
                    tls.sendall(build_h2_frame(H2_SETTINGS, H2_FLAG_ACK, 0, b""))
                elif ft == H2_HEADERS:
                    tls.sendall(build_h2_frame(H2_GOAWAY, 0, 0, struct.pack(">II", 0, 2)))
                    break

    t2 = threading.Thread(target=_client_interop_server, daemon=True)
    t2.start()
    try:
        with MinimalH2Client("127.0.0.1", port, cli_ctx, server_hostname="localhost", timeout=5.0) as cli_ok:
            res = cli_ok.request_many([("POST", "/api", {}, b"AA"), ("HEAD", "/api", {}, b"")])
            assert_eq(res[0][0], 200)
            assert_eq(res[0][1].get("x-srv-dyn"), "beta")
            assert_eq(res[0][2], b"DONE")
            assert_eq(res[1][0], 200)
            assert_eq(res[1][1].get("x-srv-dyn"), "beta")

        t0 = time.perf_counter()
        with MinimalH2Client("127.0.0.1", port, cli_ctx, server_hostname="localhost", timeout=5.0) as cli_rst:
            assert_raises(RuntimeError, cli_rst.request, "HEAD", "/api", match="RST_STREAM")
        assert_true(time.perf_counter() - t0 < 2.0, "RST_STREAM should fail fast")

        t1 = time.perf_counter()
        with MinimalH2Client("127.0.0.1", port, cli_ctx, server_hostname="localhost", timeout=5.0) as cli_go:
            assert_raises(RuntimeError, cli_go.request, "HEAD", "/api", match="GOAWAY")
        assert_true(time.perf_counter() - t1 < 2.0, "GOAWAY should fail fast")
        t2.join(timeout=3.0)
    finally:
        srv_sock.close()
        cert.cleanup()

    # 3. MockOriginServer non-200 HTTP reason phrase
    origin_404 = ctx.mocks.start_origin(use_tls=False, handler=lambda m, p, h, b: (404, {}, b"nope"))
    with socket.create_connection((origin_404.host, origin_404.port), timeout=3.0) as osock:
        osock.sendall(b"GET /missing HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        resp_404 = b""
        while ch := osock.recv(4096):
            resp_404 += ch
    assert_in(b"HTTP/1.1 404 Not Found\r\n", resp_404)


def get_tests() -> list[TestCase]:
    return [
        TestCase("SELF-01", 0, "INFRA", "self-test", "Runner CLI, framework context, coverage audit & strict missing-impl", test_self_01_runner_and_framework),
        TestCase("SELF-02", 0, "INFRA", "self-test", "MTProto dc_idx encoding/decoding (prod, media, raw 0, test DCs)", test_self_02_mtproto_dc_idx),
        TestCase("SELF-03", 0, "INFRA", "self-test", "MTProto obfuscated2 (raw & dd) handshake, key derivation & reserved prefix avoidance", test_self_03_mtproto_obfuscated2),
        TestCase("SELF-04", 0, "INFRA", "self-test", "Fake-TLS (ee) ClientHello/ServerHello HMAC, +-120s window & AppData records", test_self_04_mtproto_fake_tls),
        TestCase("SELF-05", 0, "INFRA", "self-test", "MTProto abridged, intermediate & padded packet codecs", test_self_05_mtproto_frame_codecs),
        TestCase("SELF-06", 0, "INFRA", "self-test", "MockTelegramDcServer obfuscated2 + 3-framing echo verification", test_self_06_mock_telegram_dc_server),
        TestCase("SELF-07", 0, "INFRA", "self-test", "MockWssServer /apiws & /apiws_test MTProto-over-WSS & SNI domain fronting", test_self_07_mock_wss_server_and_fronting),
        TestCase("SELF-08", 0, "INFRA", "self-test", "MockCfWorkerServer /apiws?dst=&dc= & configurable 429 Retry-After", test_self_08_mock_cf_worker_server),
        TestCase("SELF-09", 0, "INFRA", "self-test", "MockCfH2Server TLS ALPN h2, HPACK Huffman & multiplexed streams", test_self_09_mock_cf_h2_server),
        TestCase("SELF-10", 0, "INFRA", "self-test", "MockOriginServer TLS SNI capture & plain HTTP origin", test_self_10_mock_origin_server),
        TestCase("SELF-11", 0, "INFRA", "self-test", "RouterSession live safety lock, snapshot, idempotent restore & exception rollback", test_self_11_router_safety_snapshot_and_rollback),
        TestCase("SELF-12", 0, "INFRA", "self-test", "Artifact inspectors: ELF64, .ipk, .apk (ADB./ADBc), nft, UCI, JSON, JS, Lua", test_self_12_artifact_inspectors),
        TestCase("SELF-13", 0, "INFRA", "self-test", "Regression: RouterSession bare apk info recording & verified apk del rollback", test_self_13_router_safety_apk_info_and_verify),
        TestCase("SELF-14", 0, "INFRA", "self-test", "Regression: HTTP/2 DATA <=16384B chunking & WINDOW_UPDATE flow control (>65535B)", test_self_14_h2_chunking_and_flow_control),
        TestCase("SELF-15", 0, "INFRA", "self-test", "Regression: HTTP/2 immediate HPACK decode on END_HEADERS, CONTINUATION, RST_STREAM/GOAWAY & origin status reason", test_self_15_h2_hpack_ordering_rst_and_origin_reason),
    ]
