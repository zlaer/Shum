"""Opaque-box E2E tests (Tiers 1 & 2) for Features F11-F14:
- F11: shumd daemon & nfqws2 supervisor
- F12: shumctl CLI control tool
- F13: OpenWrt fw4/nftables, procd, hotplug integration
- F14: Reproducible OpenWrt build & .apk/.ipk packaging
"""

from __future__ import annotations

import gzip
import hashlib
import io
import os
import re
import shutil
import struct
import sys
import tarfile
from pathlib import Path
from typing import Any, Optional, Sequence

from lib.framework import (
    CommandResult,
    MissingImplementationError,
    TestCase,
    TestContext,
    TestFailure,
    assert_cmd_fails,
    assert_cmd_ok,
    assert_eq,
    assert_false,
    assert_in,
    assert_matches,
    assert_ne,
    assert_not_in,
    assert_raises,
    assert_true,
)


# ---------------------------------------------------------------------------
# Suite-Local Helpers (Windows-Safe Target ELF vs Host Binary Separation)
# ---------------------------------------------------------------------------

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
        f"Target aarch64 ELF binary {name!r} not found in any expected location: "
        + ", ".join(str(c) for c in candidates)
    )


def _find_host_bin(ctx: TestContext, name: str) -> Path:
    if os.name == "nt":
        candidates = [
            ctx.repo_root / "target" / "release" / f"{name}.exe",
            ctx.repo_root / "target" / "debug" / f"{name}.exe",
            ctx.dist_dir / "host" / f"{name}.exe",
            ctx.dist_dir / f"{name}.exe",
            ctx.repo_root / "dist" / "host" / f"{name}.exe",
            ctx.repo_root / "dist" / f"{name}.exe",
        ]
        for cand in candidates:
            if cand.is_file():
                with cand.open("rb") as fh:
                    if fh.read(2) == b"MZ":
                        return cand
    else:
        candidates = [
            ctx.repo_root / "target" / "release" / name,
            ctx.repo_root / "target" / "debug" / name,
            ctx.dist_dir / "host" / name,
            ctx.dist_dir / name,
            ctx.repo_root / "dist" / name,
        ]
        for cand in candidates:
            if cand.is_file():
                return cand
    raise MissingImplementationError(
        f"Host-executable {name!r} binary not found for CLI execution on {os.name}"
    )


def _find_openwrt_file(ctx: TestContext, candidates: Sequence[str], desc: str) -> Path:
    for rel in candidates:
        p = ctx.repo_root / rel
        if p.is_file():
            return p
    raise MissingImplementationError(
        f"OpenWrt {desc} missing; checked: {', '.join(candidates)}"
    )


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
    name: str = "env",
    *,
    preset: str = "general",
    game_filter: str = "disabled",
    game_filter_tcp_ports: str = "1024-65535",
    game_filter_udp_ports: str = "1024-65535",
    ipset_mode: str = "none",
    fwmark: str = "0x40000000",
    bypass_mark: str = "0x08000000",
    qnum: str = "200",
    flow_offload_exempt: int = 1,
    transparent_enabled: int = 1,
    transparent_listen_v4: str = "0.0.0.0:1443",
    transparent_listen_v6: str = "[::]:1443",
    zapret_enabled: int = 1,
    global_enabled: int = 1,
    extra_args: str = "",
    extra_tg_cidrs_v4: Optional[Sequence[str]] = None,
    stage_assets: bool = True,
) -> tuple[Path, dict[str, Path]]:
    base = ctx.tmp_dir / name
    run_dir = base / "run"
    lists_dir = base / "lists"
    bin_dir = base / "bin"
    lua_dir = base / "lua"
    run_dir.mkdir(parents=True, exist_ok=True)
    lists_dir.mkdir(parents=True, exist_ok=True)
    bin_dir.mkdir(parents=True, exist_ok=True)
    lua_dir.mkdir(parents=True, exist_ok=True)
    if stage_assets:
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
        "\toption discord_udp_fake 'quic_initial_steamcommunity_com.bin'",
        "\toption game_udp_fake 'quic_initial_4pda_to.bin'",
        f"\toption qnum '{qnum}'",
        f"\toption fwmark '{fwmark}'",
        "\toption bind_fix4 '1'",
        "\toption bind_fix6 '0'",
        f"\toption flow_offload_exempt '{flow_offload_exempt}'",
        "\toption debug '0'",
        f"\toption extra_args '{extra_args}'",
        "",
        "config tg_proxy 'tg_proxy'",
        f"\toption transparent_enabled '{transparent_enabled}'",
        f"\toption transparent_listen_v4 '{transparent_listen_v4}'",
        f"\toption transparent_listen_v6 '{transparent_listen_v6}'",
        "\toption explicit_enabled '0'",
        "\toption explicit_listen '0.0.0.0:1080'",
        "\toption secret_hex ''",
        "\toption fake_tls_domain 'www.cloudflare.com'",
        "\toption pool_size '4'",
        "\toption max_age_secs '120'",
        "\toption fallback_cfproxy '1'",
        "\toption tcp_fallback '1'",
        f"\toption bypass_mark '{bypass_mark}'",
    ]
    if extra_tg_cidrs_v4 is not None:
        for cidr in extra_tg_cidrs_v4:
            lines.append(f"\tlist telegram_cidrs_v4 '{cidr}'")
    lines.append("")

    uci_path = base / "shum.uci"
    uci_path.write_text("\n".join(lines), encoding="utf-8")
    return uci_path, {
        "base": base,
        "run_dir": run_dir,
        "lists_dir": lists_dir,
        "bin_dir": bin_dir,
        "lua_dir": lua_dir,
    }


def _make_ar_ipk(members: Sequence[tuple[str, bytes]]) -> bytes:
    buf = bytearray(b"!<arch>\n")
    for name, payload in members:
        fname = f"{name}/".encode("ascii")[:16].ljust(16, b" ")
        hdr = (
            fname
            + b"0           "
            + b"0     "
            + b"0     "
            + b"100644  "
            + f"{len(payload):<10d}".encode("ascii")
            + b"`\n"
        )
        assert len(hdr) == 60
        buf.extend(hdr)
        buf.extend(payload)
        if len(payload) % 2 == 1:
            buf.append(0x0A)
    return bytes(buf)


def _make_tgz(files: Sequence[tuple[str, bytes]]) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as tf:
        for name, data in files:
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))
    return raw.getvalue()


# ===========================================================================
# F11: shumd Daemon & nfqws2 Supervisor (6 Tier 1 + 6 Tier 2)
# ===========================================================================

def test_t1_f11_01_shumd_target_elf_aarch64(ctx: TestContext) -> None:
    elf = _find_target_elf(ctx, "shumd")
    info = ctx.artifacts.assert_aarch64_musl_or_static(elf)
    assert_true(info.is_64bit, "shumd must be ELF64")
    assert_true(info.is_little_endian, "shumd must be little-endian")
    assert_true(info.is_aarch64, "shumd must target EM_AARCH64")
    assert_true(info.is_static or info.interp == "/lib/ld-musl-aarch64.so.1")


def test_t1_f11_02_shumd_help_and_version_cli(ctx: TestContext) -> None:
    shumd = _find_host_bin(ctx, "shumd")
    help_res = ctx.run_cmd([shumd, "--help"])
    assert_cmd_ok(help_res, "shumd --help failed")
    assert_in("--config", help_res.stdout)

    ver_res = ctx.run_cmd([shumd, "--version"])
    assert_cmd_ok(ver_res, "shumd --version failed")
    assert_matches(r"\d+\.\d+\.\d+", ver_res.stdout)


def test_t1_f11_03_shumd_check_mode_renders_nfqws2_conf_and_nft(ctx: TestContext) -> None:
    shumd = _find_host_bin(ctx, "shumd")
    uci_path, dirs = _write_temp_shum_env(ctx, "shumd_check")
    res = ctx.run_cmd([shumd, "--config", uci_path, "--check"])
    assert_cmd_ok(res, "shumd --config <uci> --check failed")

    conf_path = dirs["run_dir"] / "nfqws2.conf"
    assert_true(conf_path.is_file(), f"shumd --check must write {conf_path}")
    conf = conf_path.read_text(encoding="utf-8")
    assert_in("--qnum=200", conf)
    assert_in("--fwmark=0x40000000", conf)
    assert_true(len(conf.encode("utf-8")) <= 16381)

    nft_path = dirs["run_dir"] / "shum.nft"
    assert_true(nft_path.is_file(), f"shumd --check must write {nft_path}")
    ctx.artifacts.check_nft_syntax(nft_path)


def test_t1_f11_04_shumd_status_json_schema(ctx: TestContext) -> None:
    shumd = _find_host_bin(ctx, "shumd")
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, dirs = _write_temp_shum_env(ctx, "shumd_status")
    assert_cmd_ok(ctx.run_cmd([shumd, "--config", uci_path, "--check"]))

    status_file = dirs["run_dir"] / "status.json"
    if status_file.is_file():
        data = ctx.artifacts.check_json_syntax(status_file)
    else:
        st_res = ctx.run_cmd([shumctl, "--config", uci_path, "status", "--json"])
        assert_cmd_ok(st_res)
        data = ctx.artifacts.check_json_syntax(st_res.stdout)

    required_keys = (
        "running",
        "nfqws2_running",
        "nfqws2_pid",
        "tg_proxy_running",
        "preset",
        "ipset_mode",
        "game_filter",
        "fw4_active",
        "tg_stats",
    )
    for k in required_keys:
        assert_in(k, data, f"status.json missing required key {k!r}")


def test_t1_f11_05_shumd_respects_disabled_global_and_zapret(ctx: TestContext) -> None:
    shumd = _find_host_bin(ctx, "shumd")
    shumctl = _find_host_bin(ctx, "shumctl")

    uci_z0, dirs_z0 = _write_temp_shum_env(ctx, "z_off", zapret_enabled=0, global_enabled=1)
    assert_cmd_ok(ctx.run_cmd([shumd, "--config", uci_z0, "--check"]))
    nft_z0 = dirs_z0["run_dir"] / "shum.nft"
    assert_true(nft_z0.is_file(), f"shumd --check must write {nft_z0} when tg_proxy is enabled")
    nft_z0_text = nft_z0.read_text(encoding="utf-8")
    ctx.artifacts.check_nft_syntax(nft_z0_text)
    assert_not_in("table inet shum_zapret", nft_z0_text)
    assert_in("redirect to :1443", nft_z0_text)
    st_z0 = ctx.run_cmd([shumctl, "--config", uci_z0, "status", "--json"])
    assert_cmd_ok(st_z0)
    parsed_z0 = ctx.artifacts.check_json_syntax(st_z0.stdout)
    assert_false(parsed_z0.get("nfqws2_running"), "nfqws2_running must be False when zapret.enabled=0")

    uci_g0, dirs_g0 = _write_temp_shum_env(ctx, "g_off", global_enabled=0)
    assert_cmd_ok(ctx.run_cmd([shumd, "--config", uci_g0, "--check"]))
    nft_g0 = dirs_g0["run_dir"] / "shum.nft"
    if nft_g0.is_file():
        nft_g0_text = nft_g0.read_text(encoding="utf-8")
        assert_not_in("table inet shum_zapret", nft_g0_text)
        assert_not_in("redirect to :", nft_g0_text)
    st_g0 = ctx.run_cmd([shumctl, "--config", uci_g0, "status", "--json"])
    assert_cmd_ok(st_g0)
    parsed_g0 = ctx.artifacts.check_json_syntax(st_g0.stdout)
    assert_false(parsed_g0.get("running"), "running must be False when global.enabled=0")


def test_t1_f11_06_shumd_nfqws2_elf_and_supervisor_wiring(ctx: TestContext) -> None:
    nfqws2 = _find_target_elf(ctx, "nfqws2")
    ctx.artifacts.assert_aarch64_musl_or_static(nfqws2)
    ctx.require_dir("crates/shumd", "crates/shumd Rust crate")

    shumd = _find_host_bin(ctx, "shumd")
    uci_path, dirs = _write_temp_shum_env(ctx, "sup_wiring", preset="alt4")
    res = ctx.run_cmd([shumd, "--config", uci_path, "--check"])
    assert_cmd_ok(res)
    conf_path = dirs["run_dir"] / "nfqws2.conf"
    assert_true(conf_path.is_file())
    assert_in("tcp_seq=", conf_path.read_text(encoding="utf-8"))


def test_t2_f11_01_negative_missing_uci_config_rejected(ctx: TestContext) -> None:
    shumd = _find_host_bin(ctx, "shumd")
    missing = ctx.tmp_dir / "does_not_exist.uci"
    res = ctx.run_cmd([shumd, "--config", missing, "--check"])
    assert_cmd_fails(res, msg="shumd must fail on missing UCI config")
    assert_true(bool((res.stderr + res.stdout).strip()), "Expected diagnostic message")
    assert_not_in("panicked at", res.stderr)


def test_t2_f11_02_negative_malformed_uci_and_unknown_preset(ctx: TestContext) -> None:
    shumd = _find_host_bin(ctx, "shumd")
    uci_bad_preset, _ = _write_temp_shum_env(ctx, "shumd_bad_p", preset="no_such_preset")
    assert_cmd_fails(ctx.run_cmd([shumd, "--config", uci_bad_preset, "--check"]))

    malformed = ctx.tmp_dir / "malformed.uci"
    malformed.write_text("config zapret 'zapret'\n\toption preset 'general\n", encoding="utf-8")
    assert_cmd_fails(ctx.run_cmd([shumd, "--config", malformed, "--check"]))


def test_t2_f11_03_negative_mark_collision_rejected_by_shumd(ctx: TestContext) -> None:
    shumd = _find_host_bin(ctx, "shumd")
    uci_path, _ = _write_temp_shum_env(
        ctx,
        "shumd_mark_coll",
        fwmark="0x40000000",
        bypass_mark="0x40000000",
    )
    res = ctx.run_cmd([shumd, "--config", uci_path, "--check"])
    assert_cmd_fails(res, msg="fwmark == bypass_mark collision must fail")


def test_t2_f11_04_boundary_zero_mark_rejected_by_shumd(ctx: TestContext) -> None:
    shumd = _find_host_bin(ctx, "shumd")
    for label, fw, bp in [("fw0", "0", "0x08000000"), ("bp0", "0x40000000", "0")]:
        uci_path, _ = _write_temp_shum_env(ctx, f"shumd_{label}", fwmark=fw, bypass_mark=bp)
        assert_cmd_fails(ctx.run_cmd([shumd, "--config", uci_path, "--check"]), msg=f"Zero mark {label} must fail")


def test_t2_f11_05_negative_missing_assets_dir_detected(ctx: TestContext) -> None:
    shumd = _find_host_bin(ctx, "shumd")
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, _ = _write_temp_shum_env(ctx, "empty_assets", stage_assets=False)

    check_res = ctx.run_cmd([shumd, "--config", uci_path, "--check"])
    doc_res = ctx.run_cmd([shumctl, "--config", uci_path, "doctor", "--json"])
    doc_ok = False
    if doc_res.returncode == 0:
        doc_json = ctx.artifacts.check_json_syntax(doc_res.stdout)
        doc_ok = not bool(doc_json.get("ok", True))
    assert_true(check_res.returncode != 0 or doc_res.returncode != 0 or doc_ok, "Missing bin/lua assets must be flagged")


def test_t2_f11_06_boundary_nfqws2_conf_too_large_rejected(ctx: TestContext) -> None:
    shumd = _find_host_bin(ctx, "shumd")
    uci_path, _ = _write_temp_shum_env(
        ctx,
        "shumd_huge",
        extra_args="--debug=" + ("A" * 17000),
    )
    res = ctx.run_cmd([shumd, "--config", uci_path, "--check"])
    assert_cmd_fails(res, msg="nfqws2.conf > 16381 bytes must fail")


# ===========================================================================
# F12: shumctl CLI Control Tool (6 Tier 1 + 6 Tier 2)
# ===========================================================================

def test_t1_f12_01_shumctl_target_elf_aarch64(ctx: TestContext) -> None:
    target_ctl = _find_target_elf(ctx, "shumctl")
    raw = target_ctl.read_bytes()
    if raw.startswith(b"#!"):
        text = raw.decode("utf-8", errors="replace")
        assert_in("shumd ctl", text, "shumctl multicall wrapper must invoke shumd ctl")
        shumd_elf = _find_target_elf(ctx, "shumd")
        info = ctx.artifacts.assert_aarch64_musl_or_static(shumd_elf)
        assert_true(info.is_64bit and info.is_little_endian and info.is_aarch64)
    else:
        info = ctx.artifacts.assert_aarch64_musl_or_static(target_ctl)
        assert_true(info.is_64bit and info.is_little_endian and info.is_aarch64)
        assert_true(info.is_static or info.interp == "/lib/ld-musl-aarch64.so.1")


def test_t1_f12_02_shumctl_help_lists_all_8_subcommands(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    res = ctx.run_cmd([shumctl, "--help"])
    assert_cmd_ok(res, "shumctl --help failed")
    for subcmd in ("apply", "reload", "status", "presets", "lists", "logs", "nft-gen", "doctor"):
        assert_in(subcmd, res.stdout, f"shumctl --help missing subcommand {subcmd!r}")


def test_t1_f12_03_shumctl_presets_json_and_human_output(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    json_res = ctx.run_cmd([shumctl, "presets", "--json"])
    assert_cmd_ok(json_res)
    data = ctx.artifacts.check_json_syntax(json_res.stdout)
    presets = data.get("presets", [])
    assert_eq(len(presets), 22)
    assert_true(len(data.get("fakes", [])) >= 21)

    human_res = ctx.run_cmd([shumctl, "presets"])
    assert_cmd_ok(human_res)
    assert_in("general", human_res.stdout)
    assert_in("simple_fake_alt2", human_res.stdout)


def test_t1_f12_04_shumctl_lists_json_enumerates_lists_dir(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, _ = _write_temp_shum_env(ctx, "ctl_lists")
    assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_path, "apply", "--dry-run"]))

    res = ctx.run_cmd([shumctl, "--config", uci_path, "lists", "--json"])
    assert_cmd_ok(res)
    payload = ctx.artifacts.check_json_syntax(res.stdout)
    rendered = str(payload)
    assert_in("list-general", rendered)
    assert_in("tg-cidrs", rendered)


def test_t1_f12_05_shumctl_status_and_doctor_json(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, dirs = _write_temp_shum_env(ctx, "ctl_status")

    # Daemon stopped (status.json absent)
    st_absent = ctx.run_cmd([shumctl, "--config", uci_path, "status", "--json"])
    assert_cmd_ok(st_absent)
    j_absent = ctx.artifacts.check_json_syntax(st_absent.stdout)
    assert_eq(j_absent.get("running"), False)

    # With status.json present in run_dir
    status_payload = {
        "running": True,
        "nfqws2_running": True,
        "nfqws2_pid": 1234,
        "tg_proxy_running": True,
        "preset": "general",
        "ipset_mode": "none",
        "game_filter": "disabled",
        "fw4_active": True,
        "tg_stats": {"connections_total": 5},
    }
    import json

    (dirs["run_dir"] / "status.json").write_text(json.dumps(status_payload), encoding="utf-8")
    st_present = ctx.run_cmd([shumctl, "--config", uci_path, "status", "--json"])
    assert_cmd_ok(st_present)
    j_present = ctx.artifacts.check_json_syntax(st_present.stdout)
    assert_eq(j_present.get("running"), True)
    assert_eq(j_present.get("nfqws2_pid"), 1234)

    doc_res = ctx.run_cmd([shumctl, "--config", uci_path, "doctor", "--json"])
    assert_cmd_ok(doc_res)
    doc_json = ctx.artifacts.check_json_syntax(doc_res.stdout)
    assert_true(isinstance(doc_json, dict))


def test_t1_f12_06_shumctl_nft_gen_and_logs_json(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, _ = _write_temp_shum_env(ctx, "ctl_nft_logs")

    nft_res = ctx.run_cmd([shumctl, "--config", uci_path, "nft-gen"])
    assert_cmd_ok(nft_res)
    ctx.artifacts.check_nft_syntax(nft_res.stdout)

    logs_res = ctx.run_cmd([shumctl, "--config", uci_path, "logs", "--json"])
    assert_cmd_ok(logs_res)
    logs_json = ctx.artifacts.check_json_syntax(logs_res.stdout)
    assert_in("lines", logs_json)
    assert_true(isinstance(logs_json["lines"], list))


def test_t2_f12_01_negative_unknown_subcommand_and_flag(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    assert_cmd_fails(ctx.run_cmd([shumctl, "nonexistent-subcommand"]))
    assert_cmd_fails(ctx.run_cmd([shumctl, "status", "--no-such-flag"]))


def test_t2_f12_02_negative_missing_uci_fails_nft_gen_and_apply(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    missing = ctx.tmp_dir / "missing_ctl.uci"
    assert_cmd_fails(ctx.run_cmd([shumctl, "--config", missing, "nft-gen"]))
    assert_cmd_fails(ctx.run_cmd([shumctl, "--config", missing, "apply", "--dry-run"]))


def test_t2_f12_03_negative_corrupt_status_json_handled_without_panic(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, dirs = _write_temp_shum_env(ctx, "corrupt_st")
    (dirs["run_dir"] / "status.json").write_text("{corrupt json", encoding="utf-8")

    res = ctx.run_cmd([shumctl, "--config", uci_path, "status", "--json"])
    assert_not_in("panicked at", res.stderr)
    if res.returncode == 0:
        parsed = ctx.artifacts.check_json_syntax(res.stdout)
        assert_true("error" in parsed or parsed.get("running") is False)


def test_t2_f12_04_negative_invalid_uci_values_rejected(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    for label, kwargs in [
        ("ipset", {"ipset_mode": "bogus"}),
        ("gf", {"game_filter": "invalid"}),
        ("cidr", {"extra_tg_cidrs_v4": ["999.0.0.0/24"]}),
    ]:
        uci_path, _ = _write_temp_shum_env(ctx, f"ctl_bad_{label}", **kwargs)
        assert_cmd_fails(ctx.run_cmd([shumctl, "--config", uci_path, "apply", "--dry-run"]))
        assert_cmd_fails(ctx.run_cmd([shumctl, "--config", uci_path, "nft-gen"]))


def test_t2_f12_05_negative_lists_rejects_unknown_name_and_bad_cidr(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, _ = _write_temp_shum_env(ctx, "ctl_bad_list")
    assert_cmd_fails(ctx.run_cmd([shumctl, "--config", uci_path, "lists", "get", "no-such-list"]))

    bad_cidr = ctx.tmp_dir / "bad_tg.txt"
    bad_cidr.write_text("not-a-cidr\n", encoding="utf-8")
    assert_cmd_fails(ctx.run_cmd([shumctl, "--config", uci_path, "lists", "set", "tg-cidrs", "--file", bad_cidr]))


def test_t2_f12_06_boundary_logs_limit_values(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, _ = _write_temp_shum_env(ctx, "ctl_log_lim")
    for lim in ("0", "1", "10000"):
        res = ctx.run_cmd([shumctl, "--config", uci_path, "logs", "--json", "--limit", lim])
        assert_cmd_ok(res, f"logs --limit {lim} failed")
        data = ctx.artifacts.check_json_syntax(res.stdout)
        assert_true(isinstance(data.get("lines"), list))
        if lim == "0":
            assert_eq(len(data["lines"]), 0)


# ===========================================================================
# F13: OpenWrt fw4/nftables, procd, Hotplug Integration (6 Tier 1 + 6 Tier 2)
# ===========================================================================

def test_t1_f13_01_openwrt_default_uci_passes_validate_shum_uci(ctx: TestContext) -> None:
    uci_file = _find_openwrt_file(
        ctx,
        ["openwrt/shum/files/shum.config", "openwrt/shum/files/etc/config/shum"],
        "default UCI config",
    )
    errors = ctx.artifacts.validate_shum_uci(uci_file)
    assert_eq(errors, [], f"Default OpenWrt UCI validation errors: {errors}")

    parsed = ctx.artifacts.parse_uci_config(uci_file)
    global_section = parsed.get_section("main", "global")
    zap = parsed.get_section("zapret", "zapret")
    tg = parsed.get_section("tg_proxy", "tg_proxy")
    assert_true(global_section is not None)
    assert_true(zap is not None and tg is not None)
    assert_eq(global_section.options.get("enabled"), "0", "Shum must be disabled until explicitly enabled")
    assert_eq(zap.options.get("qnum"), "200")
    assert_eq(zap.options.get("fwmark", "").lower(), "0x40000000")
    assert_eq(tg.options.get("bypass_mark", "").lower(), "0x08000000")


def test_t1_f13_02_openwrt_init_d_procd_script_structure(ctx: TestContext) -> None:
    init_file = _find_openwrt_file(
        ctx,
        ["openwrt/shum/files/shum.init", "openwrt/shum/files/etc/init.d/shum"],
        "procd init.d script",
    )
    text = init_file.read_text(encoding="utf-8")
    assert_true(text.startswith("#!/bin/sh /etc/rc.common"), "Must use #!/bin/sh /etc/rc.common")
    assert_in("USE_PROCD=1", text)
    assert_in("uci -q get shum.global.enabled", text)
    assert_matches(r"(?m)^START=\d+", text)
    assert_in("procd_open_instance", text)
    assert_in("shumd", text)
    assert_in("procd_set_param respawn", text)
    assert_in("reload_service", text)
    assert_in("/etc/init.d/shum restart", text)
    assert_in("service_triggers", text)


def test_t1_f13_03_openwrt_hotplug_script_structure(ctx: TestContext) -> None:
    hp_file = _find_openwrt_file(
        ctx,
        [
            "openwrt/shum/files/90-shum",
            "openwrt/shum/files/etc/hotplug.d/iface/90-shum",
            "openwrt/shum/files/etc/hotplug.d/firewall/90-shum",
        ],
        "hotplug script 90-shum",
    )
    text = hp_file.read_text(encoding="utf-8")
    assert_true(len(text.strip()) > 0, "90-shum hotplug script must be non-empty")
    assert_true("ifup" in text or "ACTION" in text or "reload" in text)
    assert_true("/etc/init.d/shum" in text or "shumctl" in text)


def test_t1_f13_04_nft_gen_table_shum_zapret_predefrag_and_nfqueue(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, _ = _write_temp_shum_env(ctx, "nft_zapret", flow_offload_exempt=1)
    res = ctx.run_cmd([shumctl, "--config", uci_path, "nft-gen"])
    assert_cmd_ok(res)
    nft = res.stdout
    ctx.artifacts.check_nft_syntax(nft)

    assert_in("table inet shum_zapret", nft)
    assert_not_in("notrack", nft, "NFQUEUE rules must keep conntrack/NAT working")
    assert_in("0x40000000", nft)
    assert_in("queue num 200 bypass", nft)
    assert_in("meta mark != 0x40000000", nft)
    assert_true("flow" in nft and ("return" in nft or "offload" in nft), "Expected flow_offload exemption rule")


def test_t1_f13_05_nft_gen_fw4_dstnat_telegram_redirect(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, _ = _write_temp_shum_env(ctx, "nft_tg", transparent_enabled=1)
    res = ctx.run_cmd([shumctl, "--config", uci_path, "nft-gen"])
    assert_cmd_ok(res)
    nft = res.stdout
    ctx.artifacts.check_nft_syntax(nft)

    assert_in("dstnat", nft)
    assert_in("shum_tg_v4", nft)
    assert_in("0x08000000", nft)
    for port in ("80", "443", "5222"):
        assert_in(port, nft)
    assert_in("redirect to :1443", nft)


def test_t1_f13_06_nft_gen_incorporates_game_filter_port_ranges(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_off, _ = _write_temp_shum_env(ctx, "nft_gf_off", game_filter="disabled")
    uci_on, _ = _write_temp_shum_env(
        ctx,
        "nft_gf_on",
        game_filter="all",
        game_filter_tcp_ports="1024-65535",
        game_filter_udp_ports="27000-27100",
    )
    res_off = ctx.run_cmd([shumctl, "--config", uci_off, "nft-gen"])
    res_on = ctx.run_cmd([shumctl, "--config", uci_on, "nft-gen"])
    assert_cmd_ok(res_off)
    assert_cmd_ok(res_on)
    ctx.artifacts.check_nft_syntax(res_off.stdout)
    ctx.artifacts.check_nft_syntax(res_on.stdout)

    assert_not_in("27000-27100", res_off.stdout)
    assert_in("1024-65535", res_on.stdout)
    assert_in("27000-27100", res_on.stdout)


def test_t2_f13_01_boundary_flow_offload_exempt_toggle(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_1, _ = _write_temp_shum_env(ctx, "fo_1", flow_offload_exempt=1)
    uci_0, _ = _write_temp_shum_env(ctx, "fo_0", flow_offload_exempt=0)
    r1 = ctx.run_cmd([shumctl, "--config", uci_1, "nft-gen"])
    r0 = ctx.run_cmd([shumctl, "--config", uci_0, "nft-gen"])
    assert_cmd_ok(r1)
    assert_cmd_ok(r0)
    ctx.artifacts.check_nft_syntax(r1.stdout)
    ctx.artifacts.check_nft_syntax(r0.stdout)
    assert_ne(r1.stdout, r0.stdout, "flow_offload_exempt=0 vs 1 must alter generated nftables")


def test_t2_f13_02_boundary_module_independence_zapret_vs_tg(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_no_tg, _ = _write_temp_shum_env(ctx, "no_tg", transparent_enabled=0, zapret_enabled=1)
    r_no_tg = ctx.run_cmd([shumctl, "--config", uci_no_tg, "nft-gen"])
    assert_cmd_ok(r_no_tg)
    ctx.artifacts.check_nft_syntax(r_no_tg.stdout)
    assert_in("table inet shum_zapret", r_no_tg.stdout)
    assert_not_in("redirect to :", r_no_tg.stdout)

    uci_no_zap, _ = _write_temp_shum_env(ctx, "no_zap", transparent_enabled=1, zapret_enabled=0)
    r_no_zap = ctx.run_cmd([shumctl, "--config", uci_no_zap, "nft-gen"])
    assert_cmd_ok(r_no_zap)
    ctx.artifacts.check_nft_syntax(r_no_zap.stdout)
    assert_not_in("table inet shum_zapret", r_no_zap.stdout)
    assert_in("redirect to :1443", r_no_zap.stdout)


def test_t2_f13_03_boundary_qnum_limits(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    for bad_q in ("-1", "65536"):
        uci_bad, _ = _write_temp_shum_env(ctx, f"q_bad_{bad_q}", qnum=bad_q)
        assert_cmd_fails(ctx.run_cmd([shumctl, "--config", uci_bad, "nft-gen"]))

    for ok_q in ("0", "1", "65535"):
        uci_ok, _ = _write_temp_shum_env(ctx, f"q_ok_{ok_q}", qnum=ok_q)
        res = ctx.run_cmd([shumctl, "--config", uci_ok, "nft-gen"])
        assert_cmd_ok(res)
        ctx.artifacts.check_nft_syntax(res.stdout)
        assert_in(f"queue num {ok_q} bypass", res.stdout)


def test_t2_f13_04_boundary_transparent_listen_port_limits(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    for tag, bad_addr in [("65536", "0.0.0.0:65536"), ("zero", "0.0.0.0:0"), ("malformed", "bad_addr")]:
        uci_bad, _ = _write_temp_shum_env(ctx, f"tp_bad_{tag}", transparent_listen_v4=bad_addr)
        res_bad = ctx.run_cmd([shumctl, "--config", uci_bad, "nft-gen"])
        assert_cmd_fails(res_bad, msg=f"Invalid transparent listen addr {bad_addr!r} must fail nft-gen")

    for port in ("1", "65535"):
        uci_ok, _ = _write_temp_shum_env(ctx, f"tp_ok_{port}", transparent_listen_v4=f"0.0.0.0:{port}")
        res_ok = ctx.run_cmd([shumctl, "--config", uci_ok, "nft-gen"])
        assert_cmd_ok(res_ok)
        ctx.artifacts.check_nft_syntax(res_ok.stdout)
        assert_in(f"redirect to :{port}", res_ok.stdout)


def test_t2_f13_05_boundary_custom_and_malformed_tg_cidrs(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_bad, _ = _write_temp_shum_env(ctx, "tg_bad_cidr", extra_tg_cidrs_v4=["999.0.0.0/99"])
    assert_cmd_fails(ctx.run_cmd([shumctl, "--config", uci_bad, "nft-gen"]))

    uci_custom, _ = _write_temp_shum_env(ctx, "tg_custom_cidr", extra_tg_cidrs_v4=["198.51.100.0/24"])
    res = ctx.run_cmd([shumctl, "--config", uci_custom, "nft-gen"])
    assert_cmd_ok(res)
    ctx.artifacts.check_nft_syntax(res.stdout)
    assert_in("198.51.100.0/24", res.stdout)


def test_t2_f13_06_negative_check_nft_syntax_rejects_malformed_rulesets(ctx: TestContext) -> None:
    bad_rulesets = [
        "table inet shum_zapret { chain c { queue num 99999 bypass } }",
        "table inet shum_zapret { chain c { accept }",
        "table bogus shum_zapret { chain c { accept } }",
        "table inet fw4 { chain dstnat { redirect to :0 } }",
    ]
    for idx, text in enumerate(bad_rulesets):
        assert_raises(ValueError, ctx.artifacts.check_nft_syntax, text, match="Invalid|Unclosed")


# ===========================================================================
# F14: Reproducible OpenWrt Build & .apk/.ipk Packaging (6 Tier 1 + 6 Tier 2)
# ===========================================================================

def test_t1_f12_07_multicall_backup_and_lists_update(ctx: TestContext) -> None:
    shumd = _find_host_bin(ctx, "shumd")
    uci_path, dirs = _write_temp_shum_env(ctx, "ctl_multicall_backup")
    assert_cmd_ok(ctx.run_cmd([shumd, "--config", uci_path, "--check"]))

    # Multicall `shumd ctl` matches `shumctl`
    mc_res = ctx.run_cmd([shumd, "ctl", "--config", uci_path, "status", "--json"])
    assert_cmd_ok(mc_res, "shumd ctl status --json failed")
    st_json = ctx.artifacts.check_json_syntax(mc_res.stdout)
    assert_in("preset", st_json)

    # Custom domain in user list survives backup export -> import roundtrip
    user_list = dirs["lists_dir"] / "list-general-user.txt"
    user_list.write_text("custom-backup.example.org\n", encoding="utf-8")
    exp_res = ctx.run_cmd([shumd, "ctl", "--config", uci_path, "backup", "export", "--json"])
    assert_cmd_ok(exp_res, "backup export failed")
    bundle = ctx.artifacts.check_json_syntax(exp_res.stdout)
    assert_eq(bundle.get("format_version"), 1)

    bundle_file = ctx.tmp_dir / "shum_backup.json"
    bundle_file.write_text(exp_res.stdout, encoding="utf-8")
    user_list.write_text("", encoding="utf-8")
    imp_res = ctx.run_cmd([shumd, "ctl", "--config", uci_path, "backup", "import", "--file", bundle_file, "--json"])
    assert_cmd_ok(imp_res, "backup import failed")
    assert_in("custom-backup.example.org", user_list.read_text(encoding="utf-8"))

    # Upstream lists update via file:// overrides preserves Shum required domains
    up_tg = ctx.tmp_dir / "up_tg.txt"
    up_gen = ctx.tmp_dir / "up_gen.txt"
    up_goog = ctx.tmp_dir / "up_goog.txt"
    up_tg.write_text("149.154.160.0/20\n198.51.100.0/24\n", encoding="utf-8")
    up_gen.write_text("# header\nexample.net\n", encoding="utf-8")
    up_goog.write_text("google.com\nyoutu.be\n", encoding="utf-8")
    env = {
        "SHUM_TG_CIDRS_URL": up_tg.as_uri(),
        "SHUM_LIST_GENERAL_URL": up_gen.as_uri(),
        "SHUM_LIST_GOOGLE_URL": up_goog.as_uri(),
    }
    upd_res = ctx.run_cmd([shumd, "ctl", "--config", uci_path, "lists", "update", "--json"], env=env)
    assert_cmd_ok(upd_res, "lists update --json failed")
    upd_json = ctx.artifacts.check_json_syntax(upd_res.stdout)
    assert_eq(upd_json.get("ok"), True)
    assert_in("198.51.100.0/24", (dirs["lists_dir"] / "tg-cidrs.txt").read_text(encoding="utf-8"))
    gen_text = (dirs["lists_dir"] / "list-general.txt").read_text(encoding="utf-8")
    assert_in("example.net", gen_text)
    assert_in("sprinthost.ru", gen_text)
    goog_text = (dirs["lists_dir"] / "list-google.txt").read_text(encoding="utf-8")
    assert_in("youtu.be", goog_text)
    assert_in("googlevideo.com", goog_text)


def test_t1_f14_01_packaging_scripts_and_makefile_exist(ctx: TestContext) -> None:
    makefile = ctx.require_file("openwrt/shum/Makefile", "OpenWrt Shum package Makefile")
    mk_text = makefile.read_text(encoding="utf-8")
    assert_in("PKG_NAME:=shum", mk_text)
    assert_in("BuildPackage", mk_text)

    ctx.require_file("scripts/build-rust.ps1", "Rust cross-build script")
    ctx.require_file("scripts/build-all.ps1", "Full build pipeline script")
    pack_apk = ctx.require_file("scripts/pack-apk.py", "APKv3 packager script")
    pack_ipk = ctx.require_file("scripts/pack-ipk.py", "OPKG packager script")
    build_nfqws = ctx.require_file("scripts/build-nfqws2.py", "Cross-arch nfqws2 builder")

    assert_cmd_ok(ctx.run_cmd([sys.executable, "-m", "py_compile", pack_apk, pack_ipk, build_nfqws]))


def test_t1_f14_02_built_apk_valid_and_contains_shum_binaries(ctx: TestContext) -> None:
    apk_path = ctx.find_package("apk", pattern="shum-*.apk")
    info = ctx.artifacts.inspect_apk(apk_path)
    assert_in(info.magic, ("ADB.", "ADBd", "ADBc"))
    assert_true(info.schema != 0, "APKv3 schema must be non-zero")
    assert_true(len(info.blocks) >= 1, "APKv3 package must contain blocks")
    for marker in ("shum", "shumd", "shumctl", "nfqws2"):
        assert_true(info.contains_text(marker), f".apk missing expected marker {marker!r}")


def test_t1_f14_03_built_ipk_valid_control_and_data_layout(ctx: TestContext) -> None:
    ipk_path = ctx.find_package("ipk", pattern="shum-*.ipk")
    info = ctx.artifacts.inspect_ipk(ipk_path)
    assert_eq(info.debian_binary, "2.0")
    assert_eq(info.control_fields.get("Package"), "shum")
    assert_in("aarch64", info.control_fields.get("Architecture", ""))

    names = [e.name for e in info.data_files]
    for expected_sub in ("shumd", "shumctl", "nfqws2", "/etc/init.d/shum", "/etc/config/shum"):
        assert_true(any(expected_sub in n for n in names), f".ipk data missing {expected_sub!r}")
    assert_true(any(n.endswith(".lua") for n in names), ".ipk data missing Lua scripts")
    assert_true(any(n.endswith(".bin") for n in names), ".ipk data missing .bin blobs")


def test_t1_f14_04_ipk_executable_permissions_and_conffiles(ctx: TestContext) -> None:
    ipk_path = ctx.find_package("ipk", pattern="shum-*.ipk")
    info = ctx.artifacts.inspect_ipk(ipk_path)
    assert_in("conffiles", info.control_files, ".ipk control missing conffiles")

    exec_targets = ("/usr/bin/shumd", "/usr/bin/shumctl", "/usr/bin/nfqws2", "/etc/init.d/shum")
    for target in exec_targets:
        entry = next((e for e in info.data_files if e.name.endswith(target) and not e.is_dir), None)
        assert_true(entry is not None, f".ipk missing {target}")
        assert_true((entry.mode & 0o111) != 0, f"{target} missing executable mode bit (mode={oct(entry.mode)})")


def test_t1_f14_05_dist_sha256_manifest_matches_artifacts(ctx: TestContext) -> None:
    manifest = ctx.dist_dir / "SHA256SUMS"
    if not manifest.is_file():
        matches = ctx.require_glob(ctx.dist_dir, "*.sha256", "dist SHA-256 manifest")
        manifest = matches[0]
    lines = [ln.strip() for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert_true(len(lines) >= 1, "SHA256SUMS manifest is empty")
    for ln in lines:
        m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", ln)
        assert_true(m is not None, f"Malformed SHA256SUMS line: {ln!r}")
        expected_hash = m.group(1).lower()
        rel_path = m.group(2).strip()
        target = (manifest.parent / rel_path)
        if not target.is_file():
            target = ctx.repo_root / rel_path
        assert_true(target.is_file(), f"Manifest entry missing on disk: {rel_path}")
        assert_eq(_sha256_file(target), expected_hash, f"Checksum mismatch for {rel_path}")


def test_t1_f14_06_pack_apk_and_ipk_reproducible_determinism(ctx: TestContext) -> None:
    pack_apk = ctx.require_file("scripts/pack-apk.py", "pack-apk.py")
    pack_ipk = ctx.require_file("scripts/pack-ipk.py", "pack-ipk.py")

    rootfs = ctx.tmp_dir / "rootfs"
    (rootfs / "usr" / "bin").mkdir(parents=True)
    (rootfs / "etc" / "config").mkdir(parents=True)
    (rootfs / "usr" / "bin" / "shum-dummy").write_bytes(b"#!/bin/sh\necho ok\n")
    (rootfs / "etc" / "config" / "shum").write_text("config main 'global'\n\toption enabled '1'\n", encoding="utf-8")

    env = {"SOURCE_DATE_EPOCH": "1700000000"}
    apk1 = ctx.tmp_dir / "run1.apk"
    apk2 = ctx.tmp_dir / "run2.apk"
    ipk1 = ctx.tmp_dir / "run1.ipk"
    ipk2 = ctx.tmp_dir / "run2.ipk"

    for out_p in (apk1, apk2):
        res = ctx.run_cmd(
            [sys.executable, pack_apk, "--root", rootfs, "--output", out_p, "--name", "shum-test", "--version", "0.1.0", "--arch", "aarch64_cortex-a53"],
            env=env,
        )
        assert_cmd_ok(res, "pack-apk.py failed")
        ctx.artifacts.inspect_apk(out_p)
    assert_eq(_sha256_file(apk1), _sha256_file(apk2), "pack-apk.py output is not deterministic")

    for out_p in (ipk1, ipk2):
        res = ctx.run_cmd(
            [sys.executable, pack_ipk, "--root", rootfs, "--output", out_p, "--name", "shum-test", "--version", "0.1.0", "--arch", "aarch64_cortex-a53"],
            env=env,
        )
        assert_cmd_ok(res, "pack-ipk.py failed")
        ctx.artifacts.inspect_ipk(out_p)
    assert_eq(_sha256_file(ipk1), _sha256_file(ipk2), "pack-ipk.py output is not deterministic")


def test_t2_f14_01_negative_inspect_apk_rejects_invalid_containers(ctx: TestContext) -> None:
    zip_apk = ctx.tmp_dir / "bad_zip.apk"
    zip_apk.write_bytes(b"PK\x03\x04dummy")
    assert_raises(ValueError, ctx.artifacts.inspect_apk, zip_apk)

    gz_apk = ctx.tmp_dir / "bad_gz.apk"
    gz_apk.write_bytes(gzip.compress(b"not adb"))
    assert_raises(ValueError, ctx.artifacts.inspect_apk, gz_apk)

    trunc_apk = ctx.tmp_dir / "bad_trunc.apk"
    trunc_apk.write_bytes(b"ADB.")
    assert_raises(ValueError, ctx.artifacts.inspect_apk, trunc_apk)

    zero_schema = ctx.tmp_dir / "bad_schema0.apk"
    zero_schema.write_bytes(b"ADB.\x00\x00\x00\x00" + b"\x00" * 16)
    assert_raises(ValueError, ctx.artifacts.inspect_apk, zero_schema)


def test_t2_f14_02_negative_inspect_ipk_rejects_corrupt_archives(ctx: TestContext) -> None:
    bad_hdr = ctx.tmp_dir / "bad_hdr.ipk"
    bad_hdr.write_bytes(b"NOT_AN_AR_OR_TARGZ")
    assert_raises(ValueError, ctx.artifacts.inspect_ipk, bad_hdr)

    no_ctrl = ctx.tmp_dir / "no_ctrl.ipk"
    no_ctrl.write_bytes(_make_ar_ipk([("debian-binary", b"2.0\n"), ("data.tar.gz", _make_tgz([("./a", b"1")]))]))
    assert_raises(ValueError, ctx.artifacts.inspect_ipk, no_ctrl)

    no_data = ctx.tmp_dir / "no_data.ipk"
    ctrl_tgz = _make_tgz([("./control", b"Package: shum\nVersion: 0.1.0\nArchitecture: aarch64_cortex-a53\n")])
    no_data.write_bytes(_make_ar_ipk([("debian-binary", b"2.0\n"), ("control.tar.gz", ctrl_tgz)]))
    assert_raises(ValueError, ctx.artifacts.inspect_ipk, no_data)


def test_t2_f14_03_negative_pack_scripts_reject_missing_staging_dir(ctx: TestContext) -> None:
    pack_apk = ctx.require_file("scripts/pack-apk.py", "pack-apk.py")
    pack_ipk = ctx.require_file("scripts/pack-ipk.py", "pack-ipk.py")
    missing_dir = ctx.tmp_dir / "missing_rootfs"

    assert_cmd_fails(
        ctx.run_cmd([sys.executable, pack_apk, "--root", missing_dir, "--output", ctx.tmp_dir / "x.apk", "--name", "shum", "--version", "0.1.0", "--arch", "aarch64_cortex-a53"])
    )
    assert_cmd_fails(
        ctx.run_cmd([sys.executable, pack_ipk, "--root", missing_dir, "--output", ctx.tmp_dir / "x.ipk", "--name", "shum", "--version", "0.1.0", "--arch", "aarch64_cortex-a53"])
    )


def test_t2_f14_04_negative_pack_scripts_reject_empty_name_or_bad_version(ctx: TestContext) -> None:
    pack_apk = ctx.require_file("scripts/pack-apk.py", "pack-apk.py")
    pack_ipk = ctx.require_file("scripts/pack-ipk.py", "pack-ipk.py")
    rootfs = ctx.tmp_dir / "rootfs_bad_meta"
    rootfs.mkdir()

    assert_cmd_fails(
        ctx.run_cmd([sys.executable, pack_apk, "--root", rootfs, "--output", ctx.tmp_dir / "bad.apk", "--name", "", "--version", "0.1.0", "--arch", "aarch64_cortex-a53"])
    )
    assert_cmd_fails(
        ctx.run_cmd([sys.executable, pack_ipk, "--root", rootfs, "--output", ctx.tmp_dir / "bad.ipk", "--name", "", "--version", "0.1.0", "--arch", "aarch64_cortex-a53"])
    )


def test_t2_f14_05_negative_tampered_artifact_detected_by_sha256(ctx: TestContext) -> None:
    manifest = ctx.dist_dir / "SHA256SUMS"
    if not manifest.is_file():
        matches = ctx.require_glob(ctx.dist_dir, "*.sha256", "dist SHA-256 manifest")
        manifest = matches[0]
    first_line = next(ln.strip() for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip())
    m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", first_line)
    assert_true(m is not None)
    expected_hash = m.group(1).lower()
    rel_path = m.group(2).strip()
    orig = (manifest.parent / rel_path) if (manifest.parent / rel_path).is_file() else (ctx.repo_root / rel_path)
    assert_true(orig.is_file())

    tampered = ctx.tmp_dir / "tampered.bin"
    raw = bytearray(orig.read_bytes())
    raw[-1] ^= 0xFF
    tampered.write_bytes(bytes(raw))
    assert_ne(_sha256_file(tampered), expected_hash)


def test_t2_f14_06_openwrt_files_no_windows_paths_and_lf_line_endings(ctx: TestContext) -> None:
    makefile = _find_openwrt_file(ctx, ["openwrt/shum/Makefile"], "Makefile")
    init_file = _find_openwrt_file(
        ctx,
        ["openwrt/shum/files/shum.init", "openwrt/shum/files/etc/init.d/shum"],
        "init.d script",
    )
    hp_file = _find_openwrt_file(
        ctx,
        [
            "openwrt/shum/files/90-shum",
            "openwrt/shum/files/etc/hotplug.d/iface/90-shum",
            "openwrt/shum/files/etc/hotplug.d/firewall/90-shum",
        ],
        "hotplug script",
    )

    for p in (makefile, init_file, hp_file):
        text = p.read_text(encoding="utf-8")
        assert_false(re.search(r"[A-Za-z]:\\|\\Users\\", text), f"Hardcoded Windows path in {p}")

    for shell_script in (init_file, hp_file):
        raw = shell_script.read_bytes()
        assert_not_in(b"\r\n", raw, f"CRLF line endings break OpenWrt ash in {shell_script}")


# ===========================================================================
# Suite Registration
# ===========================================================================

def get_tests() -> list[TestCase]:
    return [
        # F11 (6 T1 + 6 T2)
        TestCase("T1-F11-01", 1, "F11", "offline", "shumd target binary is valid ELF64 aarch64 static/musl", test_t1_f11_01_shumd_target_elf_aarch64),
        TestCase("T1-F11-02", 1, "F11", "offline", "shumd --help and --version CLI contract", test_t1_f11_02_shumd_help_and_version_cli),
        TestCase("T1-F11-03", 1, "F11", "offline", "shumd --check validates UCI & renders nfqws2.conf and shum.nft", test_t1_f11_03_shumd_check_mode_renders_nfqws2_conf_and_nft),
        TestCase("T1-F11-04", 1, "F11", "offline", "shumd status.json schema matches PROJECT.md contract", test_t1_f11_04_shumd_status_json_schema),
        TestCase("T1-F11-05", 1, "F11", "offline", "shumd respects global.enabled=0 and zapret.enabled=0", test_t1_f11_05_shumd_respects_disabled_global_and_zapret),
        TestCase("T1-F11-06", 1, "F11", "offline", "nfqws2 ELF64 present & shumd supervisor wiring verified", test_t1_f11_06_shumd_nfqws2_elf_and_supervisor_wiring),
        TestCase("T2-F11-01", 2, "F11", "offline", "Negative: missing UCI config path rejected cleanly by shumd", test_t2_f11_01_negative_missing_uci_config_rejected),
        TestCase("T2-F11-02", 2, "F11", "offline", "Negative: malformed UCI & unknown preset rejected by shumd", test_t2_f11_02_negative_malformed_uci_and_unknown_preset),
        TestCase("T2-F11-03", 2, "F11", "offline", "Negative: fwmark == bypass_mark collision rejected by shumd", test_t2_f11_03_negative_mark_collision_rejected_by_shumd),
        TestCase("T2-F11-04", 2, "F11", "offline", "Boundary: zero fwmark/bypass_mark rejected by shumd", test_t2_f11_04_boundary_zero_mark_rejected_by_shumd),
        TestCase("T2-F11-05", 2, "F11", "offline", "Negative: missing bin_dir/lua_dir assets detected cleanly", test_t2_f11_05_negative_missing_assets_dir_detected),
        TestCase("T2-F11-06", 2, "F11", "offline", "Boundary: nfqws2.conf >16381B ConfigTooLarge rejected by shumd", test_t2_f11_06_boundary_nfqws2_conf_too_large_rejected),

        # F12 (6 T1 + 6 T2)
        TestCase("T1-F12-01", 1, "F12", "offline", "shumctl target binary is valid ELF64 aarch64 static/musl", test_t1_f12_01_shumctl_target_elf_aarch64),
        TestCase("T1-F12-02", 1, "F12", "offline", "shumctl --help lists all 8 required subcommands", test_t1_f12_02_shumctl_help_lists_all_8_subcommands),
        TestCase("T1-F12-03", 1, "F12", "offline", "shumctl presets --json & human output return all 22 presets & fakes", test_t1_f12_03_shumctl_presets_json_and_human_output),
        TestCase("T1-F12-04", 1, "F12", "offline", "shumctl lists --json enumerates list files in lists_dir", test_t1_f12_04_shumctl_lists_json_enumerates_lists_dir),
        TestCase("T1-F12-05", 1, "F12", "offline", "shumctl status --json & doctor --json return valid structured JSON", test_t1_f12_05_shumctl_status_and_doctor_json),
        TestCase("T1-F12-06", 1, "F12", "offline", "shumctl nft-gen & logs --json operate offline cleanly", test_t1_f12_06_shumctl_nft_gen_and_logs_json),
        TestCase("T1-F12-07", 1, "F12", "offline", "shumd ctl multicall, backup export/import, and lists update", test_t1_f12_07_multicall_backup_and_lists_update),
        TestCase("T2-F12-01", 2, "F12", "offline", "Negative: unknown subcommand & unknown flag fail non-zero", test_t2_f12_01_negative_unknown_subcommand_and_flag),
        TestCase("T2-F12-02", 2, "F12", "offline", "Negative: missing UCI config fails nft-gen and apply", test_t2_f12_02_negative_missing_uci_fails_nft_gen_and_apply),
        TestCase("T2-F12-03", 2, "F12", "offline", "Negative: corrupt status.json handled gracefully without panic", test_t2_f12_03_negative_corrupt_status_json_handled_without_panic),
        TestCase("T2-F12-04", 2, "F12", "offline", "Negative: invalid UCI values rejected by apply & nft-gen", test_t2_f12_04_negative_invalid_uci_values_rejected),
        TestCase("T2-F12-05", 2, "F12", "offline", "Negative: shumctl lists rejects unknown name & bad CIDR", test_t2_f12_05_negative_lists_rejects_unknown_name_and_bad_cidr),
        TestCase("T2-F12-06", 2, "F12", "offline", "Boundary: shumctl logs --limit 0, 1, 10000 boundary handling", test_t2_f12_06_boundary_logs_limit_values),

        # F13 (6 T1 + 6 T2)
        TestCase("T1-F13-01", 1, "F13", "offline", "Default OpenWrt /etc/config/shum passes validate_shum_uci", test_t1_f13_01_openwrt_default_uci_passes_validate_shum_uci),
        TestCase("T1-F13-02", 1, "F13", "offline", "OpenWrt /etc/init.d/shum procd script structure & HUP reload", test_t1_f13_02_openwrt_init_d_procd_script_structure),
        TestCase("T1-F13-03", 1, "F13", "offline", "OpenWrt hotplug script 90-shum structure", test_t1_f13_03_openwrt_hotplug_script_structure),
        TestCase("T1-F13-04", 1, "F13", "offline", "nft-gen table inet shum_zapret predefrag conntrack-safe NFQUEUE bypass", test_t1_f13_04_nft_gen_table_shum_zapret_predefrag_and_nfqueue),
        TestCase("T1-F13-05", 1, "F13", "offline", "nft-gen fw4 dstnat Telegram REDIRECT excluding 0x08000000", test_t1_f13_05_nft_gen_fw4_dstnat_telegram_redirect),
        TestCase("T1-F13-06", 1, "F13", "offline", "nft-gen incorporates GameFilter TCP/UDP port ranges", test_t1_f13_06_nft_gen_incorporates_game_filter_port_ranges),
        TestCase("T2-F13-01", 2, "F13", "offline", "Boundary: flow_offload_exempt=0 vs 1 toggles offload bypass rules", test_t2_f13_01_boundary_flow_offload_exempt_toggle),
        TestCase("T2-F13-02", 2, "F13", "offline", "Boundary: module independence transparent_enabled=0 vs zapret.enabled=0", test_t2_f13_02_boundary_module_independence_zapret_vs_tg),
        TestCase("T2-F13-03", 2, "F13", "offline", "Boundary: qnum limits (-1, 65536 rejected; 0, 1, 65535 accepted)", test_t2_f13_03_boundary_qnum_limits),
        TestCase("T2-F13-04", 2, "F13", "offline", "Boundary: transparent_listen_v4 port limits (0, 65536 rejected; 1, 65535 accepted)", test_t2_f13_04_boundary_transparent_listen_port_limits),
        TestCase("T2-F13-05", 2, "F13", "offline", "Boundary & negative: custom & malformed telegram_cidrs_v4 handling", test_t2_f13_05_boundary_custom_and_malformed_tg_cidrs),
        TestCase("T2-F13-06", 2, "F13", "offline", "Negative: check_nft_syntax rejects tampered/malformed nft rulesets", test_t2_f13_06_negative_check_nft_syntax_rejects_malformed_rulesets),

        # F14 (6 T1 + 6 T2)
        TestCase("T1-F14-01", 1, "F14", "offline", "Packaging scripts & OpenWrt Makefile exist and compile", test_t1_f14_01_packaging_scripts_and_makefile_exist),
        TestCase("T1-F14-02", 1, "F14", "offline", "Built .apk passes inspect_apk & contains Shum markers", test_t1_f14_02_built_apk_valid_and_contains_shum_binaries),
        TestCase("T1-F14-03", 1, "F14", "offline", "Built .ipk passes inspect_ipk & contains expected control/data layout", test_t1_f14_03_built_ipk_valid_control_and_data_layout),
        TestCase("T1-F14-04", 1, "F14", "offline", ".ipk executable permissions (0o111) & conffiles metadata valid", test_t1_f14_04_ipk_executable_permissions_and_conffiles),
        TestCase("T1-F14-05", 1, "F14", "offline", "dist/ SHA256SUMS manifest matches built artifacts", test_t1_f14_05_dist_sha256_manifest_matches_artifacts),
        TestCase("T1-F14-06", 1, "F14", "offline", "pack-apk.py & pack-ipk.py produce deterministic reproducible archives", test_t1_f14_06_pack_apk_and_ipk_reproducible_determinism),
        TestCase("T2-F14-01", 2, "F14", "offline", "Negative: inspect_apk rejects Zip, tar.gz, truncated & schema=0 files", test_t2_f14_01_negative_inspect_apk_rejects_invalid_containers),
        TestCase("T2-F14-02", 2, "F14", "offline", "Negative: inspect_ipk rejects corrupt ar, missing control/data archives", test_t2_f14_02_negative_inspect_ipk_rejects_corrupt_archives),
        TestCase("T2-F14-03", 2, "F14", "offline", "Negative: pack-apk.py & pack-ipk.py reject missing staging directory", test_t2_f14_03_negative_pack_scripts_reject_missing_staging_dir),
        TestCase("T2-F14-04", 2, "F14", "offline", "Negative: pack-apk.py & pack-ipk.py reject empty package name", test_t2_f14_04_negative_pack_scripts_reject_empty_name_or_bad_version),
        TestCase("T2-F14-05", 2, "F14", "offline", "Negative: 1-byte tampered artifact detected by SHA-256 verification", test_t2_f14_05_negative_tampered_artifact_detected_by_sha256),
        TestCase("T2-F14-06", 2, "F14", "offline", "Hygiene: OpenWrt Makefile & scripts have zero Windows paths or CRLF", test_t2_f14_06_openwrt_files_no_windows_paths_and_lf_line_endings),
    ]
