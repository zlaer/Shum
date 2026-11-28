"""Opaque-box E2E tests (Tiers 1 & 2) for Features F1-F5:
- F1: Cargo workspace & shum-core config/UCI
- F2: zapret2 (nfqws2) cross-build & Lua engine
- F3: All 22 zapret-discord-youtube presets compiler
- F4: GameFilter, IPSet modes & Active Fakes
- F5: Domain, IP & Telegram CIDR list manager
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import struct
import subprocess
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
# Authoritative Constants & Expected Contracts
# ---------------------------------------------------------------------------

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

EXPECTED_BAT_SOURCES: tuple[str, ...] = (
    "general.bat",
    "general (ALT).bat",
    "general (ALT2).bat",
    "general (ALT3).bat",
    "general (ALT4).bat",
    "general (ALT5).bat",
    "general (ALT6).bat",
    "general (ALT7).bat",
    "general (ALT8).bat",
    "general (ALT9).bat",
    "general (ALT10).bat",
    "general (ALT11).bat",
    "general (ALT12).bat",
    "general (ALT13).bat",
    "general (EXP).bat",
    "general (FAKE TLS AUTO).bat",
    "general (FAKE TLS AUTO ALT).bat",
    "general (FAKE TLS AUTO ALT2).bat",
    "general (FAKE TLS AUTO ALT3).bat",
    "general (SIMPLE FAKE).bat",
    "general (SIMPLE FAKE ALT).bat",
    "general (SIMPLE FAKE ALT2).bat",
)

EXPECTED_UNIQUE_BLOBS: tuple[str, ...] = (
    "quic_initial_4pda_to.bin",
    "quic_initial_5ka_ru.bin",
    "quic_initial_lemana_pro.bin",
    "quic_initial_rutube_ru.bin",
    "quic_initial_steam_chat_com.bin",
    "quic_initial_steamcommunity_com.bin",
    "quic_initial_steamstatic_com.bin",
    "quic_initial_tencent_com.bin",
    "quic_initial_www_google_com.bin",
    "stun.bin",
    "stun2.bin",
    "tls_clienthello_4pda_to.bin",
    "tls_clienthello_5ka_ru.bin",
    "tls_clienthello_awswaf_com.bin",
    "tls_clienthello_max_ru.bin",
    "tls_clienthello_sochi_park.bin",
    "tls_clienthello_steam_chat_com.bin",
    "tls_clienthello_steamstatic_com.bin",
    "tls_clienthello_teamspeak_com.bin",
    "tls_clienthello_www_google_com.bin",
    "tls_clienthello_www_sferum_ru.bin",
)

EXPECTED_ACTIVE_ALIAS_BLOBS: tuple[str, ...] = (
    "ACTIVE_DISCORD_UDP.bin",
    "ACTIVE_GAME_UDP.bin",
)

EXPECTED_LUA_SCRIPTS: tuple[str, ...] = (
    "zapret-lib.lua",
    "zapret-antidpi.lua",
    "zapret-auto.lua",
    "zapret-obfs.lua",
    "shum-extras.lua",
)

EXPECTED_LIST_FILES: tuple[str, ...] = (
    "list-general.txt",
    "list-general-user.txt",
    "list-google.txt",
    "list-exclude.txt",
    "list-exclude-user.txt",
    "ipset-all.txt",
    "ipset-all.txt.backup",
    "ipset-exclude.txt",
    "ipset-exclude-user.txt",
    "tg-cidrs.txt",
)

DEFAULT_TG_CIDRS_V4: tuple[str, ...] = (
    "91.108.56.0/22",
    "91.108.4.0/22",
    "91.108.8.0/22",
    "91.108.16.0/22",
    "91.108.12.0/22",
    "149.154.160.0/20",
    "91.105.192.0/23",
    "91.108.20.0/22",
    "185.76.151.0/24",
)

DEFAULT_TG_CIDRS_V6: tuple[str, ...] = (
    "2001:b28:f23d::/48",
    "2001:b28:f23f::/48",
    "2001:67c:4e8::/48",
    "2001:b28:f23c::/48",
    "2a0a:f280::/32",
)


# ---------------------------------------------------------------------------
# Suite-Local Helpers (Windows-Safe ELF vs Host Binary Separation)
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


def _find_openwrt_config(ctx: TestContext) -> Path:
    candidates = [
        ctx.repo_root / "openwrt" / "shum" / "files" / "shum.config",
        ctx.repo_root / "openwrt" / "shum" / "files" / "etc" / "config" / "shum",
        ctx.repo_root / "openwrt" / "shum" / "files" / "shum.uci",
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    raise MissingImplementationError(
        "Default OpenWrt UCI config missing (checked openwrt/shum/files/{shum.config,etc/config/shum,shum.uci})"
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


def _write_shum_uci(
    path: Path,
    *,
    run_dir: Path,
    lists_dir: Path,
    bin_dir: Path,
    lua_dir: Path,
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
    flow_offload_exempt: str = "1",
    debug: str = "0",
    extra_args: str = "",
    custom_profiles: Sequence[str] = (),
    bypass_mark: str = "0x08000000",
    extra_global_lines: Sequence[str] = (),
    extra_zapret_lines: Sequence[str] = (),
    extra_tg_lines: Sequence[str] = (),
) -> Path:
    lines = [
        "config main 'global'",
        "\toption enabled '1'",
        "\toption log_level 'info'",
        f"\toption run_dir '{run_dir.as_posix()}'",
        f"\toption lists_dir '{lists_dir.as_posix()}'",
        f"\toption bin_dir '{bin_dir.as_posix()}'",
        f"\toption lua_dir '{lua_dir.as_posix()}'",
        *extra_global_lines,
        "",
        "config zapret 'zapret'",
        "\toption enabled '1'",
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
    lines.extend(extra_zapret_lines)
    lines.extend([
        "",
        "config tg_proxy 'tg_proxy'",
        "\toption transparent_enabled '1'",
        "\toption transparent_listen_v4 '0.0.0.0:1443'",
        "\toption transparent_listen_v6 '[::]:1443'",
        "\toption explicit_enabled '0'",
        "\toption explicit_listen '0.0.0.0:1080'",
        "\toption secret_hex ''",
        "\toption fake_tls_domain 'www.cloudflare.com'",
        "\toption pool_size '4'",
        "\toption max_age_secs '120'",
        "\toption fallback_cfproxy '1'",
        "\toption tcp_fallback '1'",
        f"\toption bypass_mark '{bypass_mark}'",
        *extra_tg_lines,
        "",
    ])
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def _setup_isolated_env(ctx: TestContext, name: str = "env", **uci_kwargs: Any) -> tuple[Path, dict[str, Path]]:
    base = ctx.tmp_dir / name
    run_dir = base / "run"
    lists_dir = base / "lists"
    bin_dir = base / "bin"
    lua_dir = base / "lua"
    run_dir.mkdir(parents=True, exist_ok=True)
    lists_dir.mkdir(parents=True, exist_ok=True)
    _stage_assets_into(ctx, bin_dir, lua_dir)
    uci_path = base / "shum.uci"
    _write_shum_uci(
        uci_path,
        run_dir=run_dir,
        lists_dir=lists_dir,
        bin_dir=bin_dir,
        lua_dir=lua_dir,
        **uci_kwargs,
    )
    return uci_path, {
        "base": base,
        "run_dir": run_dir,
        "lists_dir": lists_dir,
        "bin_dir": bin_dir,
        "lua_dir": lua_dir,
    }


def _shumctl(
    ctx: TestContext,
    shumctl_bin: Path,
    args: Sequence[str],
    *,
    config_path: Optional[Path] = None,
    input_text: Optional[str] = None,
) -> CommandResult:
    cmd: list[str] = [str(shumctl_bin)]
    if config_path is not None:
        cmd.extend(["--config", str(config_path)])
    cmd.extend(args)
    return ctx.run_cmd(cmd, input_text=input_text)


def _apply_dry_run_and_read_conf(ctx: TestContext, shumctl_bin: Path, uci_path: Path, run_dir: Path) -> str:
    res = _shumctl(ctx, shumctl_bin, ["apply", "--dry-run"], config_path=uci_path)
    assert_cmd_ok(res, f"shumctl apply --dry-run failed for {uci_path}")
    conf_path = run_dir / "nfqws2.conf"
    assert_true(conf_path.is_file(), f"Expected compiled {conf_path} to be created")
    return conf_path.read_text(encoding="utf-8")


def _extract_profiles(conf_text: str) -> list[str]:
    profiles: list[str] = []
    cur: list[str] = []
    for line in conf_text.splitlines():
        if line.strip() == "--new":
            profiles.append("\n".join(cur))
            cur = []
        else:
            cur.append(line)
    if cur:
        profiles.append("\n".join(cur))
    return profiles


def _build_synthetic_elf(
    *,
    ei_class: int = 2,
    ei_data: int = 1,
    e_type: int = 2,
    e_machine: int = 183,
    interp: Optional[str] = None,
) -> bytes:
    e_ident = bytearray(16)
    e_ident[0:4] = b"\x7fELF"
    e_ident[4] = ei_class
    e_ident[5] = ei_data
    e_ident[6] = 1
    if ei_class != 2 or ei_data != 1:
        endian = "<" if ei_data == 1 else ">"
        return bytes(e_ident) + struct.pack(f"{endian}HH", e_type, e_machine) + b"\x00" * 44
    payload = bytearray()
    phdrs: list[tuple[int, int, int, int, int, int, int, int]] = []
    num_ph = 1 if interp is not None else 0
    data_off = 64 + num_ph * 56
    if interp is not None:
        ib = interp.encode("utf-8") + b"\x00"
        payload.extend(ib)
        phdrs.append((3, 4, data_off, 0, 0, len(ib), len(ib), 1))
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        bytes(e_ident),
        e_type,
        e_machine,
        1,
        0x400000,
        64 if num_ph else 0,
        0,
        0,
        64,
        56,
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


# ===========================================================================
# F1: Cargo Workspace & shum-core Config / UCI (5 Tier 1 + 5 Tier 2)
# ===========================================================================

def test_t1_f01_01_cargo_workspace_and_shum_core_tests(ctx: TestContext) -> None:
    cargo_toml = ctx.require_file("Cargo.toml", "Cargo workspace manifest")
    toml_text = cargo_toml.read_text(encoding="utf-8")
    assert_in("crates/shum-core", toml_text)

    meta_res = ctx.run_cmd(["cargo", "metadata", "--no-deps", "--format-version", "1", "--offline"])
    assert_cmd_ok(meta_res, "cargo metadata --offline failed")
    meta = ctx.artifacts.check_json_syntax(meta_res.stdout)
    pkg_names = {pkg["name"] for pkg in meta.get("packages", [])}
    assert_in("shum-core", pkg_names, "Workspace metadata must contain shum-core")

    test_res = ctx.run_cmd(["cargo", "test", "-p", "shum-core", "--offline"], timeout=120.0)
    assert_cmd_ok(test_res, "cargo test -p shum-core --offline failed")
    assert_in("test result: ok.", test_res.stdout)


def test_t1_f01_02_default_shipped_uci_schema_valid(ctx: TestContext) -> None:
    uci_file = _find_openwrt_config(ctx)
    errors = ctx.artifacts.validate_shum_uci(uci_file)
    assert_eq(errors, [], f"Shipped OpenWrt UCI has validation errors: {errors}")

    parsed = ctx.artifacts.parse_uci_config(uci_file)
    assert_true(parsed.get_section("main", "global") is not None, "Missing config main 'global'")
    assert_true(parsed.get_section("zapret", "zapret") is not None, "Missing config zapret 'zapret'")
    assert_true(parsed.get_section("tg_proxy", "tg_proxy") is not None, "Missing config tg_proxy 'tg_proxy'")


def test_t1_f01_03_uci_bool_and_mark_format_equivalence(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    bool_pairs = [("1", "0"), ("true", "false"), ("yes", "no"), ("on", "off")]
    for idx, (b_true, b_false) in enumerate(bool_pairs):
        uci_path, dirs = _setup_isolated_env(
            ctx,
            f"bool_{idx}",
            bind_fix4=b_true,
            bind_fix6=b_false,
            flow_offload_exempt=b_true,
            debug=b_false,
            fwmark="1073741824",  # decimal == 0x40000000
            bypass_mark="134217728",  # decimal == 0x08000000
        )
        conf = _apply_dry_run_and_read_conf(ctx, shumctl, uci_path, dirs["run_dir"])
        assert_in("--bind-fix4", conf)
        assert_not_in("--bind-fix6", conf)
        assert_in("--fwmark=0x40000000", conf)

        nft_res = _shumctl(ctx, shumctl, ["nft-gen"], config_path=uci_path)
        assert_cmd_ok(nft_res)
        ctx.artifacts.check_nft_syntax(nft_res.stdout)
        assert_in("0x08000000", nft_res.stdout)


def test_t1_f01_04_partial_uci_preserves_defaults(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    base = ctx.tmp_dir / "partial"
    run_dir = base / "run"
    lists_dir = base / "lists"
    bin_dir = base / "bin"
    lua_dir = base / "lua"
    run_dir.mkdir(parents=True, exist_ok=True)
    lists_dir.mkdir(parents=True, exist_ok=True)
    _stage_assets_into(ctx, bin_dir, lua_dir)

    uci_path = base / "minimal.uci"
    uci_path.write_text(
        "\n".join([
            "config main 'global'",
            f"\toption run_dir '{run_dir.as_posix()}'",
            f"\toption lists_dir '{lists_dir.as_posix()}'",
            f"\toption bin_dir '{bin_dir.as_posix()}'",
            f"\toption lua_dir '{lua_dir.as_posix()}'",
            "config zapret 'zapret'",
            "\toption preset 'alt2'",
            "",
        ]),
        encoding="utf-8",
    )
    conf = _apply_dry_run_and_read_conf(ctx, shumctl, uci_path, run_dir)
    assert_in("--qnum=200", conf)
    assert_in("--fwmark=0x40000000", conf)
    assert_in("--bind-fix4", conf)

    nft_res = _shumctl(ctx, shumctl, ["nft-gen"], config_path=uci_path)
    assert_cmd_ok(nft_res)
    ctx.artifacts.check_nft_syntax(nft_res.stdout)
    for cidr in DEFAULT_TG_CIDRS_V4[:3]:
        assert_in(cidr, nft_res.stdout)


def test_t1_f01_05_full_uci_options_and_lists_applied(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, dirs = _setup_isolated_env(
        ctx,
        "full_uci",
        preset="general",
        game_filter="all",
        qnum="321",
        fwmark="0x40001000",
        bypass_mark="0x08002000",
        custom_profiles=["--filter-tcp=9443 --payload=tls_client_hello --lua-desync=fake:repeats=2"],
        extra_tg_lines=[
            "\tlist dc_redirects '2=149.154.167.220'",
            "\tlist dc_redirects '4=149.154.167.220'",
            "\tlist cf_worker_domains 'worker.example.workers.dev'",
            "\tlist telegram_cidrs_v4 '91.108.56.0/22'",
            "\tlist telegram_cidrs_v6 '2001:b28:f23d::/48'",
        ],
    )
    assert_eq(ctx.artifacts.validate_shum_uci(uci_path), [])
    conf = _apply_dry_run_and_read_conf(ctx, shumctl, uci_path, dirs["run_dir"])
    assert_in("--qnum=321", conf)
    assert_in("--fwmark=0x40001000", conf)
    assert_in("--filter-tcp=9443", conf)

    nft_res = _shumctl(ctx, shumctl, ["nft-gen"], config_path=uci_path)
    assert_cmd_ok(nft_res)
    ctx.artifacts.check_nft_syntax(nft_res.stdout)
    assert_in("queue num 321 bypass", nft_res.stdout)
    assert_in("0x08002000", nft_res.stdout)
    assert_in("91.108.56.0/22", nft_res.stdout)
    assert_in("2001:b28:f23d::/48", nft_res.stdout)


def test_t2_f01_01_negative_malformed_uci_and_unknown_keys(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    bad_cases = [
        ("unclosed_quote", "config zapret 'zapret'\n\toption preset 'general\n"),
        ("orphan_option", "option preset 'general'\n"),
        ("unknown_section", "config bogus 'x'\n\toption a '1'\n"),
        ("unknown_option", "config zapret 'zapret'\n\toption unknown_key '1'\n"),
        ("unknown_list", "config tg_proxy 'tg_proxy'\n\tlist unknown_list '1.2.3.4'\n"),
    ]
    for label, content in bad_cases:
        p = ctx.tmp_dir / f"{label}.uci"
        p.write_text(content, encoding="utf-8")
        res = _shumctl(ctx, shumctl, ["apply", "--dry-run"], config_path=p)
        assert_cmd_fails(res, msg=f"Malformed UCI ({label}) must fail")


def test_t2_f01_02_boundary_zero_and_colliding_marks_rejected(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    cases = [
        ("zero_fwmark", "0", "0x08000000"),
        ("zero_bypass", "0x40000000", "0x0"),
        ("collision", "0x40000000", "0x40000000"),
    ]
    for label, fw, bp in cases:
        uci_path, _ = _setup_isolated_env(ctx, f"mark_{label}", fwmark=fw, bypass_mark=bp)
        res = _shumctl(ctx, shumctl, ["apply", "--dry-run"], config_path=uci_path)
        assert_cmd_fails(res, msg=f"Invalid mark case {label} must fail")


def test_t2_f01_03_boundary_pool_size_and_max_age_secs(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    # pool_size=0 and max_age_secs=9 must fail
    for label, ps, ma in [("pool0", "0", "120"), ("age9", "4", "9")]:
        uci_path, _ = _setup_isolated_env(
            ctx,
            f"bad_{label}",
            extra_tg_lines=[f"\toption pool_size '{ps}'", f"\toption max_age_secs '{ma}'"],
        )
        res = _shumctl(ctx, shumctl, ["apply", "--dry-run"], config_path=uci_path)
        assert_cmd_fails(res, msg=f"Boundary {label} should be rejected")

    # pool_size=1 and max_age_secs=10 must succeed
    uci_ok, dirs = _setup_isolated_env(
        ctx,
        "ok_bounds",
        extra_tg_lines=["\toption pool_size '1'", "\toption max_age_secs '10'"],
    )
    _apply_dry_run_and_read_conf(ctx, shumctl, uci_ok, dirs["run_dir"])


def test_t2_f01_04_negative_explicit_secret_and_fake_tls_domain(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    bad_secrets = ["", "a" * 31, "a" * 33, "z" * 32]
    for idx, sec in enumerate(bad_secrets):
        uci_path, _ = _setup_isolated_env(
            ctx,
            f"bad_sec_{idx}",
            extra_tg_lines=[
                "\toption explicit_enabled '1'",
                f"\toption secret_hex '{sec}'",
                "\toption fake_tls_domain 'www.cloudflare.com'",
            ],
        )
        assert_cmd_fails(_shumctl(ctx, shumctl, ["apply", "--dry-run"], config_path=uci_path))

    # Empty/whitespace fake_tls_domain with explicit_enabled=1 must fail
    uci_empty_dom, _ = _setup_isolated_env(
        ctx,
        "empty_ftls",
        extra_tg_lines=[
            "\toption explicit_enabled '1'",
            "\toption secret_hex '0123456789abcdef0123456789abcdef'",
            "\toption fake_tls_domain '   '",
        ],
    )
    assert_cmd_fails(_shumctl(ctx, shumctl, ["apply", "--dry-run"], config_path=uci_empty_dom))

    # Valid 32-hex secret + domain succeeds
    uci_ok, dirs = _setup_isolated_env(
        ctx,
        "good_explicit",
        extra_tg_lines=[
            "\toption explicit_enabled '1'",
            "\toption secret_hex '0123456789abcdefABCDEF0123456789'",
            "\toption fake_tls_domain 'www.cloudflare.com'",
        ],
    )
    _apply_dry_run_and_read_conf(ctx, shumctl, uci_ok, dirs["run_dir"])


def test_t2_f01_05_negative_bad_log_level_socketaddr_dc_and_cidr(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    cases = [
        ("bad_log_level", ["\toption log_level 'verbose'"], []),
        ("bad_run_dir", ["\toption run_dir '   '"], []),
        ("bad_listen_v4", [], ["\toption transparent_listen_v4 'not-an-ip:1443'"]),
        ("bad_dc_zero", [], ["\tlist dc_redirects '0=149.154.167.220'"]),
        ("bad_v6_cidr", [], ["\tlist telegram_cidrs_v6 'zzzz::/48'"]),
    ]
    for label, g_lines, t_lines in cases:
        uci_path, _ = _setup_isolated_env(
            ctx,
            f"neg_{label}",
            extra_global_lines=g_lines,
            extra_tg_lines=t_lines,
        )
        res = _shumctl(ctx, shumctl, ["apply", "--dry-run"], config_path=uci_path)
        assert_cmd_fails(res, msg=f"Invalid field {label} must fail")


# ===========================================================================
# F2: zapret2 (nfqws2) Cross-Build & Lua Engine (5 Tier 1 + 5 Tier 2)
# ===========================================================================

def test_t1_f02_01_nfqws2_elf64_aarch64_static_and_markers(ctx: TestContext) -> None:
    nfqws2 = _find_target_elf(ctx, "nfqws2")
    info = ctx.artifacts.assert_aarch64_musl_or_static(nfqws2)
    assert_true(info.is_64bit, "nfqws2 must be ELF64")
    assert_true(info.is_little_endian, "nfqws2 must be little-endian")
    assert_true(info.is_aarch64, "nfqws2 must target EM_AARCH64")
    assert_true(info.is_static or info.interp == "/lib/ld-musl-aarch64.so.1")
    assert_true(nfqws2.stat().st_size > 100_000, "nfqws2 binary unexpectedly small")

    blob = nfqws2.read_bytes()
    assert_in(b"v1.0.8", blob, "Expected embedded ZAPRET_GH_VER v1.0.8")
    assert_in(b"33d0b9b", blob, "Expected embedded ZAPRET_GH_HASH 33d0b9b")
    assert_true(b"Lua 5.4" in blob or b"LuaJIT" in blob, "Expected embedded Lua runtime marker")


def test_t1_f02_02_staged_lua_scripts_syntax_and_parity(ctx: TestContext) -> None:
    lua_dir = ctx.repo_root / "dist" / "aarch64" / "lua"
    if not lua_dir.is_dir():
        lua_dir = ctx.dist_dir / "aarch64" / "lua"
    if not lua_dir.is_dir():
        raise MissingImplementationError(f"Staged Lua directory missing: {lua_dir}")

    for name in EXPECTED_LUA_SCRIPTS:
        staged = ctx.require_file(lua_dir / name, f"staged {name}")
        ctx.artifacts.check_lua_syntax(staged)
        if name == "shum-extras.lua":
            src = ctx.require_file("lua/shum-extras.lua")
        else:
            src = ctx.require_file(Path("vendor/zapret2/lua") / name)
        assert_eq(_sha256_file(staged), _sha256_file(src), f"Hash mismatch for {name}")


def test_t1_f02_03_shum_extras_hostfakesplit_altorder_parity(ctx: TestContext) -> None:
    extras_path = ctx.require_file("lua/shum-extras.lua", "lua/shum-extras.lua")
    ctx.artifacts.check_lua_syntax(extras_path)
    src = extras_path.read_text(encoding="utf-8")

    assert_in("function hostfakesplit_altorder(ctx, desync)", src)
    assert_in("before_host", src)
    assert_in("fake host part", src)
    assert_in("after_host", src)
    assert_in("real host", src)
    assert_in("disorder_after", src)
    assert_in("midhost", src)
    assert_in("fake2", src)
    assert_not_in('nofake1 = "1"', src, "Must not delegate with nofake1='1'")

    # Verify relative order of transmission stages in function body
    idx_before = src.index("before_host part")
    idx_fake1 = src.index("fake host part (1)")
    idx_after = src.index("after_host part")
    idx_real = src.index("real host part")
    idx_fake2 = src.index("fake host part (2)")
    assert_true(idx_before < idx_fake1 < idx_after < idx_real < idx_fake2)


def test_t1_f02_04_build_nfqws2_script_pins_and_staging(ctx: TestContext) -> None:
    script = ctx.require_file("scripts/build-nfqws2.ps1", "nfqws2 cross-build script")
    text = script.read_text(encoding="utf-8")

    for dep in (
        "zlib-1.3.1.tar.gz",
        "libmnl-1.0.5.tar.bz2",
        "libnfnetlink-1.0.2.tar.bz2",
        "libnetfilter_queue-1.0.5.tar.bz2",
        "lua-5.4.7.tar.gz",
    ):
        assert_in(dep, text, f"Missing pinned dependency {dep}")

    hashes = re.findall(r'"([0-9a-f]{64})"', text)
    assert_true(len(hashes) >= 5, f"Expected >=5 SHA-256 pins in build-nfqws2.ps1, got {len(hashes)}")
    assert_in("-static", text)
    assert_in("aarch64-linux-musl", text)
    assert_in("shum-extras.lua", text)


def test_t1_f02_05_compiled_lua_init_order_and_max_config_size(ctx: TestContext) -> None:
    nfqws_c = ctx.require_file("vendor/zapret2/nfq2/nfqws.c", "upstream nfqws.c")
    c_text = nfqws_c.read_text(encoding="utf-8", errors="replace")
    assert_matches(r"#define\s+MAX_CONFIG_FILE_SIZE\s+16384\b", c_text)

    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, dirs = _setup_isolated_env(ctx, "lua_order", preset="alt3")
    conf = _apply_dry_run_and_read_conf(ctx, shumctl, uci_path, dirs["run_dir"])
    assert_true(len(conf.encode("utf-8")) <= 16381)

    lua_inits = [
        line.strip()
        for line in conf.splitlines()
        if line.strip().startswith("--lua-init=@")
    ]
    assert_eq(len(lua_inits), 4, f"Expected 4 --lua-init lines, got {lua_inits}")
    expected_order = ["zapret-lib.lua", "zapret-antidpi.lua", "zapret-auto.lua", "shum-extras.lua"]
    for line, fname in zip(lua_inits, expected_order):
        assert_true(line.endswith(fname), f"Expected {line} to end with {fname}")


def test_t2_f02_01_negative_bad_elf_and_corrupt_lua_rejected(ctx: TestContext) -> None:
    # Reject x86_64 ELF, glibc interpreter ELF, and truncated file
    x86_path = ctx.tmp_dir / "x86_64.elf"
    x86_path.write_bytes(_build_synthetic_elf(e_machine=62))
    assert_raises(ValueError, ctx.artifacts.assert_aarch64_musl_or_static, x86_path)

    glibc_path = ctx.tmp_dir / "glibc_aarch64.elf"
    glibc_path.write_bytes(_build_synthetic_elf(e_machine=183, interp="/lib/ld-linux-aarch64.so.1"))
    assert_raises(ValueError, ctx.artifacts.assert_aarch64_musl_or_static, glibc_path)

    trunc_path = ctx.tmp_dir / "truncated.elf"
    trunc_path.write_bytes(b"\x7fELF\x02\x01")
    assert_raises(ValueError, ctx.artifacts.assert_aarch64_musl_or_static, trunc_path)

    # Corrupt copy of shum-extras.lua fails check_lua_syntax
    extras = ctx.require_file("lua/shum-extras.lua")
    bad_lua = ctx.tmp_dir / "broken_extras.lua"
    bad_lua.write_text(extras.read_text(encoding="utf-8") + "\nfunction broken(\n", encoding="utf-8")
    assert_raises(ValueError, ctx.artifacts.check_lua_syntax, bad_lua)


def test_t2_f02_02_boundary_nfqws2_conf_16381_byte_limit(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    # Overflow MAX_NFQWS2_CONF_BYTES (16381) via extra_args
    huge_arg = "--debug=" + ("x" * 17000)
    uci_path, _ = _setup_isolated_env(ctx, "huge_conf", extra_args=huge_arg)
    res = _shumctl(ctx, shumctl, ["apply", "--dry-run"], config_path=uci_path)
    assert_cmd_fails(res, msg="Config exceeding 16381 bytes must fail")


def test_t2_f02_03_negative_hash_comment_rejected_in_extra_args_and_profiles(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_extra, _ = _setup_isolated_env(ctx, "hash_extra", extra_args="--ipcache-hostname=1 # bad")
    assert_cmd_fails(_shumctl(ctx, shumctl, ["apply", "--dry-run"], config_path=uci_extra))

    uci_prof, _ = _setup_isolated_env(
        ctx,
        "hash_prof",
        custom_profiles=["--filter-tcp=443 # forbidden comment"],
    )
    assert_cmd_fails(_shumctl(ctx, shumctl, ["apply", "--dry-run"], config_path=uci_prof))


def test_t2_f02_04_boundary_quoted_tokens_and_unterminated_quote_in_extra_args(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_ok, dirs = _setup_isolated_env(
        ctx,
        "quoted_ok",
        extra_args='--ipcache-hostname=1 --user="nobody"',
    )
    conf = _apply_dry_run_and_read_conf(ctx, shumctl, uci_ok, dirs["run_dir"])
    assert_in("--ipcache-hostname=1", conf)
    assert_in("--user=nobody", conf)

    uci_bad, _ = _setup_isolated_env(ctx, "quoted_bad", extra_args='--user="unclosed')
    assert_cmd_fails(_shumctl(ctx, shumctl, ["apply", "--dry-run"], config_path=uci_bad))


def test_t2_f02_05_boundary_bind_fix_and_debug_flags(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_a, dirs_a = _setup_isolated_env(ctx, "flags_a", bind_fix4="0", bind_fix6="1", debug="1")
    conf_a = _apply_dry_run_and_read_conf(ctx, shumctl, uci_a, dirs_a["run_dir"])
    assert_not_in("--bind-fix4", conf_a)
    assert_in("--bind-fix6", conf_a)
    assert_in("--debug", conf_a)

    uci_b, dirs_b = _setup_isolated_env(ctx, "flags_b", bind_fix4="1", bind_fix6="0", debug="0")
    conf_b = _apply_dry_run_and_read_conf(ctx, shumctl, uci_b, dirs_b["run_dir"])
    assert_in("--bind-fix4", conf_b)
    assert_not_in("--bind-fix6", conf_b)
    assert_not_in("\n--debug\n", conf_b)


# ===========================================================================
# F3: All 22 zapret-discord-youtube Presets Compiler (5 Tier 1 + 5 Tier 2)
# ===========================================================================

def test_t1_f03_01_all_22_bats_and_23_blobs_present_and_hash_matched(ctx: TestContext) -> None:
    vendor_dir = ctx.require_dir("vendor/zapret-discord-youtube", "vendor presets dir")
    for bat in EXPECTED_BAT_SOURCES:
        ctx.require_file(vendor_dir / bat, f"vendor preset {bat}")

    vendor_bin = ctx.require_dir(vendor_dir / "bin", "vendor bin dir")
    dist_bin = ctx.repo_root / "dist" / "aarch64" / "bin"
    if not dist_bin.is_dir():
        dist_bin = ctx.dist_dir / "aarch64" / "bin"
    if not dist_bin.is_dir():
        raise MissingImplementationError(f"Staged dist bin dir missing: {dist_bin}")

    expected_all = set(EXPECTED_UNIQUE_BLOBS) | set(EXPECTED_ACTIVE_ALIAS_BLOBS)
    assert_eq(len(expected_all), 23)
    for fname in sorted(expected_all):
        vf = ctx.require_file(vendor_bin / fname, f"vendor blob {fname}")
        df = ctx.require_file(dist_bin / fname, f"dist blob {fname}")
        assert_eq(_sha256_file(df), _sha256_file(vf), f"Blob SHA-256 mismatch for {fname}")


def test_t1_f03_02_shumctl_presets_json_enumerates_22_and_21_fakes(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    res = _shumctl(ctx, shumctl, ["presets", "--json"])
    assert_cmd_ok(res, "shumctl presets --json failed")
    data = ctx.artifacts.check_json_syntax(res.stdout)
    presets = data.get("presets", [])
    assert_eq(len(presets), 22, f"Expected 22 presets, got {len(presets)}")
    got_ids = [p["id"] for p in presets]
    assert_eq(set(got_ids), set(EXPECTED_PRESET_IDS))
    for p in presets:
        assert_true(bool(p.get("name")), f"Preset {p} missing name")
        assert_true(bool(p.get("description")), f"Preset {p} missing description")

    fakes = data.get("fakes", [])
    assert_true(len(fakes) >= 21, f"Expected >=21 selectable fake blobs, got {len(fakes)}")


def test_t1_f03_03_all_22_presets_compile_to_valid_nfqws2_conf(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    for pid in EXPECTED_PRESET_IDS:
        uci_path, dirs = _setup_isolated_env(ctx, f"p_{pid}", preset=pid, game_filter="disabled")
        conf = _apply_dry_run_and_read_conf(ctx, shumctl, uci_path, dirs["run_dir"])
        assert_not_in("--wf-tcp", conf, f"Preset {pid} leaked winws --wf-tcp")
        assert_not_in("--wf-udp", conf, f"Preset {pid} leaked winws --wf-udp")
        assert_not_in("#", conf, f"Preset {pid} emitted forbidden '#'")
        assert_true(len(conf.encode("utf-8")) <= 16381, f"Preset {pid} exceeded 16381 bytes")
        profiles = _extract_profiles(conf)
        expected_profiles = 4 if pid == "alt5" else 7
        assert_eq(len(profiles), expected_profiles, f"Preset {pid} profile count mismatch")


def test_t1_f03_04_strategy_parity_across_representative_presets(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    checks = [
        ("fake_tls_auto", ["tls_client_hello_clone:blob=cloned_tls:fallback=fake_default_tls", "multidisorder:pos=1,midsld"]),
        ("alt3", ["hostfakesplit_altorder"]),
        ("alt13", ["hostfakesplit_altorder"]),
        ("alt9", ["tcp_md5"]),
        ("alt4", ["tcp_seq="]),
        ("alt8", ["tcp_seq="]),
        ("alt", ["tcp_ts=-1000"]),
        ("alt10", ["tcp_ts=-1000"]),
    ]
    for pid, needles in checks:
        uci_path, dirs = _setup_isolated_env(ctx, f"strat_{pid}", preset=pid)
        conf = _apply_dry_run_and_read_conf(ctx, shumctl, uci_path, dirs["run_dir"])
        for needle in needles:
            assert_in(needle, conf, f"Preset {pid} missing expected strategy token {needle!r}")


def test_t1_f03_05_ip_id_zero_on_p4_google_profile_parity(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    for pid in EXPECTED_PRESET_IDS:
        uci_path, dirs = _setup_isolated_env(ctx, f"ipid_{pid}", preset=pid, game_filter="disabled")
        conf = _apply_dry_run_and_read_conf(ctx, shumctl, uci_path, dirs["run_dir"])
        if pid in ("alt5", "alt13"):
            assert_not_in("ip_id=zero", conf, f"Preset {pid} should not contain ip_id=zero")
        else:
            assert_in("ip_id=zero", conf, f"Preset {pid} P4 should contain ip_id=zero")


def test_t2_f03_01_preset_lookup_normalization(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    variants = ["alt3", "ALT3", "general (ALT3)", "  general (ALT3).bat  "]
    confs: list[str] = []
    for idx, val in enumerate(variants):
        uci_path, dirs = _setup_isolated_env(ctx, f"norm_{idx}", preset=val)
        confs.append(_apply_dry_run_and_read_conf(ctx, shumctl, uci_path, dirs["run_dir"]))
    # Normalize run_dir/bin_dir/lua_dir/lists_dir differences out to compare compiled strategy
    stripped = [re.sub(r"norm_\d+", "norm_X", c) for c in confs]
    for s in stripped[1:]:
        assert_eq(s, stripped[0], "Preset normalization should produce identical compiled plan")


def test_t2_f03_02_negative_unknown_preset_rejected(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    for idx, bad in enumerate(["nonexistent_preset", "general (ALT99).bat", ""]):
        uci_path, _ = _setup_isolated_env(ctx, f"bad_preset_{idx}", preset=bad)
        res = _shumctl(ctx, shumctl, ["apply", "--dry-run"], config_path=uci_path)
        assert_cmd_fails(res, msg=f"Unknown preset {bad!r} must fail")


def test_t2_f03_03_alt5_ipv4_all_port_and_exp_quic_excludes(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_alt5, dirs5 = _setup_isolated_env(ctx, "sp_alt5", preset="alt5")
    conf5 = _apply_dry_run_and_read_conf(ctx, shumctl, uci_alt5, dirs5["run_dir"])
    assert_in("--filter-l3=ipv4", conf5)
    assert_in("syndata", conf5)
    assert_in("multidisorder", conf5)

    uci_exp, dirsexp = _setup_isolated_env(ctx, "sp_exp", preset="exp")
    confexp = _apply_dry_run_and_read_conf(ctx, shumctl, uci_exp, dirsexp["run_dir"])
    assert_in("--filter-l7=quic", confexp)
    assert_in("--hostlist-exclude-domains=fonts.googleapis.com", confexp)


def test_t2_f03_04_custom_profiles_injection_with_and_without_new(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, dirs = _setup_isolated_env(
        ctx,
        "custom_profs",
        preset="general",
        game_filter="disabled",
        custom_profiles=[
            "--filter-tcp=9000 --payload=tls_client_hello --lua-desync=fake:repeats=1",
            "--new --filter-tcp=8443 --payload=tls_client_hello --lua-desync=fake:repeats=2",
        ],
    )
    conf = _apply_dry_run_and_read_conf(ctx, shumctl, uci_path, dirs["run_dir"])
    assert_not_in("--new\n--new", conf, "Duplicate --new separator emitted")
    profiles = _extract_profiles(conf)
    assert_eq(len(profiles), 9, "Expected 7 base + 2 custom profiles")
    assert_in("--filter-tcp=9000", conf)
    assert_in("--filter-tcp=8443", conf)


def test_t2_f03_05_blob_magic_and_payload_sanity(ctx: TestContext) -> None:
    dist_bin = ctx.repo_root / "dist" / "aarch64" / "bin"
    if not dist_bin.is_dir():
        dist_bin = ctx.dist_dir / "aarch64" / "bin"
    if not dist_bin.is_dir():
        raise MissingImplementationError(f"Staged dist bin dir missing: {dist_bin}")

    for name in EXPECTED_UNIQUE_BLOBS:
        data = (dist_bin / name).read_bytes()
        assert_true(len(data) >= 20, f"Blob {name} unexpectedly short ({len(data)}B)")
        if name.startswith("tls_clienthello_"):
            assert_eq(data[0], 0x16, f"{name} must start with TLS Handshake 0x16")
            assert_eq(data[1], 0x03, f"{name} must have TLS major version 0x03")
        elif name.startswith("quic_initial_"):
            assert_true(len(data) >= 1200, f"QUIC Initial {name} must be >= 1200B, got {len(data)}")
        elif name.startswith("stun"):
            # STUN magic cookie 0x2112A442 at bytes 4..8
            assert_eq(data[4:8], b"\x21\x12\xa4\x42", f"{name} missing STUN magic cookie")


# ===========================================================================
# F4: GameFilter, IPSet Modes & Active Fakes (5 Tier 1 + 5 Tier 2)
# ===========================================================================

def test_t1_f04_01_game_filter_four_modes_profiles_and_nft_ports(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    expected_counts = {"disabled": 7, "tcp": 8, "udp": 8, "all": 9}
    for gf, exp_n in expected_counts.items():
        uci_path, dirs = _setup_isolated_env(ctx, f"gf_{gf}", preset="general", game_filter=gf)
        conf = _apply_dry_run_and_read_conf(ctx, shumctl, uci_path, dirs["run_dir"])
        assert_eq(len(_extract_profiles(conf)), exp_n, f"GameFilter={gf} profile count")
        if gf == "disabled":
            assert_not_in("b_game_udp", conf)
        elif gf in ("udp", "all"):
            assert_in("b_game_udp", conf)

        nft_res = _shumctl(ctx, shumctl, ["nft-gen"], config_path=uci_path)
        assert_cmd_ok(nft_res)
        ctx.artifacts.check_nft_syntax(nft_res.stdout)
        if gf in ("tcp", "all"):
            assert_in("1024-65535", nft_res.stdout)


def test_t1_f04_02_custom_game_filter_port_lists_reflected(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, dirs = _setup_isolated_env(
        ctx,
        "gf_custom_ports",
        game_filter="all",
        game_filter_tcp_ports="443,1024-2048",
        game_filter_udp_ports="27015-27030,50000",
    )
    conf = _apply_dry_run_and_read_conf(ctx, shumctl, uci_path, dirs["run_dir"])
    assert_in("1024-2048", conf)
    assert_in("27015-27030", conf)

    nft_res = _shumctl(ctx, shumctl, ["nft-gen"], config_path=uci_path)
    assert_cmd_ok(nft_res)
    ctx.artifacts.check_nft_syntax(nft_res.stdout)
    assert_in("1024-2048", nft_res.stdout)
    assert_in("27015-27030", nft_res.stdout)


def test_t1_f04_03_ipset_mode_cycle_and_backup_preservation(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, dirs = _setup_isolated_env(ctx, "ipset_cycle", ipset_mode="none")
    lists_dir = dirs["lists_dir"]

    # Seed custom Loaded content
    custom_cidrs = "198.51.100.0/24\n203.0.113.0/24\n"
    seed_file = ctx.tmp_dir / "seed_ipset.txt"
    seed_file.write_text(custom_cidrs, encoding="utf-8")
    assert_cmd_ok(_shumctl(ctx, shumctl, ["lists", "set", "ipset-all", "--file", str(seed_file)], config_path=uci_path))

    # Switch to none -> saves backup and writes 203.0.113.113/32
    assert_cmd_ok(_shumctl(ctx, shumctl, ["lists", "ipset-mode", "none"], config_path=uci_path))
    assert_eq((lists_dir / "ipset-all.txt").read_text(encoding="utf-8").strip(), "203.0.113.113/32")
    assert_in("198.51.100.0/24", (lists_dir / "ipset-all.txt.backup").read_text(encoding="utf-8"))

    # Switch to any -> empties ipset-all.txt while preserving backup
    assert_cmd_ok(_shumctl(ctx, shumctl, ["lists", "ipset-mode", "any"], config_path=uci_path))
    assert_eq((lists_dir / "ipset-all.txt").read_text(encoding="utf-8").strip(), "")
    assert_in("198.51.100.0/24", (lists_dir / "ipset-all.txt.backup").read_text(encoding="utf-8"))

    # Switch to loaded -> restores backup
    assert_cmd_ok(_shumctl(ctx, shumctl, ["lists", "ipset-mode", "loaded"], config_path=uci_path))
    assert_in("198.51.100.0/24", (lists_dir / "ipset-all.txt").read_text(encoding="utf-8"))


def test_t1_f04_04_active_discord_and_game_udp_fake_swap(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, dirs = _setup_isolated_env(
        ctx,
        "active_fakes",
        game_filter="udp",
        discord_udp_fake="stun2.bin",
        game_udp_fake="quic_initial_www_google_com.bin",
    )
    conf = _apply_dry_run_and_read_conf(ctx, shumctl, uci_path, dirs["run_dir"])
    assert_in("stun2.bin", conf)
    assert_in("quic_initial_www_google_com.bin", conf)

    bin_dir = dirs["bin_dir"]
    assert_eq(_sha256_file(bin_dir / "ACTIVE_DISCORD_UDP.bin"), _sha256_file(bin_dir / "stun2.bin"))
    assert_eq(_sha256_file(bin_dir / "ACTIVE_GAME_UDP.bin"), _sha256_file(bin_dir / "quic_initial_www_google_com.bin"))


def test_t1_f04_05_dummy_port_12_never_emitted(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    for pid in ("general", "alt", "exp", "simple_fake_alt2"):
        for gf in ("disabled", "all", "tcp", "udp"):
            uci_path, dirs = _setup_isolated_env(ctx, f"no12_{pid}_{gf}", preset=pid, game_filter=gf)
            conf = _apply_dry_run_and_read_conf(ctx, shumctl, uci_path, dirs["run_dir"])
            assert_false(re.search(r"--filter-(?:tcp|udp)=[^\n]*\b12\b", conf), f"Dummy port 12 leaked in {pid}/{gf} conf")
            nft_res = _shumctl(ctx, shumctl, ["nft-gen"], config_path=uci_path)
            assert_cmd_ok(nft_res)
            assert_false(re.search(r"\bdport\s*\{[^}]*\b12\b", nft_res.stdout), f"Dummy port 12 leaked in {pid}/{gf} nft")


def test_t2_f04_01_negative_invalid_game_filter_and_ipset_mode(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_gf, _ = _setup_isolated_env(ctx, "bad_gf", game_filter="icmp")
    assert_cmd_fails(_shumctl(ctx, shumctl, ["apply", "--dry-run"], config_path=uci_gf))

    uci_ip, _ = _setup_isolated_env(ctx, "bad_ipset", ipset_mode="partial")
    assert_cmd_fails(_shumctl(ctx, shumctl, ["apply", "--dry-run"], config_path=uci_ip))


def test_t2_f04_02_boundary_game_filter_port_ranges(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    for idx, bad_ports in enumerate(["0-100", "60000-1000", "65536", "", "1024 - 2048"]):
        uci_path, _ = _setup_isolated_env(ctx, f"bad_pr_{idx}", game_filter="all", game_filter_tcp_ports=bad_ports)
        assert_cmd_fails(_shumctl(ctx, shumctl, ["apply", "--dry-run"], config_path=uci_path), msg=f"Bad range {bad_ports!r}")

    uci_ok, dirs = _setup_isolated_env(
        ctx,
        "ok_pr",
        game_filter="all",
        game_filter_tcp_ports="1-65535",
        game_filter_udp_ports="65535",
    )
    conf = _apply_dry_run_and_read_conf(ctx, shumctl, uci_ok, dirs["run_dir"])
    assert_in("1-65535", conf)
    assert_in("65535", conf)


def test_t2_f04_03_negative_ipset_loaded_without_backup_fails_cleanly(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, dirs = _setup_isolated_env(ctx, "missing_backup", ipset_mode="none")
    backup = dirs["lists_dir"] / "ipset-all.txt.backup"
    if backup.exists():
        backup.unlink()
    ipset_all = dirs["lists_dir"] / "ipset-all.txt"
    ipset_all.write_text("203.0.113.113/32\n", encoding="utf-8")

    res = _shumctl(ctx, shumctl, ["lists", "ipset-mode", "loaded"], config_path=uci_path)
    assert_cmd_fails(res, msg="Switching to loaded without backup must fail")
    assert_eq(ipset_all.read_text(encoding="utf-8"), "203.0.113.113/32\n")


def test_t2_f04_04_negative_unknown_fake_blob_and_traversal_rejected(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    for idx, bad_blob in enumerate(["does_not_exist.bin", "../evil.bin"]):
        uci_path, _ = _setup_isolated_env(ctx, f"bad_blob_{idx}", discord_udp_fake=bad_blob)
        assert_cmd_fails(_shumctl(ctx, shumctl, ["apply", "--dry-run"], config_path=uci_path))


def test_t2_f04_05_boundary_preset_gamefilter_cutoffs_and_exp_dual_fakes(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    for pid, expected_cutoff in [("general", "n3"), ("alt3", "n4"), ("simple_fake_alt2", "n5")]:
        uci_path, dirs = _setup_isolated_env(ctx, f"cut_{pid}", preset=pid, game_filter="all")
        conf = _apply_dry_run_and_read_conf(ctx, shumctl, uci_path, dirs["run_dir"])
        assert_in(expected_cutoff, conf, f"Expected cutoff {expected_cutoff} in {pid}")

    uci_exp, dirs_exp = _setup_isolated_env(ctx, "cut_exp", preset="exp", game_filter="udp")
    conf_exp = _apply_dry_run_and_read_conf(ctx, shumctl, uci_exp, dirs_exp["run_dir"])
    assert_in("b_quic_4pda", conf_exp)
    assert_in("b_game_udp", conf_exp)


# ===========================================================================
# F5: Domain, IP & Telegram CIDR List Manager (5 Tier 1 + 5 Tier 2)
# ===========================================================================

def test_t1_f05_01_vendor_default_lists_exist_and_valid(ctx: TestContext) -> None:
    import ipaddress

    lists_dir = ctx.require_dir("vendor/zapret-discord-youtube/lists", "vendor lists dir")
    for fname in ("list-general.txt", "list-google.txt", "list-exclude.txt", "ipset-exclude.txt", "ipset-all.txt", "ipset-all.txt.backup"):
        p = ctx.require_file(lists_dir / fname, f"vendor list {fname}")
        assert_true(p.stat().st_size > 0, f"Vendor list {fname} should be non-empty")

    backup_lines = [
        ln.strip()
        for ln in (lists_dir / "ipset-all.txt.backup").read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith(("#", ";", "/"))
    ]
    assert_true(len(backup_lines) > 1000, f"Expected >1000 entries in ipset-all.txt.backup, got {len(backup_lines)}")
    for entry in backup_lines[:200]:
        ipaddress.ip_network(entry, strict=False)


def test_t1_f05_02_shumctl_lists_initializes_all_10_kinds_and_tg_cidrs(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, dirs = _setup_isolated_env(ctx, "lists_init")
    assert_cmd_ok(_shumctl(ctx, shumctl, ["apply", "--dry-run"], config_path=uci_path))

    res = _shumctl(ctx, shumctl, ["lists", "--json"], config_path=uci_path)
    assert_cmd_ok(res, "shumctl lists --json failed")
    payload = ctx.artifacts.check_json_syntax(res.stdout)
    lists_dir = dirs["lists_dir"]
    for fname in EXPECTED_LIST_FILES:
        assert_true((lists_dir / fname).is_file(), f"Missing initialized list file {fname}")

    tg_text = (lists_dir / "tg-cidrs.txt").read_text(encoding="utf-8")
    for cidr in DEFAULT_TG_CIDRS_V4 + DEFAULT_TG_CIDRS_V6:
        assert_in(cidr, tg_text, f"Missing default Telegram CIDR {cidr}")
    assert_true(len(payload.get("lists", payload if isinstance(payload, list) else [])) >= 10)


def test_t1_f05_03_domain_list_valid_syntax_roundtrip(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, _ = _setup_isolated_env(ctx, "dom_rt")
    content = "\n".join([
        "# hash comment",
        "; semicolon comment",
        "// slash comment",
        "example.com",
        "^exact.example.org",
        "!bang.sub_1.example.net",
        "",
    ]) + "\n"
    in_file = ctx.tmp_dir / "dom_in.txt"
    in_file.write_text(content, encoding="utf-8")

    assert_cmd_ok(_shumctl(ctx, shumctl, ["lists", "set", "list-general-user", "--file", str(in_file)], config_path=uci_path))
    get_res = _shumctl(ctx, shumctl, ["lists", "get", "list-general-user"], config_path=uci_path)
    assert_cmd_ok(get_res)
    for token in ("# hash comment", "example.com", "^exact.example.org", "!bang.sub_1.example.net"):
        assert_in(token, get_res.stdout)


def test_t1_f05_04_ip_cidr_list_valid_v4_v6_and_bare_ips(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, _ = _setup_isolated_env(ctx, "ip_rt")
    content = "\n".join([
        "# exclude IPs",
        "10.0.0.0/8",
        "192.168.1.1",
        "2001:db8::/32",
        "::1",
    ]) + "\n"
    in_file = ctx.tmp_dir / "ip_in.txt"
    in_file.write_text(content, encoding="utf-8")

    assert_cmd_ok(_shumctl(ctx, shumctl, ["lists", "set", "ipset-exclude-user", "--file", str(in_file)], config_path=uci_path))
    get_res = _shumctl(ctx, shumctl, ["lists", "get", "ipset-exclude-user"], config_path=uci_path)
    assert_cmd_ok(get_res)
    for entry in ("10.0.0.0/8", "192.168.1.1", "2001:db8::/32", "::1"):
        assert_in(entry, get_res.stdout)


def test_t1_f05_05_atomic_list_write_no_tmp_files_and_preserves_user_edits(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, dirs = _setup_isolated_env(ctx, "atomic_lists")
    in_file = ctx.tmp_dir / "user_edit.txt"
    in_file.write_text("my-custom-site.example\n", encoding="utf-8")

    assert_cmd_ok(_shumctl(ctx, shumctl, ["lists", "set", "list-general-user", "--file", str(in_file)], config_path=uci_path))
    # Re-run apply --dry-run (which initializes missing defaults) and confirm user edit survives
    assert_cmd_ok(_shumctl(ctx, shumctl, ["apply", "--dry-run"], config_path=uci_path))
    user_file = dirs["lists_dir"] / "list-general-user.txt"
    assert_in("my-custom-site.example", user_file.read_text(encoding="utf-8"))

    stray_tmps = [p.name for p in dirs["lists_dir"].iterdir() if ".tmp." in p.name]
    assert_eq(stray_tmps, [], f"Atomic write left stray tmp files: {stray_tmps}")


def test_t2_f05_01_negative_domain_validation_rejects_malformed(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, _ = _setup_isolated_env(ctx, "bad_doms")
    bad_entries = [
        "bad domain.com",
        "a..b.com",
        ".lead.com",
        "trail.com.",
        "-bad.com",
        "bad-.com",
        "bad$host.com",
    ]
    for idx, entry in enumerate(bad_entries):
        f = ctx.tmp_dir / f"bad_dom_{idx}.txt"
        f.write_text(entry + "\n", encoding="utf-8")
        res = _shumctl(ctx, shumctl, ["lists", "set", "list-general-user", "--file", str(f)], config_path=uci_path)
        assert_cmd_fails(res, msg=f"Invalid domain {entry!r} must be rejected")


def test_t2_f05_02_boundary_domain_length_253_vs_254_and_label_63_vs_64(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, _ = _setup_isolated_env(ctx, "dom_len")

    ok_63 = ("a" * 63) + ".com"
    bad_64 = ("a" * 64) + ".com"
    ok_253 = ".".join(["a" * 61, "b" * 61, "c" * 61, "d" * 61, "com"])  # 61*4 + 3 + 4 = 251 <= 253
    ok_253 = ("x" * (253 - len(ok_253))) + ok_253
    assert_eq(len(ok_253), 253)
    bad_254 = "a." + ok_253[:-1]
    assert_eq(len(bad_254), 254)
    assert_true(max(len(lbl) for lbl in bad_254.split(".")) <= 63)

    for tag, dom, should_pass in [("ok63", ok_63, True), ("bad64", bad_64, False), ("ok253", ok_253, True), ("bad254", bad_254, False)]:
        f = ctx.tmp_dir / f"len_{tag}.txt"
        f.write_text(dom + "\n", encoding="utf-8")
        res = _shumctl(ctx, shumctl, ["lists", "set", "list-general-user", "--file", str(f)], config_path=uci_path)
        if should_pass:
            assert_cmd_ok(res, f"Boundary {tag} (len={len(dom)}) should pass")
        else:
            assert_cmd_fails(res, msg=f"Boundary {tag} (len={len(dom)}) must fail")


def test_t2_f05_03_negative_ip_list_rejects_bad_ips_masks_and_domains(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, _ = _setup_isolated_env(ctx, "bad_ips")
    for idx, bad in enumerate(["999.1.1.1/24", "1.2.3.4/33", "2001:db8::/129", "example.com"]):
        f = ctx.tmp_dir / f"bad_ip_{idx}.txt"
        f.write_text(bad + "\n", encoding="utf-8")
        res = _shumctl(ctx, shumctl, ["lists", "set", "tg-cidrs", "--file", str(f)], config_path=uci_path)
        assert_cmd_fails(res, msg=f"Invalid IP/CIDR {bad!r} must be rejected")


def test_t2_f05_04_negative_unknown_list_name_and_path_traversal(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, dirs = _setup_isolated_env(ctx, "bad_list_name")
    assert_cmd_fails(_shumctl(ctx, shumctl, ["lists", "get", "unknown-list"], config_path=uci_path))

    in_file = ctx.tmp_dir / "payload.txt"
    in_file.write_text("example.com\n", encoding="utf-8")
    assert_cmd_fails(_shumctl(ctx, shumctl, ["lists", "set", "../escape", "--file", str(in_file)], config_path=uci_path))
    assert_false((dirs["base"] / "escape").exists())


def test_t2_f05_05_negative_failed_write_preserves_prior_valid_list(ctx: TestContext) -> None:
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, dirs = _setup_isolated_env(ctx, "preserve_valid")

    good_file = ctx.tmp_dir / "good.txt"
    good_file.write_text("valid-keep.example.org\n", encoding="utf-8")
    assert_cmd_ok(_shumctl(ctx, shumctl, ["lists", "set", "list-exclude-user", "--file", str(good_file)], config_path=uci_path))

    bad_file = ctx.tmp_dir / "bad.txt"
    bad_file.write_text("valid-new.example.org\nbad domain with spaces.org\n", encoding="utf-8")
    assert_cmd_fails(_shumctl(ctx, shumctl, ["lists", "set", "list-exclude-user", "--file", str(bad_file)], config_path=uci_path))

    current = (dirs["lists_dir"] / "list-exclude-user.txt").read_text(encoding="utf-8")
    assert_in("valid-keep.example.org", current)
    assert_not_in("bad domain with spaces.org", current)


# ===========================================================================
# Suite Registration
# ===========================================================================

def get_tests() -> list[TestCase]:
    return [
        # F1 (5 T1 + 5 T2)
        TestCase("T1-F01-01", 1, "F1", "offline", "Cargo workspace metadata & shum-core offline test suite", test_t1_f01_01_cargo_workspace_and_shum_core_tests),
        TestCase("T1-F01-02", 1, "F1", "offline", "Default shipped OpenWrt /etc/config/shum UCI schema validation", test_t1_f01_02_default_shipped_uci_schema_valid),
        TestCase("T1-F01-03", 1, "F1", "offline", "UCI boolean & hex/decimal fwmark/bypass_mark parsing equivalence", test_t1_f01_03_uci_bool_and_mark_format_equivalence),
        TestCase("T1-F01-04", 1, "F1", "offline", "Partial UCI config preserves default lists & sections", test_t1_f01_04_partial_uci_preserves_defaults),
        TestCase("T1-F01-05", 1, "F1", "offline", "Full UCI options & lists applied into compiled config and nft", test_t1_f01_05_full_uci_options_and_lists_applied),
        TestCase("T2-F01-01", 2, "F1", "offline", "Negative: malformed UCI syntax & unknown section/option/list keys", test_t2_f01_01_negative_malformed_uci_and_unknown_keys),
        TestCase("T2-F01-02", 2, "F1", "offline", "Boundary: zero & colliding fwmark/bypass_mark rejected", test_t2_f01_02_boundary_zero_and_colliding_marks_rejected),
        TestCase("T2-F01-03", 2, "F1", "offline", "Boundary: tg_proxy.pool_size (0 vs 1) and max_age_secs (9 vs 10)", test_t2_f01_03_boundary_pool_size_and_max_age_secs),
        TestCase("T2-F01-04", 2, "F1", "offline", "Negative: explicit_enabled=1 with bad secret_hex or empty fake_tls_domain", test_t2_f01_04_negative_explicit_secret_and_fake_tls_domain),
        TestCase("T2-F01-05", 2, "F1", "offline", "Negative: invalid log_level, run_dir, SocketAddr, dc=0, and TG CIDR", test_t2_f01_05_negative_bad_log_level_socketaddr_dc_and_cidr),

        # F2 (5 T1 + 5 T2)
        TestCase("T1-F02-01", 1, "F2", "offline", "dist/aarch64/nfqws2 ELF64 aarch64 static/musl ABI & markers", test_t1_f02_01_nfqws2_elf64_aarch64_static_and_markers),
        TestCase("T1-F02-02", 1, "F2", "offline", "All 5 staged Lua scripts exist, pass syntax check & match upstream hashes", test_t1_f02_02_staged_lua_scripts_syntax_and_parity),
        TestCase("T1-F02-03", 1, "F2", "offline", "lua/shum-extras.lua hostfakesplit_altorder v1 transmission parity", test_t1_f02_03_shum_extras_hostfakesplit_altorder_parity),
        TestCase("T1-F02-04", 1, "F2", "offline", "scripts/build-nfqws2.ps1 pinned dependency SHA-256 & Lua staging", test_t1_f02_04_build_nfqws2_script_pins_and_staging),
        TestCase("T1-F02-05", 1, "F2", "offline", "Compiled nfqws2.conf --lua-init order & MAX_CONFIG_FILE_SIZE parity", test_t1_f02_05_compiled_lua_init_order_and_max_config_size),
        TestCase("T2-F02-01", 2, "F2", "offline", "Negative: reject x86_64/glibc/truncated ELF & corrupt Lua syntax", test_t2_f02_01_negative_bad_elf_and_corrupt_lua_rejected),
        TestCase("T2-F02-02", 2, "F2", "offline", "Boundary: nfqws2.conf > 16381 byte limit rejected cleanly", test_t2_f02_02_boundary_nfqws2_conf_16381_byte_limit),
        TestCase("T2-F02-03", 2, "F2", "offline", "Negative: '#' comment characters rejected in extra_args & custom_profiles", test_t2_f02_03_negative_hash_comment_rejected_in_extra_args_and_profiles),
        TestCase("T2-F02-04", 2, "F2", "offline", "Boundary: quoted tokens vs unterminated quote in extra_args", test_t2_f02_04_boundary_quoted_tokens_and_unterminated_quote_in_extra_args),
        TestCase("T2-F02-05", 2, "F2", "offline", "Boundary: --bind-fix4, --bind-fix6 & --debug flag toggling", test_t2_f02_05_boundary_bind_fix_and_debug_flags),

        # F3 (5 T1 + 5 T2)
        TestCase("T1-F03-01", 1, "F3", "offline", "All 22 vendor .bat presets & 23 .bin blobs present with SHA-256 parity", test_t1_f03_01_all_22_bats_and_23_blobs_present_and_hash_matched),
        TestCase("T1-F03-02", 1, "F3", "offline", "shumctl presets --json enumerates all 22 presets & 21 fake blobs", test_t1_f03_02_shumctl_presets_json_enumerates_22_and_21_fakes),
        TestCase("T1-F03-03", 1, "F3", "offline", "All 22 presets compile to valid nfqws2.conf (<=16381B, no #/--wf-*)", test_t1_f03_03_all_22_presets_compile_to_valid_nfqws2_conf),
        TestCase("T1-F03-04", 1, "F3", "offline", "Strategy parity: tls_client_hello_clone, hostfakesplit_altorder, tcp_md5/seq/ts", test_t1_f03_04_strategy_parity_across_representative_presets),
        TestCase("T1-F03-05", 1, "F3", "offline", "ip_id=zero on P4 Google profile parity across all 22 presets", test_t1_f03_05_ip_id_zero_on_p4_google_profile_parity),
        TestCase("T2-F03-01", 2, "F3", "offline", "Preset lookup normalization (id, display name, .bat, case/spaces)", test_t2_f03_01_preset_lookup_normalization),
        TestCase("T2-F03-02", 2, "F3", "offline", "Negative: unknown preset id / .bat rejected cleanly", test_t2_f03_02_negative_unknown_preset_rejected),
        TestCase("T2-F03-03", 2, "F3", "offline", "alt5 IPv4 all-port syndata & exp L7 QUIC + fonts.googleapis.com exclude", test_t2_f03_03_alt5_ipv4_all_port_and_exp_quic_excludes),
        TestCase("T2-F03-04", 2, "F3", "offline", "Custom profiles injection with and without leading --new separator", test_t2_f03_04_custom_profiles_injection_with_and_without_new),
        TestCase("T2-F03-05", 2, "F3", "offline", "Blob magic & payload sanity across all 21 staged TLS/QUIC/STUN .bin files", test_t2_f03_05_blob_magic_and_payload_sanity),

        # F4 (5 T1 + 5 T2)
        TestCase("T1-F04-01", 1, "F4", "offline", "GameFilter 4 modes (disabled, all, tcp, udp) profiles & nft ports", test_t1_f04_01_game_filter_four_modes_profiles_and_nft_ports),
        TestCase("T1-F04-02", 1, "F4", "offline", "Custom game_filter_tcp_ports & game_filter_udp_ports reflected in conf & nft", test_t1_f04_02_custom_game_filter_port_lists_reflected),
        TestCase("T1-F04-03", 1, "F4", "offline", "IPSet mode cycle (loaded -> none -> any -> loaded) & backup preservation", test_t1_f04_03_ipset_mode_cycle_and_backup_preservation),
        TestCase("T1-F04-04", 1, "F4", "offline", "Active Discord & Game UDP fake swap updates ACTIVE_*.bin SHA-256", test_t1_f04_04_active_discord_and_game_udp_fake_swap),
        TestCase("T1-F04-05", 1, "F4", "offline", "Dummy port 12 from Windows .bat never emitted in conf or nft-gen", test_t1_f04_05_dummy_port_12_never_emitted),
        TestCase("T2-F04-01", 2, "F4", "offline", "Negative: invalid game_filter & ipset_mode enum values rejected", test_t2_f04_01_negative_invalid_game_filter_and_ipset_mode),
        TestCase("T2-F04-02", 2, "F4", "offline", "Boundary & negative: game_filter port ranges (0, inverted, 65536, 1-65535)", test_t2_f04_02_boundary_game_filter_port_ranges),
        TestCase("T2-F04-03", 2, "F4", "offline", "Negative: ipset_mode=loaded without ipset-all.txt.backup fails cleanly", test_t2_f04_03_negative_ipset_loaded_without_backup_fails_cleanly),
        TestCase("T2-F04-04", 2, "F4", "offline", "Negative: unknown fake blob name & path traversal rejected", test_t2_f04_04_negative_unknown_fake_blob_and_traversal_rejected),
        TestCase("T2-F04-05", 2, "F4", "offline", "Boundary: preset-specific GameFilter cutoffs (n3/n4/n5) & exp dual fakes", test_t2_f04_05_boundary_preset_gamefilter_cutoffs_and_exp_dual_fakes),

        # F5 (5 T1 + 5 T2)
        TestCase("T1-F05-01", 1, "F5", "offline", "Vendor default list files exist and pass domain/IP format checks", test_t1_f05_01_vendor_default_lists_exist_and_valid),
        TestCase("T1-F05-02", 1, "F5", "offline", "shumctl lists initializes all 10 list kinds including tg-cidrs.txt", test_t1_f05_02_shumctl_lists_initializes_all_10_kinds_and_tg_cidrs),
        TestCase("T1-F05-03", 1, "F5", "offline", "Domain list valid syntax (^exact, !bang, comments) round-trip", test_t1_f05_03_domain_list_valid_syntax_roundtrip),
        TestCase("T1-F05-04", 1, "F5", "offline", "IP/CIDR list valid IPv4/IPv6 CIDRs & bare IPs (::1) round-trip", test_t1_f05_04_ip_cidr_list_valid_v4_v6_and_bare_ips),
        TestCase("T1-F05-05", 1, "F5", "offline", "Atomic list write leaves zero .tmp.* files & preserves user edits", test_t1_f05_05_atomic_list_write_no_tmp_files_and_preserves_user_edits),
        TestCase("T2-F05-01", 2, "F5", "offline", "Negative: domain validation rejects whitespace, '..', leading/trailing '.' or '-'", test_t2_f05_01_negative_domain_validation_rejects_malformed),
        TestCase("T2-F05-02", 2, "F5", "offline", "Boundary: domain length 253 vs 254 and label length 63 vs 64", test_t2_f05_02_boundary_domain_length_253_vs_254_and_label_63_vs_64),
        TestCase("T2-F05-03", 2, "F5", "offline", "Negative: IP/CIDR list rejects bad IPs, /33, /129 & domains", test_t2_f05_03_negative_ip_list_rejects_bad_ips_masks_and_domains),
        TestCase("T2-F05-04", 2, "F5", "offline", "Negative: unknown list name & path traversal rejected without creating files", test_t2_f05_04_negative_unknown_list_name_and_path_traversal),
        TestCase("T2-F05-05", 2, "F5", "offline", "Negative: failed validation on write preserves prior valid list atomically", test_t2_f05_05_negative_failed_write_preserves_prior_valid_list),
    ]
