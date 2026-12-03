"""Opaque-box E2E tests (Tiers 1 & 2) for Features F15-F17:
- F15: LuCI Menu, ACLs & rpcd backend (luci.shum) [offline]
- F16: LuCI Extended ES6 JS Views (status, settings, lists, logs) [offline]
- F17: Live Cudy WR3000S (192.168.1.1) deployment, backup & E2E verification [live]
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional, Sequence

from lib import mtproto
from lib.framework import (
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
# Authoritative Contracts & Constants
# ---------------------------------------------------------------------------

LUCI_VIEWS: tuple[str, ...] = ("overview.js", "status.js", "settings.js", "lists.js", "logs.js", "tester.js")

RPCD_METHODS: tuple[str, ...] = (
    "list",
    "status",
    "presets",
    "get_list",
    "save_list",
    "action",
    "logs",
    "version",
    "check_update",
    "update",
    "update_status",
    "test_presets",
    "test_status",
)

RPCD_READ_METHODS: tuple[str, ...] = ("status", "presets", "get_list", "logs", "version", "check_update", "update_status", "test_status")
RPCD_WRITE_METHODS: tuple[str, ...] = ("save_list", "action", "update", "test_presets")
RPCD_ACTION_OPS: tuple[str, ...] = ("start", "stop", "restart", "reload", "apply")

VALID_LIST_NAMES: tuple[str, ...] = (
    "list-general",
    "list-general-user",
    "list-google",
    "list-exclude",
    "list-exclude-user",
    "ipset-all",
    "ipset-exclude",
    "ipset-exclude-user",
    "tg-cidrs",
)

LUA_CBI_TOKENS: tuple[str, ...] = (
    "luci.dispatcher",
    "luci.model.cbi",
    "m:section(",
    "nixio.",
)

LUA_CBI_PATTERNS: tuple[tuple[str, str], ...] = (
    ("TypedSection (without form.)", r"(?<!form\.)\bTypedSection\b"),
    ("NamedSection (without form.)", r"(?<!form\.)\bNamedSection\b"),
    ("SimpleForm (without form.)", r"(?<!form\.)\bSimpleForm\b"),
)

DISALLOWED_JS_SINKS: tuple[str, ...] = (
    "eval(",
    "new Function(",
    "document.write(",
)

STATUS_REQUIRED_KEYS: tuple[str, ...] = (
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


# ---------------------------------------------------------------------------
# Suite-Local Discovery Helpers
# ---------------------------------------------------------------------------

def _luci_root(ctx: TestContext) -> Path:
    return ctx.require_dir("openwrt/luci-app-shum", "openwrt/luci-app-shum LuCI package")


def _find_luci_file(
    ctx: TestContext,
    candidates: Sequence[str],
    rglob_pattern: Optional[str],
    desc: str,
) -> Path:
    luci_dir = _luci_root(ctx)
    for rel in candidates:
        p = ctx.repo_root / rel
        if p.is_file():
            return p
    if rglob_pattern:
        matches = sorted(p for p in luci_dir.rglob(rglob_pattern) if p.is_file())
        if matches:
            return matches[0]
    raise MissingImplementationError(
        f"LuCI {desc} missing under openwrt/luci-app-shum; checked: {', '.join(candidates)}"
    )


def _find_luci_js_view(ctx: TestContext, filename: str) -> Path:
    return _find_luci_file(
        ctx,
        [
            f"openwrt/luci-app-shum/htdocs/luci-static/resources/view/shum/{filename}",
            f"openwrt/luci-app-shum/files/www/luci-static/resources/view/shum/{filename}",
            f"openwrt/luci-app-shum/root/www/luci-static/resources/view/shum/{filename}",
        ],
        filename,
        f"ES6 JS view {filename}",
    )


def _find_luci_menu(ctx: TestContext) -> Path:
    return _find_luci_file(
        ctx,
        [
            "openwrt/luci-app-shum/root/usr/share/luci/menu.d/luci-app-shum.json",
            "openwrt/luci-app-shum/files/usr/share/luci/menu.d/luci-app-shum.json",
        ],
        "*menu*.json",
        "menu.d JSON",
    )


def _find_luci_acl(ctx: TestContext) -> Path:
    return _find_luci_file(
        ctx,
        [
            "openwrt/luci-app-shum/root/usr/share/rpcd/acl.d/luci-app-shum.json",
            "openwrt/luci-app-shum/files/usr/share/rpcd/acl.d/luci-app-shum.json",
        ],
        "*acl*.json",
        "rpcd acl.d JSON",
    )


def _find_luci_rpcd(ctx: TestContext) -> Path:
    return _find_luci_file(
        ctx,
        [
            "openwrt/luci-app-shum/root/usr/libexec/rpcd/luci.shum",
            "openwrt/luci-app-shum/files/usr/libexec/rpcd/luci.shum",
        ],
        "luci.shum",
        "rpcd backend /usr/libexec/rpcd/luci.shum",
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
            if cand.is_file() and os.access(cand, os.X_OK):
                return cand
    raise MissingImplementationError(
        f"Host-executable {name!r} binary not found for CLI execution on {os.name}"
    )


def _find_optional_package(ctx: TestContext, kind: str, pattern: str) -> Optional[Path]:
    try:
        return ctx.find_package(kind, pattern=pattern)
    except MissingImplementationError:
        return None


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


def _stage_shum_uci_env(ctx: TestContext, name: str = "luci_env") -> tuple[Path, dict[str, Path]]:
    base = ctx.tmp_dir / name
    run_dir = base / "run"
    lists_dir = base / "lists"
    bin_dir = base / "bin"
    lua_dir = base / "lua"
    for d in (run_dir, lists_dir, bin_dir, lua_dir):
        d.mkdir(parents=True, exist_ok=True)

    src_bin_dirs = [
        ctx.dist_dir / "aarch64" / "bin",
        ctx.repo_root / "dist" / "aarch64" / "bin",
        ctx.repo_root / "vendor" / "zapret-discord-youtube" / "bin",
    ]
    src_bin = next((d for d in src_bin_dirs if d.is_dir() and any(d.glob("*.bin"))), None)
    if src_bin is not None:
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

    uci_path = base / "shum.uci"
    uci_path.write_text(
        "\n".join(
            [
                "config main 'global'",
                "\toption enabled '1'",
                "\toption log_level 'info'",
                f"\toption run_dir '{run_dir.as_posix()}'",
                f"\toption lists_dir '{lists_dir.as_posix()}'",
                f"\toption bin_dir '{bin_dir.as_posix()}'",
                f"\toption lua_dir '{lua_dir.as_posix()}'",
                "",
                "config zapret 'zapret'",
                "\toption enabled '1'",
                "\toption preset 'general'",
                "\toption game_filter 'disabled'",
                "\toption game_filter_tcp_ports '1024-65535'",
                "\toption game_filter_udp_ports '1024-65535'",
                "\toption ipset_mode 'none'",
                "\toption discord_udp_fake 'quic_initial_steamcommunity_com.bin'",
                "\toption game_udp_fake 'quic_initial_4pda_to.bin'",
                "\toption qnum '200'",
                "\toption fwmark '0x40000000'",
                "\toption bind_fix4 '1'",
                "\toption bind_fix6 '0'",
                "\toption flow_offload_exempt '1'",
                "\toption debug '0'",
                "\toption extra_args ''",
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
                "\toption bypass_mark '0x08000000'",
                "",
            ]
        ),
        encoding="utf-8",
    )
    return uci_path, {"base": base, "run_dir": run_dir, "lists_dir": lists_dir, "bin_dir": bin_dir, "lua_dir": lua_dir}


def _extract_menu_routes_and_views(menu_data: Any) -> tuple[list[str], list[str], list[str]]:
    """Extract route keys, view paths, and ACL names from a LuCI menu.d JSON structure."""
    routes: list[str] = []
    views: list[str] = []
    acls: list[str] = []
    if isinstance(menu_data, dict):
        for route_key, entry in menu_data.items():
            routes.append(str(route_key))
            if isinstance(entry, dict):
                act = entry.get("action")
                if isinstance(act, dict) and act.get("type") == "view" and isinstance(act.get("path"), str):
                    views.append(act["path"])
                deps = entry.get("depends")
                if isinstance(deps, dict):
                    acl_list = deps.get("acl")
                    if isinstance(acl_list, list):
                        for a in acl_list:
                            acls.append(str(a))
                    elif isinstance(acl_list, str):
                        acls.append(acl_list)
    return routes, views, acls


# ---------------------------------------------------------------------------
# Local Mock HTTP + /ubus Server & Node.js LuCI View Harness
# ---------------------------------------------------------------------------

def _default_rpc_state() -> dict[str, Any]:
    return {
        "calls": [],
        "http_500": False,
        "inject_error": None,
        "status": {
            "version": "0.2.0",
            "running": True,
            "nfqws2_running": True,
            "nfqws2_pid": 4321,
            "tg_proxy_running": True,
            "preset": "general",
            "ipset_mode": "none",
            "game_filter": "disabled",
            "fw4_active": True,
            "tg_stats": {
                "intercepted": 7,
                "passthrough": 12,
                "active_connections": 1,
                "ws_connections": 5,
                "front": 3,
                "cf_h2": 1,
                "cf_ws": 0,
                "tcp_fallback": 0,
                "masked": 0,
                "errors": 0,
                "bytes_in": 4096,
                "bytes_out": 8192,
                "per_dc": {"2": 5, "4": 2},
            },
        },
        "presets": {
            "presets": [
                {"id": "general", "name": "general", "description": "Default preset"},
                {"id": "alt3", "name": "ALT3", "description": "ALT3 preset"},
                {"id": "fake_tls_auto", "name": "FAKE TLS AUTO", "description": "Fake TLS Auto"},
            ],
            "fakes": [
                "stun.bin",
                "stun2.bin",
                "quic_initial_4pda_to.bin",
                "quic_initial_steamcommunity_com.bin",
                "tls_clienthello_www_google_com.bin",
            ],
        },
        "lists": {
            "list-general-user": "example.com\ndiscord.com\n",
            "list-exclude-user": "localhost\n",
            "ipset-exclude-user": "10.0.0.0/8\n",
            "tg-cidrs": "149.154.160.0/20\n91.108.4.0/22\n",
            "list-general": "youtube.com\n",
        },
        "logs": [
            "2026-11-26T10:00:00Z [shumd] started nfqws2 pid=4321",
            "2026-11-26T10:00:01Z [tg] intercepted obfs2 dc=2 via ws",
        ],
        "uci": {
            "global": {".type": "main", ".name": "global", "enabled": "1", "log_level": "info"},
            "zapret": {
                ".type": "zapret",
                ".name": "zapret",
                "enabled": "1",
                "preset": "general",
                "game_filter": "disabled",
                "game_filter_tcp_ports": "1024-65535",
                "game_filter_udp_ports": "1024-65535",
                "ipset_mode": "none",
                "discord_udp_fake": "quic_initial_steamcommunity_com.bin",
                "game_udp_fake": "quic_initial_4pda_to.bin",
                "extra_args": "",
            },
            "tg_proxy": {
                ".type": "tg_proxy",
                ".name": "tg_proxy",
                "transparent_enabled": "1",
                "explicit_enabled": "0",
                "secret_hex": "",
                "fake_tls_domain": "www.cloudflare.com",
            },
        },
    }


def _handle_ubus_call(rpc_state: dict[str, Any], payload: Any) -> dict[str, Any]:
    req_id = payload.get("id", 1) if isinstance(payload, dict) else 1
    method = payload.get("method") if isinstance(payload, dict) else None
    params = payload.get("params") if isinstance(payload, dict) else []

    if method != "call" or not isinstance(params, list) or len(params) < 3:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32600, "message": "Invalid JSON-RPC request"}}

    _sid, obj, fn = params[0], params[1], params[2]
    args = params[3] if len(params) >= 4 and isinstance(params[3], dict) else {}
    rpc_state["calls"].append({"object": obj, "method": fn, "args": args})

    if rpc_state.get("inject_error"):
        err_msg = str(rpc_state["inject_error"])
        if obj == "luci.shum" and fn in ("save_list", "action"):
            return {"jsonrpc": "2.0", "id": req_id, "result": [0, {"ok": False, "error": err_msg}]}
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": err_msg}}

    if obj == "session" and fn == "login":
        return {"jsonrpc": "2.0", "id": req_id, "result": [0, {"ubus_rpc_session": "e2e-mock-session-1"}]}

    if obj == "uci":
        if fn == "get":
            sec = args.get("section")
            if sec and sec in rpc_state["uci"]:
                return {"jsonrpc": "2.0", "id": req_id, "result": [0, {"values": rpc_state["uci"][sec]}]}
            return {"jsonrpc": "2.0", "id": req_id, "result": [0, {"values": rpc_state["uci"]}]}
        if fn == "set":
            sec = args.get("section")
            vals = args.get("values", {})
            if sec in rpc_state["uci"] and isinstance(vals, dict):
                rpc_state["uci"][sec].update(vals)
            return {"jsonrpc": "2.0", "id": req_id, "result": [0, {}]}
        if fn in ("commit", "apply", "changes"):
            return {"jsonrpc": "2.0", "id": req_id, "result": [0, {"changes": {}}]}

    if obj == "luci.shum":
        if fn == "status":
            return {"jsonrpc": "2.0", "id": req_id, "result": [0, rpc_state["status"]]}
        if fn == "presets":
            return {"jsonrpc": "2.0", "id": req_id, "result": [0, rpc_state["presets"]]}
        if fn == "get_list":
            name = str(args.get("name", ""))
            content = rpc_state["lists"].get(name, "")
            line_count = len([ln for ln in content.splitlines() if ln.strip()])
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": [0, {"name": name, "content": content, "line_count": line_count}],
            }
        if fn == "save_list":
            name = str(args.get("name", ""))
            content = str(args.get("content", ""))
            if name not in VALID_LIST_NAMES:
                return {"jsonrpc": "2.0", "id": req_id, "result": [0, {"ok": False, "error": f"unknown list {name}"}]}
            if name == "tg-cidrs":
                for ln in content.splitlines():
                    s = ln.strip()
                    if s and not s.startswith("#"):
                        if "/" not in s:
                            return {"jsonrpc": "2.0", "id": req_id, "result": [0, {"ok": False, "error": f"invalid CIDR: {s}"}]}
                        try:
                            ipaddress.ip_network(s, strict=False)
                        except ValueError:
                            return {"jsonrpc": "2.0", "id": req_id, "result": [0, {"ok": False, "error": f"invalid CIDR: {s}"}]}
            rpc_state["lists"][name] = content
            return {"jsonrpc": "2.0", "id": req_id, "result": [0, {"ok": True, "reloaded": True}]}
        if fn == "action":
            op = str(args.get("op", ""))
            if op not in RPCD_ACTION_OPS:
                return {"jsonrpc": "2.0", "id": req_id, "result": [0, {"ok": False, "output": f"invalid op {op}"}]}
            return {"jsonrpc": "2.0", "id": req_id, "result": [0, {"ok": True, "output": f"action {op} ok"}]}
        if fn == "logs":
            lim = int(args.get("limit", 100) or 100)
            lines = list(rpc_state["logs"])[: max(0, lim)]
            return {"jsonrpc": "2.0", "id": req_id, "result": [0, {"lines": lines}]}
        if fn == "version":
            ver = rpc_state["status"].get("version", "0.2.0")
            return {"jsonrpc": "2.0", "id": req_id, "result": [0, {"version": ver, "repository": "https://github.com/zlaer/Shum"}]}
        if fn == "check_update":
            cur = rpc_state["status"].get("version", "0.2.0")
            latest = rpc_state.get("latest_version", "0.3.0")
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": [0, {
                    "ok": True,
                    "current_version": cur,
                    "latest_version": latest,
                    "tag": f"v{latest}",
                    "update_available": latest != cur,
                }],
            }
        if fn == "update":
            # Mirrors luci.shum: the RPC only starts a detached job; the view
            # polls update_status until the job reports a terminal state.
            target = str(args.get("version", "") or rpc_state.get("latest_version", "0.3.0")).lstrip("v")
            rpc_state["update_job"] = {"target": target, "polls": 0}
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": [0, {"ok": True, "started": True, "state": "starting", "tag": f"v{target}"}],
            }
        if fn == "update_status":
            job = rpc_state.get("update_job")
            if not job:
                state = rpc_state.get("update_state")
                if state:
                    return {"jsonrpc": "2.0", "id": req_id, "result": [0, dict(state, running=False)]}
                return {"jsonrpc": "2.0", "id": req_id, "result": [0, {"ok": True, "state": "idle", "running": False}]}
            job["polls"] += 1
            if job["polls"] < 2:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": [0, {
                        "ok": True,
                        "state": "downloading",
                        "running": True,
                        "asset": f"shum-{job['target']}-aarch64_cortex-a53.apk",
                        "bytes": 1048576,
                    }],
                }
            rpc_state["status"]["version"] = job["target"]
            done = {
                "ok": True,
                "state": "done",
                "running": False,
                "updated": True,
                "previous_version": "0.2.0",
                "current_version": job["target"],
                "tag": f"v{job['target']}",
            }
            rpc_state["update_state"] = done
            rpc_state.pop("update_job", None)
            return {"jsonrpc": "2.0", "id": req_id, "result": [0, done]}
        if fn == "test_presets":
            rpc_state["test_job"] = {"polls": 0}
            return {"jsonrpc": "2.0", "id": req_id, "result": [0, {"ok": True, "started": True, "state": "starting"}]}
        if fn == "test_status":
            job = rpc_state.get("test_job")
            if not job:
                st = rpc_state.get("test_state")
                if st:
                    return {"jsonrpc": "2.0", "id": req_id, "result": [0, dict(st, running=False)]}
                return {"jsonrpc": "2.0", "id": req_id, "result": [0, {"ok": True, "state": "idle", "running": False, "completed": 0, "total": 0, "top3": [], "results": []}]}
            job["polls"] += 1
            sample_top = [
                {"id": "alt12", "name": "general (ALT12)", "rank": 1, "passed": 6, "total": 6, "avg_latency_ms": 110, "targets": [{"id": "youtube", "label": "YouTube", "host": "www.youtube.com", "ok": True, "status_code": 204, "latency_ms": 95}]},
                {"id": "general", "name": "general", "rank": 2, "passed": 5, "total": 6, "avg_latency_ms": 150, "targets": []},
                {"id": "alt11", "name": "general (ALT11)", "rank": 3, "passed": 4, "total": 6, "avg_latency_ms": 240, "targets": []},
            ]
            if job["polls"] < 2:
                return {"jsonrpc": "2.0", "id": req_id, "result": [0, {"ok": True, "state": "running", "running": True, "completed": 1, "total": 3, "current_preset": "alt12", "top3": sample_top[:1], "results": sample_top[:1]}]}
            done = {"ok": True, "state": "done", "running": False, "completed": 3, "total": 3, "current_active_preset": "alt11", "top3": sample_top, "results": sample_top}
            rpc_state["test_state"] = done
            rpc_state.pop("test_job", None)
            return {"jsonrpc": "2.0", "id": req_id, "result": [0, done]}

    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method {obj}.{fn} not found"}}


def _start_luci_mock_http_server(
    ctx: TestContext,
    views: dict[str, Path],
    rpc_state: dict[str, Any],
) -> str:
    """Start local HTTP + /ubus JSON-RPC mock server; returns base URL http://127.0.0.1:<port>."""

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path.startswith("/luci-static/resources/view/shum/"):
                fname = path.rsplit("/", 1)[-1]
                if fname in views and views[fname].is_file():
                    body = views[fname].read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/javascript; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()
                return

            if path in ("/luci/shum", "/cgi-bin/luci/admin/services/shum") or any(
                path.endswith(f"/shum/{v.removesuffix('.js')}") for v in views
            ):
                view_name = path.rsplit("/", 1)[-1]
                if view_name == "shum":
                    view_name = "status"
                js_src = f"/luci-static/resources/view/shum/{view_name}.js"
                html = (
                    "<!DOCTYPE html><html><head><meta charset='utf-8'><title>LuCI Shum</title></head>"
                    f"<body><div id='maincontent' data-view='{view_name}'>Shum LuCI</div>"
                    f"<script>window.__shumView='{js_src}';</script></body></html>"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)
                return

            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path != "/ubus":
                self.send_response(404)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length)
            if rpc_state.get("http_500"):
                err_b = b'{"error":"internal server error"}'
                self.send_response(500)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(err_b)))
                self.end_headers()
                self.wfile.write(err_b)
                return
            try:
                req_obj = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError:
                err_b = json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}).encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(err_b)))
                self.end_headers()
                self.wfile.write(err_b)
                return

            if isinstance(req_obj, list):
                resp_obj: Any = [_handle_ubus_call(rpc_state, item) for item in req_obj]
            else:
                resp_obj = _handle_ubus_call(rpc_state, req_obj)
            out = json.dumps(resp_obj).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True, name="luci-mock-http")
    t.start()

    def _stop() -> None:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2.0)

    ctx.add_cleanup(_stop)
    host, port = srv.server_address
    return f"http://{host}:{port}"


def _run_js_in_node_luci_harness(
    ctx: TestContext,
    js_path: Path,
    rpc_url: str,
    *,
    action_hook: Optional[str] = None,
) -> dict[str, Any]:
    """Execute a real LuCI JS view inside a Node.js LuCI/DOM/fetch harness against mock /ubus."""
    node = shutil.which("node")
    if not node:
        raise RuntimeError("node binary not found in PATH; cannot execute LuCI JS harness")

    harness_js = ctx.tmp_dir / f"luci_harness_{js_path.stem}.mjs"
    hook_code = action_hook or ""
    harness_code = r"""
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

const [jsPath, rpcUrl] = process.argv.slice(2);
const consoleErrors = [];
const uncaughtErrors = [];
const ubusRequests = [];

function makeNode(tag, attrs, children) {
  const node = {
    tagName: String(tag || 'div').toUpperCase(),
    attributes: Object.assign({}, (attrs && typeof attrs === 'object' && !Array.isArray(attrs)) ? attrs : {}),
    children: [],
    style: {},
    classList: {
      add() {},
      remove() {},
      contains() { return false; }
    },
    value: (attrs && attrs.value !== undefined) ? String(attrs.value) : '',
    checked: !!(attrs && attrs.checked),
    disabled: !!(attrs && attrs.disabled),
    _listeners: {},
    addEventListener(ev, fn) { (this._listeners[ev] ||= []).push(fn); },
    setAttribute(k, v) { this.attributes[k] = String(v); },
    getAttribute(k) { return this.attributes[k] ?? null; },
    appendChild(c) { if (c !== null && c !== undefined) this.children.push(c); return c; },
    replaceChildren(...items) { this.children = items.filter(x => x !== null && x !== undefined); },
    querySelectorAll() { return []; },
    querySelector() { return null; },
    click() {
      for (const fn of (this._listeners.click || [])) fn({ target: this, preventDefault() {} });
      if (typeof this.attributes.onclick === 'function') this.attributes.onclick({ target: this, preventDefault() {} });
    },
    toText() {
      const parts = [];
      if (this.textContent !== undefined && this.textContent !== null) parts.push(String(this.textContent));
      if (this.value) parts.push(String(this.value));
      for (const c of this.children) {
        if (typeof c === 'string' || typeof c === 'number') parts.push(String(c));
        else if (c && typeof c.toText === 'function') parts.push(c.toText());
      }
      return parts.join(' ');
    }
  };
  const appendItem = (item) => {
    if (item === null || item === undefined || item === false) return;
    if (Array.isArray(item)) { for (const sub of item) appendItem(sub); return; }
    node.children.push(item);
  };
  if (Array.isArray(attrs) || typeof attrs === 'string' || typeof attrs === 'number') appendItem(attrs);
  if (children !== undefined) appendItem(children);
  return node;
}

const E = (tag, attrs, children) => makeNode(tag, attrs, children);

async function ubusCall(object, method, args) {
  ubusRequests.push({ object, method, args: args || {} });
  const resp = await fetch(rpcUrl + '/ubus', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: ubusRequests.length,
      method: 'call',
      params: ['e2e-mock-session-1', object, method, args || {}],
    }),
  });
  if (!resp.ok) {
    throw new Error('HTTP ' + resp.status);
  }
  const data = await resp.json();
  if (data.error) throw new Error(data.error.message || 'ubus RPC error');
  if (Array.isArray(data.result)) return data.result[1];
  return data.result;
}

const uciStore = {};
const uciMod = {
  async load(pkg) {
    const res = await ubusCall('uci', 'get', { config: pkg });
    uciStore[pkg] = (res && res.values) ? res.values : {};
    return uciStore[pkg];
  },
  get(pkg, sec, opt) {
    const s = (uciStore[pkg] || {})[sec] || {};
    return opt ? s[opt] : s;
  },
  set(pkg, sec, opt, val) {
    uciStore[pkg] ||= {};
    uciStore[pkg][sec] ||= {};
    uciStore[pkg][sec][opt] = val;
  },
  async save() { return true; },
  async apply() { return true; },
  sections(pkg, stype) {
    const out = [];
    for (const [k, v] of Object.entries(uciStore[pkg] || {})) {
      if (!stype || v['.type'] === stype) out.push(Object.assign({ '.name': k }, v));
    }
    return out;
  },
};

const rpcMod = {
  declare(opts) {
    return function(...callArgs) {
      const argObj = {};
      if (Array.isArray(opts.params)) {
        opts.params.forEach((pName, idx) => {
          if (callArgs[idx] !== undefined) argObj[pName] = callArgs[idx];
        });
      } else if (callArgs[0] && typeof callArgs[0] === 'object') {
        Object.assign(argObj, callArgs[0]);
      }
      return ubusCall(opts.object, opts.method, argObj);
    };
  },
};

const pollCallbacks = [];
const pollMod = {
  add(fn, interval) { pollCallbacks.push({ fn, interval }); return fn; },
  remove(fn) {},
  start() {},
  stop() {},
};

const uiMod = {
  addNotification(_title, msg) { return makeNode('div', {}, [String(msg || '')]); },
  showModal(_title, children) { return makeNode('div', {}, children); },
  hideModal() {},
  Textfield: class { constructor(val, opts) { this.val = val; this.opts = opts || {}; } render() { return makeNode('input', { value: this.val }); } getValue() { return this.val; } },
  Textarea: class { constructor(val, opts) { this.val = val; this.opts = opts || {}; } render() { return makeNode('textarea', { value: this.val }); } getValue() { return this.val; } },
  Select: class { constructor(val, choices, opts) { this.val = val; this.choices = choices; this.opts = opts || {}; } render() { return makeNode('select', { value: this.val }); } getValue() { return this.val; } },
};

class BaseSection {
  constructor(map, stype, title) { this.map = map; this.stype = stype; this.title = title; this.children = []; this.tabs = {}; }
  tab(name, title) { this.tabs[name] = title; }
  option(cls, name, title, desc) { const o = { cls, name, title, desc, cfgvalue: null }; this.children.push(o); return o; }
  taboption(tab, cls, name, title, desc) { return this.option(cls, name, title, desc); }
}

const formMod = {
  Map: class {
    constructor(cfg, title, desc) { this.cfg = cfg; this.title = title; this.desc = desc; this.sections = []; }
    section(cls, stype, title) { const s = new BaseSection(this, stype, title); this.sections.push(s); return s; }
    async render() { return makeNode('form', { 'data-uci': this.cfg }, this.sections.map(s => makeNode('section', {}, [s.title || s.stype]))); }
  },
  NamedSection: class extends BaseSection {},
  TypedSection: class extends BaseSection {},
  Flag: class {},
  Value: class {},
  ListValue: class {},
  DynamicList: class {},
  TextValue: class {},
  DummyValue: class {},
  Button: class {},
};

const viewMod = {
  extend(proto) {
    const inst = Object.create(proto);
    inst.super = function() { return null; };
    return inst;
  }
};

const baseclassMod = {
  extend(proto) {
    const inst = Object.create(proto);
    inst.super = function() { return null; };
    return inst;
  }
};

const domMod = {
  content(node, child) { if (node && node.replaceChildren) node.replaceChildren(child); return node; },
  append(node, child) { if (node && node.appendChild) node.appendChild(child); return node; },
  create: E,
};

const modules = {
  view: viewMod,
  baseclass: baseclassMod,
  rpc: rpcMod,
  uci: uciMod,
  ui: uiMod,
  form: formMod,
  poll: pollMod,
  dom: domMod,
};

const storageData = {};
const localStorageMock = {
  getItem(k) { return Object.prototype.hasOwnProperty.call(storageData, k) ? storageData[k] : null; },
  setItem(k, v) { storageData[k] = String(v); },
  removeItem(k) { delete storageData[k]; },
};

const L = {
  require(name) {
    if (modules[name]) return modules[name];
    if (name.startsWith('view.shum.')) {
      const sibling = path.join(path.dirname(jsPath), name.slice('view.shum.'.length) + '.js');
      if (fs.existsSync(sibling)) {
        let modSrc = fs.readFileSync(sibling, 'utf8');
        modSrc = modSrc.replace(/^\s*['"]require\s+([^'"]+)['"]\s*;\s*$/gm, (_, m) => {
          const id = m.split('.').pop().replace(/[^A-Za-z0-9_$]/g, '_');
          return `const ${id} = L.require('${m}');`;
        });
        const modCtx = vm.createContext(sandbox);
        modules[name] = vm.runInContext('(function() {\n' + modSrc + '\n})()', modCtx, { filename: sibling });
        return modules[name];
      }
    }
    return {};
  },
  resolveDefault(p, defVal) { return Promise.resolve(p).catch(() => defVal); },
  dom: domMod,
  ui: uiMod,
  uci: uciMod,
  rpc: rpcMod,
  poll: pollMod,
  form: formMod,
};

const sandbox = {
  console: {
    log() {},
    info() {},
    warn() {},
    error(...a) { consoleErrors.push(a.map(x => String(x)).join(' ')); },
  },
  fetch: globalThis.fetch,
  Promise,
  Set,
  Map,
  Array,
  Object,
  String,
  Number,
  Boolean,
  JSON,
  Error,
  RegExp,
  Date,
  Math,
  localStorage: localStorageMock,
  setTimeout,
  clearTimeout,
  setInterval() { return 1; },
  clearInterval() {},
  L,
  E,
  _: (s) => s,
  document: {
    createElement: (t) => makeNode(t),
    createTextNode: (t) => String(t),
    getElementById: () => makeNode('div'),
    querySelector: () => makeNode('div'),
    querySelectorAll: () => [],
  },
  window: { L, E, location: { href: '', reload() {} } },
  require(name) {
    return L.require(name);
  },
};
sandbox.globalThis = sandbox;

let src = fs.readFileSync(jsPath, 'utf8');
// Support LuCI `'require view'; ... return view.extend(...)` and ES6 `export default ...`
src = src.replace(/^\s*['"]require\s+(\S+?)(?:\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*))?['"]\s*;\s*$/gm, (_, mod, alias) => {
  const ident = alias || mod.replace(/[^A-Za-z0-9_$]/g, '_');
  return `const ${ident} = L.require('${mod}');`;
});
if (/\bexport\s+default\b/.test(src)) {
  src = src.replace(/\bexport\s+default\b/, 'return ');
}
const wrapped = '(async function() {\n' + src + '\n})()';

let domText = '';
let renderedTag = '';
let hasLoad = false;
let hasRender = false;

try {
  const ctx = vm.createContext(sandbox);
  const viewObj = await vm.runInContext(wrapped, ctx, { filename: jsPath });
  if (viewObj && typeof viewObj.load === 'function') {
    hasLoad = true;
    const loaded = await viewObj.load();
    if (typeof viewObj.render === 'function') {
      hasRender = true;
      const rendered = await viewObj.render(loaded);
      if (rendered && typeof rendered.toText === 'function') {
        renderedTag = rendered.tagName || '';
        domText = rendered.toText();
      } else if (rendered) {
        domText = String(rendered);
      }
    }
  } else if (viewObj && typeof viewObj.render === 'function') {
    hasRender = true;
    const rendered = await viewObj.render();
    if (rendered && typeof rendered.toText === 'function') {
      renderedTag = rendered.tagName || '';
      domText = rendered.toText();
    }
  }
  __ACTION_HOOK__
} catch (err) {
  uncaughtErrors.push(String(err && err.stack ? err.stack : err));
}

process.stdout.write(JSON.stringify({
  ok: consoleErrors.length === 0 && uncaughtErrors.length === 0,
  consoleErrors,
  uncaughtErrors,
  ubusRequests,
  pollCount: pollCallbacks.length,
  hasLoad,
  hasRender,
  renderedTag,
  domText,
}));
""".replace("__ACTION_HOOK__", hook_code)

    harness_js.write_text(harness_code, encoding="utf-8")
    res = ctx.run_cmd([node, str(harness_js), str(js_path), rpc_url], timeout=20.0)
    assert_cmd_ok(res, f"Node LuCI harness crashed for {js_path.name}")
    return ctx.artifacts.check_json_syntax(res.stdout)


def _http_get_text(url: str, *, ssl_ctx: Optional[ssl.SSLContext] = None, headers: Optional[dict[str, str]] = None) -> tuple[int, str]:
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=8.0, context=ssl_ctx) as resp:
            return int(resp.status), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read().decode("utf-8", errors="replace")


def _http_post_json(url: str, body: Any, *, ssl_ctx: Optional[ssl.SSLContext] = None) -> tuple[int, Any]:
    raw = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=raw,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8.0, context=ssl_ctx) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read().decode("utf-8", errors="replace")


def _run_rpcd_script(
    ctx: TestContext,
    rpcd_path: Path,
    args: Sequence[str],
    *,
    input_text: Optional[str] = None,
    fake_shumctl_script: Optional[str] = None,
    extra_bins: Optional[dict[str, str]] = None,
    extra_env: Optional[dict[str, str]] = None,
    timeout: float = 10.0,
) -> Optional[Any]:
    """Run luci.shum via sh or ucode if available on host PATH; returns None if host lacks sh/ucode."""
    first_line = rpcd_path.read_text(encoding="utf-8", errors="replace").splitlines()[0]
    if "ucode" in first_line:
        interp = shutil.which("ucode")
    else:
        interp = shutil.which("sh") or shutil.which("bash")
    if not interp:
        return None

    env_dir = ctx.tmp_dir / f"rpcd_env_{len(list(ctx.tmp_dir.iterdir()))}"
    bin_dir = env_dir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    if fake_shumctl_script:
        sc = bin_dir / "shumctl"
        sc.write_text(fake_shumctl_script, encoding="utf-8")
        sc.chmod(0o755)
    for name, script in (extra_bins or {}).items():
        b = bin_dir / name
        b.write_text(script, encoding="utf-8")
        b.chmod(0o755)
    env = {"PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"}
    env.update(extra_env or {})
    return ctx.run_cmd([interp, str(rpcd_path), *args], env=env, input_text=input_text, timeout=timeout)


# ===========================================================================
# Feature F15: LuCI Menu, ACLs & rpcd Backend (luci.shum) [mode="offline"]
# ===========================================================================

def test_t1_f15_01_luci_makefile_and_zero_lua_dependency(ctx: TestContext) -> None:
    makefile = _find_luci_file(ctx, ["openwrt/luci-app-shum/Makefile"], "Makefile", "package Makefile")
    mk_raw = makefile.read_bytes()
    assert_not_in(b"\r\n", mk_raw, "LuCI Makefile must use LF line endings")
    mk = mk_raw.decode("utf-8")
    assert_false(re.search(r"[A-Za-z]:\\|\\Users\\", mk), "Hardcoded Windows path in LuCI Makefile")
    assert_true("luci-app-shum" in mk or "LUCI_TITLE" in mk, "Makefile must define luci-app-shum / LUCI_TITLE")
    assert_in("shum", mk, "luci-app-shum Makefile must depend on shum")
    for forbidden in ("luci-lua-runtime", "luci-compat", "+lua"):
        assert_not_in(forbidden, mk, f"ucode-compatible LuCI package must not depend on {forbidden}")
    assert_true("INSTALL_BIN" in mk or "0755" in mk or "luci.mk" in mk, "Makefile must install rpcd script executable")


def test_t1_f15_02_luci_menu_json_schema_and_4_tab_routing(ctx: TestContext) -> None:
    menu_path = _find_luci_menu(ctx)
    menu = ctx.artifacts.check_json_syntax(menu_path)
    assert_true(isinstance(menu, dict) and len(menu) >= 1, "menu.d JSON must be a non-empty object")

    routes, views, acls = _extract_menu_routes_and_views(menu)
    assert_true(
        any("admin/services/shum" in r or "admin/network/shum" in r for r in routes),
        f"Expected admin/services/shum or admin/network/shum route in {routes}",
    )
    assert_true(len(acls) >= 1, "menu.d JSON must declare depends.acl")
    for expected_view in ("shum/overview", "shum/status", "shum/settings", "shum/lists", "shum/logs"):
        assert_in(expected_view, views, f"Menu missing view route {expected_view}")


def test_t1_f15_03_rpcd_acl_least_privilege_permissions(ctx: TestContext) -> None:
    menu_path = _find_luci_menu(ctx)
    acl_path = _find_luci_acl(ctx)
    menu = ctx.artifacts.check_json_syntax(menu_path)
    acl = ctx.artifacts.check_json_syntax(acl_path)
    assert_true(isinstance(acl, dict) and len(acl) >= 1, "acl.d JSON must be a non-empty object")

    _, _, menu_acls = _extract_menu_routes_and_views(menu)
    for a in menu_acls:
        assert_in(a, acl, f"Menu ACL {a!r} missing from acl.d JSON")

    matched_entry = acl[menu_acls[0]] if menu_acls else next(iter(acl.values()))
    read_ubus = matched_entry.get("read", {}).get("ubus", {}).get("luci.shum", [])
    write_ubus = matched_entry.get("write", {}).get("ubus", {}).get("luci.shum", [])
    for m in RPCD_READ_METHODS:
        assert_in(m, read_ubus, f"acl read.ubus['luci.shum'] missing {m}")
    for m in RPCD_WRITE_METHODS:
        assert_in(m, write_ubus, f"acl write.ubus['luci.shum'] missing {m}")
    assert_in("shum", matched_entry.get("read", {}).get("uci", []), "acl read.uci missing 'shum'")
    assert_in("shum", matched_entry.get("write", {}).get("uci", []), "acl write.uci missing 'shum'")


def test_t1_f15_04_rpcd_script_ucode_ash_compat_and_7_methods(ctx: TestContext) -> None:
    rpcd = _find_luci_rpcd(ctx)
    raw = rpcd.read_bytes()
    assert_not_in(b"\r\n", raw, "luci.shum must use LF line endings (no CRLF)")
    text = raw.decode("utf-8")
    first_line = text.splitlines()[0] if text.splitlines() else ""
    assert_true(
        first_line.startswith("#!/bin/sh") or first_line.startswith("#!/usr/bin/ucode"),
        f"Expected POSIX sh or ucode shebang in luci.shum, got {first_line!r}",
    )
    assert_not_in("lua", first_line.lower(), "luci.shum must not use a Lua shebang")
    assert_not_in('require "luci', text)
    assert_not_in("nixio", text)

    for method in RPCD_METHODS:
        assert_in(method, text, f"rpcd luci.shum missing method {method!r}")

    live_res = _run_rpcd_script(ctx, rpcd, ["list"])
    if live_res is not None:
        assert_cmd_ok(live_res, "luci.shum list failed")
        parsed = ctx.artifacts.check_json_syntax(live_res.stdout)
        for method in ("status", "presets", "get_list", "save_list", "action", "logs"):
            assert_in(method, parsed, f"luci.shum list JSON missing {method!r}")


def test_t1_f15_05_rpcd_shumctl_json_contract_parity(ctx: TestContext) -> None:
    rpcd = _find_luci_rpcd(ctx)
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, _ = _stage_shum_uci_env(ctx, "rpcd_parity")
    rpcd_text = rpcd.read_text(encoding="utf-8")

    st_res = assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_path, "status", "--json"]))
    st_json = ctx.artifacts.check_json_syntax(st_res.stdout)
    for k in STATUS_REQUIRED_KEYS:
        assert_in(k, st_json, f"shumctl status --json missing {k!r}")

    pr_res = assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_path, "presets", "--json"]))
    pr_json = ctx.artifacts.check_json_syntax(pr_res.stdout)
    assert_eq(len(pr_json.get("presets", [])), 22)
    assert_true(len(pr_json.get("fakes", [])) >= 21)

    ls_res = assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_path, "lists", "--json"]))
    _ = ctx.artifacts.check_json_syntax(ls_res.stdout)

    lg_res = assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_path, "logs", "--json"]))
    lg_json = ctx.artifacts.check_json_syntax(lg_res.stdout)
    assert_in("lines", lg_json)

    assert_true(
        "shumctl" in rpcd_text or "/var/run/shum/status.json" in rpcd_text,
        "luci.shum must integrate with shumctl or /var/run/shum/status.json",
    )

    # Optional live sh/ucode invocation against staged mock PATH when available on host
    fake_shumctl = (
        "#!/bin/sh\n"
        "case \"$1\" in\n"
        f"  status) printf '%s\\n' {shlex.quote(json.dumps(st_json))} ;;\n"
        f"  presets) printf '%s\\n' {shlex.quote(json.dumps(pr_json))} ;;\n"
        "  lists) printf '{\"name\":\"list-general-user\",\"content\":\"a.com\\\\n\",\"line_count\":1}\\n' ;;\n"
        "  logs) printf '{\"lines\":[\"line1\"]}\\n' ;;\n"
        "  *) printf '{\"ok\":true}\\n' ;;\n"
        "esac\n"
    )
    for m, payload in (("status", "{}"), ("presets", "{}"), ("get_list", '{"name":"list-general-user"}'), ("logs", '{"source":"all","limit":10}')):
        res = _run_rpcd_script(ctx, rpcd, ["call", m], input_text=payload, fake_shumctl_script=fake_shumctl)
        if res is not None:
            assert_cmd_ok(res, f"luci.shum call {m} failed")
            _ = ctx.artifacts.check_json_syntax(res.stdout)


def test_t1_f15_06_rpcd_save_list_action_allowlist_and_pkg_staging(ctx: TestContext) -> None:
    rpcd = _find_luci_rpcd(ctx)
    rpcd_text = rpcd.read_text(encoding="utf-8")
    for op in RPCD_ACTION_OPS:
        assert_in(op, rpcd_text, f"luci.shum action handler missing allowlisted op {op!r}")
    assert_true(
        "lists" in rpcd_text or "shumctl" in rpcd_text,
        "luci.shum save_list must delegate cleanly via shumctl lists or atomic write",
    )

    ipk_luci = _find_optional_package(ctx, "ipk", "*luci-app-shum*.ipk")
    if ipk_luci is not None:
        info = ctx.artifacts.inspect_ipk(ipk_luci)
        entry = next((e for e in info.data_files if e.name.endswith("/usr/libexec/rpcd/luci.shum")), None)
        assert_true(entry is not None, "luci-app-shum .ipk missing /usr/libexec/rpcd/luci.shum")
        assert_true((entry.mode & 0o111) != 0, "luci.shum in .ipk must be executable (0o111)")
        assert_true(any("/usr/share/luci/menu.d/" in e.name for e in info.data_files))
        assert_true(any("/usr/share/rpcd/acl.d/" in e.name for e in info.data_files))

    apk_luci = _find_optional_package(ctx, "apk", "*luci-app-shum*.apk")
    if apk_luci is not None:
        apk_info = ctx.artifacts.inspect_apk(apk_luci)
        assert_true(apk_info.contains_text("luci.shum"))


def test_t2_f15_01_negative_acl_no_wildcard_or_exec_escalation(ctx: TestContext) -> None:
    acl_path = _find_luci_acl(ctx)
    acl = ctx.artifacts.check_json_syntax(acl_path)
    for acl_name, grant in acl.items():
        if not isinstance(grant, dict):
            continue
        for scope in ("read", "write"):
            section = grant.get(scope, {})
            if not isinstance(section, dict):
                continue
            ubus = section.get("ubus", {})
            assert_not_in("*", ubus, f"ACL {acl_name} {scope}.ubus must not grant wildcard '*'")
            for dangerous_obj in ("file", "exec", "system"):
                methods = ubus.get(dangerous_obj, [])
                assert_not_in("*", methods, f"ACL {acl_name} must not grant wildcard on {dangerous_obj}")
            if scope == "write":
                uci_list = section.get("uci", [])
                for u in uci_list:
                    assert_eq(u, "shum", f"ACL {acl_name} write.uci must only allow 'shum', got {u!r}")


def test_t2_f15_02_negative_rpcd_action_rejects_unlisted_ops_and_injection(ctx: TestContext) -> None:
    rpcd = _find_luci_rpcd(ctx)
    text = rpcd.read_text(encoding="utf-8")
    assert_false(re.search(r"\beval\b", text), "luci.shum must never use eval")
    assert_false(re.search(r"sh\s+-c\s+", text), "luci.shum must not invoke dynamic sh -c")
    assert_true(
        all(op in text for op in RPCD_ACTION_OPS),
        "luci.shum must enforce explicit allowlist of action ops",
    )

    for bad_op in ("rm -rf /", "$(id)", "start;reboot", ""):
        res = _run_rpcd_script(ctx, rpcd, ["call", "action"], input_text=json.dumps({"op": bad_op}))
        if res is not None:
            rejected = res.returncode != 0
            if not rejected:
                parsed = ctx.artifacts.check_json_syntax(res.stdout)
                rejected = parsed.get("ok") is False or "error" in parsed
            assert_true(rejected, f"luci.shum action must reject unlisted op {bad_op!r}")


def test_t2_f15_03_negative_rpcd_get_save_list_rejects_path_traversal(ctx: TestContext) -> None:
    rpcd = _find_luci_rpcd(ctx)
    text = rpcd.read_text(encoding="utf-8")
    assert_true(
        ".." in text or "list-general" in text or "shumctl" in text,
        "luci.shum must validate list names or delegate to shumctl lists",
    )

    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, _ = _stage_shum_uci_env(ctx, "rpcd_trav")
    bad_file = ctx.tmp_dir / "trav.txt"
    bad_file.write_text("evil.com\n", encoding="utf-8")
    for bad_name in ("../../etc/shadow", "../shum", "unknown-list"):
        assert_cmd_fails(ctx.run_cmd([shumctl, "--config", uci_path, "lists", "get", bad_name]))
        assert_cmd_fails(ctx.run_cmd([shumctl, "--config", uci_path, "lists", "set", bad_name, "--file", bad_file]))

    res = _run_rpcd_script(ctx, rpcd, ["call", "get_list"], input_text='{"name":"../../etc/passwd"}')
    if res is not None:
        rejected = res.returncode != 0
        if not rejected:
            parsed = ctx.artifacts.check_json_syntax(res.stdout)
            rejected = parsed.get("ok") is False or "error" in parsed
        assert_true(rejected, "luci.shum get_list must reject path traversal")


def test_t2_f15_04_negative_rpcd_invalid_json_and_missing_params(ctx: TestContext) -> None:
    rpcd = _find_luci_rpcd(ctx)
    text = rpcd.read_text(encoding="utf-8")
    assert_true(
        "json" in text.lower() and ("error" in text.lower() or "exit" in text.lower()),
        "luci.shum must validate JSON inputs and emit clean errors",
    )
    for method, payload in (("save_list", "{broken json"), ("action", "{}"), ("get_list", "{}")):
        res = _run_rpcd_script(ctx, rpcd, ["call", method], input_text=payload)
        if res is not None:
            assert_not_in("Traceback", res.stderr)
            if res.returncode == 0:
                parsed = ctx.artifacts.check_json_syntax(res.stdout)
                assert_true(parsed.get("ok") is False or "error" in parsed)


def test_t2_f15_05_boundary_rpcd_oversized_payload_and_logs_limit_bounds(ctx: TestContext) -> None:
    rpcd = _find_luci_rpcd(ctx)
    shumctl = _find_host_bin(ctx, "shumctl")
    uci_path, _ = _stage_shum_uci_env(ctx, "rpcd_bounds")

    for lim in ("0", "1", "10000"):
        res = assert_cmd_ok(ctx.run_cmd([shumctl, "--config", uci_path, "logs", "--json", "--limit", lim]))
        data = ctx.artifacts.check_json_syntax(res.stdout)
        assert_true(isinstance(data.get("lines"), list))
        if lim == "0":
            assert_eq(len(data["lines"]), 0)

    oversized = "example.com\n" * 30000  # > 300 KB
    res_big = _run_rpcd_script(
        ctx,
        rpcd,
        ["call", "save_list"],
        input_text=json.dumps({"name": "list-general-user", "content": oversized}),
    )
    if res_big is not None:
        assert_not_in("Segmentation fault", res_big.stderr)
    res_lim = _run_rpcd_script(ctx, rpcd, ["call", "logs"], input_text='{"source":"all","limit":-1}')
    if res_lim is not None:
        assert_not_in("Traceback", res_lim.stderr)


def test_t2_f15_06_negative_menu_acl_referential_integrity_and_malformed_json(ctx: TestContext) -> None:
    menu_path = _find_luci_menu(ctx)
    acl_path = _find_luci_acl(ctx)
    menu = ctx.artifacts.check_json_syntax(menu_path)
    acl = ctx.artifacts.check_json_syntax(acl_path)

    _, view_paths, menu_acls = _extract_menu_routes_and_views(menu)
    for a in menu_acls:
        assert_in(a, acl, f"Menu ACL reference {a!r} missing in {acl_path}")
    for vp in view_paths:
        js_name = vp.rsplit("/", 1)[-1] + ".js"
        _find_luci_js_view(ctx, js_name)

    assert_raises(ValueError, ctx.artifacts.check_json_syntax, '{"admin/services/shum": {')
    assert_raises(ValueError, ctx.artifacts.check_json_syntax, '{"luci-app-shum": [1, 2,')


# ===========================================================================
# Feature F16: LuCI Extended ES6 JS Views [mode="offline"]
# ===========================================================================

def test_t1_f16_01_all_4_js_views_exist_and_pass_node_check(ctx: TestContext) -> None:
    for fname in LUCI_VIEWS:
        p = _find_luci_js_view(ctx, fname)
        raw = p.read_bytes()
        assert_not_in(b"\r\n", raw, f"JS view {fname} must use LF line endings")
        text = raw.decode("utf-8")
        assert_false(re.search(r"[A-Za-z]:\\|\\Users\\", text), f"Hardcoded Windows path in {fname}")
        assert_in("return view.extend", text, f"{fname} must use LuCI's `return view.extend(...)` format")
        assert_not_in("export default", text, f"{fname} must not use ES module `export default`")
        ctx.artifacts.check_js_syntax(p)


def test_t1_f16_02_status_js_rpc_bindings_live_polling_and_tg_stats(ctx: TestContext) -> None:
    p = _find_luci_js_view(ctx, "status.js")
    text = p.read_text(encoding="utf-8")
    assert_in("luci.shum", text)
    assert_in("status", text)
    for field in ("nfqws2", "tg_proxy", "preset", "ipset_mode", "game_filter", "fw4", "tg_stats"):
        assert_in(field, text, f"status.js missing expected status field {field!r}")

    views = {fn: _find_luci_js_view(ctx, fn) for fn in LUCI_VIEWS}
    rpc_state = _default_rpc_state()
    base_url = _start_luci_mock_http_server(ctx, views, rpc_state)
    res = _run_js_in_node_luci_harness(ctx, p, base_url)
    assert_true(res["ok"], f"status.js harness errors: {res}")
    assert_true(
        any(c["object"] == "luci.shum" and c["method"] == "status" for c in rpc_state["calls"]),
        f"status.js did not invoke luci.shum.status over /ubus: {rpc_state['calls']}",
    )


def test_t1_f16_03_settings_js_toggles_22_presets_fakes_gamefilter_ipset(ctx: TestContext) -> None:
    p = _find_luci_js_view(ctx, "settings.js")
    text = p.read_text(encoding="utf-8")
    for tok in (
        "global",
        "zapret",
        "tg_proxy",
        "preset",
        "game_filter",
        "ipset_mode",
        "discord_udp_fake",
        "game_udp_fake",
        "extra_args",
        "secret_hex",
        "fake_tls_domain",
    ):
        assert_in(tok, text, f"settings.js missing option/section {tok!r}")
    assert_in("luci.shum", text)
    assert_in("presets", text)

    views = {fn: _find_luci_js_view(ctx, fn) for fn in LUCI_VIEWS}
    rpc_state = _default_rpc_state()
    base_url = _start_luci_mock_http_server(ctx, views, rpc_state)
    res = _run_js_in_node_luci_harness(ctx, p, base_url)
    assert_true(res["ok"], f"settings.js harness errors: {res}")
    assert_true(len(rpc_state["calls"]) >= 1, "settings.js must issue /ubus RPC/UCI calls on load")


def test_t1_f16_04_lists_js_domain_ip_cidr_editor_get_and_save_list(ctx: TestContext) -> None:
    p = _find_luci_js_view(ctx, "lists.js")
    text = p.read_text(encoding="utf-8")
    assert_in("luci.shum", text)
    assert_in("get_list", text)
    assert_in("save_list", text)
    for lname in ("list-general-user", "list-exclude-user", "ipset-exclude-user", "tg-cidrs"):
        assert_in(lname, text, f"lists.js missing editable list {lname!r}")

    views = {fn: _find_luci_js_view(ctx, fn) for fn in LUCI_VIEWS}
    rpc_state = _default_rpc_state()
    base_url = _start_luci_mock_http_server(ctx, views, rpc_state)
    res = _run_js_in_node_luci_harness(ctx, p, base_url)
    assert_true(res["ok"], f"lists.js harness errors: {res}")
    assert_true(
        any(c["object"] == "luci.shum" and c["method"] == "get_list" for c in rpc_state["calls"]),
        f"lists.js did not invoke luci.shum.get_list on load: {rpc_state['calls']}",
    )

    # Verify /ubus save_list roundtrip updates state cleanly
    st_code, save_resp = _http_post_json(
        base_url + "/ubus",
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "call",
            "params": ["e2e-mock-session-1", "luci.shum", "save_list", {"name": "list-general-user", "content": "new-site.example\n"}],
        },
    )
    assert_eq(st_code, 200)
    assert_eq(save_resp["result"][1]["ok"], True)
    assert_eq(rpc_state["lists"]["list-general-user"], "new-site.example\n")


def test_t1_f16_05_logs_js_source_filter_limit_and_refresh(ctx: TestContext) -> None:
    p = _find_luci_js_view(ctx, "logs.js")
    text = p.read_text(encoding="utf-8")
    assert_in("luci.shum", text)
    assert_in("logs", text)
    for src in ("all", "shumd", "nfqws2", "tg", "logread"):
        assert_in(src, text, f"logs.js missing log source option {src!r}")

    views = {fn: _find_luci_js_view(ctx, fn) for fn in LUCI_VIEWS}
    rpc_state = _default_rpc_state()
    base_url = _start_luci_mock_http_server(ctx, views, rpc_state)
    res = _run_js_in_node_luci_harness(ctx, p, base_url)
    assert_true(res["ok"], f"logs.js harness errors: {res}")
    assert_true(
        any(c["object"] == "luci.shum" and c["method"] == "logs" for c in rpc_state["calls"]),
        f"logs.js did not call luci.shum.logs: {rpc_state['calls']}",
    )


def test_t1_f16_06_mock_http_ubus_panel_dom_and_optional_playwright(ctx: TestContext) -> None:
    views = {fn: _find_luci_js_view(ctx, fn) for fn in LUCI_VIEWS}
    rpc_state = _default_rpc_state()
    base_url = _start_luci_mock_http_server(ctx, views, rpc_state)

    for fn in LUCI_VIEWS:
        vname = fn.removesuffix(".js")
        code_html, html_body = _http_get_text(f"{base_url}/luci/shum/{vname}")
        assert_eq(code_html, 200, f"HTTP GET /luci/shum/{vname} failed")
        assert_in("Shum LuCI", html_body)

        code_js, js_body = _http_get_text(f"{base_url}/luci-static/resources/view/shum/{fn}")
        assert_eq(code_js, 200, f"HTTP GET JS {fn} failed")
        ctx.artifacts.check_js_syntax(js_body)

        res = _run_js_in_node_luci_harness(ctx, views[fn], base_url)
        assert_true(res["ok"], f"{fn} Node LuCI DOM check failed: {res}")
        assert_true(res["hasRender"] or res["hasLoad"], f"{fn} did not expose load/render")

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
                for fn in LUCI_VIEWS:
                    vname = fn.removesuffix(".js")
                    resp = page.goto(f"{base_url}/luci/shum/{vname}", wait_until="networkidle")
                    assert_true(resp is not None and resp.status == 200)
                assert_eq(console_errs, [])
                assert_eq(page_errs, [])
                assert_eq(bad_http, [])
            finally:
                browser.close()


def test_t2_f16_01_negative_check_js_syntax_rejects_broken_es6_and_lua_cbi(ctx: TestContext) -> None:
    views = {fn: _find_luci_js_view(ctx, fn) for fn in LUCI_VIEWS}
    for fn, path in views.items():
        text = path.read_text(encoding="utf-8")
        for tok in LUA_CBI_TOKENS:
            assert_not_in(tok, text, f"Legacy Lua CBI token {tok!r} forbidden in {fn}")
        for label, pat in LUA_CBI_PATTERNS:
            assert_false(
                re.search(pat, text),
                f"Legacy Lua CBI pattern {label!r} forbidden in {fn}",
            )

    assert_raises(ValueError, ctx.artifacts.check_js_syntax, "export default { render( { return 1; }")
    assert_raises(ValueError, ctx.artifacts.check_js_syntax, "function index() entry({'admin','shum'}, cbi('shum')) end")


def test_t2_f16_02_security_xss_and_unsafe_sink_hygiene(ctx: TestContext) -> None:
    views = {fn: _find_luci_js_view(ctx, fn) for fn in LUCI_VIEWS}
    for fn, path in views.items():
        text = path.read_text(encoding="utf-8")
        for sink in DISALLOWED_JS_SINKS:
            assert_not_in(sink, text, f"Unsafe JS sink {sink!r} forbidden in {fn}")
        assert_false(
            re.search(r"\.innerHTML\s*=\s*(?![\s\'\"`])", text)
            or re.search(r"\.innerHTML\s*=\s*`(?:\\.|[^`\\])*\$\{", text)
            or re.search(r"\.innerHTML\s*=\s*(?:'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|`(?:\\.|[^`\\])*`)\s*\+", text),
            f"Dynamic innerHTML interpolation forbidden in {fn} (use E() / textContent)",
        )


def test_t2_f16_03_negative_js_views_handle_ubus_error_and_http_500(ctx: TestContext) -> None:
    views = {fn: _find_luci_js_view(ctx, fn) for fn in LUCI_VIEWS}
    for err_mode in ({"inject_error": "validation failed"}, {"http_500": True}):
        rpc_state = _default_rpc_state()
        rpc_state.update(err_mode)
        base_url = _start_luci_mock_http_server(ctx, views, rpc_state)
        for fn, p in views.items():
            res = _run_js_in_node_luci_harness(ctx, p, base_url)
            assert_eq(res["uncaughtErrors"], [], f"{fn} threw uncaught error on {err_mode}: {res}")


def test_t2_f16_04_boundary_empty_stats_zero_logs_and_1000_line_list(ctx: TestContext) -> None:
    views = {fn: _find_luci_js_view(ctx, fn) for fn in LUCI_VIEWS}
    rpc_state = _default_rpc_state()
    rpc_state["status"]["tg_stats"] = {}
    rpc_state["status"]["nfqws2_pid"] = None
    rpc_state["logs"] = []
    rpc_state["lists"]["list-general-user"] = "\n".join(f"domain-{i}.example.com" for i in range(1000)) + "\n"
    base_url = _start_luci_mock_http_server(ctx, views, rpc_state)

    for fn in ("status.js", "lists.js", "logs.js"):
        res = _run_js_in_node_luci_harness(ctx, views[fn], base_url)
        assert_true(res["ok"], f"{fn} failed boundary render: {res}")


def test_t2_f16_05_negative_invalid_domain_cidr_and_save_list_error(ctx: TestContext) -> None:
    views = {fn: _find_luci_js_view(ctx, fn) for fn in LUCI_VIEWS}
    rpc_state = _default_rpc_state()
    base_url = _start_luci_mock_http_server(ctx, views, rpc_state)

    # Confirm invalid CIDR is rejected cleanly without mutating stored tg-cidrs
    before = rpc_state["lists"]["tg-cidrs"]
    code, resp = _http_post_json(
        base_url + "/ubus",
        {
            "jsonrpc": "2.0",
            "id": 42,
            "method": "call",
            "params": ["e2e-mock-session-1", "luci.shum", "save_list", {"name": "tg-cidrs", "content": "999.0.0.0/99"}],
        },
    )
    assert_eq(code, 200)
    assert_eq(resp["result"][1]["ok"], False)
    assert_eq(rpc_state["lists"]["tg-cidrs"], before)

    # Ensure lists.js & settings.js render cleanly with validation error states
    for fn in ("lists.js", "settings.js"):
        res = _run_js_in_node_luci_harness(ctx, views[fn], base_url)
        assert_true(res["ok"], f"{fn} failed in Node harness: {res}")


def test_t2_f16_06_menu_to_view_and_luci_package_asset_consistency(ctx: TestContext) -> None:
    menu_path = _find_luci_menu(ctx)
    menu = ctx.artifacts.check_json_syntax(menu_path)
    _, view_paths, _ = _extract_menu_routes_and_views(menu)
    for vp in view_paths:
        _find_luci_js_view(ctx, vp.rsplit("/", 1)[-1] + ".js")

    ipk_luci = _find_optional_package(ctx, "ipk", "*luci-app-shum*.ipk")
    if ipk_luci is not None:
        info = ctx.artifacts.inspect_ipk(ipk_luci)
        names = [e.name for e in info.data_files]
        for fn in LUCI_VIEWS:
            assert_true(
                any(n.endswith(f"/www/luci-static/resources/view/shum/{fn}") for n in names),
                f"luci-app-shum .ipk missing {fn}",
            )

    apk_luci = _find_optional_package(ctx, "apk", "*luci-app-shum*.apk")
    if apk_luci is not None:
        apk_info = ctx.artifacts.inspect_apk(apk_luci)
        for fn in LUCI_VIEWS:
            assert_true(apk_info.contains_text(fn), f"luci-app-shum .apk missing {fn}")


def test_t1_f16_07_overview_version_check_button_and_shum_update_script(ctx: TestContext) -> None:
    import sys

    # 1. Verify project VERSION manifest sync
    bump = ctx.require_file("scripts/bump-version.py", "scripts/bump-version.py")
    sync_res = assert_cmd_ok(ctx.run_cmd([sys.executable, str(bump), "--check"]))
    proj_ver = sync_res.stdout.strip()
    assert_matches(r"^\d+\.\d+\.\d+", proj_ver)

    shumctl = _find_host_bin(ctx, "shumctl")
    ver_res = assert_cmd_ok(ctx.run_cmd([shumctl, "version", "--json"]))
    ver_json = ctx.artifacts.check_json_syntax(ver_res.stdout)
    assert_eq(ver_json.get("version"), proj_ver)

    # 2. Verify overview.js renders current version and triggers check_update + update on button clicks
    views = {fn: _find_luci_js_view(ctx, fn) for fn in LUCI_VIEWS}
    rpc_state = _default_rpc_state()
    rpc_state["status"]["version"] = proj_ver
    rpc_state["latest_version"] = "9.9.9"
    base_url = _start_luci_mock_http_server(ctx, views, rpc_state)

    click_hook = r"""
      function findByTag(n, tag, out = []) {
        if (!n || typeof n !== 'object') return out;
        if (n.tagName === tag) out.push(n);
        for (const c of (n.children || [])) findByTag(c, tag, out);
        return out;
      }
      const loadedData = await viewObj.load();
      const renderedRoot = await viewObj.render(loadedData);
      const buttons = findByTag(renderedRoot, 'BUTTON');
      const checkBtn = buttons.find(b => b.toText().includes('Проверить обновления'));
      const updateBtn = buttons.find(b => b.toText().includes('Обновить сейчас'));
      if (!checkBtn || !updateBtn) throw new Error('Version buttons missing in overview.js (ru)');
      const selects = findByTag(renderedRoot, 'SELECT');
      const langSel = selects.find(s => s.attributes && String(s.attributes.class || '').includes('shum-lang-select'));
      if (!langSel) throw new Error('Language switcher missing in overview.js');
      checkBtn.click();
      await new Promise(r => setTimeout(r, 50));
      if (updateBtn.style.display === 'none') throw new Error('Update now button did not become visible');
      updateBtn.click();
      // The update RPC starts a background job, so the view polls update_status.
      await new Promise(r => setTimeout(r, 2600));
      langSel.value = 'en';
      for (const fn of ((langSel._listeners && langSel._listeners.change) || [])) fn({ target: langSel });
      const enRoot = await viewObj.render(loadedData);
      domText = renderedRoot.toText() + '\n' + enRoot.toText();
    """
    res = _run_js_in_node_luci_harness(ctx, views["overview.js"], base_url, action_hook=click_hook)
    assert_true(res["ok"], f"overview.js version/update flow failed: {res}")
    assert_in("9.9.9", res["domText"])
    called_methods = [(c["object"], c["method"]) for c in rpc_state["calls"]]
    assert_in(("luci.shum", "check_update"), called_methods)
    assert_in(("luci.shum", "update"), called_methods)
    assert_in(("luci.shum", "update_status"), called_methods)
    assert_in("Обновлено до 9.9.9", res["domText"], "update polling never reported completion")
    assert_in("Check for updates", res["domText"], "switching language to en did not update labels")

    # 3. Verify openwrt/shum/files/shum-update --check and --yes against a local mock release server
    updater = ctx.require_file("openwrt/shum/files/shum-update", "shum-update router script")
    assert_not_in(b"\r\n", updater.read_bytes(), "shum-update must use LF line endings")

    sh_bin = shutil.which("sh")
    if sh_bin:
        mock_dir = ctx.tmp_dir / "updater_mock"
        mock_bin = mock_dir / "bin"
        mock_etc = mock_dir / "etc"
        (mock_etc / "config").mkdir(parents=True, exist_ok=True)
        (mock_etc / "config" / "shum").write_text("config main 'global'\n\toption enabled '0'\n", encoding="utf-8")
        mock_bin.mkdir(parents=True, exist_ok=True)

        state_ver_file = mock_dir / "installed_ver"
        state_ver_file.write_text("0.1.0", encoding="utf-8")

        fake_shumd = mock_bin / "shumd"
        fake_shumd.write_text(f"#!/bin/sh\necho \"shumd $(cat {shlex.quote(str(state_ver_file))})\"\n", encoding="utf-8")
        fake_shumd.chmod(0o755)

        fake_apk = mock_bin / "apk"
        fake_apk.write_text(
            f"#!/bin/sh\n"
            f"if [ \"$1\" = \"info\" ]; then exit 1; fi\n"
            f"if [ \"$1\" = \"add\" ]; then printf '0.2.0' > {shlex.quote(str(state_ver_file))}; exit 0; fi\n"
            f"exit 0\n",
            encoding="utf-8",
        )
        fake_apk.chmod(0o755)

        pkg_bytes = b"MOCK_APK_CONTENT_V020"
        pkg_hash = hashlib.sha256(pkg_bytes).hexdigest()
        pkg_name = "shum-0.2.0-aarch64_cortex-a53.apk"
        sums_text = f"{pkg_hash}  aarch64/{pkg_name}\n".encode("utf-8")
        rel_payload = json.dumps({
            "tag_name": "v0.2.0",
            "html_url": "https://example.invalid/releases/tag/v0.2.0",
            "published_at": "2026-11-30T00:00:00Z",
        }).encode("utf-8")

        class _RelHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/repos/latest":
                    body = rel_payload
                elif self.path == "/dl/v0.2.0/SHA256SUMS":
                    body = sums_text
                elif self.path == f"/dl/v0.2.0/{pkg_name}":
                    body = pkg_bytes
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        rel_srv = ThreadingHTTPServer(("127.0.0.1", 0), _RelHandler)
        rel_thread = threading.Thread(target=rel_srv.serve_forever, daemon=True)
        rel_thread.start()
        ctx.add_cleanup(lambda: (rel_srv.shutdown(), rel_srv.server_close()))
        rhost, rport = rel_srv.server_address

        state_file = mock_dir / "state" / "state.json"
        u_env = {
            "PATH": f"{mock_bin}{os.pathsep}{os.environ.get('PATH', '')}",
            "SHUM_UPDATE_API_BASE": f"http://{rhost}:{rport}/repos",
            "SHUM_UPDATE_DL_BASE": f"http://{rhost}:{rport}/dl",
            "SHUM_UPDATE_ARCH": "aarch64_cortex-a53",
            "SHUM_UPDATE_STATE": str(state_file),
        }
        chk = assert_cmd_ok(ctx.run_cmd([sh_bin, str(updater), "--check", "--json"], env=u_env))
        chk_j = ctx.artifacts.check_json_syntax(chk.stdout)
        assert_eq(chk_j["ok"], True)
        assert_eq(chk_j["current_version"], "0.1.0")
        assert_eq(chk_j["latest_version"], "0.2.0")
        assert_eq(chk_j["update_available"], True)
        assert_true(not state_file.exists(), "a --check run must not publish update job state")

        upd = assert_cmd_ok(ctx.run_cmd([sh_bin, str(updater), "--yes", "--json"], env=u_env))
        upd_j = ctx.artifacts.check_json_syntax(upd.stdout)
        assert_eq(upd_j["ok"], True)
        assert_eq(upd_j["updated"], True)
        assert_eq(upd_j["current_version"], "0.2.0")

        # The LuCI updater job polls this file while the install runs.
        assert_true(state_file.exists(), "shum-update did not publish SHUM_UPDATE_STATE")
        state_j = ctx.artifacts.check_json_syntax(state_file.read_text(encoding="utf-8"))
        assert_eq(state_j["state"], "done", f"unexpected terminal state: {state_j}")
        assert_eq(state_j["ok"], True)
        assert_eq(state_j["current_version"], "0.2.0")
        assert_eq(state_j["previous_version"], "0.1.0")

        # A failed run must publish a terminal failure state, not a stale one.
        state_file.unlink()
        bad_env = dict(u_env)
        bad_env["SHUM_UPDATE_API_BASE"] = "http://127.0.0.1:9/repos"
        bad = ctx.run_cmd([sh_bin, str(updater), "--yes", "--json"], env=bad_env)
        assert_true(bad.returncode != 0, "unreachable release API must fail the update")
        fail_j = ctx.artifacts.check_json_syntax(state_file.read_text(encoding="utf-8"))
        assert_eq(fail_j["state"], "failed", f"unexpected failure state: {fail_j}")
        assert_eq(fail_j["ok"], False)
        assert_true(bool(fail_j.get("error")), "failure state must carry an error message")


def _fake_shum_update_script(run_dir: Path, *, check_delay: int = 0, update_delay: int = 1) -> str:
    """Stand-in for /usr/bin/shum-update that honours SHUM_UPDATE_STATE."""
    rd = shlex.quote(str(run_dir))
    return f"""#!/bin/sh
MODE=check
for a in "$@"; do
  case "$a" in
    --check) MODE=check ;;
    --update|--yes|-y) MODE=update ;;
  esac
done
STATE="${{SHUM_UPDATE_STATE:-}}"
write_state() {{
  [ -n "$STATE" ] || return 0
  mkdir -p "$(dirname "$STATE")" 2>/dev/null || true
  printf '%s\n' "$1" > "$STATE.tmp" && mv -f "$STATE.tmp" "$STATE"
}}
if [ "$MODE" = "check" ]; then
  echo "check-call" >> {rd}/check.calls
  sleep {check_delay}
  printf '{{"ok":true,"current_version":"0.2.0","latest_version":"0.3.0","tag":"v0.3.0","update_available":true}}\n'
  exit 0
fi
echo "update-call" >> {rd}/update.calls
write_state '{{"state":"downloading","asset":"shum-0.3.0-aarch64_cortex-a53.apk","bytes":1048576}}'
sleep {update_delay}
write_state '{{"state":"installing","tag":"v0.3.0"}}'
sleep 1
write_state '{{"state":"done","ok":true,"updated":true,"previous_version":"0.2.0","current_version":"0.3.0","tag":"v0.3.0"}}'
printf '{{"ok":true,"updated":true,"previous_version":"0.2.0","current_version":"0.3.0","tag":"v0.3.0"}}\n'
exit 0
"""


def _rpcd_update_env(ctx: TestContext, tag: str, script: str) -> tuple[Path, dict[str, str]]:
    run_dir = ctx.tmp_dir / f"shum_update_run_{tag}"
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir, {
        "SHUM_UPDATE_RUN_DIR": str(run_dir),
        "SHUM_UPDATE_CHECK_TIMEOUT": "4",
        "SHUM_UPDATE_CHECK_TTL": "120",
    }


def test_t1_f16_08_async_update_job_and_progress_polling(ctx: TestContext) -> None:
    """The updater must never block an /ubus call: LuCI starts a job and polls."""
    rpcd = _find_luci_rpcd(ctx)
    run_dir, env = _rpcd_update_env(ctx, "async", "")
    fake = _fake_shum_update_script(run_dir, update_delay=1)

    started = _run_rpcd_script(
        ctx, rpcd, ["call", "update"],
        input_text='{"version":"0.3.0"}',
        extra_bins={"shum-update": fake},
        extra_env=env,
    )
    if started is None:
        return
    assert_cmd_ok(started, "luci.shum update failed to start the job")
    started_json = ctx.artifacts.check_json_syntax(started.stdout)
    assert_eq(started_json.get("ok"), True)
    assert_eq(started_json.get("started"), True)
    # The call must return promptly instead of waiting for the download.
    assert_true(started.duration_ms < 5000, f"update RPC blocked for {started.duration_ms:.0f}ms")

    state = None
    for _ in range(40):
        res = _run_rpcd_script(ctx, rpcd, ["call", "update_status"], input_text="{}",
                               extra_bins={"shum-update": fake}, extra_env=env)
        assert_cmd_ok(res, "luci.shum update_status failed")
        state = ctx.artifacts.check_json_syntax(res.stdout)
        assert_true("running" in state, f"update_status missing running flag: {state}")
        if state.get("state") in ("done", "failed"):
            break
        time.sleep(0.5)

    assert_true(state is not None, "update_status never returned a payload")
    assert_eq(state.get("state"), "done", f"update job did not finish cleanly: {state}")
    assert_eq(state.get("current_version"), "0.3.0")
    assert_eq(state.get("running"), False)
    assert_true((run_dir / "update.calls").exists(), "update job never executed shum-update")

    # Installed version changed, so the cached release check must be dropped.
    first = _run_rpcd_script(ctx, rpcd, ["call", "check_update"], input_text="{}",
                             extra_bins={"shum-update": fake}, extra_env=env)
    assert_cmd_ok(first, "luci.shum check_update failed after update")
    first_json = ctx.artifacts.check_json_syntax(first.stdout)
    assert_eq(first_json.get("ok"), True)
    assert_true(first_json.get("cached") is not True, "check_update should not be cached after an update")

    second = _run_rpcd_script(ctx, rpcd, ["call", "check_update"], input_text="{}",
                              extra_bins={"shum-update": fake}, extra_env=env)
    assert_cmd_ok(second, "luci.shum cached check_update failed")
    second_json = ctx.artifacts.check_json_syntax(second.stdout)
    assert_eq(second_json.get("cached"), True, "second check_update within TTL must hit the cache")


def test_t2_f16_07_negative_update_single_flight_and_check_timeout(ctx: TestContext) -> None:
    """A stuck GitHub API or a second click must not wedge rpcd or LuCI."""
    rpcd = _find_luci_rpcd(ctx)
    run_dir, env = _rpcd_update_env(ctx, "negative", "")

    # 1. check_update must give up on its own instead of hitting the XHR timeout.
    slow = _fake_shum_update_script(run_dir, check_delay=30)
    env_slow = dict(env)
    env_slow["SHUM_UPDATE_CHECK_TIMEOUT"] = "2"
    t0 = time.time()
    timed = _run_rpcd_script(ctx, rpcd, ["call", "check_update"], input_text="{}",
                             extra_bins={"shum-update": slow}, extra_env=env_slow)
    elapsed = time.time() - t0
    assert_cmd_ok(timed, "luci.shum check_update crashed on a hanging release API")
    timed_json = ctx.artifacts.check_json_syntax(timed.stdout)
    assert_eq(timed_json.get("ok"), False)
    assert_in("timed out", timed_json.get("error", ""), f"unexpected check error: {timed_json}")
    assert_true(elapsed < 20.0, f"check_update returned no timeout error (took {elapsed:.1f}s)")

    # 2. A second update click while a job runs must be rejected, not stacked.
    run_dir2, env2 = _rpcd_update_env(ctx, "singleflight", "")
    slow_update = _fake_shum_update_script(run_dir2, update_delay=6)
    first = _run_rpcd_script(ctx, rpcd, ["call", "update"], input_text='{"version":"0.3.0"}',
                             extra_bins={"shum-update": slow_update}, extra_env=env2)
    assert_cmd_ok(first, "first update call failed")
    assert_eq(ctx.artifacts.check_json_syntax(first.stdout).get("started"), True)

    second = _run_rpcd_script(ctx, rpcd, ["call", "update"], input_text='{"version":"0.3.0"}',
                              extra_bins={"shum-update": slow_update}, extra_env=env2)
    assert_cmd_ok(second, "second update call crashed")
    second_json = ctx.artifacts.check_json_syntax(second.stdout)
    assert_eq(second_json.get("ok"), False, f"concurrent update must be rejected: {second_json}")
    assert_in("in progress", second_json.get("error", ""))

    # 3. An invalid version must be rejected before anything is spawned.
    bad = _run_rpcd_script(ctx, rpcd, ["call", "update"], input_text='{"version":"../etc/passwd"}',
                           extra_bins={"shum-update": slow_update}, extra_env=env2)
    assert_cmd_ok(bad, "invalid version call crashed")
    bad_json = ctx.artifacts.check_json_syntax(bad.stdout)
    assert_eq(bad_json.get("ok"), False)
    assert_in("invalid version", bad_json.get("error", ""))


# ===========================================================================
# Feature F17: Live Cudy WR3000S (192.168.1.1) Deployment & Verification [live]
# ===========================================================================

def _live_install_apks(sess: Any, shum_apk: Path, luci_apk: Optional[Path] = None) -> None:
    ts = int(time.time() * 1000)
    paths: list[str] = []
    remote_shum = f"/tmp/shum_e2e_{ts}.apk"
    sess.track_temp_path(remote_shum)
    sess.track_package("shum")
    sess.transport.write_bytes(remote_shum, shum_apk.read_bytes(), mode=0o644)
    paths.append(remote_shum)

    if luci_apk is not None:
        remote_luci = f"/tmp/luci_shum_e2e_{ts}.apk"
        sess.track_temp_path(remote_luci)
        sess.track_package("luci-app-shum")
        sess.transport.write_bytes(remote_luci, luci_apk.read_bytes(), mode=0o644)
        paths.append(remote_luci)

    quoted = " ".join(shlex.quote(p) for p in paths)
    sess.exec(f"apk add --allow-untrusted {quoted}", timeout=60.0, check=True)


def _live_ubus_login(base_url: str, username: str, password: str) -> str:
    code, resp = _http_post_json(
        base_url + "/ubus",
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "call",
            "params": ["00000000000000000000000000000000", "session", "login", {"username": username, "password": password}],
        },
    )
    assert_eq(code, 200, "Router /ubus session.login HTTP failure")
    return str(resp["result"][1]["ubus_rpc_session"])


def test_t1_f17_01_live_router_preflight_snapshot_and_rollback(ctx: TestContext) -> None:
    sess = ctx.get_router_session()
    with sess.safe_transaction() as snap:
        rc, arch, _ = sess.exec("uname -m", check=True)
        assert_eq(rc, 0)
        assert_in("aarch64", arch)
        for tool in ("apk", "fw4", "nft", "rpcd", "uhttpd"):
            sess.exec(f"command -v {tool}", check=True)
        assert_true(snap.local_backup_dir is not None and (snap.local_backup_dir / "nft_ruleset.txt").is_file())
        assert_true(sess.transport.exists(f"{snap.remote_backup_dir}/nft_ruleset.txt"))
    assert_true(snap.restored, "safe_transaction() must mark snap.restored=True on exit")


def test_t1_f17_02_live_apk_install_fw4_nfqws2_startup_and_clean_logread(ctx: TestContext) -> None:
    shum_apk = _find_shum_apk(ctx)
    luci_apk = _find_optional_package(ctx, "apk", "*luci-app-shum*.apk")

    sess = ctx.get_router_session()
    with sess.safe_transaction() as snap:
        _live_install_apks(sess, shum_apk, luci_apk)
        sess.exec("/etc/init.d/shum start", timeout=30.0, check=True)
        time.sleep(1.5)
        sess.exec("pgrep -x shumd", check=True)
        sess.exec("pgrep -x nfqws2", check=True)
        _, ruleset, _ = sess.exec("nft list ruleset", check=True)
        assert_in("table inet shum_zapret", ruleset)
        sess.exec("fw4 check", check=True)
        _, logs, _ = sess.exec("logread | grep -E 'shumd|nfqws2' | tail -n 50")
        assert_not_in("panic", logs.lower())
        assert_not_in("segfault", logs.lower())
    assert_true(snap.restored)


def test_t1_f17_03_live_preset_and_list_switching(ctx: TestContext) -> None:
    shum_apk = _find_shum_apk(ctx)

    sess = ctx.get_router_session()
    with sess.safe_transaction():
        _live_install_apks(sess, shum_apk)
        sess.exec("/etc/init.d/shum start", timeout=30.0, check=True)

        for preset, marker in (("alt3", "hostfakesplit_altorder"), ("alt4", "tcp_seq")):
            sess.exec(f"uci set shum.zapret.preset={shlex.quote(preset)} && uci commit shum", check=True)
            sess.exec("shumctl apply", timeout=20.0, check=True)
            time.sleep(0.8)
            _, conf, _ = sess.exec("cat /var/run/shum/nfqws2.conf", check=True)
            assert_in(marker, conf)
            _, st_raw, _ = sess.exec("shumctl status --json", check=True)
            st = ctx.artifacts.check_json_syntax(st_raw)
            assert_eq(st.get("preset"), preset)
            sess.exec("pgrep -x nfqws2", check=True)

        list_file = "/etc/shum/lists/list-general-user.txt"
        orig_bytes = sess.transport.read_bytes(list_file) if sess.transport.exists(list_file) else None
        try:
            sess.track_temp_path("/tmp/shum_e2e_list.txt")
            sess.exec("printf 'e2e-live.example.com\\n' > /tmp/shum_e2e_list.txt && shumctl lists set list-general-user --file /tmp/shum_e2e_list.txt", check=True)
            sess.exec("shumctl reload", check=True)
            sess.exec("pgrep -x nfqws2", check=True)
        finally:
            if orig_bytes is not None:
                sess.transport.write_bytes(list_file, orig_bytes)
            elif sess.transport.exists(list_file):
                sess.transport.remove_file(list_file)


def test_t1_f17_04_live_transparent_tg_proxy_redirect_and_telemetry(ctx: TestContext) -> None:
    shum_apk = _find_shum_apk(ctx)

    sess = ctx.get_router_session()
    with sess.safe_transaction():
        _live_install_apks(sess, shum_apk)
        sess.exec("/etc/init.d/shum start", timeout=30.0, check=True)
        time.sleep(1.0)

        _, dstnat, _ = sess.exec("nft list chain inet fw4 dstnat", check=True)
        assert_in("0x08000000", dstnat)
        assert_in("redirect to :", dstnat)
        _, listen_out, _ = sess.exec("ss -ltn 2>/dev/null || netstat -ltn 2>/dev/null")
        assert_in("1443", listen_out, "shum-tg-proxy transparent port not listening")

        _, st_before_raw, _ = sess.exec("shumctl status --json", check=True)
        st_before = ctx.artifacts.check_json_syntax(st_before_raw)
        assert_true(st_before.get("tg_proxy_running"), "tg_proxy must be running on live router")
        base_int = int(st_before.get("tg_stats", {}).get("intercepted", 0))

        # Send a genuine raw obfuscated2 TCP packet from LAN host to a Telegram DC IP (intercepted by dstnat)
        init, _ = mtproto.build_obfs2_init(mtproto.PROTO_TAG_ABRIDGED, dc_idx=2, secret=b"")
        try:
            with socket.create_connection(("149.154.167.51", 443), timeout=4.0) as sock:
                sock.settimeout(2.0)
                sock.sendall(init)
        except OSError:
            pass
        time.sleep(0.8)

        _, st_after_raw, _ = sess.exec("shumctl status --json", check=True)
        st_after = ctx.artifacts.check_json_syntax(st_after_raw)
        assert_true(int(st_after.get("tg_stats", {}).get("intercepted", 0)) >= base_int + 1)


def test_t1_f17_05_live_luci_http_200_and_ubus_rpc_verification(ctx: TestContext) -> None:
    shum_apk = _find_shum_apk(ctx)
    luci_apk = ctx.find_package("apk", pattern="*luci-app-shum*.apk")

    sess = ctx.get_router_session()
    with sess.safe_transaction():
        _live_install_apks(sess, shum_apk, luci_apk)
        sess.exec("/etc/init.d/rpcd restart && /etc/init.d/shum start", timeout=30.0, check=True)
        time.sleep(1.0)

        _, ulist, _ = sess.exec("ubus list luci.shum", check=True)
        assert_in("luci.shum", ulist)
        for m in ("status", "presets", "logs"):
            _, out, _ = sess.exec(f"ubus call luci.shum {m}", check=True)
            _ = ctx.artifacts.check_json_syntax(out)

        base_url = f"http://{sess.cfg.host}"
        code_panel, _ = _http_get_text(f"{base_url}/cgi-bin/luci/")
        assert_true(code_panel < 500, f"Live LuCI panel returned HTTP {code_panel}")
        for fn in LUCI_VIEWS:
            code, body = _http_get_text(f"{base_url}/luci-static/resources/view/shum/{fn}")
            assert_eq(code, 200, f"Live LuCI view {fn} returned HTTP {code}")
            assert_true(len(body) > 0)

        sid = _live_ubus_login(base_url, sess.cfg.username, sess.cfg.password)
        code_rpc, rpc_res = _http_post_json(
            base_url + "/ubus",
            {"jsonrpc": "2.0", "id": 10, "method": "call", "params": [sid, "luci.shum", "status", {}]},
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
                    resp = page.goto(f"{base_url}/cgi-bin/luci/", wait_until="networkidle")
                    assert_true(resp is not None and resp.status < 500)
                    assert_eq(console_errs, [])
                    assert_eq(page_errs, [])
                    assert_eq(bad_http, [])
                finally:
                    browser.close()


def test_t1_f17_06_live_clean_rollback_after_full_deployment(ctx: TestContext) -> None:
    shum_apk = _find_shum_apk(ctx)
    luci_apk = _find_optional_package(ctx, "apk", "*luci-app-shum*.apk")

    sess = ctx.get_router_session()
    with sess.safe_transaction() as snap:
        pre_pkgs = set(snap.installed_packages_before)
        _live_install_apks(sess, shum_apk, luci_apk)
        sess.exec("/etc/init.d/shum start", timeout=30.0, check=True)
        _, rs_during, _ = sess.exec("nft list ruleset", check=True)
        assert_in("table inet shum_zapret", rs_during)

    assert_true(snap.restored)
    _, post_pkgs_raw, _ = sess.exec("apk info", check=True)
    post_pkgs = {ln.strip() for ln in post_pkgs_raw.splitlines() if ln.strip()}
    if "shum" not in pre_pkgs:
        assert_not_in("shum", post_pkgs)
    if "luci-app-shum" not in pre_pkgs:
        assert_not_in("luci-app-shum", post_pkgs)
    _, rs_after, _ = sess.exec("nft list ruleset", check=True)
    if "shum" not in pre_pkgs:
        assert_not_in("table inet shum_zapret", rs_after)
    sess.exec("fw4 check", check=True)


def test_t2_f17_01_live_negative_ubus_rejects_traversal_and_bad_op(ctx: TestContext) -> None:
    shum_apk = _find_shum_apk(ctx)
    luci_apk = ctx.find_package("apk", pattern="*luci-app-shum*.apk")

    sess = ctx.get_router_session()
    with sess.safe_transaction():
        _live_install_apks(sess, shum_apk, luci_apk)
        sess.exec("/etc/init.d/rpcd restart && /etc/init.d/shum start", timeout=30.0, check=True)

        rc1, out1, _ = sess.exec("""ubus call luci.shum action '{"op":"reboot;id"}'""")
        assert_true(rc1 != 0 or '"ok": false' in out1.lower() or '"ok":false' in out1.lower())
        rc2, out2, _ = sess.exec("""ubus call luci.shum get_list '{"name":"../../etc/shadow"}'""")
        assert_true(rc2 != 0 or '"error"' in out2.lower())
        rc3, out3, _ = sess.exec("""ubus call luci.shum save_list '{"name":"tg-cidrs","content":"999.0.0.0/99"}'""")
        assert_true(rc3 != 0 or '"ok": false' in out3.lower() or '"ok":false' in out3.lower())


def test_t2_f17_02_live_rollback_on_mid_transaction_exception(ctx: TestContext) -> None:
    shum_apk = _find_shum_apk(ctx)

    sess = ctx.get_router_session()

    def _aborting_tx() -> None:
        with sess.safe_transaction():
            _live_install_apks(sess, shum_apk)
            sess.track_temp_path("/etc/nftables.d/99-shum-e2e-test.nft")
            sess.transport.write_bytes("/etc/nftables.d/99-shum-e2e-test.nft", b"# temp\n")
            raise RuntimeError("Simulated live test abort")

    assert_raises(RuntimeError, _aborting_tx)
    assert_false(sess.transport.exists("/etc/nftables.d/99-shum-e2e-test.nft"))
    sess.exec("fw4 check", check=True)
    _, tables, _ = sess.exec("nft list tables", check=True)
    assert_in("inet fw4", tables)


def test_t2_f17_03_live_negative_invalid_preset_preserves_fw4_and_ssh(ctx: TestContext) -> None:
    shum_apk = _find_shum_apk(ctx)

    sess = ctx.get_router_session()
    with sess.safe_transaction():
        _live_install_apks(sess, shum_apk)
        sess.exec("uci set shum.zapret.preset='no_such_preset' && uci commit shum", check=True)
        rc, _, _ = sess.exec("shumctl apply")
        assert_ne(rc, 0, "Invalid preset must fail shumctl apply")
        sess.exec("fw4 check", check=True)
        sess.exec("echo SHUM_SSH_OK", check=True)


def test_t2_f17_04_live_boundary_mark_isolation_and_flow_offload_exemption(ctx: TestContext) -> None:
    shum_apk = _find_shum_apk(ctx)

    sess = ctx.get_router_session()
    with sess.safe_transaction():
        _live_install_apks(sess, shum_apk)
        sess.exec("/etc/init.d/shum start", timeout=30.0, check=True)
        _, ztbl, _ = sess.exec("nft list table inet shum_zapret", check=True)
        assert_in("0x40000000", ztbl)
        assert_not_in("notrack", ztbl)
        assert_in("queue num", ztbl)
        _, dstnat, _ = sess.exec("nft list chain inet fw4 dstnat", check=True)
        assert_in("0x08000000", dstnat)


def test_t2_f17_05_live_boundary_idempotent_restart_reload_and_clean_stop(ctx: TestContext) -> None:
    shum_apk = _find_shum_apk(ctx)

    sess = ctx.get_router_session()
    with sess.safe_transaction():
        _live_install_apks(sess, shum_apk)
        sess.exec("/etc/init.d/shum start", timeout=30.0, check=True)
        sess.exec("/etc/init.d/shum restart && /etc/init.d/shum restart", timeout=30.0, check=True)
        sess.exec("/etc/init.d/shum reload && /etc/init.d/shum reload", timeout=20.0, check=True)
        sess.exec("/etc/init.d/shum stop", timeout=20.0, check=True)
        time.sleep(0.5)
        rc_d, _, _ = sess.exec("pgrep -x shumd")
        rc_n, _, _ = sess.exec("pgrep -x nfqws2")
        assert_ne(rc_d, 0, "shumd must not linger after stop")
        assert_ne(rc_n, 0, "nfqws2 must not linger after stop")


def test_t2_f17_06_live_boundary_module_independence_zapret_vs_tg_proxy(ctx: TestContext) -> None:
    shum_apk = _find_shum_apk(ctx)

    sess = ctx.get_router_session()
    with sess.safe_transaction():
        _live_install_apks(sess, shum_apk)
        sess.exec("uci set shum.zapret.enabled='0' && uci commit shum && /etc/init.d/shum restart", timeout=30.0, check=True)
        time.sleep(0.8)
        rc_n, _, _ = sess.exec("pgrep -x nfqws2")
        assert_ne(rc_n, 0, "nfqws2 must stop when zapret.enabled=0")
        sess.exec("pgrep -x shumd", check=True)

        sess.exec("uci set shum.zapret.enabled='1' && uci set shum.tg_proxy.transparent_enabled='0' && uci commit shum && /etc/init.d/shum restart", timeout=30.0, check=True)
        time.sleep(0.8)
        sess.exec("pgrep -x nfqws2", check=True)
        _, dstnat, _ = sess.exec("nft list chain inet fw4 dstnat", check=True)
        assert_not_in("shum_tg_v4", dstnat)


# ===========================================================================
# Suite Registration (36 Tests: F15=12, F16=12, F17=12)
# ===========================================================================

def get_tests() -> list[TestCase]:
    return [
        # F15 (6 Tier 1 + 6 Tier 2, offline)
        TestCase("T1-F15-01", 1, "F15", "offline", "luci-app-shum Makefile & zero Lua runtime dependency", test_t1_f15_01_luci_makefile_and_zero_lua_dependency),
        TestCase("T1-F15-02", 1, "F15", "offline", "LuCI menu.d JSON schema & 5-tab view routing", test_t1_f15_02_luci_menu_json_schema_and_4_tab_routing),
        TestCase("T1-F15-03", 1, "F15", "offline", "rpcd acl.d least-privilege permissions match menu ACL", test_t1_f15_03_rpcd_acl_least_privilege_permissions),
        TestCase("T1-F15-04", 1, "F15", "offline", "rpcd luci.shum ucode/ash compatibility & 7-method exposure", test_t1_f15_04_rpcd_script_ucode_ash_compat_and_7_methods),
        TestCase("T1-F15-05", 1, "F15", "offline", "rpcd <-> shumctl JSON contract parity (status, presets, lists, logs)", test_t1_f15_05_rpcd_shumctl_json_contract_parity),
        TestCase("T1-F15-06", 1, "F15", "offline", "rpcd save_list, action allowlist & .apk/.ipk staging", test_t1_f15_06_rpcd_save_list_action_allowlist_and_pkg_staging),
        TestCase("T2-F15-01", 2, "F15", "offline", "Negative: ACL wildcard & file/exec privilege escalation rejected", test_t2_f15_01_negative_acl_no_wildcard_or_exec_escalation),
        TestCase("T2-F15-02", 2, "F15", "offline", "Negative: rpcd action rejects unlisted ops & shell metacharacters", test_t2_f15_02_negative_rpcd_action_rejects_unlisted_ops_and_injection),
        TestCase("T2-F15-03", 2, "F15", "offline", "Negative: get_list/save_list rejects path traversal & unknown lists", test_t2_f15_03_negative_rpcd_get_save_list_rejects_path_traversal),
        TestCase("T2-F15-04", 2, "F15", "offline", "Negative: invalid JSON & missing params handled without crash", test_t2_f15_04_negative_rpcd_invalid_json_and_missing_params),
        TestCase("T2-F15-05", 2, "F15", "offline", "Boundary: oversized save_list payload & logs limit bounds", test_t2_f15_05_boundary_rpcd_oversized_payload_and_logs_limit_bounds),
        TestCase("T2-F15-06", 2, "F15", "offline", "Negative: menu/acl referential integrity & malformed JSON rejection", test_t2_f15_06_negative_menu_acl_referential_integrity_and_malformed_json),

        # F16 (6 Tier 1 + 6 Tier 2, offline)
        TestCase("T1-F16-01", 1, "F16", "offline", "All 5 LuCI ES6 JS views exist & pass node --check", test_t1_f16_01_all_4_js_views_exist_and_pass_node_check),
        TestCase("T1-F16-02", 1, "F16", "offline", "status.js RPC bindings, polling & tg_stats counters", test_t1_f16_02_status_js_rpc_bindings_live_polling_and_tg_stats),
        TestCase("T1-F16-03", 1, "F16", "offline", "settings.js toggles, 22-preset/fake/GameFilter/IPSet & custom params", test_t1_f16_03_settings_js_toggles_22_presets_fakes_gamefilter_ipset),
        TestCase("T1-F16-04", 1, "F16", "offline", "lists.js domain/IP/CIDR editor get_list/save_list roundtrip", test_t1_f16_04_lists_js_domain_ip_cidr_editor_get_and_save_list),
        TestCase("T1-F16-05", 1, "F16", "offline", "logs.js source filter, line limit & live refresh", test_t1_f16_05_logs_js_source_filter_limit_and_refresh),
        TestCase("T1-F16-06", 1, "F16", "offline", "Mock HTTP/ubus LuCI panel DOM check (+ Playwright when installed)", test_t1_f16_06_mock_http_ubus_panel_dom_and_optional_playwright),
        TestCase("T2-F16-01", 2, "F16", "offline", "Negative: check_js_syntax rejects broken ES6 & Lua CBI tokens", test_t2_f16_01_negative_check_js_syntax_rejects_broken_es6_and_lua_cbi),
        TestCase("T2-F16-02", 2, "F16", "offline", "Security: XSS & unsafe sink hygiene across all 5 JS views", test_t2_f16_02_security_xss_and_unsafe_sink_hygiene),
        TestCase("T2-F16-03", 2, "F16", "offline", "Negative: JS views handle /ubus RPC error & HTTP 500 cleanly", test_t2_f16_03_negative_js_views_handle_ubus_error_and_http_500),
        TestCase("T2-F16-04", 2, "F16", "offline", "Boundary: empty tg_stats, zero logs & 1000-line list render", test_t2_f16_04_boundary_empty_stats_zero_logs_and_1000_line_list),
        TestCase("T2-F16-05", 2, "F16", "offline", "Negative: invalid domain/CIDR & save_list failure handling", test_t2_f16_05_negative_invalid_domain_cidr_and_save_list_error),
        TestCase("T2-F16-06", 2, "F16", "offline", "Menu-to-view & luci-app-shum package static asset consistency", test_t2_f16_06_menu_to_view_and_luci_package_asset_consistency),
        TestCase("T1-F16-07", 1, "F16", "offline", "Overview current version, check_update button & shum-update script", test_t1_f16_07_overview_version_check_button_and_shum_update_script),
        TestCase("T1-F16-08", 1, "F16", "offline", "Async updater job: non-blocking update RPC, progress polling & check cache", test_t1_f16_08_async_update_job_and_progress_polling),
        TestCase("T2-F16-07", 2, "F16", "offline", "Negative: update single-flight, invalid version & bounded check timeout", test_t2_f16_07_negative_update_single_flight_and_check_timeout),

        # F17 (6 Tier 1 + 6 Tier 2, live)
        TestCase("T1-F17-01", 1, "F17", "live", "Live router preflight, atomic snapshot & rollback health check", test_t1_f17_01_live_router_preflight_snapshot_and_rollback),
        TestCase("T1-F17-02", 1, "F17", "live", "Live .apk install, fw4/nfqws2 startup & clean logread", test_t1_f17_02_live_apk_install_fw4_nfqws2_startup_and_clean_logread),
        TestCase("T1-F17-03", 1, "F17", "live", "Live zapret-discord-youtube preset & list switching", test_t1_f17_03_live_preset_and_list_switching),
        TestCase("T1-F17-04", 1, "F17", "live", "Live transparent tg-ws-proxy LAN redirect & telemetry", test_t1_f17_04_live_transparent_tg_proxy_redirect_and_telemetry),
        TestCase("T1-F17-05", 1, "F17", "live", "Live LuCI HTTP 200 & ubus call luci.shum verification", test_t1_f17_05_live_luci_http_200_and_ubus_rpc_verification),
        TestCase("T1-F17-06", 1, "F17", "live", "Live end-to-end clean rollback after full deployment", test_t1_f17_06_live_clean_rollback_after_full_deployment),
        TestCase("T2-F17-01", 2, "F17", "live", "Negative: live ubus rejects traversal, unlisted op & bad CIDR", test_t2_f17_01_live_negative_ubus_rejects_traversal_and_bad_op),
        TestCase("T2-F17-02", 2, "F17", "live", "Rollback: full verified restore on mid-transaction exception", test_t2_f17_02_live_rollback_on_mid_transaction_exception),
        TestCase("T2-F17-03", 2, "F17", "live", "Negative: invalid preset fails apply without breaking fw4/SSH", test_t2_f17_03_live_negative_invalid_preset_preserves_fw4_and_ssh),
        TestCase("T2-F17-04", 2, "F17", "live", "Boundary: concurrent 0x40000000 & 0x08000000 mark isolation on fw4", test_t2_f17_04_live_boundary_mark_isolation_and_flow_offload_exemption),
        TestCase("T2-F17-05", 2, "F17", "live", "Boundary: idempotent restart/reload & clean stop zero orphans", test_t2_f17_05_live_boundary_idempotent_restart_reload_and_clean_stop),
        TestCase("T2-F17-06", 2, "F17", "live", "Boundary: module independence zapret=0 vs transparent_enabled=0", test_t2_f17_06_live_boundary_module_independence_zapret_vs_tg_proxy),
    ]
