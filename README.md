# Shum

Shum is an OpenWrt control plane for [zapret2](https://github.com/bol-van/zapret2)-style DPI
bypass and a transparent Telegram MTProto proxy, with a LuCI panel.

It packages three pieces into two OpenWrt packages:

- **`shum`** — Rust daemon/CLI, vendored `nfqws2`, Lua strategies, fake TLS/QUIC/STUN blobs,
  domain/IP lists, procd init script, firewall hotplug script.
- **`luci-app-shum`** — five LuCI views (Overview, Status, Settings, Lists, Logs) and an `rpcd`
  backend (`luci.shum`).

The proxy accepts raw obfuscated2 and plain MTProto from LAN and mobile clients, including
media DCs, and routes upstream through a four-tier workerless transport chain: direct WebSocket
pool with domain fronting (`sprinthost.ru`), Cloudflare HTTP/2 `/api` media multiplexing,
Cloudflare WebSocket balancer (`*.co.uk` relays), and direct TCP fallback. Pooled upstream
sockets are liveness-checked before reuse and kept warm with WebSocket pings, so an idle session
survives edges that reap quiet upgrades instead of costing the client a visible reconnect. Explicit MTProto
(`dd` and Fake-TLS `ee`) is supported too.

## Features

- 22 zapret strategies ported from [flowseal/zapret-discord-youtube](https://github.com/flowseal/zapret-discord-youtube)
  (`general`, `ALT` … `ALT13`, `EXP`, Fake-TLS AUTO, SIMPLE FAKE).
- Preset, GameFilter, IPSet mode, active Discord/Game UDP fake and list editing from LuCI.
- Transparent Telegram interception for Telegram CIDRs only, with per-DC/transport counters.
- Fake-TLS active-probe masking and replay protection for the explicit proxy.
- Atomic config/list writes, a 1024-entry proxy log ring, `doctor`/`status`/`logs`/`presets` CLI.
- Deterministic APKv3 and IPK packaging without the OpenWrt SDK.

## Repository layout

| Path | Contents |
| --- | --- |
| `crates/shum-core` | UCI config, preset compiler, lists, assets |
| `crates/shum-tg-proxy` | MTProto transparent/explicit proxy and transports |
| `crates/shumd` | `shumd` daemon and `shumctl` CLI |
| `openwrt/shum` | OpenWrt package, init script, hotplug, default UCI |
| `openwrt/luci-app-shum` | LuCI views, menu/ACL, `rpcd` backend |
| `vendor/zapret2` | vendored `nfqws2` sources and Lua |
| `vendor/zapret-discord-youtube` | upstream preset `.bat` sources and runtime blobs |
| `scripts` | build, cross-build, APK/IPK packaging |
| `tests/e2e` | offline and live opaque-box E2E suites |

## Requirements

- Rust 1.85+ (the current tree is tested with 1.100) and the `aarch64-unknown-linux-musl` target.
- On Windows: [Zig](https://ziglang.org/) and `cargo-zigbuild` for a self-contained musl cross-build.
- Go 1.22+ and Python 3.10+ for APK/IPK packaging.
- OpenWrt 24.10+ on the target (tested on OpenWrt 25.12.5, Cudy WR3000S, `aarch64_cortex-a53`).
  The router needs `nftables` and `kmod-nft-queue`; LuCI needs `luci-base`, `rpcd-mod-ucode`,
  and `ucode`.

## Build

```powershell
# Windows: host binaries, aarch64 binaries, nfqws2, APK/IPK, SHA256 manifests
pwsh -File scripts/build-all.ps1
```

```sh
# Linux: aarch64 binaries, APK/IPK, SHA256 manifests
# Zig ships a self-contained aarch64 musl libc, so it can serve as the cross
# toolchain for both the C dependencies (ring) and the Rust linker.
export CC=/path/to/zig-cc-aarch64 AR=/path/to/zig-ar
./scripts/build-all.sh
```

Artifacts land in `dist/`:

```text
dist/aarch64/shumd
dist/aarch64/shumctl
dist/aarch64/nfqws2
dist/aarch64/*.apk
dist/aarch64/*.ipk
dist/aarch64/SHA256SUMS
dist/SHA256SUMS
```

On Linux the same packages are produced by `scripts/build-all.sh`, or by the OpenWrt SDK
with `openwrt/shum/Makefile` and `openwrt/luci-app-shum/Makefile`.

## Install

Prebuilt APK/IPK files are attached to
[GitHub Releases](https://github.com/zlaer/Shum/releases). Download the `aarch64_cortex-a53`
packages and verify `SHA256SUMS` before installing.

Copy the packages to the router and install them:

```sh
scp dist/aarch64/shum-0.3.8-aarch64_cortex-a53.apk root@192.168.1.1:/tmp/
scp dist/aarch64/luci-app-shum-0.3.4-all.apk root@192.168.1.1:/tmp/
ssh root@192.168.1.1
apk add --allow-untrusted /tmp/shum-0.3.4-aarch64_cortex-a53.apk /tmp/luci-app-shum-0.3.4-all.apk
```

For `opkg`-based images use the `.ipk` files instead:

```sh
opkg install shum-0.3.4-aarch64_cortex-a53.ipk luci-app-shum-0.3.4-aarch64_cortex-a53.ipk
```

## Updating on the router

Once installed, Shum includes an on-router updater (`/usr/bin/shum-update` and `shumctl update`)
as well as a **Version & Updates** card in **LuCI → Services → Shum → Overview**:

```sh
# Check installed vs latest GitHub Release
shum-update --check

# Download, verify SHA256SUMS, and upgrade packages while preserving /etc/config/shum & user lists
shum-update --yes
```

From SSH both commands run in the foreground and print JSON with `--json`. The LuCI
buttons cannot wait that long — downloading two packages and installing them on a
router easily exceeds the 20 s XHR timeout — so the web UI runs the install as a
detached job and polls its progress:

- `luci.shum update` stages `/usr/bin/shum-update` to `/var/run/shum-update/`,
  starts it in the background, and returns `{"ok":true,"started":true}` immediately.
- The job publishes `{"state":"metadata"|"downloading"|"installing"|"restarting"|"done"|"failed", ...}`
  to `/var/run/shum-update/state.json` (bytes counter included while downloading).
- `luci.shum update_status` returns that state; the Overview card shows the stage and
  the final version, and surfaces `log_tail` when a job fails.
- `luci.shum check_update` caches a successful GitHub lookup for `SHUM_UPDATE_CHECK_TTL`
  seconds (120 by default) and caps the lookup at `SHUM_UPDATE_CHECK_TIMEOUT` (12 s),
  so an unreachable GitHub API reports an error instead of hanging the browser.

Override `SHUM_UPDATE_RUN_DIR`, `SHUM_UPDATE_CHECK_TTL`, `SHUM_UPDATE_CHECK_TIMEOUT`,
`SHUM_UPDATE_STATE`, or `SHUM_UPDATE_ASSET_TIMEOUT` to change that behaviour.

To bump the project version before building a release, run `python scripts/bump-version.py --set X.Y.Z`.

The release config ships with `shum.global.enabled=0`, so installing does not start
interception. Open **LuCI → Services → Shum → Overview** for the quick Enable Shum /
Enable zapret2 switches and the preset selector; the other tabs expose full status,
settings, lists, and logs.

Packages are **unsigned**. Verify `SHA256SUMS` before installing, or build them yourself.

## Presets

The preset list is a port of the upstream `general*.bat` strategies. Select a preset in
**LuCI → Services → Shum → Settings**, or set it directly:

```sh
uci set shum.zapret.preset='alt11'
uci commit shum
```

`alt12` is verified on Cudy WR3000S / OpenWrt 25.12.5: YouTube pages, the video CDN, and
ordinary HTTPS load. `alt11` also loads pages but did not pass the video-CDN handshake on
this ISP; `alt12` (an ALT11 variant) did. Strategy behaviour depends on the ISP and region,
so test with `shumctl nft-gen` / `shumd --check` first and keep a recovery path.

Upstream currently also ships `ALT14`, `FAKE TLS AUTO ALT4`, and `YouTube WS*`; those are not
ported yet.

## Safety

Enabling zapret queues traffic through `nfqws2`. A bad preset or queue setup can interrupt
internet access for every LAN client. Before enabling it:

```sh
uci set shum.global.enabled='0'
uci commit shum
/etc/init.d/shum stop
nft delete table inet shum_zapret 2>/dev/null || true
fw4 check
```

To test only the Telegram proxy, set `shum.zapret.enabled=0` and enable
`shum.tg_proxy.transparent_enabled`; the generated firewall rules then redirect only Telegram
CIDRs.

## Tests

```sh
cargo test --offline --workspace
python tests/e2e/run_e2e.py --mode offline
```

The offline suite covers 207 tests and passes in full on a Windows host (IPv6 loopback is also
exercised once the host VPN/tunnel is disabled), and the IPv6 path is additionally verified on
OpenWrt. Live router tests:

```sh
python tests/e2e/run_e2e.py --mode live --router-host 192.168.1.1 --router-user root
```

The live suite snapshots the router's UCI/nftables state and restores it, but review
`tests/e2e/lib/router_safety.py` before running it against a production router.

## License

MIT. Vendored components keep their upstream licenses; see `vendor/zapret2/LICENSE.txt` and
`vendor/zapret-discord-youtube/LICENSE.txt`.
