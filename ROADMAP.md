# Shum project status

## Current state

- Git baseline before this completion pass: `d795091` (`Complete Shum packaging and proxy fixes`).
- The project has a Rust core, Telegram proxy, OpenWrt daemon/CLI, vendored `nfqws2`, LuCI views/RPC, package scripts, and offline/live E2E suites.
- The release config ships with `global.enabled=0`. The procd init script checks the named UCI section `shum.global.enabled`.
- The full offline E2E suite is fully green: 201/201 pass, 0 fail, 0 error, 0 skip.

## Completed and verified

- [x] Windows `aarch64-unknown-linux-musl` cross-build works with `cargo-zigbuild` and repository-local Zig caches; no OpenWrt SDK is needed.
- [x] Rebuilt current ARM `shumd` (`9e275b82…`) and `shumctl` (`d4c3d645…`) from the latest Rust sources; `nfqws2` is unchanged (`957d2567…`).
- [x] Repacked APK/IPK; package payloads contain the new binaries. `dist/SHA256SUMS` and `dist/aarch64/SHA256SUMS` were regenerated and verified.
- [x] `cargo test --offline --workspace`: 45 passed (15 core, 23 proxy unit, 7 proxy integration).
- [x] Offline E2E: 201/201 passed, 0 skipped. `T1-F06-06` passes once the host VPN/tunnel is disabled; the IPv6 path was also verified on OpenWrt.
- [x] Fixed the remaining E2E failures:
  - CfH2 media mock now follows the upstream `cf_h2.py` contract: one de-framed plaintext MTProto body per `POST /api`, no obfs2 init in the body.
  - Truncated and unrecognized initial obfs2 handshakes to Telegram DCs are rejected immediately instead of leaking into passthrough.
  - Ring-buffer test no longer probes real Telegram and no longer deadlocks on an unread daemon stdout pipe.
  - `shumctl logs --limit` clamps to 10000 instead of failing.
  - `tg_proxy.secret_hex` validation accepts `32-hex`, `dd<32hex>`, and `ee<32hex><domainhex>`.
  - An explicit empty `list dc_redirects ''` clears the built-in DC2/DC4 redirects.
  - `luci.shum` uses valid `jsonfilter` syntax (`@.name`) and no longer appends an extra newline on `save_list`.
  - E2E temp directories are created with a usable Windows DACL, and tier3/tier4 proxy tests pass a mock original destination.
- [x] Deployed the new APK/LuCI APK to Cudy WR3000S / OpenWrt 25.12.5 (`aarch64_cortex-a53`); installed binary hashes match the artifacts.
- [x] `shumd --check`, `shumctl doctor --json`, and `fw4 check` pass on the router.
- [x] `nfqws2 --version` works (v1.0.8), and a generated ruleset with `zapret.enabled=1` plus TG interception passes `nft -c -f` without being applied. No live traffic was sent through nfqws2.
- [x] LuCI verified in an authenticated HTTP session: status page returns 200; `ubus`/HTTP RPC calls for `status`, `presets`, `get_list`, `logs`, and `save_list` work; path traversal and unsupported actions are rejected.
- [x] LuCI views use the real LuCI `return view.extend(...)` format instead of ES-module `export default`, fixing the browser `SyntaxError` on the Status page. Installed views on the router were re-deployed and compile in a LuCI-style function wrapper.
- [x] IPv6 listener verified on OpenWrt: `shumd --tg-proxy-only` listened on `[::1]:1443`, a `curl -6` connection succeeded (empty proxy reply), and a closed port returned connection refused.
- [x] TG transparent interception rules (`fw4 dstnat`, Telegram CIDRs only) verified live. With the host VPN disabled, a temporary source-specific rule isolated the test client: exactly one new `intercepted` session, `per_dc={"2":1}`, and general internet returned HTTP 200 during the active window. The broad rule also sees other LAN clients, which explains larger counter jumps.
- [x] Rollback verified: service stopped, `global.enabled=0`, boot autostart disabled, no Shum nftables tables/rules remain, `fw4 check` passes, and internet is restored.
- [x] Selected `alt11` in UCI; `shumd --check` passes and LuCI `presets` exposes it. The Settings dropdown is populated from the 22-port catalog. Newer upstream presets (`ALT14`, `FAKE TLS AUTO ALT4`, `YouTube WS`, `YouTube WS2`) are not ported yet.
- [x] Added [README.md](README.md) with build, install, LuCI, preset, safety, and test instructions.
- [x] No APK signing: packages are distributed as-is with SHA256 verification, which is sufficient for GitHub releases.

## Still to do

- [ ] Test active **zapret** (nfqws2) on the router with a known-good provider-specific preset and an agreed recovery window. zapret was deliberately not enabled in this pass to avoid repeating the earlier client-internet outage.
- [ ] Port newer upstream presets if needed: `ALT14`, `FAKE TLS AUTO ALT4`, `YouTube WS`, `YouTube WS2`.
- [x] Pushed the repository to `https://github.com/zlaer/Shum` (`master`).
- [x] Published release `v0.1.0` with APK/IPK packages and `SHA256SUMS`: `https://github.com/zlaer/Shum/releases/tag/v0.1.0`.
- [ ] Optional: add CI (Rust tests, offline E2E, SHA256-manifest verification).

## Router installation

- `shum` and `luci-app-shum` (0.1.0) are installed with the current binaries.
- They are stopped, UCI-disabled (`shum.global.enabled=0`), and disabled at boot.
- `/etc/config/shum` was restored after the active test; the only intentional change is `shum.zapret.preset=alt11`.
- No active Shum nftables rules remain; only the normal `inet fw4` table is present.
