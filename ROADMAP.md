# Shum project status

## Current state

- Git baseline before this completion pass: `d795091` (`Complete Shum packaging and proxy fixes`).
- The project has a Rust core, Telegram proxy, OpenWrt daemon/CLI, vendored `nfqws2`, LuCI views/RPC, package scripts, and offline/live E2E suites.
- The release config ships with `global.enabled=0`. The procd init script checks the named UCI section `shum.global.enabled`.
- The full offline E2E suite is fully green: 201/201 pass, 0 fail, 0 error, 0 skip.

## Completed and verified

- [x] Windows `aarch64-unknown-linux-musl` cross-build works with `cargo-zigbuild` and repository-local Zig caches; no OpenWrt SDK is needed.
- [x] Rebuilt current ARM `shumd` (`2ec380d6…`) and `shumctl` (`5bbcb92a…`) from the latest Rust sources; `nfqws2` is unchanged (`957d2567…`).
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
- [x] `nfqws2 --version` works (v1.0.8), and active zapret was verified on the router with `alt11`: `nfqws2` stays running, `queue num 200 bypass` rules apply, and the PC loads `https://www.youtube.com/`, `https://example.com/`, and `https://github.com/` with HTTP 200.
- [x] Fixed the outage root cause: the nftables queue rule no longer uses `notrack` and no longer sets `0x40000000` before `queue`. `notrack` broke conntrack/NAT and the pre-queue mark made nfqws2 treat every packet as its own generated packet and pass it unmodified. The rule is now `meta mark != 0x40000000 ... queue num N bypass`.
- [x] `nfqws2` now starts before firewall rules are applied, and rules are removed if it exits (fail-open). If it never becomes healthy, `shumd` exits without installing a queue, so the LAN cannot be blackholed.
- [x] Runtime files are written with mode `0644`; nfqws2 drops root by default (UID 0x7FFFFFFF) and could not read `0600` hostlists written through LuCI.
- [x] Router reboot verified: `shum` is enabled at boot (`/etc/rc.d/S95shum`), `shumd` and `nfqws2` come up automatically, and YouTube still loads afterwards.
- [x] LuCI verified in an authenticated HTTP session: status page returns 200; `ubus`/HTTP RPC calls for `status`, `presets`, `get_list`, `logs`, and `save_list` work; path traversal and unsupported actions are rejected.
- [x] LuCI views use the real LuCI `return view.extend(...)` format instead of ES-module `export default`, fixing the browser `SyntaxError` on the Status page. Installed views on the router were re-deployed and compile in a LuCI-style function wrapper.
- [x] IPv6 listener verified on OpenWrt: `shumd --tg-proxy-only` listened on `[::1]:1443`, a `curl -6` connection succeeded (empty proxy reply), and a closed port returned connection refused.
- [x] TG transparent interception rules (`fw4 dstnat`, Telegram CIDRs only) verified live. With the host VPN disabled, a temporary source-specific rule isolated the test client: exactly one new `intercepted` session, `per_dc={"2":1}`, and general internet returned HTTP 200 during the active window. The broad rule also sees other LAN clients, which explains larger counter jumps.
- [x] Rollback verified: service stopped, `global.enabled=0`, boot autostart disabled, no Shum nftables tables/rules remain, `fw4 check` passes, and internet is restored.
- [x] Selected `alt12` after testing all presets against the video CDN: `alt11` loads pages but fails the video-CDN TLS handshake on this ISP, while `alt9`, `alt12`, `alt13`, `exp`, and `simple_fake` pass. `alt12` also loads YouTube pages and ordinary HTTPS. `shumd --check` and the LuCI `presets` contract pass.
- [x] Router-side TG proxy is **enabled** (`tg_proxy.transparent_enabled=1`) and uses the Cloudflare Worker `shum.xbox203847476474838933.workers.dev`: raw TCP `/apiws?dst=<DC>&dc=<N>`, `cf_worker` counter advances, logs show `DC2 bridged via CF Worker`, and real `bytes_in/bytes_out` plus media sessions flow. The Worker answers `426 Expected websocket` to a normal GET, confirming it is deployed.
- [x] Added the first LuCI tab **Overview** with only `Enable Shum`, `Enable zapret2`, and the preset selector; Status/Settings/Lists/Logs stay separate tabs.
- [x] Added [README.md](README.md) with build, install, LuCI, preset, safety, and test instructions.
- [x] No APK signing: packages are distributed as-is with SHA256 verification, which is sufficient for GitHub releases.

## Still to do

- [ ] Verify real YouTube video playback in a browser. TLS to the video CDN passes; scripted `videoplayback` requests return 403/404 because of token binding, which is not a network error. If playback still fails, try `alt13`/`exp`/`simple_fake` or a QUIC profile.
- [ ] Verify Telegram on the phone after the Worker change: the PC already works; the phone should connect automatically after a full app restart. If it still hangs, investigate the Android abridged framing separately.
- [ ] Optionally drop the public CF fallback (`cf_proxy_domain`, `fallback_cfproxy`) once the Worker is stable.
- [ ] Port newer upstream presets if needed: `ALT14`, `FAKE TLS AUTO ALT4`, `YouTube WS`, `YouTube WS2`.
- [x] Pushed the repository to `https://github.com/zlaer/Shum` (`master`).
- [x] Published release `v0.1.0` with APK/IPK packages and `SHA256SUMS`: `https://github.com/zlaer/Shum/releases/tag/v0.1.0`.
- [ ] Optional: add CI (Rust tests, offline E2E, SHA256-manifest verification).

## Router installation

- `shum` and `luci-app-shum` (0.1.0) are installed with the current binaries.
- Shum is **enabled** (`shum.global.enabled=1`, `shum.zapret.enabled=1`, preset `alt12`) and running; `nfqws2` is active.
- Router-side Telegram interception is enabled (`tg_proxy.transparent_enabled=1`) over the Cloudflare Worker `shum.xbox203847476474838933.workers.dev`; the PC already works.
- The first LuCI tab is **Overview** (enable switches + preset); Status/Settings/Lists/Logs follow.
- Boot autostart is enabled (`/etc/rc.d/S95shum`) and a reboot test passed.
- The active `inet shum_zapret` table uses conntrack-safe queue rules; YouTube pages, the video CDN, and ordinary HTTPS work from the PC.
