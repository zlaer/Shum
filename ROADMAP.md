# Shum project status

## Current state

- Git baseline before this completion pass: `bae9c45` (`Fix nft smoke lifecycle and save OpenWrt build outputs`).
- The project has a Rust core, Telegram proxy, OpenWrt daemon/CLI, vendored `nfqws2`, LuCI views/RPC, package scripts, and offline/live E2E suites.
- The release config now ships with `global.enabled=0`. Enable interception explicitly after testing the router-specific preset; active zapret rules can interrupt a router's traffic if the chosen strategy or queue setup is unsuitable.
- The procd init script checks the named UCI section `shum.global.enabled`.

## Completed and verified

- [x] Built static `aarch64-unknown-linux-musl` daemon/CLI and `nfqws2` binaries; staged runtime Lua and fake assets.
- [x] `cargo test --offline --workspace`: 44 passed (14 core, 23 proxy unit, 7 proxy integration).
- [x] Local E2E: F1/F4/F13/F14 passed 44/44; Telegram Fake-TLS/DD F7 passed 12/12.
- [x] The local daemon has an explicit `--tg-proxy-only` mode for host-side tests. It refuses to run when zapret is enabled and leaves nftables untouched.
- [x] DD mode permits an empty fake-TLS domain, and Fake-TLS handshakes are accepted only in EE mode.
- [x] `shumctl logs` now reads the daemon's persisted 1,024-entry proxy log ring.
- [x] E2E can use a mock original destination on non-Linux hosts; SSH banners are passed through promptly.
- [x] APKv3 packaging works without the OpenWrt SDK, using the pinned Go writer in `scripts/apkpack/`; generated APKs are deterministic and use deflate compression.
- [x] APK and IPK packages include runtime files and dependencies. APK packaging normalizes file modes to 0644, directories to 0755, and executable destinations to 0755.
- [x] The APK inspector handles uncompressed, ADBc, and ADBd containers.
- [x] F14 packaging E2E suite: 12 passed, including package inspection, deterministic output, and SHA-256 manifests.
- [x] On Cudy WR3000S / OpenWrt 25.12.5 (`aarch64_cortex-a53`), installed both packages; `shumd --check`, `shumctl doctor --json`, file permissions, and `fw4 check` passed.
- [x] Router recovery after the active-feature smoke test: Shum was stopped, UCI `global.enabled=0`, boot autostart disabled, only the normal `fw4` nft table remained, and router-origin ping to `1.1.1.1` succeeded. This did not verify client traffic.

## Still to do

- [ ] Finish the full offline E2E suite. Latest partial results: F1/F4/F13/F14 44/44, F7 12/12, F8 12/12; F6 10/12 (IPv6 loopback restricted on this Windows host and one raw fallback EOF); F9 11/12 (CF H2 media EOF). F10 status/log cases passed except H2 roundtrip and dependent bytes_out threshold. The 201-test full run stopped during T2-F10-02 without a final summary.
- [ ] Verify LuCI rendering and RPC calls in an authenticated browser session.
- [ ] Test zapret and Telegram interception against router traffic only with a known-good router-specific configuration. Active interception previously disrupted client internet. Router service remains stopped and disabled.
- [ ] Make the full Windows `build-all.ps1` cross-build self-contained. The latest local Zig wrapper attempt failed at Rust's `--fix-cortex-a53-843419` linker argument. Current `dist/aarch64` daemon/CLI binaries are still the earlier cross-build; regenerated package archives therefore do not yet contain all latest Rust changes.
- [ ] Decide whether to ship signed APK packages and how to distribute/trust the signing key.

## Router installation

- `shum` and `luci-app-shum` remain installed on the router for inspection/use.
- They are stopped, UCI-disabled, and disabled at boot. The router has the earlier package build; do not restart it until a router-specific configuration has been verified and there is a recovery plan.
