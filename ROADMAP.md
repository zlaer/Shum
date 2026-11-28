# Shum project status

This file is the working checklist for continuing the project in this repository. The earlier Antigravity status message is useful context, but its reported test and build results have not been reproduced from this workspace.

## Saved baseline

- Local Git checkpoint: `57c8c49` (`Checkpoint current project state`).
- Baseline includes the existing Rust core, Telegram proxy, E2E suites, vendored upstream sources, and current `nfqws2` distribution files.
- `target/` build output and Python caches are excluded by `.gitignore`.

## Work already present before this continuation

- [x] `shum-core`: UCI configuration, validation, strategy compilation, list management, assets.
- [x] `shum-tg-proxy`: transparent and explicit proxy implementation plus Rust tests.
- [x] `nfqws2` vendor source, Lua assets, and an aarch64 binary in `dist/`.
- [x] E2E suite definitions for daemon, CLI, fw4, packaging, LuCI, and live-router scenarios.

## Work in progress

- [ ] `shumd` and `shumctl` crate: config validation, generated nftables rules, status/doctor/list/log CLI, and proxy/`nfqws2` supervision have an initial implementation; lifecycle behavior and target builds still need verification and refinement.
- [ ] OpenWrt package: UCI defaults, procd init script, and hotplug reload hook have been added; SDK build and install behavior remain to be confirmed.
- [ ] Packaging: deterministic `.ipk` packaging and build scripts have been added. `.apk` output now delegates to the official `apk mkpkg` command and is optional; package compatibility, cross-build output, and checksums remain to be confirmed.
- [ ] LuCI: menu, ACL, rpcd backend, and four ES6 views have been added; RPC and browser behavior remain to be confirmed.

## Remaining milestones

- [ ] Finish daemon supervision, service reload/stop behavior, status telemetry, and fw4 rule lifecycle.
- [ ] Build host and `aarch64-unknown-linux-musl` binaries and produce installable OpenWrt packages. OpenWrt 23.05/24.10 use `.ipk`; OpenWrt 25.12+ uses `.apk`.
- [ ] Validate all offline E2E coverage and resolve failures.
- [ ] Complete live-router verification with backups and recovery checks before changing router state.
- [ ] Update this checklist with verified results and release limitations.
