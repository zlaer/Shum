Updater output fix; the proxy behaviour is unchanged since 0.3.3.

`shum-update` used to print a wall of `can't open /tmp/shum-update.XXXXXX/SHA256SUMS:
no such file` lines while it downloaded. `uclient-fetch` only creates the target file
once the response headers arrive, and a shell redirection (`wc -c < file`) reports the
missing file itself, so `2>/dev/null` never silenced it. The progress poller now checks
for the file first, and checksum verification fails with a readable error instead of a
raw `awk` message.

If 0.3.3 is already installed, staying on it is fine — the transport fix is identical:

- one early upstream death benches direct WS for 60 s (doubling to 30 min per consecutive
  strike), so the retry lands on the Cloudflare WS tier that survives
- a session that lives 30 s restores the fast path
- a second strike switches the dial variant to domain fronting
- a DPI kill arrives as a clean upstream EOF, so it now counts as evidence too
- session outcomes are counted separately: session_close_client / session_close_upstream /
  session_close_upstream_error / session_close_client_error, plus passthrough_errors

Packages: shum-0.3.4-aarch64_cortex-a53.ipk/.apk, luci-app-shum-0.3.4-*.{ipk,apk}.
