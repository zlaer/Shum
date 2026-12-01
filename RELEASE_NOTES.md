Upstream re-dial keeps the client connection alive.

Field report on 0.3.4 (mobile + desktop Telegram blinking every few seconds) with
`shuctl status --json`: `cf_ws` 9613, `session_close_upstream` 8732, `session_close_client`
961, `cf_h2` 6, `setup_errors` 835. Everything already runs over the Cloudflare tier, and the
tunnel still dies upstream every few seconds: the proxy then closed the client socket and
Telegram reconnected, which is the visible blink.

- a dying upstream leg (clean close, IO error, failed write, failed keepalive) is now replaced
  in place: new transport, new relay init, **the client socket and its obfuscated2 stream stay**,
  so the app only sees a short stall instead of a reconnect
- the replacement picks tier-1 direct WS while it is in rotation and Cloudflare WS afterwards;
  each dead leg still feeds `note_ws_session_end`, so the early-death bench keeps working
  per leg instead of only per client session
- a write that fails mid-frame is replayed on the new leg (MTProto de-duplicates by msg_id)
- bounded: at most 32 in-place re-dials per session, with a 300 ms pause after a leg that died
  in under a second, then the old behaviour (close the client) returns
- new counter `upstream_redials` in `shumctl status --json`, and one log line per swap:
  `DC2 upstream closed after 3.2s; re-dialled in place (#1), client stays connected`
- new E2E T2-F06-11: a mock upstream that dies 200 ms after the upgrade, one client socket,
  payload before and after the swap

Also fixed in 0.3.4 (already shipped): the updater no longer prints
`can't open .../SHA256SUMS: no such file` while downloading.

Packages: shum-0.3.5-aarch64_cortex-a53.ipk/.apk, luci-app-shum-0.3.5-*.{ipk,apk}.
