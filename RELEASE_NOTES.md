Field diagnostics for the remaining upstream churn.

0.3.5 removed the client-visible drops: the router log shows `session_close_upstream 0`,
`upstream_redials 68` and legs that die cleanly after 20-37 s while the client socket stays
open. The desktop client is happy with that; mobile Telegram can still hang on "Updating..."
because a request it sent into the dying leg is gone and only its own RPC timeout notices.

This release makes that churn measurable and less frequent:

- every leg now logs its own traffic and idle time:
  `DC2 upstream closed after 20.1s (in=812B out=4210B, idle=20.0s); re-dialled in place (#17)`
  - `idle` close to the leg age means the tunnel/worker reaps idle upgrades
  - `idle` far below the leg age means something kills the connection mid-traffic
- WebSocket keepalive moved from 20 s to 45 s: on a shared Cloudflare worker the 20 s ping
  correlated with a leg dying about 0.1 s later, while legs that never reached the ping lived
  longer; 45 s still stays under the 100 s Cloudflare WebSocket idle limit
- the reconnect paths keep their full diagnostics: quick-death guarding, `tier-1` benching and
  the `#N` swap counter

No protocol behaviour changed in this release; the numbers from one real mobile session are
what the next fix is based on.

Packages: shum-0.3.6-aarch64_cortex-a53.ipk/.apk, luci-app-shum-0.3.6-*.{ipk,apk}.
