Dead pooled sockets are caught before a session starts; keepalive stops killing live legs.

Field logs from 0.3.6 on the router:

```
DC-2 upstream closed after 0.1s (in=370B out=10B, idle=0.9s); re-dialled in place (#1)
DC2  upstream closed after 47.6s (in=3506B out=1451B, idle=45.3s); re-dialled in place (#1)
```

Two different diseases, both now addressed:

- **0.1 s legs.** A socket taken out of the idle pool was only checked passively: whatever the peer
  had already sent was read, and silence was taken as "alive". A worker that reaped the upgrade
  looks exactly like that, so the session started on a dead socket, the app's first requests went
  into it and the leg died a tenth of a second later. The pool probe now sends a WebSocket ping and
  waits for the pong (400 ms budget); anything else - close, data, silence - marks the entry stale,
  it is dropped and the session dials a fresh leg instead. `pool_stale` in `shumctl status` now
  shows how often this happens. A socket that a session returned less than a second ago is reused
  without the round trip, so quick reconnects keep their latency.
- **Keepalive that killed instead of keeping alive.** With a 20 s cadence legs died at 20.1 s; with
  45 s, a leg with real traffic died at 47.6 s with `idle=45.3s`, i.e. right after our ping. On a
  shared Cloudflare worker the upgrade ends on our ping, while the clients' own MTProto pings keep
  the tunnel warm anyway. Our WS keepalive is therefore moved to 90 s - just under the 100 s
  Cloudflare WebSocket idle limit - and no longer fires in the middle of a working session.

Also new: a unit test covering both cases of the pool probe (live peer answers, reaped peer is
rejected).

Packages: shum-0.3.7-aarch64_cortex-a53.ipk/.apk, luci-app-shum-0.3.7-*.{ipk,apk}.
