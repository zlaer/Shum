An idle leg is no longer re-dialled every time the tunnel reaps it.

0.3.7 field log from the router already shows the shape of the remaining churn:

```
DC-2 upstream closed after 45.1s (in=0B out=0B, idle=45.1s); re-dialled in place (#2)
```

A leg that carried **no bytes at all** was killed by the worker's idle policy after 45 s and the
session immediately dialled a new one - which then sat idle and was killed 45 s later, forever.
Every one of those swaps is a window in which a request the app sends can land in a dead leg.

- an upstream that closes or errors while the client is silent now only marks the session as
  "needs a re-dial": nothing is in flight, so nothing can be lost
- the dial happens on the client's next write, in the same obfuscated2 session, and is logged as
  `DC2 re-dialled in place (#1) on client data, session age 12.4s`
- the idle close is logged as `... re-dialling on the next client write` instead of an immediate dial
- tier benching still records every early death, so a path that dies in 0.1 s is still taken out of
  rotation even though the dial is deferred

Net effect: an idle Telegram session stops burning a new upstream leg every 45 s, and a busy one
only swaps when it actually has data to send.

Packages: shum-0.3.8-aarch64_cortex-a53.ipk/.apk, luci-app-shum-0.3.8-*.{ipk,apk}.
