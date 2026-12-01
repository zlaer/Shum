Replayed frames after an upstream swap: no more stuck "Updating..." on mobile.

0.3.5 removed the connection drops, and the field report shows the remaining symptom:
`upstream_redials` 68, `session_close_upstream` 0, upstream legs closing cleanly after
20-37 s, mobile Telegram stuck on "Updating..." while messages and photos still work.

Cause: the swap keeps the client socket, so the app cannot tell that a request it already
sent went down with the old transport. It only notices when its own RPC timeout expires -
for an `updates.getDifference` that is the endless "Updating...". The desktop client retries
sooner, which is why only the phone showed it.

- the last 16 frames (64 KiB) the client pushed into a leg are kept as plaintext and
  re-encrypted onto the new leg after a swap, so the same msg_ids reach the DC again and it
  answers from its duplicate-response cache
- the replay is bounded and never touches the client-side cipher stream
- new log line: `DC2 replayed 3 frame(s) on the new upstream leg`
- E2E T2-F06-11 now also asserts the pre-swap frame arrives on the new leg

Upstream legs still die every ~20 s on the shared Cloudflare worker; that is the worker's or
the DC's idle policy, not the proxy. The swap is now invisible to the application, and lost
requests are recovered instead of waiting for a timeout.

Packages: shum-0.3.6-aarch64_cortex-a53.ipk/.apk, luci-app-shum-0.3.6-*.{ipk,apk}.
