# reelback-ws

Isolated native `ws://` and `wss://` `ReliableFallback` TransportDriver for Reelback (ADR-0003).

## TLS Features & WAN Configuration

- `native-roots` *(default)*: Pure-Rust `rustls` + OS root certificates (`rustls-native-certs`) with zero `CDLA-Permissive-2.0` default dependency.
- `webpki-roots`: Optional bundled Mozilla root store via `webpki-roots`.
- `default-features = false`: Plain `ws://` or TLS-terminating proxy deployments with zero TLS root-store crates.
- Use `WebSocketClientDriver::connect_with_tls_config` for custom `rustls::ClientConfig` roots, and `WebSocketConfig::wan_fallback()` for WAN Latest-Wins snapshot coalescing with a tight 16 KiB TCP send buffer target.

A matching Pong confirms the payload byte count sent before its Ping. The
`acked_bandwidth_bps` field tracks confirmed goodput over windows of at least 100 ms.
`estimated_bandwidth_bps` stays unset because TCP capacity is unavailable.
The loss field describes the reliable WebSocket stream. TCP hides link-level
loss and retransmissions.

Both endpoints expose the Reelback transport traits. Use `bind_concurrent` for a shared
callback (up to 16 concurrent logins) or `bind_deferred_auth` to resolve requests with
`ServerTransport::poll_auth_requests` and `complete_auth`. A stateful `AuthHook` supplied
to `bind` is called serially. Authentication shares the handshake deadline.

Fast inputs and ACKs use reliable backpressure. Replaceable snapshots have a
separate admission budget and increase `application_drops` when shed. The combined
payload budget is twice `max_inbound_bytes`. Poll to receive events. Flushing advances the
host clock without consuming events.

With multiple sessions, the inbound budget must fit the largest frame plus
`min(16, max_payload)` bytes of headroom for a sibling control message.

See the [crate API](https://docs.rs/reelback-ws) and the [Reelback integration guide](https://frankorz.com/reelback/recipes/host-best-practices/).

Licensed under MIT or Apache-2.0 at your option.
