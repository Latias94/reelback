# reelback-webtransport-web

Wasm32 WebTransport and WebSocket clients share a Dedicated Web Worker without COOP/COEP headers (ADR-0003).

Use `WebTransportWebDriver` for HTTPS endpoints and `WebSocketWebDriver` for `ws://` or `wss://` endpoints.
The WebTransport handshake deadline covers connection setup, authentication and all bulk streams.
Set `WebTransportWebConfig::handshake_timeout_ms` to change the 10,000 ms default.
When hosting the worker separately, deploy it with the matching Wasm build. Both ends must agree on
`ws_closing`, the `server_full` marker, and the `rx_bytes_ack` timestamp and credit protocol.

Create a fresh driver per dial in a `reelback_core::FallbackTransportDriver` factory.
WebTransport framing opens dedicated `ReliableOrdered` (`0x01`) and `ReliableOrderedGameplay`
(`0x06`) streams plus a fixed `2..=4` pool (`0x02..=0x05`, slot 0 for `ReliableUnordered` and the
remaining slots rotating `ReliableBulk`).
The WebSocket client advertises `ReliableFallback` and `ReliableOrdered` bulk delivery on a single TCP stream.
`WebSocketWebConfig::wan_fallback()` keeps only the newest snapshot while the browser backlog is at least 16 KiB.
Both transports expose `ClientTransport::{notify_visibility, take_resync_needed}` passthrough
(forwarded cleanly by `FallbackTransportDriver`) and preserve typed
`DisconnectReason::AuthRejected(AuthRejectReason)` rejections so failover stops fail-closed.

See the [crate API](https://docs.rs/reelback-webtransport-web) and the [Reelback integration guide](https://frankorz.com/reelback/recipes/host-best-practices/).

Licensed under MIT or Apache-2.0 at your option.
