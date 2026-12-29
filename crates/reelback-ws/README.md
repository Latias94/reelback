# reelback-ws

Isolated native ws:// and wss:// ReliableFallback TransportDriver for Reelback (ADR-0003).

A matching Pong confirms the payload byte count sent before its Ping. The
bandwidth fields track smoothed rates of completed writes and confirmed bytes.
The loss field describes the reliable WebSocket stream. TCP hides link-level
loss and retransmissions.

Both endpoints expose the Reelback transport traits. Use `bind_concurrent` for a shared
callback (up to 16 concurrent logins) or `bind_deferred_auth` to resolve requests with
`ServerTransport::poll_auth_requests` and `complete_auth`. A stateful `AuthHook` supplied
to `bind` is called serially. Authentication shares the handshake deadline.

The inbound slot and byte limits apply independently to reliable and unreliable
messages. The combined payload budget is twice `max_inbound_bytes`. Excess unreliable
messages increase `application_drops`. Poll to receive events. Flushing advances the
host clock without consuming events.

See the [crate API](https://docs.rs/reelback-ws) and the [Reelback integration guide](https://frankorz.com/reelback/recipes/host-best-practices/).

Licensed under MIT or Apache-2.0 at your option.
