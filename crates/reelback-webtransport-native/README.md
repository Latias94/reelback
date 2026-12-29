# reelback-webtransport-native

Native QUIC/WebTransport six-lane TransportDriver for Reelback with fixed 2..=4 bulk stream pool and clock-skew-safe self-signed identities (ADR-0003).

WebTransport framing v2 opens one structural stream, one gameplay stream and a
fixed pool of two to four bulk streams at handshake. Both peers must speak v2.
The receive task supervises a single transmit task. Stream reads and writes
retain their progress independently inside each task.

RTT, minimum RTT, packet loss and congestion window come from QUIC. The bandwidth
estimate uses the congestion window divided by smoothed RTT. A cumulative
receiver byte report (datagram tag `0x24`, little-endian u64) measures confirmed
payload goodput. Reports do not trigger retransmission. Goodput stays unavailable
until a report arrives. Quinn does not expose consecutive packet loss runs.

Both endpoints expose the Reelback transport traits. Use `bind_concurrent` for a shared
callback (up to 16 concurrent logins) or `bind_deferred_auth` to resolve requests with
`ServerTransport::poll_auth_requests` and `complete_auth`. A stateful `AuthHook` supplied
to `bind` is called serially. Authentication shares the handshake deadline.

The inbound slot and byte limits apply independently to reliable and unreliable
messages. The combined payload budget is twice `max_inbound_bytes`. Excess unreliable
messages increase `application_drops`. Poll to receive events. Flushing advances the
host clock without consuming events.

See the [crate API](https://docs.rs/reelback-webtransport-native) and the [Reelback integration guide](https://frankorz.com/reelback/recipes/host-best-practices/).

Licensed under MIT or Apache-2.0 at your option.
