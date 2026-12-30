# reelback-webtransport-native

Native QUIC/WebTransport six-lane TransportDriver for Reelback with fixed 2..=4 bulk stream pool, clock-skew-safe `SelfSignedIdentity` (10–13 day dev certs), and `CertBootstrapServer` HTTP `/cert-hash` discovery (ADR-0003).

WebTransport framing opens one structural stream, one gameplay stream and a
fixed pool of two to four bulk streams at handshake.
Slot zero carries reliable unordered messages. Bulk chunks rotate over the remaining streams.
The receive task supervises a single transmit task. Stream reads and writes
retain their progress independently inside each task.

Telemetry reads smoothed RTT, minimum RTT and congestion window directly from QUIC.
Loss uses smoothed packet deltas between keepalive ticks. Jitter tracks changes in
smoothed RTT because Quinn does not expose RTT variance. The bandwidth
estimate uses the congestion window divided by smoothed RTT. A cumulative
receiver byte report (datagram tag `0x24`, little-endian u64) measures confirmed
payload goodput. Reports do not trigger retransmission. Goodput stays unavailable
until a report arrives. Quinn does not expose consecutive packet loss runs.

Both endpoints expose the Reelback transport traits. Use `bind_concurrent` for a shared
callback (up to 16 concurrent logins) or `bind_deferred_auth` to resolve requests with
`ServerTransport::poll_auth_requests` and `complete_auth`. A stateful `AuthHook` supplied
to `bind` is called serially. Authentication shares the handshake deadline.

Reliable messages, fast datagrams and replaceable snapshots each have independent
slot and byte limits. The combined payload budget is three times `max_inbound_bytes`.
Excess datagrams increase `application_drops`. Poll to receive events. Flushing advances the
host clock without consuming events.

With multiple sessions, the inbound budget must fit the largest frame plus
`min(16, max_payload)` bytes of headroom for a sibling control message.

See the [crate API](https://docs.rs/reelback-webtransport-native) and the [Reelback integration guide](https://frankorz.com/reelback/recipes/host-best-practices/).

Licensed under MIT or Apache-2.0 at your option.
