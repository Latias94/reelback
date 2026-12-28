# ADR-0003: Semantic Three-Lane Transport, Zero Double-ARQ, and Browser Wasm32 Resilience

- **Status**: Accepted
- **Date**: 2026-12-25

## Context & Decision Drivers
- Merging all game traffic into opaque datagrams below a generic reliable layer causes double-ARQ
  on QUIC, Steam GNS, and WebRTC SCTP, or forfeits native lane scheduling and independent streams.
- Browser cross-play in 2026 faces real production cliffs: Safari 26.4 WebKit `#317084` stalls
  permanently at 16 MiB when many incoming WebTransport streams are opened; `wtransport::Identity::self_signed()`
  hardcodes zero clock backdating and an exact 14-day ceiling; background tabs throttle main-thread
  timers to 1/min and sever connections after ~5 min; and corporate firewalls blocking UDP/443 force
  `wss://` TCP fallback where redundant rollback inputs trigger congestion meltdown.

## Decision Outcome
1. **Semantic Message Boundary (`TransportDriver` + `TransportMux`)**:
   - Drivers exchange typed messages across three lanes: `Lane::UnreliableFast (0)` (unordered
     datagrams allowing out-of-order input gap filling—never `UnreliableSequenced`),
     `Lane::ReliableBulk (1)` (unordered-permitted reliable transfers), and `Lane::ReliableOrdered (2)`
     (strictly ordered lightweight structural/control updates).
   - `try_send(session, msg, now) -> Result<(), RejectedMessage>` returns message ownership on backpressure
     (`WouldBlock`, `TooLarge`, `NotConnected`), preventing silent reliable drops.
   - Drivers expose dynamic `PayloadLimits` (`max_unreliable_payload`, `max_reliable_message`,
     `preferred_bulk_chunk`, `revision`), `TransportCapabilities` (including `UnreliableCapability`
     and per-lane `ReliabilityOwner::{None, Native, Software}`), and `TransportTelemetry` (including
     `max_consecutive_lost_run` alongside RTT/jitter/loss).
   - `TransportMux` maps heterogeneous drivers into unified `PeerId` and generational `SessionId`.
2. **Zero Double-ARQ, ACK Purity & Lazy Fragment Pools**:
   - Smart backends (WebTransport/QUIC, Steam GNS, WebRTC SCTP) have `software_retransmit_count == 0`.
   - `InputAck`, `StateAck`, and `BaselineMissing` travel exclusively on `Lane::UnreliableFast` (or
     packet headers), never `Lane::ReliableOrdered`.
   - Software fragment reassembly (for UDP/SimNet/multi-part snapshots) uses lazy per-chunk storage
     with tight per-message (`<= 256 KiB`), per-peer (`<= 1 MiB`), and global caps—never pre-allocating
     the declared total size upon receiving the first fragment.
3. **Browser WebTransport & Fallback Rules (M2 Drivers)**:
   - `Lane::ReliableBulk` over WebTransport uses a fixed pool of **2–4 long-lived multiplexed
     streams** (`BulkHigh`/`BulkLow`), never dynamically opening a stream per transfer or entity
     (avoiding Safari WebKit `#317084`).
   - Self-signed WebTransport dev/LAN identities use `SelfSignedIdentityBuilder` with
     `not_before = now - 1h` and total validity `10..=13 days`, plus `allowPooling: false`; public
     servers needing `wss://` fallback use a domain with a valid ACME CA certificate.
   - Browser I/O and keepalive pumps run in a **zero-COOP/COEP pure-JS Dedicated Web Worker** using
     `Transferable` `ArrayBuffer` `postMessage`, switching to keepalive/latest-shadow mode when
     hidden and triggering `HardResync` on foreground return.
   - On `ReliableFallback` (`wss://`), input redundancy drops to `1`, and `bufferedAmount` pressure
     drops stale `Lane::UnreliableFast` state snapshots only (preserving inputs and `Lane 2`).

## Consequences & Trade-offs
- **Gains**: Native QUIC/GNS/SCTP scheduling with zero double-ARQ, deterministic virtual-time
  testing via `reelback-simnet`, resilient Safari/Chrome/Firefox Wasm32 behavior without COOP/COEP
  hosting restrictions.
- **Costs**: `reelback-core` cannot treat all transports as raw UDP datagrams; drivers must maintain
  strict lane isolation between async I/O pumps and synchronous `poll()` queues.

## Considered Options
- **Message-level 3-lane `TransportDriver` + QUIC/WebTransport first (Chosen)**: Unifies Native and
  Browser with forward secrecy, anti-amplification, and native reliability.
- **Custom raw UDP + `netcode.io` + KCP in M1**: Rejected because `netcode.io` couples to external
  auth servers without forward secrecy and duplicates QUIC/GNS transport engineering before core
  sync invariants are proven.
- **Stream-per-transfer on WebTransport**: Rejected due to Safari WebKit `#317084` 16 MiB stall.
