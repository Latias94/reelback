# ADR-0003: Semantic Three-Lane Transport, Zero Double-ARQ, and Browser Wasm32 Resilience

- **Status**: Accepted (Amended in Wave B for Six-Lane Transport, Split Client/Server Traits & Telemetry Separation)
- **Date**: 2026-12-25 (Amended 2026-12-29)

## Context & Decision Drivers
- Merging all game traffic into opaque datagrams below a generic reliable layer causes double-ARQ
  on QUIC, Steam GNS, and WebRTC SCTP, or forfeits native lane scheduling and independent streams.
- Browser cross-play in 2026 faces real production cliffs: Safari 26.4 WebKit `#317084` stalls
  permanently at 16 MiB when many incoming WebTransport streams are opened; `wtransport::Identity::self_signed()`
  hardcodes zero clock backdating and an exact 14-day ceiling; background tabs throttle main-thread
  timers to 1/min and sever connections after ~5 min; and corporate firewalls blocking UDP/443 force
  `wss://` TCP fallback where redundant rollback inputs trigger congestion meltdown.

## Decision Outcome
1. **Semantic Message Boundary (`TransportDriver`, `ClientTransport`, `ServerTransport`, `TransportMux`)**:
   - Drivers exchange zero-copy `Payload` (`bytes::Bytes`) messages across six semantic lanes:
     - `Lane::UnreliableFast (0)`: unordered non-sheddable datagrams for inputs and ACKs (never `UnreliableSequenced`; backpressured rather than silently dropped on `ReliableFallback`).
     - `Lane::UnreliableLatest (1)`: unordered replaceable snapshots eligible for latest-wins coalescing and shedding under backpressure without starving `UnreliableFast`.
     - `Lane::ReliableUnordered (2)`: reliable unordered interactive messages (independent of ordered streams and large bulk transfers).
     - `Lane::ReliableBulk (3)`: reliable unordered-permitted large transfers (e.g. `BulkTransferManager` / `BulkReassembler` chunked checkpoints with wire cancellation and atomic MTU shrink).
     - `Lane::ReliableOrdered (4)`: strictly ordered structural/control updates (handshake, spawn/despawn, schema/scope fences).
     - `Lane::ReliableOrderedGameplay (5)`: strictly ordered gameplay RPCs/events isolated from structural and bulk Head-of-Line blocking.
   - Single-endpoint clients implement sessionless `ClientTransport` (with `notify_visibility` / `take_resync_needed` and `ClientAsDriver` / `TransportMux::mount_client` bridging), while servers implement `TransportDriver` + `ServerTransport` (including non-blocking 2-phase deferred auth `poll_auth_requests` / `complete_auth`).
   - `try_send(..., msg, now) -> Result<(), RejectedMessage>` returns message ownership on backpressure
     (`WouldBlock`, `TooLarge`, `NotConnected`, `Closed`, `UnsupportedLane`), preventing silent reliable drops.
   - Drivers expose dynamic `PayloadLimits` (`max_unreliable_payload`, `max_reliable_message`,
     `preferred_bulk_chunk`, `revision`), `TransportCapabilities` (including `UnreliableCapability`
     and 6-lane `ReliabilityOwner::{None, Native, Software}`), `DisconnectReason` (distinguishing
     retryable `ServerFull` from terminal `DisconnectReason::AuthRejected(AuthRejectReason)` via `is_retryable()`), and
     `TransportTelemetry` strictly separating congestion-controller link capacity
     (`estimated_bandwidth_bps`) from observed receiver-confirmed throughput
     (`acked_bandwidth_bps` via `#![no_std]` `GoodputEstimator`).
   - `TransportMux` maps heterogeneous drivers into unified `PeerId` and generational `SessionId`,
     and `FallbackTransportDriver` implements RFC 8305 Happy Eyeballs staggered racing + backoff.
2. **Zero Double-ARQ, ACK Purity & Lazy Fragment Pools**:
   - Smart backends (WebTransport/QUIC, Steam GNS, WebRTC SCTP) have `software_retransmits == 0`.
   - `InputAck`, `StateAck`, `BaselineMissing`, and piggybacked `0x55` state+ACK packets travel
     exclusively on `Lane::UnreliableFast` (never `Lane::UnreliableLatest` or `Lane::ReliableOrdered`).
   - Software fragment reassembly (UDP and `BulkReassembler`) uses strictly lazy storage with
     tight per-message, per-peer, and global caps—never pre-allocating declared total sizes upon
     receiving the first fragment.
3. **Browser WebTransport & Fallback Rules (M2 Drivers)**:
   - `Lane::ReliableBulk` and reliable lanes over WebTransport use a fixed pool of **long-lived
     multiplexed streams** (`Ordered`, `Gameplay`, `Unordered`, `Bulk`), never dynamically opening
     a stream per transfer or entity (avoiding Safari WebKit `#317084`).
   - Self-signed WebTransport dev/LAN identities use `SelfSignedIdentity::build_dev_lan` with
     `not_before = now - 1h` and total validity `10..=13 days`, plus `allowPooling: false`; public
     servers needing `wss://` fallback use a domain with a valid ACME CA certificate.
   - Browser I/O and keepalive pumps run in a **zero-COOP/COEP pure-JS Dedicated Web Worker** using
     `Transferable` `ArrayBuffer` `postMessage`, preserving `UnreliableFast` delivery while hidden,
     coalescing `UnreliableLatest`, and triggering `HardResync` on foreground return even with zero
     main-thread polls during background suspension.
   - On `ReliableFallback` (`wss://`), input redundancy drops to `1`, and `ws_backpressure_bytes`
     sheds stale `Lane::UnreliableLatest` snapshots only (preserving `UnreliableFast` inputs and
     reliable lanes across a 6-lane fair scheduler).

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
