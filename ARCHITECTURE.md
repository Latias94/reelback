# Reelback Architecture Overview

`reelback` is a pure-Rust, engine-agnostic, Sans-IO L5–L6 multiplayer synchronization, rollback,
and state-replication microkernel. Its `#![no_std]` (`#![forbid(unsafe_code)]`) core pairs a
data-driven runtime `SchemaTable` over flat `[u32]` pre-quantized shadow tables with semantic
six-lane transports and transactional rollback, scaling from bit-exact deterministic physics
(`verim` + `baryx`) to server-authoritative cross-play (Native + Wasm32) and shared relay
or cross-language bindings.

## 1. Workspace Dependency DAG (M1 Core + M2–M5 Transports & Host Ergonomics)

Core dependency depth stays `<= 3` inside `reelback` so downstream engines with strict workspace
DAG depth gates (such as Nara's `depth <= 7`) can adopt `reelback` cleanly.

| Depth | Crate | Ownership and dependencies |
| ---: | --- | --- |
| 0 | `reelback-wire` | `#![no_std]` checked `BitWriter`/`BitReader`/`ByteReader`, runtime `SchemaTable` (with compact indices), unified `ProtocolManifest` readiness fingerprinting, typed `TypedComponent`/`ComponentProjection`, flat `[u32]` quantized records (`ReplicateShadow`), `blake3` (`pure`) fingerprints, global dyadic `CellCoord`, integer sphere quat gate, `ViewMask`-filtered `EntityRef` extraction, `DecodeBudget`, optional `verim` quantization. |
| 0 | `reelback-derive` | Opt-in procedural `#[derive(Replicate)]` and `#[derive(ReplicateEnum)]` macros (`syn 3`) generating static `ComponentSchema` and zero-panic `ReplicateShadow` codecs for all `FieldKind` variants including enums, quantized vectors (`dyadic_vec2/3`, `fixed_vec2/3`, `quat`), `#[reelback(skip)]`, fixed arrays `[T; N]` (`1..=64`), and `Option<T>` (`#![no_std]`-compatible output). |
| 1 | `reelback-core` | `#![no_std] + alloc` microkernel: three-domain identity, `BeforeFrame`/`CompletedTick` timelines & 3-loop clock, semantic 6-lane transport (`TransportDriver`, `ClientTransport`, `ServerTransport`, `ClientAsDriver`, `TransportMux` with `mount_client`), zero-copy `Payload` (`Bytes`), lazy `BulkTransferManager`/`BulkReassembler` with wire cancel & atomic MTU shrink, RFC 8305 Happy Eyeballs `FallbackTransportDriver` (with visibility/resync passthrough), unified `#![no_std]` `GoodputEstimator`, typed `DisconnectReason` / `AuthRejectReason` / `TransportFaultKind`, single-owner transactional rollback (balanced `TelemetrySink` `RollbackTransaction`/`RollbackCommit`/`on_frontier_committed` hooks, SnapNet-style `SpeculativeEffectReconciler`, `StepContext` per-stage digests) & Mode A `ArenaRoom` (extracted `arena/desync.rs`, long-window `SettledRollupCheckpoint` XOR forensics, zero-RTT & bounded 16-way online desync bisection), `#![no_std]` `ReplayRecorder`/`ReplayPlayer` (`RBRPLY01`) + `ReplaySegment` + `SpectatorSession`, Iris-style read-only `&ShadowTable`, `ReplicationWorld` + `CutAssembler`, compact `SessionEntitySlot` (`0x54`) batches, Mode B sliding redundant `PeerInputBuffer` + `WIRE_TAG_SERVER_INPUT_ACK` (`0x4E`), AOI parent/`EntityRef` dependency closure & atomic `PackingGroupId`/`ApplyGroupId`, optional `parallel` worker-pool peer packing, `PredictedClientRoom` + `ClientPresentation` / `SampleHistory` / `PresentationSmoother`, lag-comp traits, `TelemetrySink`. Depends only on `reelback-wire`. |
| 2 | `reelback-simnet` | Deterministic virtual-time network conditioner (`SplitMix64` RNG, latency, jitter, burst/Gilbert-Elliott loss, reorder, duplication, dynamic MTU shrinkage, bandwidth caps, independent `ReliableOrdered` vs `ReliableOrderedGameplay` tails, TCP `ReliableFallback` simulation, and raw-datagram `SimPacketLink`). |
| 2 | `reelback-baryx` | First-party Tier-3 adapter for `baryx 0.7.0` + `verim 0.4.3` (`baryx-2d`, `baryx-3d`, `baryx-character`, `baryx-vehicle`): unified `BaryxAdapter<Dim>` / `BaryxHost<Dim, D, E>` / `BaryxBackendRef`, 0-alloc CoW rollback + `recycle_snapshot`, reusable `SyncTransactionScratch2d`/`3d` (`TransactionError`), symmetric 2D/3D `reserve_capacity_parity`, native `validate_rollback_capacity`, atomic `destroy_bodies_batch` quarantine reclamation, zero-mutation `OverThresholdAction::RejectWithoutMutation` + `reconcile_body_state_with_sleep` / `reconcile_vehicle_with_tolerance`, `BARYXWLD v1` `PortableCheckpoint` + `PortableState<Dim>` world-rebind seam, infallible O(1) `DeterminismLog` diagnostics, `DeterministicFpGuard`, and swept `[T, T+1]` `Bvh4` `LagCompRing2d`/`LagCompRing3d` lag compensation. |
| 2 | `reelback-relay` | `#![no_std] + alloc` Mode C `RelayAuthorityTable`, `RelayConfig::cooperative()`, `AuthorityPolicy`, `RoomRelayServer` and turnkey `RelayClient<D>` driving any `ClientTransport`: zero-copy `Payload` state samples, room/entity properties, targeted RPC events, single-owner `AuthorityBinding`, bounded guest contact-island leases, clamped TTL-decayed collaborator pulls, `DeltaT + teleport_epoch` kinematic envelope sentinel, and atomic `TopologyBarrier` failover. |
| 2 | `reelback-trace` | `#![no_std] + alloc` structured binary NetTrace (`RBTRC01`) recorder/reader with BLAKE3 integrity trailer, JSON export, multi-source timeline merge, and optional `std` zero-dependency `TraceSseServer` for live browser `NetDbg` streaming. |
| 2 | `reelback-steam` | `#![no_std] + alloc` Valve GameNetworkingSockets / Steamworks 6-lane server (`GnsTransportDriver`) & client (`GnsClientDriver`) drivers (`GnsSocketBackend`, `SteamworksGnsBackend<S>`, `MockGnsBackend`): native `UnreliableNoDelay` + 4 independent GNS reliable lanes + Steam Auth Session Ticket `AuthHook` / deferred auth with zero proprietary C++ SDK blobs. |
| 2 | `reelback-udp` | `#![no_std] + alloc` Sans-IO pure-Rust AEAD 6-lane UDP transport (Noise-NKpsk forward-secret handshake, stateless BLAKE3 anti-amplification cookie `< 0.58x`, RFC 8439 ChaCha20-Poly1305 AEAD, 64-bit replay window, KCP-style selective ARQ across 4 independent reliable lanes with admitted-first/probe-capped reassembly scheduling, GNS pacing + GoogCC delay/loss/ALR CC + RFC 8899 blackhole PMTU, deferred auth with cross-table per-IP quotas) + opt-in non-blocking `std` socket drivers (`UdpServerDriver`, `UdpClientDriver`, `UdpSocketBridge::from_socket`, zero `tokio`). |
| 2 | `reelback-webrtc` | Isolated Sans-IO WebRTC (ICE-Lite + DTLS + SCTP) 6-lane `WebRtcServerDriver` / `WebRtcClientDriver` built on `str0m` (`rust-crypto` feature; zero `tokio`, zero `openssl-sys`, zero `web-sys`): 6 semantic SCTP DataChannels (`rb-fast`, `rb-latest`, `rb-unordered`, `rb-bulk`, `rb-ordered`, `rb-gameplay`), trickle ICE candidate routing, deferred auth, and deterministic `Timestamp` time-anchor. |
| 2 | `reelback-driver-tokio` | Shared native Tokio driver queues (per-session byte/message quotas, non-HoL admission, Fast/Latest isolation, deferred auth, typed `HandshakeStepError`, and `GoodputEstimator`) for WebTransport and WebSocket. |
| 3 | `reelback-webtransport-native` | Isolated native QUIC/WebTransport server & client drivers (`wtransport` + `tokio`, `ring`/`rustls`): fixed multiplexed stream pool (`Ordered`, `Gameplay`, `Unordered`, `Bulk`), live Quinn RTT/cwnd/loss telemetry, clock-skew-safe `SelfSignedIdentity` (`now - 1h`, `10..=13d`), 14-day dev HTTP/JSON `CertBootstrapServer`, `AuthHook` + deferred auth, zero Double-ARQ. Never pulled into `reelback-core` or root `reelback`. |
| 3 | `reelback-ws` | Isolated native `ws://`/`wss://` `ReliableFallback` server & client drivers (`tokio-tungstenite` + pure `rustls`, `native-roots` default with optional `webpki-roots` or `default-features = false` for plain `ws://`/TLS-proxy): 6-lane fair scheduler with dedicated replaceable `UnreliableLatest` snapshot slot, auto-clamps input redundancy to `1`, sheds stale snapshots under `ws_backpressure_bytes` while backpressuring `UnreliableFast` inputs, interoperates via `TransportMux` with QUIC. |
| 2 | `reelback-webtransport-web` | Isolated `#![no_std] + alloc` Wasm32 `WebTransportWebCore` / `WebSocketWebCore` (`ClientTransport`) + embedded zero-COOP/COEP Dedicated Web Worker (`Transferable` `ArrayBuffer` `postMessage`, `allowPooling: false`, 6-lane fixed pool byte-for-byte compatible with `reelback-webtransport-native`, zero-poll visibility/thaw resync, bidirectional goodput telemetry). |
| 3 | `reelback` | Thin public facade re-exporting `wire`, `core`, `prelude`, `AuthoritativePreset`, `ArenaRollbackPreset`, optional `relay` (`RelayConfig`), and opt-in `derive` / `simnet` / `baryx` adapters. Never pulls `tokio`, `str0m`, or `web-sys`. |

Future cross-language FFI extension crates (kept separate so language/FFI deps never leak into
`reelback-core` or `reelback`):
- `reelback-ffi`, `reelback-gdext`, `reelback-wasm-js`.

## 2. Five Active Extension Seams

1. `TransportDriver` / `ClientTransport` / `ServerTransport` expose polling, bounded zero-copy `Payload` sends, telemetry, visibility signals, deferred auth, and typed disconnects (`ServerFull`, `AuthRejected`, etc.) over six semantic lanes.
2. `AuthHook` (synchronous) and `ServerTransport::{poll_auth_requests, complete_auth}` (non-blocking 2-phase deferred auth) bind an accepted identity to a transport session.
3. The capability-tiered `RollbackBackend` family owns host capture, restore and replay. Engines can add `NonDestructiveReconcile`, `PortableCheckpoint` and `DeterminismDiagnostics` independently.
4. `LagCompBackend` queries historical swept hitboxes without mutating the live world.
5. `TelemetrySink` receives protocol events and per-component bit counts.

The host computes AOI in a room callback. The server caches view-filtered reference edges, prepares each peer against a shared read-only shadow, then dispatches in session order. A successful send commits the batch. A rejected send discards it. Each peer receives the smallest applicable room share, peer limit and congestion estimate. Control packets consume tokens. A critical fence and its atomic group may borrow one MTU. Normal records that miss the cut accrue priority.

State batches use `0x54`. Bit 23 in each little-endian 24-bit record header selects an inline entity ID, incarnation and spawn generation (20 bytes) in place of the 18-bit slot. Inline slot bits must be zero. Input bundles use `0x4A` even for a single tick. Low-level constants live in `core::wire_tags`.

## 3. Core Ownership & Data Flow

1. **Three-State Separation**:
   - `SimulationState`: full-precision host world + RNG + entity map (never directly overwritten by lossy quantized wire state without going through an explicit reconciliation policy).
   - `ReplicationShadow`: Iris-style flat `[u32]` pre-quantized arena (`&ShadowTable` read-only shared across peers, supporting multi-threaded server packet encoding while staying single-threaded `!Send`-friendly on Wasm).
   - `PresentationState`: remote snapshot interpolation + directional visual correction decay (`DirectionalDecayMultiplier`, velocity-scaled snap cut), strictly isolated from simulation inputs.
2. **Three Mode Correctness Contracts**:
   - **Mode A (`DeterministicRollback`)**: `Replay(ExactCheckpoint[K], SettledTranscript[K..T]) == DirectSim[T]`, liveness via semantic `InputAck` gap repair, verification via `ChecksumBasis` + settled cumulative BLAKE3 prefix, hot-join / foreground recovery via `PortableCheckpoint`.
   - **Mode B (`AuthoritativeState`)**: `Project(MaterializedAuthority[T]) == ServerProjection[T]`, per-scope structural dependency epochs + `ConfirmationCut`, `PeerBaseline.acked_view_mask` preventing view-promotion corruption, sleeping final-state debt queue, and 3-zone reconciliation (`Deadband/Skip` -> `NonDestructiveReconcile` / `Resimulation` -> `PredictiveInterpolate`).
   - **Mode C (`SharedRelayAuthority`)**: Single-owner per-entity/bounded-island authority with monotonic `authority_epoch`, single-owner lock + TTL-decayed collaborator pull vectors, `DeltaT + teleport_epoch` kinematic envelope sentinel, and atomic `TopologyBarrier` failover (`reelback-relay`).
3. **Single History Owner & Transactional Rollback**:
   - `reelback-core` exclusively owns the `SnapshotRing`, slot generations, unified speculative/settled stage-digest forensics (`SettledPrefixLog` + `SettledRollupCheckpoint`), and `VerificationFrontier` (`received` / `materialized` / `reconciled` / `committed`).
   - `execute_reconcile`, `execute_advance`, `apply_portable_checkpoint`, `export_portable_checkpoint`, `AuthoritativeSession` (`execute_authoritative_reconcile`, `execute_authoritative_reconcile_scopes`, `confirm_authoritative_reconciled`, `set_required_scopes`), and `SpectatorSession` bracket every world mutation with balanced external `TelemetrySink::{on_transaction_begin, on_transaction_committed, on_transaction_aborted, on_frontier_committed}` callbacks (keeping `RollbackBackend` and `BaryxSimDriver` 100% pure deterministic), while `SpeculativeEffectReconciler` diffs `ConfirmedEffectQueue` into SnapNet/Unreal-style `Predicted` / `Replaced` / `Canceled` / `Confirmed` presentation events. Mid-plan host failures return typed `AbortDisposition` and fail closed (`Poisoned` / `Halted`) whenever rescue cannot prove host consistency.

## 4. Verification

- **Mechanical Boundaries**: `tools/check_boundaries.py` enforces crate DAG, `#![no_std]`,
  `#![forbid(unsafe_code)]`, banned runtime/ECS dependencies, and zero-panic hygiene.
- **Protocol & Math Oracles**: Per-field bit accounting (`FieldBitStats::total_bits()`),
  delta algebraic closure (`Apply(Base, Delta) == Target`), dyadic `CellCoord` zero-flip
  boundary jitter, wire gate fuzzing (NaN/Inf/subnormals/sphere overflow/lazy fragment OOM), and
  ACK-lane purity.
- **Cross-Arch Determinism, Browser E2E & Fuzzing**:
  - 3-way bit-exact parity (`x86_64 == ARM64 == wasm32-unknown-unknown`) + Wasm32 decode/size budgets (`tools/check_wasm_budget.py`).
  - Real Headless Chromium Dedicated Worker <-> Native QUIC WebTransport six-lane E2E (`tools/browser_wt_e2e.mjs`, 19/19 checks).
  - 6 `cargo-fuzz` / libFuzzer harnesses under `fuzz/` covering wire decoding, compact `0x54` state batches, `BulkReassembler`, `reelback-udp` packets, transport handshakes, and trace decoding.
  - Bandwidth density (`benchmarks/compare`), 64/128 CCU `ServerRoom` tick budget (`reelback-stress`), and real Linux kernel `tc netem` anti-HoL (`hol_bench`).
