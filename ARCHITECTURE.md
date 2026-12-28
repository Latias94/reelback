# Reelback Architecture Overview

`reelback` is a pure-Rust, engine-agnostic, Sans-IO L5–L6 multiplayer synchronization, rollback,
and state-replication microkernel. Its `#![no_std]` (`#![forbid(unsafe_code)]`) core pairs a
data-driven runtime `SchemaTable` over flat `[u32]` pre-quantized shadow tables with semantic
three-lane transports and transactional rollback, scaling from bit-exact deterministic physics
(`verim` + `baryx`) to server-authoritative cross-play (Native + Wasm32) and shared relay
or cross-language bindings.

## 1. Workspace Dependency DAG (M1 Core + M2–M5 Transports & Host Ergonomics)

Core dependency depth stays `<= 3` inside `reelback` so downstream engines with strict workspace
DAG depth gates (such as Nara's `depth <= 7`) can adopt `reelback` cleanly.

| Depth | Crate | Ownership and dependencies |
| ---: | --- | --- |
| 0 | `reelback-wire` | `#![no_std]` checked `BitWriter`/`BitReader`/`ByteReader`, runtime `SchemaTable` (with compact indices), flat `[u32]` quantized records (`ReplicateShadow`), `blake3` (`pure`) fingerprints, global dyadic `CellPosition`, integer sphere quat gate, `ViewMask`-filtered `EntityRef` extraction, `DecodeBudget`, optional `verim` quantization. |
| 0 | `reelback-derive` | Opt-in procedural `#[derive(Replicate)]` and `#[derive(ReplicateEnum)]` macros (`syn 3`) generating static `ComponentSchema` and zero-panic `ReplicateShadow` codecs for all `FieldKind` variants including enums, fixed arrays `[T; N]` (`1..=64`), and `Option<T>` (`#![no_std]`-compatible output). |
| 1 | `reelback-core` | `#![no_std] + alloc` microkernel: three-domain identity, `BeforeFrame`/`CompletedTick` timelines & 3-loop clock, semantic 3-lane transport & `TransportMux`, single-owner transactional rollback & Mode A `ArenaRoom`, `#![no_std]` `ReplayRecorder`/`ReplayPlayer` (`RBRPLY01`), Iris-style read-only `&ShadowTable`, compact `SessionEntitySlot` (`0x54`) batches, Mode B sliding redundant `PeerInputBuffer` + `ServerInputAck`, AOI parent/`EntityRef` dependency closure & atomic `ReplicationGroup`, host prediction and interpolation (`PredictedEntityController` + `sample_interpolated_batch`), lag-comp traits, `TelemetrySink`. Depends only on `reelback-wire`. |
| 2 | `reelback-simnet` | Deterministic virtual-time network conditioner (`SplitMix64` RNG, latency, jitter, burst/Gilbert-Elliott loss, reorder, duplication, dynamic MTU shrinkage, bandwidth caps, TCP `ReliableFallback` simulation). |
| 2 | `reelback-baryx` | First-party Tier-3 adapter for `baryx` (`baryx-2d`, `baryx-3d`, `baryx-character`, `baryx-vehicle`, `verim`): 0-alloc CoW rollback + `recycle_snapshot`, non-destructive `reconcile_body_state`, `BARYXWLD v1` `PortableCheckpoint`, 6-stage `DeterminismLog` diagnostics, `DeterministicFpGuard`, and swept `[T, T+1]` `Bvh4` lag compensation. |
| 2 | `reelback-relay` | `#![no_std] + alloc` Mode C `RelayAuthorityTable`, `RelayPreset`, `RoomRelayServer` and turnkey `RelayClient<D>` driving any `TransportDriver`: enforces single-owner `AuthorityBinding`, bounded guest contact-island leases, clamped TTL-decayed collaborator pulls, `DeltaT + teleport_epoch` kinematic envelope sentinel, and atomic `TopologyBarrier` failover. |
| 2 | `reelback-steam` | `#![no_std] + alloc` Valve GameNetworkingSockets / Steamworks 3-lane `TransportDriver` (`GnsSocketBackend`, `GnsTransportDriver`, `SteamworksGnsBackend<S>`, `MockGnsBackend`): maps `UnreliableNoDelay`, `Lane 1` bulk, and `Lane 0` ordered control + Steam Auth Session Ticket `AuthHook` with zero proprietary C++ SDK blobs. |
| 2 | `reelback-udp` | `#![no_std] + alloc` Sans-IO pure-Rust AEAD 3-lane UDP transport (stateless BLAKE3 anti-amplification cookie `< 0.58x`, RFC 8439 ChaCha20-Poly1305 AEAD, 64-bit replay window, KCP-style selective ARQ with `1.5x` RTO backoff & fast retransmit after 2 skips on Lanes 1/2, `LaneReceiver` with `BulkReceiver` / `OrderedStreamReceiver`) + opt-in non-blocking `std` socket drivers (`UdpServerDriver` / `UdpClientDriver`, zero `tokio`). |
| 2 | `reelback-webrtc` | Isolated Sans-IO WebRTC (ICE-Lite + DTLS + SCTP) 3-lane `TransportDriver` built on `str0m` (`rust-crypto` feature; zero `tokio`, zero `openssl-sys`, zero `web-sys`): maps `"rb-fast"` (`PartialReliability`), `"rb-bulk"` (`ReliableUnordered`), and `"rb-ordered"` (`AuthHook` + control) with deterministic `Timestamp` time-anchor. |
| 2 | `reelback-driver-tokio` | Shared native Tokio driver queues and runtime integration for WebTransport and WebSocket. |
| 3 | `reelback-webtransport-native` | Isolated native QUIC/WebTransport driver (`wtransport` + `tokio`, `ring`/`rustls`): fixed `2..=4` long-lived multiplexed `ReliableBulk` stream pool, clock-skew-safe `SelfSignedIdentity` (`now - 1h`, `10..=13d`), 14-day dev HTTP/JSON `CertBootstrapServer`, `AuthHook`, zero Double-ARQ. Never pulled into `reelback-core` or root `reelback`. |
| 3 | `reelback-ws` | Isolated native `ws://`/`wss://` `ReliableFallback` driver (`tokio-tungstenite` + pure `rustls`/`webpki-roots`): auto-clamps input redundancy to `1`, sheds stale `is_replaceable_snapshot` frames under `ws_backpressure_bytes`, interoperates via `TransportMux` with QUIC. |
| 2 | `reelback-webtransport-web` | Isolated `#![no_std] + alloc` Wasm32 WebTransport driver + embedded zero-COOP/COEP Dedicated Web Worker (`Transferable` `ArrayBuffer` `postMessage`, `allowPooling: false`, fixed `2..=4` bulk stream pool byte-for-byte compatible with `reelback-webtransport-native`, background-tab keepalive + foreground `HardResync`). |
| 3 | `reelback` | Thin public facade re-exporting `wire`, `core`, `prelude`, `AuthoritativePreset`, `ArenaRollbackPreset`, optional `relay` and `RelayPreset`, and opt-in `derive` / `simnet` / `baryx` adapters. Never pulls `tokio`, `str0m`, or `web-sys`. |

Future cross-language FFI extension crates (kept separate so language/FFI deps never leak into
`reelback-core` or `reelback`):
- `reelback-ffi`, `reelback-gdext`, `reelback-wasm-js`.

## 2. Five Active Extension Seams

1. `TransportDriver` exposes polling, bounded sends, telemetry and disconnects over three semantic lanes.
2. `AuthHook` binds an accepted identity to a transport session.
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
   - **Mode B (`AuthoritativeState`)**: `Project(MaterializedAuthority[T]) == ServerProjection[T]`, per-scope structural dependency epochs + `ConfirmationCut`, `PeerBaseline.acked_view_mask` preventing view-promotion corruption, sleeping final-state debt queue, and 3-zone reconciliation (`Deadband/Skip` -> `NonDestructiveReconcile` / `Resimulation` -> `PredictiveInterpolation`).
   - **Mode C (`SharedRelayAuthority`)**: Single-owner per-entity/bounded-island authority with monotonic `authority_epoch`, single-owner lock + TTL-decayed collaborator pull vectors, `DeltaT + teleport_epoch` kinematic envelope sentinel, and atomic `TopologyBarrier` failover (`reelback-relay`).
3. **Single History Owner & Transactional Rollback**:
   - `reelback-core` exclusively owns the `SnapshotRing`, slot generations, and `VerificationFrontier` (`received` / `materialized` / `reconciled` / `committed`).
   - `execute_reconcile` and `execute_advance` capture an off-ring rescue snapshot and stage history, digests, and pending `ConfirmedEffect`s before committing atomically. Mid-plan host failures return typed `AbortDisposition` and fail closed (`Poisoned` / `Halted`) whenever rescue cannot prove host consistency.

## 4. Verification

- **Mechanical Boundaries**: `tools/check_boundaries.py` enforces crate DAG, `#![no_std]`,
  `#![forbid(unsafe_code)]`, banned runtime/ECS dependencies, and zero-panic hygiene.
- **Protocol & Math Oracles**: Per-field bit accounting (`FieldBitStats::total_bits()`),
  delta algebraic closure (`Apply(Base, Delta) == Target`), dyadic `CellPosition` zero-flip
  boundary jitter, wire gate fuzzing (NaN/Inf/subnormals/sphere overflow/lazy fragment OOM), and
  ACK-lane purity.
- **Cross-Arch Determinism, Browser E2E & Fuzzing**:
  - 3-way bit-exact parity (`x86_64 == ARM64 == wasm32-unknown-unknown`) + Wasm32 decode/size budgets (`tools/check_wasm_budget.py`).
  - Real Headless Chromium Dedicated Worker <-> Native QUIC WebTransport 3-lane E2E (`tools/browser_wt_e2e.mjs`).
  - 6 `cargo-fuzz` / libFuzzer harnesses under `fuzz/` covering wire decoding, compact `0x54` state batches, `BulkReassembler`, `reelback-udp` packets, transport handshakes, and trace decoding.
  - Bandwidth density (`benchmarks/compare`), 64/128 CCU `ServerRoom` tick budget (`reelback-stress`), and real Linux kernel `tc netem` 3-lane anti-HoL (`hol_bench`).
