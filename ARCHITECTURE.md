# Reelback Architecture Overview

`reelback` is a pure-Rust, engine-agnostic, Sans-IO L5–L6 multiplayer synchronization, rollback,
and state-replication microkernel. Its `#![no_std]` (`#![forbid(unsafe_code)]`) core pairs a
data-driven runtime `SchemaTable` over flat `[u32]` pre-quantized shadow tables with semantic
three-lane transports and transactional rollback, scaling from bit-exact deterministic physics
(`verim` + `baryx`) to server-authoritative cross-play (Native + Wasm32) and future shared-relay
or cross-language bindings.

## 1. Workspace Dependency DAG (M1 Core + M2–M5 Transports & Host Ergonomics)

Core dependency depth stays `<= 2` inside `reelback` so downstream engines with strict workspace
DAG depth gates (such as Nara's `depth <= 7`) can adopt `reelback` cleanly.

| Depth | Crate | Ownership and dependencies |
| ---: | --- | --- |
| 0 | `reelback-wire` | `#![no_std]` checked `BitWriter`/`BitReader`/`BitMeasure`, runtime `SchemaTable` (with compact indices), flat `[u32]` quantized records (`ReplicateShadow`), `blake3` (`pure`) fingerprints, global dyadic `CellPosition`, integer sphere quat gate, `ViewMask`-filtered `EntityRef` extraction, `DecodeBudget`, optional `verim` quantization. |
| 0 | `reelback-derive` | Opt-in procedural `#[derive(Replicate)]` and `#[derive(ReplicateEnum)]` macros (`syn 3`) generating static `ComponentSchema` and zero-panic `ReplicateShadow` codecs for all `FieldKind` variants including enums, fixed arrays `[T; N]` (`1..=64`), and `Option<T>` (`#![no_std]`-compatible output). |
| 1 | `reelback-core` | `#![no_std] + alloc` microkernel: three-domain identity, `BeforeFrame`/`CompletedTick` timelines & 3-loop clock, semantic 3-lane transport & `TransportMux`, single-owner transactional rollback & Mode A `ArenaRoom`, `#![no_std]` `ReplayRecorder`/`ReplayPlayer` (`RBRPLY01`), Iris-style read-only `&ShadowTable`, compact `SessionEntitySlot` (`0x54`) batches, Mode B sliding redundant `PeerInputBuffer` + `ServerInputAck`, AOI parent/`EntityRef` dependency closure & atomic `ReplicationGroup`, `SyncTier` (`PredictedEntityController` + `sample_interpolated_batch`), Mode C `RelayAuthorityTable` & `TopologyBarrier`, lag-comp traits, `TelemetrySink`. Depends only on `reelback-wire`. |
| 2 | `reelback-simnet` | Deterministic virtual-time network conditioner (`SplitMix64` RNG, latency, jitter, burst/Gilbert-Elliott loss, reorder, duplication, dynamic MTU shrinkage, bandwidth caps, TCP `ReliableFallback` simulation). |
| 2 | `reelback-baryx` | First-party Tier-3 adapter for `baryx` (`baryx-2d`, `baryx-3d`, `baryx-character`, `baryx-vehicle`, `verim`): 0-alloc CoW rollback + `recycle_snapshot`, non-destructive `reconcile_body_state`, `BARYXWLD v1` `PortableCheckpoint`, 6-stage `DeterminismLog` diagnostics, `DeterministicFpGuard`, and swept `[T, T+1]` `Bvh4` lag compensation. |
| 2 | `reelback-relay` | `#![no_std] + alloc` zero-physics Mode C `RoomRelayServer` and turnkey `RelayClient<D>` driving any `TransportDriver`: enforces single-owner `AuthorityBinding`, bounded guest contact-island leases, clamped TTL-decayed collaborator pulls, `DeltaT + teleport_epoch` kinematic envelope sentinel, and atomic `TopologyBarrier` failover. |
| 2 | `reelback-steam` | `#![no_std] + alloc` Valve GameNetworkingSockets / Steamworks 3-lane `TransportDriver` (`GnsSocketBackend`, `GnsTransportDriver`, `SteamworksGnsBackend<S>`, `MockGnsBackend`): maps `UnreliableNoDelay`, `Lane 1` bulk, and `Lane 0` ordered control + Steam Auth Session Ticket `AuthHook` with zero proprietary C++ SDK blobs. |
| 2 | `reelback-udp` | `#![no_std] + alloc` Sans-IO pure-Rust AEAD 3-lane UDP transport (stateless BLAKE3 anti-amplification cookie `< 0.58x`, RFC 8439 ChaCha20-Poly1305 AEAD, 64-bit replay window, KCP-style selective ARQ with `1.5x` RTO backoff & fast retransmit after 2 skips on Lanes 1/2, `LazyFragmentPool`) + opt-in non-blocking `std` socket drivers (`UdpServerDriver` / `UdpClientDriver`, zero `tokio`). |
| 2 | `reelback-webrtc` | Isolated Sans-IO WebRTC (ICE-Lite + DTLS + SCTP) 3-lane `TransportDriver` built on `str0m` (`rust-crypto` feature; zero `tokio`, zero `openssl-sys`, zero `web-sys`): maps `"rb-fast"` (`PartialReliability`), `"rb-bulk"` (`ReliableUnordered`), and `"rb-ordered"` (`AuthHook` + control) with deterministic `Timestamp` time-anchor. |
| 2 | `reelback-webtransport-native` | Isolated native QUIC/WebTransport driver (`wtransport` + `tokio`, `ring`/`rustls`): fixed `2..=4` long-lived multiplexed `ReliableBulk` stream pool, clock-skew-safe `SelfSignedIdentity` (`now - 1h`, `10..=13d`), 14-day dev HTTP/JSON `CertBootstrapServer`, `AuthHook`, zero Double-ARQ. Never pulled into `reelback-core` or root `reelback`. |
| 2 | `reelback-ws` | Isolated native `ws://`/`wss://` `ReliableFallback` driver (`tokio-tungstenite` + pure `rustls`/`webpki-roots`): auto-clamps input redundancy to `1`, sheds stale `is_replaceable_snapshot` frames under `ws_backpressure_bytes`, interoperates via `TransportMux` with QUIC. |
| 2 | `reelback-webtransport-web` | Isolated `#![no_std] + alloc` Wasm32 WebTransport driver + embedded zero-COOP/COEP Dedicated Web Worker (`Transferable` `ArrayBuffer` `postMessage`, `allowPooling: false`, fixed `2..=4` bulk stream pool byte-for-byte compatible with `reelback-webtransport-native`, background-tab keepalive + foreground `HardResync`). |
| 3 | `reelback` | Thin public facade re-exporting `wire`, `core`, `RoomPreset`/`RelayPreset`, and opt-in `derive` / `simnet` / `baryx` adapters. Never pulls `tokio`, `str0m`, or `web-sys`. |

Future cross-language FFI extension crates (kept separate so language/FFI deps never leak into
`reelback-core` or `reelback`):
- `reelback-ffi`, `reelback-gdext`, `reelback-wasm-js`.

## 2. Six Orthogonal Extension Seams

1. **`TransportDriver`**: Sans-IO message-level interface over three semantic lanes
   (`UnreliableFast`, `ReliableBulk`, `ReliableOrdered`), ownership-preserving
   `try_send -> Result<(), RejectedMessage>`, dynamic `PayloadLimits`, and `TransportTelemetry`
   (including `Longest Consecutive Lost Packet Run`).
2. **`AuthHook`**: Opaque `auth_payload: &[u8]` validation at handshake (Steam Ticket, EOS, JWT,
   or custom match token).
3. **`InterestEvaluator`**: Pluggable AOI / relevance policy (full-room, dual-radius hysteresis,
   contact-island atomic groups, spatial hash grids for large worlds).
4. **Capability-Tiered Simulation & Physics Backend**:
   - *Tier 1*: `ReplicationBridge` (any physics engine or logic-only sim: Mode B `PredictiveInterpolation` + Mode C).
   - *Tier 2*: + `RollbackBackend` (host snapshot `capture`/`restore`/`recycle_slot` for Mode A/B hard rollback).
   - *Tier 3*: + optional `NonDestructiveReconcile`, `PortableCheckpoint`, and `DeterminismDiagnostics` (unlocked natively by `baryx` + `verim`, open to any physics engine implementing the same traits).
5. **`LagCompBackend` & `LagCompVetoPolicy`**: Side-effect-free historical hitbox/occluder queries
   with RTT-clamped lookback and optional Favor-the-Defender veto hooks.
6. **`TelemetrySink`**: Zero-cost observability hook feeding NetDbg timelines, bit budgets, wake
   counters, and 6-stage desync bisect reports.

## 3. Core Ownership & Data Flow

1. **Three-State Separation**:
   - `SimulationState`: full-precision host world + RNG + entity map (never directly overwritten by lossy quantized wire state without going through an explicit reconciliation policy).
   - `ReplicationShadow`: Iris-style flat `[u32]` pre-quantized arena (`&ShadowTable` read-only shared across peers, supporting future multi-threaded server packet encoding while staying single-threaded `!Send`-friendly on Wasm).
   - `PresentationState`: remote snapshot interpolation + directional visual correction decay (`DirectionalDecayMultiplier`, velocity-scaled snap cut), strictly isolated from simulation inputs.
2. **Three Mode Correctness Contracts**:
   - **Mode A (`DeterministicRollback`)**: `Replay(ExactCheckpoint[K], SettledTranscript[K..T]) == DirectSim[T]`, liveness via semantic `InputAck` gap repair, verification via `ChecksumBasis` + settled cumulative BLAKE3 prefix, hot-join / foreground recovery via `PortableCheckpoint`.
   - **Mode B (`AuthoritativeState`)**: `Project(MaterializedAuthority[T]) == ServerProjection[T]`, per-scope structural dependency epochs + `ConfirmationCut`, `PeerBaseline.acked_view_mask` preventing view-promotion corruption, sleeping final-state debt queue, and 3-zone reconciliation (`Deadband/Skip` -> `NonDestructiveReconcile` / `Resimulation` -> `PredictiveInterpolation`).
   - **Mode C (`SharedRelayAuthority`)**: Single-owner per-entity/bounded-island authority with monotonic `authority_epoch`, single-owner lock + TTL-decayed collaborator pull vectors, `DeltaT + teleport_epoch` kinematic envelope sentinel, and atomic `TopologyBarrier` failover (`reelback-core::relay` + `reelback-relay`).
3. **Single History Owner & Transactional Rollback**:
   - `reelback-core` exclusively owns the `SnapshotRing`, slot generations, and `VerificationFrontier` (`received` / `materialized` / `reconciled` / `committed`).
   - `execute_plan` captures an off-ring `pre_plan_rescue` slot and stages replay history, digests, and pending `ConfirmedEffect`s before committing atomically; mid-plan host failures return typed `AbortDisposition` and fail closed (`Poisoned` / `Halted`) whenever rescue cannot prove host consistency.

## 4. Verification

- **Mechanical Boundaries**: `tools/check_boundaries.py` enforces crate DAG, `#![no_std]`,
  `#![forbid(unsafe_code)]`, banned runtime/ECS dependencies, and zero-panic hygiene.
- **Protocol & Math Oracles**: Bit-measure exactness (`BitMeasure(offset) == written_bits`),
  delta algebraic closure (`Apply(Base, Delta) == Target`), dyadic `CellPosition` zero-flip
  boundary jitter, wire gate fuzzing (NaN/Inf/subnormals/sphere overflow/lazy fragment OOM), and
  ACK-lane purity.
- **Cross-Arch Determinism, Browser E2E & Fuzzing**:
  - 3-way bit-exact parity (`x86_64 == ARM64 == wasm32-unknown-unknown`) + Wasm32 decode/size budgets (`tools/check_wasm_budget.py`).
  - Real Headless Chromium Dedicated Worker <-> Native QUIC WebTransport 3-lane E2E (`tools/browser_wt_e2e.mjs`).
  - 5 `cargo-fuzz` / libFuzzer harnesses under `fuzz/` covering wire decode, compact `0x54` state batches, `LazyFragmentPool`, `reelback-udp` packets, and transport handshakes.
  - Bandwidth density (`benchmarks/compare`), 64/128 CCU `ServerRoom` tick budget (`reelback-stress`), and real Linux kernel `tc netem` 3-lane anti-HoL (`hol_bench`).
