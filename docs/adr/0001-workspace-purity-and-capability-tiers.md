# ADR-0001: Workspace DAG, `#![no_std]` Purity, and Capability-Tier Extensibility

- **Status**: Accepted
- **Date**: 2026-12-25

## Context & Decision Drivers
- Engine-locked networking stacks (`lightyear`, `bevy_replicon`, Unity DOTS Netcode) cannot be reused
  outside their host ECS and incur perpetual engine-upgrade churn.
- Downstream hosts such as Nara enforce strict CI rules: shipping and `wasm32-unknown-unknown`
  network graphs must stay free of `web-sys`, `wgpu`, `winit`, and unnecessary async runtimes, and
  total workspace dependency DAG depth must stay `<= 7`.
- Different physics engines expose very different rollback/reconciliation internals; forcing
  black-box engines into uniform hard-rollback guarantees causes island/broadphase crashes.

## Decision Outcome
1. **Lean 5-Crate M1 Core DAG (Core Depth `<= 2`)**:
   - `reelback-wire` (depth 0): `#![no_std]`, allocation-free core bit codec, optional `verim`.
   - `reelback-core` (depth 1): `#![no_std] + alloc`, Sans-IO kernel depending solely on `reelback-wire`.
   - `reelback-simnet` (depth 2): deterministic virtual-time network conditioner.
   - `reelback-baryx` (depth 2): optional first-party Tier-3 adapter for `baryx` + `verim`.
   - `reelback` (depth 3): thin facade crate re-exporting core and opt-in pure-Rust adapters.
2. **Strict Core Purity**:
   - All five M1 crates declare `#![no_std]` and `#![forbid(unsafe_code)]`, and deny library
     `unwrap`, `expect`, `panic`, and unchecked `indexing_slicing`.
   - Core traits omit `Send + Sync`, `Clone`, `Default`, and `Serialize` bounds on host worlds and
     local checkpoints so single-threaded Wasm hosts and closure/CoW checkpoints integrate directly.
   - OS/async/browser/platform drivers (`webtransport-native`, `webtransport-web`, `ws`, `steam`,
     `webrtc`) live in separate externalized crates rather than optional features on `reelback-core`
     or `reelback`.
3. **Six Orthogonal Seams & Three-Tier Physics Extensibility**:
   - Extension points are strictly `TransportDriver`, `AuthHook`, `InterestEvaluator`,
     `ReplicationBridge`/`RollbackBackend` (+ optional Tier-3 traits), `LagCompBackend`/`LagCompVetoPolicy`,
     and `TelemetrySink`.
   - Physics engines plug in by capability tier: *Tier 1* (`ReplicationBridge`: Mode B
     `PredictiveInterpolation` + Mode C), *Tier 2* (+ `RollbackBackend`: local hard rollback),
     *Tier 3* (+ `NonDestructiveReconcile`, `PortableCheckpoint`, `DeterminismDiagnostics`: unlocked
     by `baryx` + `verim` and open to any future engine implementing the same traits).

## Consequences & Trade-offs
- **Gains**: Clean compilation on `wasm32-unknown-unknown --no-default-features`, zero transitive
  `web-sys`/`tokio` bleed into downstream engines, honest physics guarantees without black-box hacks,
  and fast incremental builds.
- **Costs**: Host engines write a thin adapter layer rather than relying on invasive ECS macros;
  `reelback-core` enforces internal module boundaries via visibility rules until external consumers
  justify further crate splitting.

## Considered Options
- **5-crate core DAG + isolated transport/engine crates (Chosen)**: Preserves `DAG depth <= 7` for
  downstream consumers and eliminates feature-unification leaks on `--all-features`.
- **16-crate upfront split**: Rejected because deep internal DAGs crowd downstream depth budgets and
  freeze unstable internal interfaces too early.
- **Monolithic single crate with Cargo features for `web-sys`/`tokio`**: Rejected because Cargo
  feature unification under `--all-features` leaks browser/async dependencies into host CI checks.
