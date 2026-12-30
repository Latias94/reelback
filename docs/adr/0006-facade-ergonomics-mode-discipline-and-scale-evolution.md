# ADR-0006: Facade Ergonomics, Mode Selection Discipline, and Large-World Evolution

- **Status**: Accepted
- **Date**: 2026-12-25

## Context & Decision Drivers
- Exposing all low-level microkernel primitives (three-domain identity, four-stage frontiers,
  three-loop clocks, two-tier shadow history, scoped confirmation cuts, rescue slots, quarantine)
  directly as the primary user API creates heavy cognitive load for game teams integrating `reelback`
  into engines such as Nara.
- Verifying isolated kernel building blocks in unit tests does not automatically prove seam
  correctness across end-to-end wire framing, handshake parity, Lane 2 slot lifecycle vs Lane 0
  packet races, and bandwidth-budgeted Mode B splitting.
- While `baryx` + `verim` achieves cross-ISA bit-exact physics determinism, whole-game Mode A
  determinism carries nonlinear maintenance costs as gameplay logic grows (any stray `HashMap`,
  non-deterministic float, ECS iteration order, or unregistered `WorldExtension` causes desync).
- M1's per-entry history slot vectors in `ShadowTable` are fast and simple for room-scale games
  (dozens to a few thousand entities), whereas 10k+ entity large worlds eventually require contiguous
  slab storage without breaking downstream callers.
- Deterministic `SimNet` tests catch protocol/state-machine regressions reliably, but real-world
  transport pathologies (Safari WebTransport stream limits, Wasm background-tab 1 Hz throttling,
  mobile Wi-Fi/4G handovers, path-MTU blackholes) only materialize on real M2 transport stacks.

## Decision Outcome
1. **Preset-First Facade Encapsulation**:
   - `ArenaRollbackPreset` validates rollback history, clock dilation and input delay together.
     `AuthoritativePreset` supplies the server AOI and egress policy, plus client prediction,
     reconciliation, clock and input redundancy. The host controls quarantine reclamation.
     The `relay` feature exposes `reelback_relay::RelayConfig` (`RelayConfig::cooperative()`) for Mode C.
   - Power users and engine integrators retain direct access to `reelback::core` and
     `reelback::wire` primitives without forcing gameplay code to hand-assemble them.
2. **End-to-End Orchestration & Seam Verification**:
   - Every milestone MUST validate complete multi-node wire sessions (handshake `SchemaFingerprint`
     and physics capacity checks, `Lane::ReliableOrdered` `SessionEntitySlot` allocation vs
     `Lane::UnreliableLatest` / `Lane::UnreliableFast` arrival ordering,
     Mode A `InputAck` gap-repair + `PortableCheckpoint` hot-join, and Mode B bandwidth-budgeted
     multi-part `ConfirmationCut` emission) over `TransportDriver` rather than relying solely on
     isolated module unit tests.
3. **Production Mode Selection Discipline**:
   - **Mode B (`AuthoritativeState` + Tier-3 `NonDestructiveReconcile`)** is the default
     recommended production contract for general action, shooter, co-op PVE, and large-world games.
   - **Mode A (`DeterministicRollback`)** is scoped to bounded rooms (fighting, sports, RTS,
     physics sandboxes) where the host enforces strict whole-simulation determinism discipline
     (canonical `NetworkEntityId` in `user_data`, matching `reserve_capacity_parity`,
     `DeterministicFpGuard`, zero `HashMap`/non-deterministic floats).
   - Keeping physics backends pluggable by capability tier (ADR-0001) hedges physics-engine
     maturity risk while capturing full Tier-3 advantages from `baryx`.
4. **Stable `&ShadowTable` Boundary for Large-World Slab Evolution**:
   - Keep `&ShadowTable` (immutable cross-peer borrow) and opaque generational `HistoryHandle` as
     the stable public replication API.
   - M1 uses per-entry bounded rings (24 dense + 8 strided); when targeting 10k+ entity open-world
     deployments, internal history storage MAY be refactored into contiguous per-schema slab arenas
     with zero public API breakage.
5. **Explicit M2 Real-Transport Readiness Gate**:
   - `reelback-simnet` serves strictly as a deterministic regression oracle and chaos harness.
   - Production ship readiness requires passing M2 real-network stress gates across native QUIC /
     WebTransport (`wtransport`), browser Wasm32 (`allowPooling: false`, Dedicated Worker,
     background-tab 1 Hz foreground resync), and `wss://` `ReliableFallback` under real packet loss
     and MTU blackholes.

## Consequences & Trade-offs
- **Gains**: Lowers integration friction for Nara and external users, prevents "unit tests green,
  end-to-end seams broken" blind spots, steers teams away from misapplying Mode A to sprawling
  gameplay codebases, and guarantees a zero-breakage optimization path for 10k+ entity worlds.
- **Costs**: Requires maintaining thin opinionated preset builders and end-to-end session drivers
  alongside low-level Sans-IO primitives.

## Considered Options
- **Preset-first facade + Mode B default guidance + stable `&ShadowTable` boundary (Chosen)**:
  Balances microkernel ceiling with real-world team ergonomics and incremental optimization.
- **Primitives-only API ("assemble it yourself")**: Rejected because downstream engine teams
  duplicate error-prone glue code and introduce subtle seam bugs.
- **Prematurely building a 10k-entity custom slab allocator in M1**: Rejected because it delays
  end-to-end M1 verification while `&ShadowTable` + `HistoryHandle` already isolates the storage
  implementation cleanly.
