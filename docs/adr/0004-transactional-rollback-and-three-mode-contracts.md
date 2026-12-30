# ADR-0004: Single-Owner History, Transactional Rollback, and Three-Mode Correctness Contracts

- **Status**: Accepted
- **Date**: 2026-12-25

## Context & Decision Drivers
- Dual history ownership between a networking session and a physics snapshot ring causes branch
  mismatch and CoW page-pool exhaustion when slots are evicted outside the backend's recycler.
- If a multi-step rollback fails mid-replay after mutating the host world and truncating history,
  naive `abort()` leaves the session and host permanently split-brained.
- Conflating Mode A (bit-exact deterministic inputs), Mode B (lossy quantized server projection),
  and Mode C (zero-physics relay) under one invariant breaks resting physics stacks, freezes worlds
  on global `required_update_rev` loss, or silently drops fields on `SendView` promotion.

## Decision Outcome
1. **Single History Owner & Typed Frame Phases**:
   - `reelback-core` exclusively owns the `SnapshotRing`, slot generations, and frontiers; the host
     owns the live world.
   - Distinct types `BeforeFrame(u64)` (state immediately before applying input `F`) and
     `CompletedTick(u64)` (state after stepping `F`) eliminate off-by-one ambiguity across inputs,
     checkpoints, and digests.
   - `RollbackBackend` drops `Default` and exposes fallible `tick() -> Result<BeforeFrame, E>`,
     `capture(&mut self, slot: &mut Option<Self::Snapshot>)`, `restore(&mut self, snap: &Self::Snapshot)`,
     and `recycle_slot(&mut self, slot: &mut Option<Self::Snapshot>)`.
2. **Atomic Transactional Rollback (`execute_reconcile` & `execute_advance`)**:
   - Before restoring historical frame `F`, the transaction captures an off-ring `pre_plan_rescue`
     snapshot and writes replay captures, digests, and pending `ConfirmedEffect`s into staging
     buffers; ring truncation and frontier publication occur atomically on commit.
   - Mid-replay errors attempt restoration from `pre_plan_rescue` and return typed
     `AbortDisposition::{CleanPreMutation, RescuedToPrePlan, WorldMutated { live_tick }}`. Any
     unrescued mutation forces the session fail-closed into `Poisoned` / `Resynchronizing` / `Halted`.
   - `execute_reconcile()` operates independently of `execute_advance()`, reconciling late inputs or
     corrections even while paused or at max prediction depth.
   - Reachability invariant `restore_frame <= first_incorrect_frame` with complete input coverage is
     enforced fail-closed; violations never advance `committed`.
3. **Three Explicit Mode Correctness Contracts**:
   - **Mode A (`DeterministicRollback`)**: `Replay(ExactCheckpoint[K], SettledTranscript[K..T]) == DirectSim[T]`.
     Liveness guaranteed by semantic `InputAck { membership_epoch, contiguous_through, selective_bitmap }`
     with gap-repair timers; verification uses `ChecksumBasis` + cumulative settled BLAKE3 prefix;
     hot-join and hard recovery use `PortableCheckpoint` (such as `BARYXWLD v1`) + bridge inputs.
   - **Mode B (`AuthoritativeState`)**: `Project(MaterializedAuthority[T]) == ServerProjection[T]`
     and local replay repeatability. Uses per-scope structural dependency epochs (never a single
     world-global revision). `bump_scope_epoch` waits only for unsent lifecycle commands in that scope. An explicit `ConfirmationCut` separates baseline `StateAck` from
     prediction-scope completeness. `PeerBaseline.acked_view_mask` forces `Absolute` on newly
     exposed fields. Other guarantees include two-tier sparse shared history (`&ShadowTable` read-only across peers), a
     per-peer sleeping final-state debt queue, and 3-zone reconciliation (`Deadband/Skip` zero physics
     writes -> `NonDestructiveReconcile` / `Resimulation` -> `PredictiveInterpolate` for awake
     non-owned props) with presentation-only `DirectionalDecayMultiplier` and Mode B `decay_analog_input_mode_b`.
   - **Mode C (`SharedRelayAuthority`, M3+)**: `AcceptedState(entity, tick)` belongs to one valid
     `AuthorityBinding` (`authority_epoch`). Scoped to single-owner lock + TTL-decayed clamped
     collaborator pull vectors, one-way release to `SessionOwner`, bounded guest island contagion,
     atomic reconnect topology barrier, and `DeltaT` + `teleport_epoch` kinematic envelope checks.
4. **Decoupled Three-Loop Clock Control**:
   - Separates RTT/jitter estimation, bounded slew-rate-limited time dilation (sign-flip resets
     consecutive streak), and slow hysteresis-gated discrete input delay with atomic filler emission.

## Consequences & Trade-offs
- **Gains**: Zero split-brain on host errors, zero resting-stack thrashing on `baryx`, zero
  world-wide HOL freezes on distant spawns, provable Mode A liveness under finite burst loss, and
  parallel server packet encoding over `&ShadowTable`.
- **Costs**: Reserving one extra off-ring rescue slot and staging replay metadata adds modest
  memory overhead in exchange for strict transactional soundness.

## Considered Options
- **Kernel-owned ring + `pre_plan_rescue` + 3 distinct mode contracts (Chosen)**: Makes invariants
  mechanically testable via fault-injection oracles.
- **Unprotected `plan/commit/abort` without rescue slot**: Rejected because mid-replay failure
  leaves host worlds stranded on truncated branches.
- **Single world-global `required_update_rev`**: Rejected because one dropped distant spawn freezes
  unrelated predicted entities and `StateAck` progression.
