# ADR-0005: Three-Domain Entity Identity, Quarantine Lifecycle, and Lag Compensation

- **Status**: Accepted
- **Date**: 2026-12-25

## Context & Decision Drivers
- Mixing global entity identity with per-peer visibility epochs corrupts shared shadows and breaks
  historical authority checks when late inputs arrive for pre-transfer ticks.
- Immediately despawning an entity on AOI exit crashes rollback hosts that require retained
  checkpoint entities to remain alive (e.g., Nara `RollbackCheckpoint::validate_entities()`), while
  leaving exited moving entities collidable as frozen shells creates phantom solid walls.
- Rewinding only target hitboxes while leaving dynamic occluders on the live timeline causes
  "shot through closed door" hits; whole-window temporal union AABBs explode 100–1000x for fast
  vehicles, and narrowing 100 km ray origins to `f32` causes millimeter-scale miss errors.

## Decision Outcome
1. **Three Scoped Identity Domains**:
   - Global `EntityKey { network_id: NonZeroU64, spawn_incarnation: u32 }`.
   - Temporal `AuthorityBinding { entity: EntityKey, owner: PeerId, authority_epoch: u32, effective_tick: BeforeFrame }`.
   - Each peer's `ScopedEntities` tracks the structural `ScopeId`, view and spawn generation.
     `Lane::ReliableOrdered` (Lane 4) assigns a `SessionEntitySlot` with a 14-bit index and 4-bit
     generation. On unreliable state batches (`Lane::UnreliableLatest` `0x54` / `Lane::UnreliableFast` `0x55`),
     bit 23 of each `0x54` record selects an inline entity key and spawn generation if no slot
     is available. Other records in the same datagram keep their slots.
   - Predictive spawning uses a host-owned branch-stable key with deterministic tick-based expiry (never wall-clock timeouts).
2. **AOI Dual-Radius Hysteresis, Island Atomic Scope & Zero-Phantom-Wall Quarantine**:
   - Server AOI applies dual-radius hysteresis (`exit >= 1.25 * enter`) and keeps coupled contact
     islands, parent hierarchies, and `CharacterVirtual` support platforms atomic in scope.
   - On client AOI exit or despawn at `exit_tick`, the host immediately removes live collision
     (e.g., `baryx::set_body_enabled(id, false)`) while retaining the quarantined `BodyId` / ECS
     handle until `exit_tick < VerificationFrontier::committed()` (outside `SnapshotRing`). Rewinds to
     `T <= exit_tick` restore original active state from snapshot cleanly; physical destruction runs
     strictly after commit.
   - Moving-platform characters replicate optional `base_entity: Option<EntityKey>` local poses and
     step topologically after their platform (`world.sync_queries()` before character step).
3. **Side-Effect-Free Swept Lag Compensation**:
   - Server maintains an independent `LagCompRing` decoupled from the live physics world (never
     mutating live BVH or sharing mutable Vehicle/Ragdoll extension pointers).
   - Dynamic hitboxes, dynamic occluders (doors/platforms/vehicles), and articulated links are
     rewound onto the same target timeline, clamped by RTT-verified `max_rewind_ms` (140–250 ms),
     and queried via lazy per-interval swept `[T, T+1]` `Bvh4` lag-comp rings (`LagCompRing2d` /
     `LagCompRing3d`) with `f64` ray-origin rebasing.
   - Articulated/skeletal hitbox sampling uses wall-clock stride `<= 33 ms` plus mandatory keyframes
     on posture/melee state transitions. Host-side hit validation supports Favor-the-Defender
     overrides.

## Consequences & Trade-offs
- **Gains**: Zero ABA entity corruption, zero phantom roadblocks on AOI exit, 100% compatibility
  with Nara checkpoint entity validation, compact wire headers, and lossless 100 km hitscan checks.
- **Costs**: Quarantine retains disabled handles for one rollback window (~0.5–1.0 s), and Mode B
  servers allocate a compact `LagCompRing` separate from live physics state.

## Considered Options
- **Three-domain identity + immediate disable Quarantine + swept `[T, T+1]` BVH (Chosen)**:
  Solves ABA, phantom walls, Nara validation, and 100 km ray precision simultaneously.
- **Frozen collidable Dormant Shells for 0.5–1.0 s**: Rejected because exited moving vehicles/doors
  block live paths as invisible walls.
- **Whole-window Temporal Union AABB (250 ms) + fixed 4-tick articulation stride**: Rejected because
  fast vehicles inflate union AABBs 100–1000x and 4 ticks at 60 Hz (67 ms) introduces severe
  crouch-peek and melee chord errors.
