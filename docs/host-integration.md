# Host Engine Integration Best Practices

> **Languages**: **English** | [简体中文 (docs/host-integration.zh-CN.md)](https://github.com/Latias94/reelback/blob/main/docs/host-integration.zh-CN.md)

Engineering guide for integrating Reelback (`reelback`, `reelback-core`, `reelback-wire`, and
opt-in transport or physics crates) into a custom Rust game engine, ECS schedule, Listen-Server,
or Native + Browser Wasm32 cross-play stack.

## Choosing a Synchronization Mode

Pick one primary mode per room using a validated preset before writing host glue:

| Mode | Preset Entry | Best For | Authoritative Truth |
| --- | --- | --- | --- |
| **Mode B — Authoritative State** *(default)* | `AuthoritativePreset::authoritative_action` | Action RPG, shooters, physics sandboxes, co-op, 2–128p cross-play | Dedicated or Listen-Server `ServerRoom` + `&ShadowTable`; local player predicts & reconciles while remote entities interpolate. |
| **Mode A — Deterministic Rollback** | `ArenaRollbackPreset::try_arena_rollback` | 2–8p fighting, sports, RTS, bit-exact `baryx` arenas | Shared deterministic `ArenaRoom` / `DeterministicSession` + `InputAck` gap repair + BLAKE3 settled-prefix verification. |
| **Mode C — Shared Relay Authority** | `RelayConfig::cooperative` | Low-cost co-op physics party games (`reelback-relay`) | Zero-physics `RoomRelayServer` arbitrating single-owner leases, collaborator pulls, properties, events, and `TopologyBarrier` failover. |

- **Default to Mode B unless gameplay strictly requires whole-world bit-exact lockstep**: Mode B
  tolerates cross-ISA float drift outside a short prediction window, scales cleanly with spatial
  AOI and late-join, and mixes predicted local actors with interpolated remote actors in one room.
- **Always call `validate()?` after editing a preset**:
  - **Mode B (`AuthoritativePreset`)**: call `preset.validate()?`, then build rooms via
    `preset.server_room_config()` and `preset.client_room_config()`. Validation checks cross-field
    invariants across `RollbackConfig`, `ClockDilationConfig`, `DualRadiusInterest`
    (`exit_radius >= 1.25 * enter_radius`), and `ReconcileThresholds`.
  - **Mode A (`ArenaRollbackPreset`)**: call `preset.validate()?`, then build room configs via
    `preset.room_config(tick_duration_us)`. Validation checks `RollbackConfig`,
    `ClockDilationConfig`, and `InputDelayConfig`.
  - **Mode C (`RelayConfig::cooperative()`)**: enable the `relay` feature and call
    `config.validate()?` before constructing `RoomRelayServer`.

## Canonical Fixed-Tick Architecture

Keep Reelback strictly divided across three state spaces:

1. **Simulation state** (host world, ECS, physics, RNG): advances only on fixed ticks (`dt = 1/60s`)
   and is never directly overwritten by lossy wire payloads without an explicit reconciliation step.
2. **Replication shadow** (`&ShadowTable`): flat pre-quantized `[u32]` records quantized once per
   dirty entity and shared read-only across all peers.
3. **Presentation state** (`ClientPresentation`, `SampleHistory<T>`, `PresentationSmoother`):
   updated on the variable-rate render step and strictly isolated from simulation inputs.

```text
Authoritative Server / Listen-Server Host (fixed tick T):
  1. room.poll(now, budget, &mut server_events)
     - Admit new sessions (they start in PeerStage::Loading — zero state sent yet)
     - Verify unified ProtocolManifest fingerprint on ClientInGame -> PeerStage::InGame
     - Consume ClientInputReceived, AppMessageReceived (RPCs / bulk),
       Lane::UnreliableFast ACKs, and Lane::ReliableOrdered ScopeAck
     - Kick misbehaving or idle peers immediately via room.disconnect_peer(session, reason)
  2. Step authoritative gameplay & physics simulation (tick T)
  3. Export dirty components into ShadowTable:
     - Typed: room.upsert_replicated(entity, actor, CompletedTick(T), &component, is_sleeping)?
     - Raw:   room.upsert_component(entity, comp_id, CompletedTick(T), &words, is_sleeping)?
     - Destroyed entities: room.despawn_entity(entity)
  4. Send host RPCs (Lane::ReliableOrdered / ReliableOrderedGameplay / ReliableUnordered)
     or hot-join checkpoints (Lane::ReliableBulk) via send_app_message / send_typed_app_message
  5. room.broadcast_tick(CompletedTick(T), now, |session, peer, visible, candidates| { ... }, &mut telemetry)?
     - Reconciles ScopedEntities (fair round-robin, chunked within max_reliable_message)
     - Packs highest-priority dirty deltas within each peer's dynamic MTU & egress token bucket
     - Commits SentBatchRing & clears priority debt ONLY when transport try_send succeeds

Client (Local Host Peer 0 or Remote Native / Wasm32 Client):
  1. client.poll_with(now, budget, |ev| { ... })   // or buffered client.poll(...)
     - On Connected -> load level assets -> call client.signal_in_game()?
     - Wait for InGameConfirmed (PeerStage::InGame) before sending inputs or app RPCs
     - Handle AppMessageReceived (reliable RPCs / Lane::ReliableBulk hot-join checkpoints)
     - Handle EntitySpawned / EntityDespawned (guaranteed Spawn before ComponentUpdated)
     - On ComponentUpdated { entity, component, words, view, tick, .. }:
       - Typed partial-view merge: if let Some(res) = ev.apply_component(actor, &mut comp) { res? }
       - Or schema-bound projection: if let Some(proj) = ev.projection() { proj.apply(actor, &mut target)?; }
       - Owned / predicted entity -> feed PredictedClientRoom / AuthoritativeSession
       - Remote entity            -> push InterpTransformSample into presentation.interpolation_mut()
  2. Adjust local tick cadence via client.update_clock_dilation(local_tick, tick_dt_us) (±2% permille)
  3. Sample local input -> client.send_input(CompletedTick(tick), &encoded_input)?
  4. Periodically probe RTT -> client.send_clock_ping(now)?
  5. Render phase (variable Hz, presentation-only):
     - Advance render_time = presentation.advance_from_room(&client, dt_us, tick_duration_us)
     - Query presentation.interpolation().sample(entity, render_time, dt_secs)
       (or presentation.sample_interpolated_batch(...) / generic SampleHistory<T>)
     - Apply presentation.smoother_mut(entity).step_visual(render_dt, vel) to predicted entities
```

- **Never bypass the readiness fence (`Loading -> Entering -> InGame`)**: `ServerRoom` sends zero
  spawns, snapshots, or app messages until `signal_in_game()` passes `ProtocolManifest` verification;
  incompatible builds are frozen and disconnected fail-closed with
  `DisconnectReason::AuthRejected(AuthRejectReason::SchemaMismatch)`.
- **Prefer `ClientRoom::poll_with` for zero-copy, race-free bursts**: `poll_with` borrows
  `ClientEventRef::ComponentUpdated { words, .. }` inline with zero per-event heap allocation and
  zero risk of 32-slot baseline ring overwrites or despawn/reset races during multi-packet bursts.
  When using buffered `client.poll(...)`, always pair `words` and `tick` from the same event.

## Typed Schemas, Listen-Server Rooms & App RPCs

- **Derive wire codecs cleanly**: `#[derive(Replicate)]` and `#[derive(ReplicateEnum)]` generate
  zero-panic `#![no_std]` `ComponentSchema` + `ReplicateShadow` implementations supporting quantized
  vectors (`dyadic_vec2/3`, `fixed_vec2/3`, `quat`), `#[reelback(skip)]` (with optional
  `default = "..."`), BLAKE3 variant-hashed enums (`#[reelback(enum_u32)]`), and fixed arrays
  `[T; N]` (`1..=64`) or `Option<T>` on any scalar field codec.
- **Keep the `TypedComponent<T>` handle**: `let actor = schemas.register_replicated::<T>()?;` works
  directly with `upsert_replicated`, `PriorityCandidate::typed`, `ev.apply_component`,
  `decode_latest_replicated`, and `apply_replicated_at_rev`. Bind custom partial-view projections via
  `ComponentProjection::from_schema`, and fingerprint components, gameplay events, and spawn layouts
  together in `ProtocolManifest`.
- **Unify local and remote players via `TransportMux`**: Mount `InMemoryServerDriver` for Listen-Server
  Host Player 0 alongside native QUIC, UDP, WebRTC, WebSocket, or Steam SDR drivers using
  `mux.mount(driver) -> DriverKey<D>` (retaining typed `driver` / `driver_mut` access and
  `register_outbound_session_for`). Send raw host messages via `send_app_message` /
  `broadcast_app_message` or typed `AppMessage` values via `send_typed_app_message` /
  `broadcast_typed_app_message`.

The snippet below uses a closure `AuthHook` for one local peer; in production, validate session
tokens and assign a unique `PeerId` per connection, routing updates by `EntityKey` before calling
`ev.apply_component`:

```rust
use reelback::prelude::*;
use reelback::wire::q_abs_from_f64;

#[derive(Debug, Default, PartialEq, Replicate)]
#[reelback(name = "ActorState", version = 1, crate_path = "::reelback::wire")]
struct ActorState {
    #[reelback(
        dyadic_i64(frac_bits = 10, cell_bits = 18, cell_min = -512, cell_max = 511),
        view = "public",
        residual_bits = 12
    )]
    px: i64,
    #[reelback(
        dyadic_i64(frac_bits = 10, cell_bits = 18, cell_min = -512, cell_max = 511),
        view = "public",
        residual_bits = 12
    )]
    py: i64,
    #[reelback(bounded_u32(min = 0, max = 1023), view = "public", residual_bits = 4)]
    hp: u32,
    #[reelback(bounded_u32(min = 0, max = 255), view = "owner")]
    ammo: u32,
}

fn main() {
    let preset = AuthoritativePreset::authoritative_action(0xBEEF);
    preset.validate().unwrap();

    let mut schemas = SchemaTable::new();
    let actor = schemas.register_replicated::<ActorState>().unwrap();

    // 1. Mount InMemoryServerDriver for Host Player 0 (add QUIC/UDP/WebRTC/WS/Steam alongside).
    let mem_srv = InMemoryServerDriver::new(InMemoryConfig::default(), |token: &[u8]| {
        if token == b"local" { Ok(PeerId(1)) } else { Err(401) }
    });
    let connector = mem_srv.connector();

    let mut server = ServerRoom::new(schemas.clone(), preset.server_room_config());
    server.mount_driver(mem_srv);

    let mut host_client = ClientRoom::new(
        connector.connect_local_client(b"local".to_vec()),
        schemas,
        preset.client_room_config(),
    );

    let mut s_evs = Vec::new();
    let mut c_evs = Vec::new();
    let mut profiler = NetDbgBitProfiler::new();

    // 2. Connect & cross the schema-verified Loading -> Entering -> InGame readiness fence.
    let t0 = Timestamp::from_millis(16);
    let _ = server.poll(t0, PollBudget::default(), &mut s_evs);
    let _ = host_client.poll(t0, PollBudget::default(), &mut c_evs);
    host_client.signal_in_game().unwrap();
    assert_eq!(host_client.stage(), PeerStage::Entering);
    let _ = server.poll(t0, PollBudget::default(), &mut s_evs);
    let _ = host_client.poll(t0, PollBudget::default(), &mut c_evs);
    assert!(c_evs.iter().any(|ev| matches!(ev, ClientRoomEvent::InGameConfirmed)));
    assert_eq!(server.in_game_peer_count(), 1);

    // 3. Send reliable game RPCs or Lane::ReliableBulk hot-join blobs to active InGame peers.
    for (sid, _peer) in server.in_game_peers().collect::<Vec<_>>() {
        server
            .send_app_message(sid, Lane::ReliableOrdered, b"match_start")
            .unwrap();
    }

    // 4. Upsert typed components via reused scratch and apply partial views cleanly on the client.
    let hero = EntityKey::try_from_raw(1, 0).unwrap();
    let mut observed = ActorState {
        ammo: 99, // A PUBLIC update must preserve this local value.
        ..Default::default()
    };
    let mut saw_rpc = false;

    for tick in 1..=4u64 {
        let now = Timestamp::from_millis(tick * 16 + 16);
        let state = ActorState {
            px: q_abs_from_f64(tick as f64 * 0.25, 10).unwrap(),
            py: q_abs_from_f64(1.0, 10).unwrap(),
            hp: 100,
            ammo: 30,
        };
        server
            .upsert_replicated(hero, actor, CompletedTick(tick), &state, false)
            .unwrap();
        let _ = server.poll(now, PollBudget::default(), &mut s_evs);
        server
            .broadcast_tick(
                CompletedTick(tick),
                now,
                |_sid, _peer, vis, cands| {
                    vis.push((hero, ViewMask::PUBLIC));
                    cands.push(PriorityCandidate::typed(hero, actor, ViewMask::PUBLIC, 2000));
                },
                &mut profiler,
            )
            .unwrap();
        c_evs.clear();
        let _ = host_client.poll(now, PollBudget::default(), &mut c_evs);
        for ev in &c_evs {
            if matches!(ev, ClientRoomEvent::AppMessageReceived {
                lane: Lane::ReliableOrdered, payload
            } if payload == b"match_start") {
                saw_rpc = true;
            }
            if let Some(result) = ev.apply_component(actor, &mut observed) {
                result.unwrap();
            }
        }
    }

    assert!(saw_rpc);
    assert!(host_client.is_entity_spawned(hero));
    assert_eq!(observed.hp, 100);
    assert_eq!(observed.ammo, 99); // OWNER field untouched by PUBLIC update!
    assert!(profiler.total_component_bits() > 0);
}
```

## Mode B Replication, AOI, Prediction & Presentation

- **Compact `0x54` batches & `0x4A` redundant inputs**: `ServerRoom` binds visible entities to
  per-peer 18-bit `SessionEntitySlot` handles (`0x54`; bit 23 selects an inline 20-byte entity key
  + spawn generation only for records without a slot). `ClientRoom::send_input` sends sliding
  redundant `WIRE_TAG_CLIENT_INPUT_BUNDLE` (`0x4A`, even for a single tick, automatically clamped
  to redundancy `1` on `ReliableFallback`) into `ServerRoom`'s `PeerInputBuffer`, steering
  `ClockDilationController` and `ClientPresentation::advance_from_room` automatically.
- **Structural metadata, AOI closure & distance LOD**:
  - Register parent links (`EntityMetaTable::set_entity_parent` or `ReplicationWorld`), atomic
    co-packing / commit units (`set_packing_group` / `set_apply_group` with `PackingGroupId` and
    `ApplyGroupId`), and `FieldKind::EntityRef` references (expanded by an 8-hop cycle-safe BFS
    filtered per peer `ViewMask` so `OWNER` references never leak to `PUBLIC` spectators).
  - Use `#![no_std]` `SpatialGridInterest` (`SpatialGridConfig`, `SpatialPos`) with
    `ServerRoom::broadcast_tick_with_interest` and `DistanceSendRatePolicy` (or per-entity
    `EntityMetaTable::set_entity_min_send_interval`, overridable per peer via
    `PriorityAccumulator::set_min_send_interval`) to step down distant entity send rates.
  - Enable the zero-dependency `parallel` feature (`ServerRoomConfig::parallel_peer_threshold` /
    `parallel_max_threads`) for worker-pool multi-core peer packing with panic containment and
    bit-exact `serial == parallel` output.
- **Confirmation cuts & client prediction**:
  - Assign structural scopes with `EntityMetaTable::set_entity_scope`. Pair
    `ServerRoom::bump_scope_epoch` + `prepare_confirmation_cut` / `drive_confirmation_cut` with
    `CutAssembler`, `ClientRoomEvent::ConfirmationCutReady`, and
    `ClientRoom::rewind_confirmation_cuts` to materialize bounded (`1..=64` parts) full-tick cuts
    using `ConfirmationCutEntry::apply` (preserving hidden fields).
  - Use `PredictedClientRoom` / `PredictedEntityController` for predicted spawns and reconciliation.
    When calling `AuthoritativeSession::execute_authoritative_reconcile`, explicitly choose
    `EffectReconcile::{Keep, ClearTick, Custom}` for the corrected tick, define effects via
    `RollbackBackend::Effect`, and inspect `StepContext::pass()` (`SimulationPass::Live` vs
    `SimulationPass::Replay`) inside step callbacks.
- **Large-world coordinates & teleport-safe `f64` interpolation**:
  - Encode world coordinates with `FieldKind::DyadicI64` (`DyadicAxisConfig`): `Full` encodes
    half-open `(cell, local)` pairs with zero boundary flipping; `StateEncoding::Delta` sends
    unwrapped `dq: i64` residuals across cell seams.
  - Keep remote interpolation isolated in `ClientPresentation` (`sample_interpolated_batch`) or
    generic `SampleHistory<T>` (`Interpolatable`), running in `f64` world space with exact `u64`
    tick bracketing and shortest-path quaternion NLERP. Increment `InterpTransformSample::teleport_epoch`
    on portals/respawns and set `InterpConfig::max_smoothing_distance_m` so large jumps snap cleanly
    (`output.snapped == true`):

```rust
use reelback::prelude::*;
use reelback::core::{
    InterpConfig, InterpTransformSample,
    SmoothingAction, SnapshotInterpolationBuffer,
};

fn main() {
    let mut interp = SnapshotInterpolationBuffer::new(InterpConfig {
        interpolation_delay_ticks: 2,
        smoothing_action: SmoothingAction::InterpolateAndExtrapolate {
            max_extrapolation_ticks: 2,
        },
        max_smoothing_distance_m: 6.0,
        ring_capacity: 16,
    });
    let entity = EntityKey::try_from_raw(7, 0).unwrap();

    // 100 km open-world coordinates stay jitter-free in f64.
    interp.push_sample(entity, InterpTransformSample {
        tick: CompletedTick(10),
        position_f64: [100_000.0, 2.0, -50_000.0],
        teleport_epoch: 0,
        ..Default::default()
    });
    interp.push_sample(entity, InterpTransformSample {
        tick: CompletedTick(12),
        position_f64: [100_002.0, 2.0, -50_000.0],
        teleport_epoch: 0,
        ..Default::default()
    });

    // Render tick 13.0 with delay 2 -> exact midpoint at tick 11.0.
    let mid = interp.sample(entity, reelback::core::RenderTime { whole: CompletedTick(13), fraction: 0.0 }, 1.0 / 60.0).unwrap();
    assert!(!mid.snapped);
    assert!((mid.position_f64[0] - 100_001.0).abs() < 1e-9);

    // Portal jump bumps `teleport_epoch` -> immediate cut, zero wall smear.
    interp.push_sample(entity, InterpTransformSample {
        tick: CompletedTick(14),
        position_f64: [100_003.0, 2.0, -50_000.0],
        teleport_epoch: 1,
        ..Default::default()
    });
    let cut = interp.sample(entity, reelback::core::RenderTime { whole: CompletedTick(15), fraction: 0.0 }, 1.0 / 60.0).unwrap();
    assert!(cut.snapped);
    assert!((cut.position_f64[0] - 100_003.0).abs() < 1e-9);
}
```

## Rollback Lifecycle, Speculative Effects & Tier-3 Physics

Implement only the capability tier your engine supports:

| Tier | Trait(s) | Unlocked Capabilities | Example Hosts |
| --- | --- | --- | --- |
| **Tier 1** | `ReplicateShadow` | Mode B `PredictiveInterpolate`, `&ShadowTable` bit-packing, Mode C relay | Any ECS, SlotMap, scene graph, kinematic server |
| **Tier 2** | + `RollbackBackend` | Transactional `DeterministicSession` / `AuthoritativeSession` (off-ring `pre_plan_rescue`, `AbortDisposition`, `Poisoned` fail-closed guard) | Jolt (`StateRecorder`), Box2D v3, Rapier, custom deterministic steppers |
| **Tier 3** | + `NonDestructiveReconcile`, `PortableCheckpoint`, `DeterminismDiagnostics` | Zero-wake sleeping-stack reconciliation, mid-match `BARYXWLD v1` checkpoints, 6-stage desync bisection | First-party `reelback-baryx` (`baryx 0.7.0` + `verim 0.4.3`, `BaryxAdapter<Dim>` / `BaryxHost<Dim, D, E>` / `BaryxBackendRef`) |

- **External `TelemetrySink` lifecycle hooks**: `DeterministicSession`, `AuthoritativeSession`
  (including `confirm_authoritative_reconciled` and `set_required_scopes`), `ArenaRoom`,
  `PredictedClientRoom`, and `SpectatorSession` wrap every world mutation with strictly balanced
  `TelemetrySink::on_transaction_begin(RollbackTransaction)` ->
  (`on_transaction_committed(RollbackCommit)` | `on_transaction_aborted(txn, disposition)`) plus
  monotonic `on_frontier_committed(CompletedTick)` strictly *after* `on_transaction_committed`.
  Clean pre-mutation rejections never emit `begin`/`aborted`, and
  `RollbackTransaction::TemporaryCheckpointExport` lets observers ignore temporary checkpoint
  restores. Keeping hooks on external `TelemetrySink` keeps `RollbackBackend` and `BaryxSimDriver`
  100% pure deterministic. Always reuse pre-allocated slots via `recycle_slot` for zero-alloc CoW
  capture/restore.
- **Zero-latency speculative audio & VFX (`SpeculativeEffectReconciler`)**: Pair `StepContext::emit`
  with `#![no_std]` `SpeculativeEffectReconciler` to diff speculative effects across rollbacks into
  `Predicted` / `Replaced` / `Canceled` / `Confirmed { was_predicted }` transitions (`Canceled`
  always precedes `Predicted` so bounded voice/VFX pools reclaim slots first; `was_predicted == true`
  keeps an active voice alive instead of retriggering it):
  - Single presentation consumer (no separate confirmed gameplay consumer): call
    `sync_and_prune_effects`.
  - Multiple presenters or irreversible gameplay effects: call read-only `sync_speculative_effects`
    on **every** presenter first, then call `drain_confirmed_effects` (or `prune_confirmed_effects`)
    **last** so confirmed entries are never pruned early (preventing `EffectSyncError::AlreadyDrained`).
  - Inside Mode A `ArenaRoom` (which exposes read-only `room.session()` plus
    `room.drain_confirmed_effects()`), call `room.session().sync_speculative_effects(...)` first and
    `room.drain_confirmed_effects()` last.
- **Tier-3 `baryx 0.7.0` + `verim 0.4.3` best practices (`reelback-baryx`)**:
  - `reelback-baryx` re-exports core integration traits/types at its crate root. Use
    `BaryxHost<Dim, D, E>` (`BaryxHost2d` / `BaryxHost3d`) for owned worlds, or `BaryxAdapter<Dim>`
    + `adapter.bind_backend(&mut world, &driver, &mut extra)` (`BaryxBackendRef`) when your ECS owns
    world/driver/extra resources independently.
  - Classify authoritative divergence with
    `classify_reconcile_zone(&ReconcileSample { .. }, &host.reconcile_thresholds())` before writing
    physics state. `ReconcileThresholds::default()` keeps small deadbands (`0.005 m`, `0.01 rad`,
    `0.02 m/s`, `0.02 rad/s`), aligns its hard-rollback ceiling (`0.1 m` / `0.1 rad`) directly with
    `baryx::ReconcilePolicy::default()`, and never returns `SkipNoOp` when
    `authoritative_sleeping != local_sleeping`.
  - Both 2D and 3D share native `OverThresholdAction::RejectWithoutMutation`,
    `reconcile_body_state_with_sleep`, `reconcile_vehicle_with_tolerance`,
    `validate_rollback_capacity`, infallible O(1) `set_determinism_log_enabled`, reusable
    `SyncTransactionScratch2d`/`3d` (`TransactionError`), symmetric `reserve_capacity_parity`,
    transactional `unbind_replicated_body` / `rebind_replicated_body`, atomic `destroy_bodies_batch`
    quarantine reclamation, strict `+1` `step_index` enforcement per tick, composite
    `adapter_metadata_digest()` folded into `state_digest()` (use `world_state_digest()` for raw
    physics digests), and swept `LagCompRing2d` / `LagCompRing3d`.
  - Implement `PortableState<Dim>` to rebind world-owned handles (such as `VehicleController3d::rebind`)
    atomically using the `&Dim::World` argument inside `decode_checkpoint`. For virtual characters,
    use typed zero-alloc `CharacterSnapshot2d`/`CharacterSnapshot3d` in `RollbackState` and
    `encode_binary_state`/`decode_binary_state` in `PortableState`.
- **Mode A `ArenaRoom`, unified `StepContext` forensics & online 16-way desync bisection**:
  - `ArenaRoom<D, S, I, E = (), P = RepeatLastInputPredictor, T = NoopTelemetrySink>` bundles
    `DeterministicSession` + `TransportDriver` + timeline-isolated `InputAck` + basis-tagged
    `WIRE_TAG_ARENA_DIGEST` checks + six-lane `send_app_message` / `AppMessageReceived` + pluggable
    `ArenaRoom::with_telemetry` + `export_portable_checkpoint` / `resume_from_checkpoint`.
  - Stream multi-megabyte `RBBX` checkpoints (`4 MiB` envelope) over smaller transport limits (e.g.
    `reelback-udp`'s `256 KiB` default) with `#![no_std]` `BulkTransferManager` /
    `BulkChunkSender` / `BulkReassembler` (`BulkSenderConfig::from_payload_limits` /
    `BulkReassemblerConfig::from_payload_limits`).
  - Configure `RollbackConfig::digest_interval` (`1` per-tick, `8` sampled, or `None`). Inside
    `RollbackBackend::step`, check `ctx.wants_stage_digests()` and push hashes with
    `StepContext::record_stage_digest` / `record_stage_entries`. Because Baryx's determinism log is
    **disabled by default**, toggle
    `step.world_mut().set_determinism_log_enabled(ctx.wants_stage_digests())` (infallible O(1))
    before `world.step(dt)` inside `BaryxSimDriver::step_world` (or enable it once via
    `host.set_determinism_log_enabled(true)`); `BaryxHost`/`BaryxBackendRef` then forwards Baryx's
    6 physics stages automatically alongside custom gameplay stages `6..16`.
  - Settled stage digests fold into compact `Copy` `SettledRollupCheckpoint` snapshots (default
    stride `64`, capacity `1024` = 65,536 ticks; configure via `set_forensics_rollup_config`) with
    order-sensitive XOR stage accumulators (`locate_rollup_divergence`, plus `current_rollup()` for
    the unaligned tail). With `ArenaRoomConfig::enable_online_desync_bisection` (default `true`),
    adjacent matched ticks prove `DesyncReport::first_divergent_tick` with zero extra RTTs, while
    sampled or packet-dropped intervals converge via bounded 16-way online bisection (even under
    `DesyncPolicy::Halt` / `TriggerResync`) and emit `ArenaRoomEvent::DesyncLocalized`.

### Record and verify a replay

Use `ReplayRecorder` / `ReplayPlayer` (`RBRPLY01`), `ReplaySegment`, and `SpectatorSession` for
zero-copy `#![no_std]` BLAKE3-authenticated replays, keyframe seeking, and live/VOD playback:

```rust
use reelback::prelude::*;
use reelback::core::{ReplayPlayer, ReplayRecorder};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ReplicateEnum)]
#[reelback(crate_path = "::reelback::wire")]
enum Stance { Idle, Sprint, Crouch }

#[derive(Debug, PartialEq, Replicate)]
#[reelback(name = "Loadout", version = 1, crate_path = "::reelback::wire")]
struct Loadout {
    #[reelback(enum_u32, view = "public")]
    stance: Stance,
    #[reelback(bounded_u32(min = 0, max = 99), view = "owner")]
    slots: [u32; 3],
    #[reelback(enum_u32, view = "public")]
    queued_stance: Option<Stance>,
}

fn main() {
    let mut schemas = SchemaTable::new();
    let _comp = schemas.register_replicated::<Loadout>().unwrap();
    let sample = Loadout {
        stance: Stance::Sprint,
        slots: [10, 20, 30],
        queued_stance: Some(Stance::Crouch),
    };
    let mut words = vec![0u32; Loadout::word_count().unwrap()];
    sample.encode_shadow(&mut words).unwrap();
    assert_eq!(Loadout::decode_shadow(&words).unwrap(), sample);

    // Record and validate a portable #![no_std] BLAKE3-authenticated replay (RBRPLY01).
    let mut rec = ReplayRecorder::new(42, 60, schemas.fingerprint().0, 4096).unwrap();
    rec.record_keyframe(0, b"kf0").unwrap();
    rec.record_input(1, 0, [1, 0, 0, 0]).unwrap();
    let bytes = rec.finalize().unwrap();
    let player = ReplayPlayer::from_bytes(&bytes, bytes.len()).unwrap();
    assert_eq!(player.total_records(), 2);
    assert_eq!(player.seek_keyframe_at_or_before(1), Some((0, 0, &b"kf0"[..])));
}
```

## Mode C Co-op Relay, Transports & WAN Tuning

- **Mode C co-op relay (`reelback-relay`)**: `RoomRelayServer` + `RelayClient<D>` (configured via
  `RelayConfig::cooperative()`) provide `AuthorityPolicy` single-owner & contact-island leases
  (`LeaseDecisionOutcome`), room/entity key-value properties (`PropertyScope`), targeted gameplay
  events (`RelayEventTarget`), `despawn_entity` / `EntityDespawned` tombstones, fair round-robin
  late-join snapshot sync (`InitialStateReady` / `latest_state`), and `local_peer_id` /
  `has_state_authority` / `AuthorityStatus` write guards across atomic `TopologyBarrier` migrations.
- **Choosing isolated six-lane transports (zero double-ARQ)**:
  - **`reelback-udp`**: `#![no_std]` Sans-IO Noise-NKpsk forward-secret ChaCha20-Poly1305 + BLAKE3
    anti-amplification cookie + 4 independent selective-ARQ reliable windows + GNS 1-MTU pacing +
    delay/loss/ALR CC (`CongestionConfig`) + RFC 8899 blackhole PMTU step-down (`1200 -> 1024 -> 576`),
    with non-blocking `std` `UdpServerDriver`/`UdpClientDriver`/`UdpSocketBridge::from_socket` (zero `tokio`).
  - **`reelback-webtransport-native`** (backed by **`reelback-driver-tokio`**): native QUIC/WebTransport
    with fixed `2..=4` stream pool (`Ordered`, `Gameplay`, `Unordered`, `Bulk`), 10–13 day
    `SelfSignedIdentity`, and HTTP `/cert-hash` `CertBootstrapServer`.
  - **`reelback-webtransport-web`**: `#![no_std]` Wasm32 `WebTransportWebDriver` + `WebSocketWebDriver`
    sharing one zero-COOP/COEP embedded Dedicated Worker (`WORKER_SCRIPT_SOURCE`; always create a
    fresh driver/Worker per dial or fallback attempt).
  - **`reelback-ws`** (backed by **`reelback-driver-tokio`**): native `ws://`/`wss://` `ReliableFallback`
    using `WebSocketConfig::wan_fallback()` (Latest-Wins `UnreliableLatest` coalescing +
    `tcp_send_buffer_bytes: Some(16 * 1024)`). `WebSocketClientDriver::connect` takes a compile-time
    feature-gated `WebSocketTlsConfig` (`NativeRoots` via default `native-roots` with zero
    `CDLA-Permissive-2.0`, `WebPkiRoots` via `webpki-roots`, `Custom(Arc<rustls::ClientConfig>)`
    via standalone `tls`, or `Plaintext` with `default-features = false` for plain `ws://`/TLS-proxy setups).
  - **`reelback-webrtc`** (`str0m`, zero `tokio`, six SCTP DataChannels) & **`reelback-steam`**
    (`#![no_std]` Valve GNS / `SteamworksGnsBackend<S>`).
  - **Non-blocking server authentication**: All server drivers support synchronous `AuthHook` as
    well as two-phase deferred auth (`ServerTransport::{poll_auth_requests, complete_auth}`) for
    async database/ticket verification without stalling the fixed-tick loop.
- **Automatic failover, visibility passthrough & WAN egress budgets**:
  - Wrap ordered `ClientTransport` candidates (`UDP -> WebTransport -> WebSocket` on native,
    `WebTransport -> WebSocket` in browsers) in `FallbackTransportDriver`. Forward browser tab
    visibility via `ClientRoom::notify_visibility` / `take_resync_needed` (or `RelayClient`);
    `FallbackTransportDriver` forwards both to the active attempt and latches pending resyncs across
    transitions. All drivers preserve `DisconnectReason::AuthRejected(AuthRejectReason)`
    (`SchemaMismatch`, `DuplicatePeer`, `ProtocolMismatch`, `Custom(u16)`) so failover stops
    fail-closed without retry loops.
  - On public WANs, configure
    `ServerRoomConfig::wan_tuned(EgressBudgetConfig::cloud_wan(max_bps).with_packet_overhead(64))`.
    Each peer refills at the minimum of room fair share, peer cap, and congestion estimate; ACKs,
    reliable messages, and confirmation cuts share the same token bucket (critical records + atomic
    groups may borrow one MTU; confirmation cuts resume from the first unsent part when tokens
    replenish). `InputAckPolicy::PiggybackOnState` combines the 36-byte `ServerInputAck`
    (`SERVER_INPUT_ACK_BYTES`) with a `StateBatch` in one `Lane::UnreliableFast` `0x55` datagram
    (deploy matching server/client builds; `ReliableFallback` peers always receive non-replaceable
    standalone ACKs).
- **Binary tracing & live NetDbg (`reelback-trace`)**: Record tick frames into BLAKE3-authenticated
  `#![no_std]` `RBTRC01` captures (`TraceRecorder` / `TraceReader`, JSON export, timeline merge),
  serve live streams over `TraceSseServer` (`/stream`, `/snapshot`, `/trace.json`, `/trace.rbtrace`,
  `/health`), and inspect all six tracks in `/reelback/showcase/netdbg/`.

## Bandwidth Accounting & Zero-Allocation Discipline

- **Field-level view filtering (`ViewMask`)**: Tag prediction-only velocity/cooldown fields with
  `ViewMask::PREDICTED` or `ViewMask::OWNER` so remote spectators receive only `ViewMask::PUBLIC`
  fields, typically cutting spectator payload bandwidth by 30%–50%.
- **Per-field wire profiling (`FieldBitStats` & `NetDbgBitProfiler`)**: Pass `NetDbgBitProfiler`
  to `ServerRoom::broadcast_tick` for passive per-component bit budgets, or pass `Some(&mut stats)`
  to `ComponentSchema::encode_delta` to inspect exact per-field bit counts (`None` skips accounting).
- **Pre-reserve scratch & warm entities for zero-alloc ticks**: When driving
  `MtuStateDatagramPacker` directly, call `peer.reserve_batch_ring_capacity(64)`,
  `packer.reserve_candidates(n)`, `packer.reserve_mtu(mtu)`, `scoped.reserve_scratch(n)`, and
  `StateBatchDecodeScratch::with_capacity(max_words)` once at startup, and warm spawned entities
  with `priority.warm_entity(entity, comp_id)` (or `server.warm_peer_priority(session, entity, comp_id)`)
  so hot ticks stay strictly zero-allocation even under tight MTU deferral.

## Common Pitfalls & Protocol Contract Reference

| Pitfall | Symptom | Reelback Contract & Fix |
| --- | --- | --- |
| **Sending ACKs on `Lane::ReliableOrdered`** | Burst loss head-of-line blocks delta baseline advancement | Keep `InputAck`, `StateAck`, `BaselineMissing`, and `0x55` strictly on `Lane::UnreliableFast`; `ServerRoom` rejects misplaced ACK lanes fail-closed. |
| **Overwriting a single client baseline slot** | In-flight deltas sharing `base_rev` double-apply residuals over 100+ ms RTT | `ClientRoom` indexes a 32-slot `rev`-keyed ring, merges same-rev views monotonically, and tags records with `(base_rev, record_rev)`. |
| **Ignoring `spawn_gen` on late unreliable state packets** | Delayed `Full` datagram on `UnreliableLatest`/`UnreliableFast` resurrects a despawned entity | Every record carries non-zero `spawn_gen`; `ClientRoom` rejects `0`, mismatched, or unspawned records and omits them from `StateAck::applied_mask`. |
| **Resetting priority before `try_send` succeeds** | Transport `WouldBlock` erases starvation debt and burns `SentBatchRing` slots | Always use two-phase `prepare` -> `try_send` -> `commit` / `discard` (built into `ServerRoom::broadcast_tick`). |
| **Forcing `input_redundancy > 1` on `wss://`** | TCP retransmission + redundant input bundles cause congestion meltdown | Query `TransportCapabilities::effective_input_redundancy(desired)` — automatically clamps to `1` on `ReliableFallback`. |
| **Leaving AOI-exited rigid bodies enabled** | Exited moving bodies act as invisible phantom walls until rollback commit | Put exited bodies into `QuarantineTable::quarantine_on_exit` AND disable live collision immediately; reclaim via atomic batch destroy only once `exit_tick < committed`. |
| **Calling `mux.disconnect` instead of `server.disconnect_peer`** | Already-polled messages in the same batch still promote or deliver inputs | Kick peers exclusively via `ServerRoom::disconnect_peer(session, reason)` to freeze the peer fail-closed immediately. |
| **Pruning confirmed effects before syncing presenters, or leaving Baryx determinism log off** | Presenters hit `EffectSyncError::AlreadyDrained` or miss `Confirmed` cues; stage-digest forensics stay empty | Call `sync_speculative_effects` on all presenters *before* `drain_confirmed_effects` / `prune_confirmed_effects`; toggle `step.world_mut().set_determinism_log_enabled(ctx.wants_stage_digests())` before `world.step(dt)`. |
