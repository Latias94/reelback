# Host Engine Integration Best Practices

> **Languages**: **English** | [简体中文 (docs/host-integration.zh-CN.md)](https://github.com/Latias94/reelback/blob/main/docs/host-integration.zh-CN.md)

Practical engineering rules for integrating Reelback (`reelback`, `reelback-core`, `reelback-wire`,
and opt-in transport or physics adapters) into a custom Rust game engine, ECS schedule,
Listen-Server, or Native + Browser Wasm32 cross-play stack.

Use `ArenaRollbackPreset` for Mode A, `AuthoritativePreset` for Mode B and the `relay` feature for Mode C (`RelayConfig::cooperative()`). Each peer refills at the lowest applicable room share, peer limit and congestion estimate. ACKs and reliable sends use the same budget. Critical records and their atomic groups can borrow one MTU. Bit 23 selects inline keys per record in `0x54` batches. Even single inputs use `0x4A` bundles.

## Choosing a Synchronization Mode

Select one primary mode per room using the validated presets (`AuthoritativePreset` / `ArenaRollbackPreset` / `RelayConfig`)
before wiring custom adapters:

| Mode | Preset Entry | Best For | Authoritative Truth |
| --- | --- | --- | --- |
| **Mode B — Authoritative State** *(default)* | `AuthoritativePreset::authoritative_action` | Action RPG, shooters, physics sandboxes, co-op, 2–128p cross-play | Dedicated or Listen-Server `ServerRoom` + `ShadowTable`; local client predicts & reconciles while remote entities interpolate. |
| **Mode A — Deterministic Rollback** | `ArenaRollbackPreset::try_arena_rollback` | 2–8p fighting, sports, RTS, bit-exact `baryx` arenas | Shared deterministic `DeterministicSession` + `InputAck` gap repair + BLAKE3 settled-prefix verification. |
| **Mode C — Shared Relay Authority** | `RelayConfig::cooperative` | Zero-physics cloud relay co-op (e.g. physics party games) | Lightweight `RoomRelayServer` mediating single-owner leases, collaborator pulls, and atomic `TopologyBarrier` failover. |

- **Start with Mode B unless you explicitly require bit-exact full-world lockstep**: Mode B tolerates
  minor cross-ISA floating-point drift outside a short prediction window, scales smoothly with AOI
  interest management and late-join, and mixes predicted local actors with interpolated remote actors
  in the same room.
- **Always call `preset.validate()?`** after modifying any preset field, then construct rooms via
  `preset.server_room_config()` and `preset.client_room_config()`. Validation checks cross-field
  invariants across `RollbackConfig`, `InputDelayController`, `ClockDilationController`,
  `DualRadiusInterest` (`exit_radius >= 1.25 * enter_radius`), and `ReconcileThresholds`.

## Canonical Fixed-Tick Frame Order

Keep all networking state transitions strictly Sans-IO inside your fixed simulation tick (`dt = 1/60s`),
and keep presentation smoothing (`ClientPresentation`, `SampleHistory`, `PresentationSmoother`) isolated
in your variable-rate render step so visual smoothing never feeds back into simulation inputs.

```text
Authoritative Server / Listen-Server Host (fixed tick T):
  1. room.poll(now, budget, &mut server_events)
     - Admit new sessions (they enter PeerStage::Loading — zero state sent yet)
     - Verify unified ProtocolManifest readiness fingerprint on ClientInGame -> PeerStage::InGame
     - Consume ClientInputReceived, AppMessageReceived (RPCs / bulk), Lane 0 ACKs, Lane 2 ScopeAck
     - Kick misbehaving or idle peers immediately via room.disconnect_peer(session, reason)
  2. Step authoritative gameplay & physics simulation (tick T)
  3. Export dirty components into ShadowTable:
     - Typed: room.upsert_replicated(entity, actor, CompletedTick(T), &component, is_sleeping)?
     - Raw:   room.upsert_component(entity, comp_id, CompletedTick(T), &words, is_sleeping)?
     - Call room.despawn_entity(entity) for destroyed entities
  4. Send host RPCs or hot-join checkpoints via room.send_app_message(session, lane, payload)?
     (iterate active peers with room.in_game_peers())
  5. room.broadcast_tick(CompletedTick(T), now, |session, peer, visible, candidates| { ... }, &mut telemetry)?
     - Reconciles ScopedEntities (round-robin fairness, chunked within max_reliable_message)
     - Packs highest-priority dirty deltas strictly within each peer's dynamic MTU
     - Commits SentBatchRing & resets priority debt ONLY when transport try_send succeeds

Client (Local Host Peer 0 or Remote Native/Wasm Client):
  1. client.poll(now, budget, &mut client_events)
     - On Connected -> load level assets -> call client.signal_in_game()?
     - Handle AppMessageReceived (reliable RPCs / Lane::ReliableBulk hot-join checkpoints)
     - Handle EntitySpawned / EntityDespawned (guaranteed Spawn before ComponentUpdated)
     - On ComponentUpdated { entity, component, words, view, tick, .. }:
       - Typed partial-view merge: if let Some(result) = ev.apply_component(actor, &mut comp) { result? }
       - Or schema-bound projection: ev.apply_projection(&projection, &mut target)
       - Owned/predicted entity -> feed PredictedClientRoom / AuthoritativeSession
       - Remote entity          -> push InterpTransformSample into presentation.interpolation_mut()
  2. Adjust local simulation cadence via client.update_clock_dilation(local_tick, tick_dt_us)
  3. Sample local input -> client.send_input(tick, &encoded_input)?
  4. Periodically probe RTT -> client.send_clock_ping(now)?
  5. Render phase (variable Hz, presentation-only):
     - Advance render_time = presentation.advance_from_room(&client, dt_us, tick_duration_us)
     - Query presentation.interpolation().sample(entity, render_time, dt_secs)
       (or presentation.sample_interpolated_batch(...) / generic SampleHistory<T>)
     - Apply presentation.smoother_mut(entity).step_visual(render_dt, vel) to predicted entities
```

- **Readiness fence (`PeerStage::Loading` -> `Entering` -> `InGame`)**: Never disable or bypass `signal_in_game()`.
  `ServerRoom` sends zero entity spawns, state snapshots, or app messages while a peer is loading
  level assets, and freezes + disconnects mismatched clients fail-closed with
  `DisconnectReason::AuthRejected(AuthRejectReason::SchemaMismatch)`.
- **Prefer `ClientRoom::poll_with` for zero-copy, race-free bursts (or read the words owned by each buffered event)**:
  Use `client.poll_with(now, budget, |ev| ...)` to inspect borrowed `ClientEventRef::ComponentUpdated { words, .. }` slices inline with zero per-event heap allocation and zero risk of ring overwrite or despawn/reset races within a multi-packet burst. With buffered `client.poll(...)`, pair the `words` and `tick` from the same `ClientRoomEvent::ComponentUpdated` when pushing samples into `SnapshotInterpolationBuffer`.

## Typed `#[derive(Replicate)]`, Listen-Server `TransportMux` & App RPCs

Mount heterogeneous `TransportDriver` implementations inside one `ServerRoom` so a local Host
player (Player 0) runs the exact same `ClientRoom` gameplay code as remote Native QUIC, Browser
WebTransport, WebRTC, WebSocket, or Steam SDR players. Use `#[derive(Replicate)]` to eliminate
manual `[u32]` word packing and magic field indices, and use `send_app_message` for game RPCs
(`Lane::ReliableOrdered`) or hot-join checkpoints (`Lane::ReliableBulk`).

The closure implements `AuthHook` for a single local peer. In production, validate the session token
and assign a unique `PeerId` per connection. With several actors, route updates by entity first.
`ev.apply_component` checks the component type and merges only the fields in the received view.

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

    // 1. Mount InMemoryServerDriver for Host Player 0 (add QUIC/WebRTC/WS/Steam drivers alongside).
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

## Physics & Engine Integration by Capability Tiers

Reelback never locks you into one ECS or physics engine. Implement only the capability tier your
host engine supports:

| Tier | Trait(s) | Unlocked Capabilities | Example Hosts |
| --- | --- | --- | --- |
| **Tier 1** | `ReplicateShadow` | Mode B `PredictiveInterpolate`, `ShadowTable` bit-packing, Mode C shared relay | Any ECS, SlotMap, scene graph, kinematic-only server, or custom gameplay runtime |
| **Tier 2** | + `RollbackBackend` | Full transactional `DeterministicSession` (off-ring `pre_plan_rescue`, `AbortDisposition`, `Poisoned` fail-closed guard) | Jolt (`StateRecorder`), Box2D v3, Rapier, custom deterministic steppers |
| **Tier 3** | + `NonDestructiveReconcile`, `PortableCheckpoint`, `DeterminismDiagnostics` | Zero-wake sleeping-stack reconciliation, mid-match hot-join checkpoints (`BARYXWLD v1`), 6-stage desync bisection | First-party `reelback-baryx` (`baryx 0.7`, `BaryxAdapter` / `BaryxHost2d` / `BaryxHost3d`) or custom engines |

- **Transactional rescue, external lifecycle hooks & speculative effects**: `DeterministicSession::execute_reconcile`,
  `execute_advance`, `apply_portable_checkpoint`, `export_portable_checkpoint`, `AuthoritativeSession`,
  and `SpectatorSession` capture an off-ring `pre_plan_rescue` snapshot before mutating your host
  world and deliver strictly balanced `TelemetrySink::on_transaction_begin(RollbackTransaction)`
  -> (`on_transaction_committed(RollbackCommit)` | `on_transaction_aborted(txn, disposition)`)
  brackets plus monotonic `on_frontier_committed(CompletedTick)` notifications (strictly *after*
  `on_transaction_committed`). Keeping lifecycle hooks on external `TelemetrySink` keeps
  `RollbackBackend` and `BaryxSimDriver` 100% pure deterministic without mixing audio/VFX/forensics
  state into rollback snapshots. For zero-latency speculative audio/VFX cues, pair `StepContext::emit`
  with `SpeculativeEffectReconciler` to receive SnapNet-style `Predicted` / `Replaced` /
  `Canceled` / `Confirmed` deltas: use `sync_and_prune_effects` when a single presenter is your
  sole effect consumer, or call `sync_speculative_effects` on every presenter **first** followed by
  `drain_confirmed_effects` (for irreversible gameplay consequences) or `prune_confirmed_effects`
  **last** so confirmed entries are never pruned before all consumers observe them. Always
  implement `RollbackBackend::capture`
  / `restore` to reuse pre-allocated snapshot slots (`recycle_slot`) so warm CoW physics captures
  and restores allocate zero heap bytes.
- **Zero-wake sleeping stacks & `baryx 0.7` symmetry (Mode B)**: In Tier-3 reconciliation, classify
  divergence via `classify_reconcile_zone(&ReconcileSample { .. }, &host.reconcile_thresholds())`
  before touching physics bodies. `ReconcileThresholds::default()` matches
  `baryx::ReconcilePolicy::default()` (`0.1 m` / `0.1 rad`, zero dead zone), includes
  angular-velocity deadband (`0.02 rad/s`), and never returns `ReconcileZone::SkipNoOp` when
  `authoritative_sleeping != local_sleeping`. `BaryxAdapter<Dim>` / `BaryxHost2d` / `BaryxHost3d`
  use native `OverThresholdAction::RejectWithoutMutation`, `reconcile_body_state_with_sleep`,
  `reconcile_vehicle_with_tolerance`, `validate_rollback_capacity`, O(1)
  `set_determinism_log_enabled`, and reusable `SyncTransactionScratch` (`TransactionError`),
  fold `adapter_metadata_digest()` into `RollbackBackend::state_digest()` (exposing raw physics via
  `world_state_digest()`), validate strict `+1` `step_index` progression per tick, support symmetric
  2D/3D `reserve_capacity_parity` and atomic `destroy_bodies_batch` quarantine reclamation, and pass
  `&Dim::World` into `PortableState<Dim>` so world-owned handles (such as `baryx_vehicle`'s
  `VehicleController3d::rebind`) rebind atomically inside `decode_checkpoint`. For virtual
  characters, pair typed zero-allocation `CharacterSnapshot2d`/`CharacterSnapshot3d` in
  `RollbackState` with `encode_binary_state`/`decode_binary_state` in `PortableState`.
- **Periodic hashing, long-window rollups & online desync bisection**: `RollbackConfig::digest_interval`
  (`Option<NonZeroU32>`) selects per-tick (`1`), sampled (`8`), or disabled (`None`) hashing.
  Inside `RollbackBackend::step`, check `ctx.wants_stage_digests()` and push subsystem hashes via
  `StepContext::record_stage_digest` / `record_stage_entries` (`BaryxHost` forwards Baryx's 6
  physics stages automatically and composes cleanly with custom gameplay stages `6..16`). All
  normal `execute_advance`, `execute_reconcile`, `advance_local_frame`, and `poll_and_reconcile`
  calls store per-stage digests transactionally in `SettledPrefixLog` and fold them into compact
  `Copy` long-window `SettledRollupCheckpoint` snapshots (default stride `64`, capacity `1024`,
  covering 65,536 ticks) with order-sensitive XOR stage accumulators for sub-millisecond
  `locate_rollup_divergence` subsystem drilldown (append `current_rollup()` to cover the unaligned
  tail window). Inside `ArenaRoom`, adjacent matched ticks prove `DesyncReport::first_divergent_tick`
  with zero extra RTTs; when digest packets were dropped or sampled coarsely, `ArenaRoom` runs
  bounded 16-way online bisection (even after `DesyncPolicy::Halt` / `TriggerResync`) and emits
  `ArenaRoomEvent::DesyncLocalized` with exact `last_matched_tick`, `first_divergent_tick`, and
  `first_divergent_stage`.

## Large Worlds, Interpolation & Teleport Hygiene

- **Global dyadic coordinates (`FieldKind::DyadicI64`)**: Represent world coordinates in global
  quantized `i64` units (`DyadicAxisConfig`). `Full` records split cleanly into `(cell, local)`
  with zero cell-boundary flip jitter; `Residual` records send unwrapped `dq: i64` deltas across
  cell boundaries.
- **Double-precision interpolation (`SnapshotInterpolationBuffer`)**: All remote interpolation runs
  in `f64` world space with exact `u64` tick bracketing (translation-invariant even beyond `2^55`
  ticks) and shortest-path quaternion NLERP.
- **Prevent teleport rubberbanding**: Increment `InterpTransformSample::teleport_epoch` whenever an
  entity respawns, portals, or snaps — and configure `InterpConfig::max_smoothing_distance_m` as a
  spatial safety net so high-speed displacements snap cleanly (`output.snapped == true`) instead of
  smearing across walls.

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

## Typed rooms, rollback patches and replay

Beyond the core `ServerRoom` / `ClientRoom` loop, Reelback provides first-class host primitives
and idiomatic Rust abstractions across Mode A, Mode B, and Mode C:

- **Rich `#[derive(Replicate)]` types, projections & manifest fingerprinting**: Derive dense wire
  enums with `#[derive(ReplicateEnum)]` (`#[reelback(enum_u32)]`, implementing `ReplicatedEnum` with
  variant-name/order BLAKE3 semantic tags so reordering variants never silently corrupts wire state),
  quantized vectors (`dyadic_vec2/3`, `fixed_vec2/3`, `quat`), `#[reelback(skip)]`, fixed arrays
  `[T; N]` (`1..=64`), and `Option<T>` on any field codec while keeping zero-panic `#![no_std]`
  output. Bind partial-view projections via `ComponentProjection::from_schema` and fingerprint
  components, gameplay events, and spawn layouts together with `ProtocolManifest`.
- **Compact `0x54` state batches, typed RPCs & borrowed event polling**: `ServerRoom` binds live
  scoped entities to per-peer `SessionEntitySlot` handles (`0x54`, typically 6–8 B with a slot, plus 20 B when the key is inline),
  supports typed `AppMessage` broadcast via `ServerRoom::broadcast_app_message`, and pairs with
  `ClientRoom::poll_with` (`ClientEventRef<'_>`) for zero-copy bursts.
  `ClientRoom::send_input` sends sliding redundant `WIRE_TAG_CLIENT_INPUT_BUNDLE` (`0x4A`,
  auto-clamped to `1` on `ReliableFallback`) into `ServerRoom`'s `PeerInputBuffer`, steering
  `ClockDilationController` and `ClientPresentation::advance_from_room` (`RenderTime`) automatically via `AuthoritativePreset`.
- **AOI dependency closure, atomic `ReplicationGroup` & `ReplicationWorld`**: Register parent
  attachments (`server.entity_meta().set_entity_parent` or via `ReplicationWorld`) and
  `FieldKind::EntityRef` fields so `EntityMetaTable` expands attached hierarchies (8-hop cycle-safe
  BFS, filtered per peer `ViewMask` so `OWNER`-only references never leak into `PUBLIC` scopes),
  and bind co-dependent entities into atomic packing/apply groups.
- **Mode B confirmation cuts, prediction & presentation**. Set structural domains with
  `EntityMetaTable::set_entity_scope`. Use `ServerRoom::bump_scope_epoch` +
  `prepare_confirmation_cut` / `drive_confirmation_cut` with `CutAssembler`,
  `ClientRoomEvent::ConfirmationCutReady`, and `ClientRoom::rewind_confirmation_cuts` for bounded
  multi-part (`1..=64`) Mode B tick cuts using `ConfirmationCutEntry::apply` to preserve hidden
  fields. Pair `ClientRoom` with `PredictedClientRoom` / `PredictedEntityController` for predicted
  spawns and reconciliation, and keep remote interpolation isolated in `ClientPresentation`
  (`sample_interpolated_batch`) or generic `SampleHistory<T>`.
  Pass an `EffectReconcile::{Keep, ClearTick, Custom}` variant to
  `AuthoritativeSession::execute_authoritative_reconcile` to preserve, clear, or edit effects
  at the corrected tick. Define the effect type with `RollbackBackend::Effect` and check
  `StepContext::pass()` for `SimulationPass::Live` or `SimulationPass::Replay` during each step.
- **Typed `TransportMux`, turnkey rooms, bulk chunking, replay/spectator & hardened UDP**:
  - `TransportMux`: Mount concrete drivers via `mux.mount(driver) -> DriverKey<D>` for typed
    `driver` / `driver_mut` access and `register_outbound_session_for(key, local_session)`.
  - Mode A: `ArenaRoom<D, B, P = RepeatLastInputPredictor, T = NoopTelemetrySink>` bundles `DeterministicSession` +
    `TransportDriver` + timeline-isolated `InputAck` + basis-tagged `WIRE_TAG_ARENA_DIGEST`
    comparison, six-lane `send_app_message` / `ArenaRoomEvent::AppMessageReceived`, built-in
    pluggable `TelemetrySink` (`ArenaRoom::with_telemetry`), `export_portable_checkpoint`,
    and atomic `ArenaRoom::resume_from_checkpoint`. Pair multi-megabyte `RBBX` checkpoints (`4 MiB`
    envelope) with `#![no_std]` `BulkTransferManager` / `BulkChunkSender` / `BulkReassembler`
    (`BulkSenderConfig::from_payload_limits` / `BulkReassemblerConfig::from_payload_limits`)
    to stream cleanly over `256 KiB` transport limits. `ReplayRecorder::into_bytes` /
    `ReplayPlayer::record_ref` (`RBRPLY01`) plus `ReplaySegment` and `SpectatorSession` provide
    zero-copy `#![no_std]` BLAKE3-authenticated replays, keyframe seeking, and live/VOD playback.
  - Mode C: `RelayClient<D>` + `RoomRelayServer` (`RelayConfig::cooperative()`) provide
    `AuthorityPolicy` leases, room/entity properties, targeted RPC events, `despawn_entity` /
    `EntityDespawned` tombstones, fair round-robin incremental late-join/failover snapshot sync
    (`InitialStateReady` / `latest_state`), and `local_peer_id` / `has_state_authority` /
    `AuthorityStatus` write guards.
  - Transports: `reelback-udp` provides a pure-Rust `#![no_std]` Noise-NKpsk forward-secret
    AEAD + BLAKE3 anti-amplification cookie + 6-lane UDP transport (zero `tokio`, plus
    `UdpSocketBridge::from_socket` under `std`) with Valve GNS 1-MTU token-bucket pacing,
    `str0m`-style delay/loss/ALR congestion control (`CongestionConfig`), `yojimbo`-style
    `acked_bandwidth_bps` / `queue_delay_us` telemetry, and RFC 8899 silent path-MTU blackhole
    step-down (`1200 -> 1024 -> 576`) with live `ReliableSkip` in-flight re-fragmentation
    (`PayloadLimitsChanged`); `reelback-steam` provides `SteamworksGnsBackend<S>`;
    `reelback-webtransport-native` provides `CertBootstrapServer` for self-signed WebTransport dev
    certificates (10–13 days under the 14-day limit).

### Scaling and diagnostics

  - **Spatial AOI & Distance Send Rates (`reelback-core`)**: Use `#![no_std]` zero-allocation
    `SpatialGridInterest` (`SpatialGridConfig`, `SpatialPos`) for dyadic-cell radius + hysteresis
    queries, pair with `ServerRoom::broadcast_tick_with_interest` + `DistanceSendRatePolicy` or
    an entity interval via `EntityMetaTable::set_entity_min_send_interval`. A peer can override this LOD cap via `PriorityAccumulator::set_min_send_interval`.
    Enable the `parallel` feature (`ServerRoomConfig::parallel_peer_threshold` / `parallel_max_threads`) for zero-dependency
    multi-core worker-pool peer packing with bit-exact `serial == parallel` output and panic containment.
  - **Binary Tracing & Live NetDbg (`reelback-trace`)**: Record deterministic tick frames into
    BLAKE3-authenticated `#![no_std]` `RBTRC02` captures (`TraceRecorder` / `TraceReader`, JSON
    export, multi-source timeline merge), stream live ticks over `TraceSseServer` (`/stream`,
    `/trace.json`, `/trace.rbtrace`, `/health`), and inspect 6 time-aligned tracks in the
    interactive browser NetDbg viewer (`/reelback/showcase/netdbg/`).

### WAN budgets and fallback

  - **Wire-accurate egress budgeting & `InputAck` piggybacking (`reelback-core`)**: Configure
    `ServerRoomConfig::wan_tuned(EgressBudgetConfig::cloud_wan(max_bps).with_packet_overhead(64))`
    to enable `InputAckPolicy::PiggybackOnState` (`WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK = 0x55`),
    which combines the 20-byte Mode B `InputAck` and a `StateBatch` in one Lane 0 datagram.
    Deploy matching `ServerRoom` and `ClientRoom` builds for `0x55` support.
    Idle or MTU-constrained peers can receive rate-limited standalone ACKs. `ReliableFallback`
    peers always receive standalone, non-replaceable ACKs so snapshot shedding cannot lose them.
    Configured framing overhead is charged on each accepted packet. Confirmation cuts resume from the first unsent part when the peer has enough tokens.
  - **Congestion-safe `WebSocket` fallback (`reelback-ws` & `reelback-webtransport-web`)**: Use
    `WebSocketConfig::wan_fallback()` on native servers (enabling Latest-Wins `LatestSnapshotSlot`
    coalescing plus `tcp_send_buffer_bytes: Some(16 * 1024)` to prevent OS kernel `SO_SNDBUF`
    buffers from swallowing stale 60 Hz snapshots under WAN congestion). `reelback-ws` defaults to
    `tls-native-roots` (zero `CDLA-Permissive-2.0` default dependency), offers optional
    `tls-webpki-roots`, and allows `default-features = false` for plain `ws://` or TLS-proxy setups.
    In browsers behind UDP/QUIC-blocking proxies, pair `WebTransportWebDriver` with
    `WebSocketWebDriver` (`WebSocketWebConfig::wan_fallback()`). Both drivers share the embedded
    Worker script (`WORKER_SCRIPT_SOURCE`) and require no COOP/COEP headers. Each dial creates an
    isolated, single-session Dedicated Worker. Never reuse a Worker instance for a reconnect or
    fallback dial.
  - **Automatic failover, visibility passthrough & `AuthRejectReason` symmetry**: Wrap ordered
    candidate drivers (`UDP -> WebTransport -> WebSocket` on native, `WebTransport -> WebSocket` on
    Wasm32) in `FallbackTransportDriver`. Forward tab visibility through
    `ClientRoom::notify_visibility` / `take_resync_needed` (which `FallbackTransportDriver`
    forwards cleanly to the active browser transport). All native and browser transports preserve
    post-connect `DisconnectReason::AuthRejected(AuthRejectReason)` (`AuthRejectReason::SchemaMismatch`,
    `AuthRejectReason::DuplicatePeerId`, or `AuthRejectReason::Custom(u16)`) unambiguously so
    `FallbackTransportDriver` stops fail-closed without retry loops.

### Record and verify a replay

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

## Bandwidth Accounting & Zero-Allocation Discipline

- **Field-level view filtering (`ViewMask`)**: Mark prediction-only velocity/cooldown fields with
  `ViewMask::PREDICTED` or `ViewMask::OWNER` so remote interpolated spectators receive only
  `ViewMask::PUBLIC` transform/state fields — cutting spectator component payload bandwidth by
  30%–50%.
- **Per-field wire profiling (`FieldBitStats` & `NetDbgBitProfiler`)**: Pass `NetDbgBitProfiler`
  as the `TelemetrySink` to `ServerRoom::broadcast_tick` for passive per-component bit budgets, or
  pass `Some(&mut stats)` to `ComponentSchema::encode_delta` to inspect the exact cost of each
  field. Pass `None` to skip per-field accounting.
- **Pre-reserve scratch buffers & warm entity slots for 0-alloc ticks**: When driving
  `MtuStateDatagramPacker` directly in tight server loops, call `peer.reserve_batch_ring_capacity(64)`,
  `priority.reserve_scratch(n)`, `packer.reserve_candidates(n)`, `scoped.reserve_scratch(n)`, and
  `StateBatchDecodeScratch::with_capacity(max_words)` once at startup, and call
  `priority.warm_entity(entity, component)` (or `server.warm_peer_priority(session, entity, comp_id)`)
  when an entity spawns so even tight-MTU deferred ticks perform strictly zero heap allocations.

## Common Pitfalls & Contract Reference

| Pitfall | Symptom | Reelback Contract & Fix |
| --- | --- | --- |
| **Sending ACKs on `Lane::ReliableOrdered`** | Head-of-line stalls freeze delta baseline advancement during burst loss | `InputAck`, `StateAck`, and `BaselineMissing` MUST stay strictly on `Lane::UnreliableFast`. `ServerRoom` rejects misplaced ACK lanes fail-closed. |
| **Overwriting one client baseline slot** | Multi-frame in-flight deltas sharing one `base_rev` double-apply residuals over 100+ ms RTT | `ClientRoom` indexes baselines in a 32-slot `rev`-keyed ring, merges same-rev views monotonically, and records `(base_rev, record_rev)` on every wire record. |
| **Ignoring `spawn_gen` on late Lane 0 packets** | Delayed `Full` datagram resurrects a despawned entity or contaminates re-entry | Every state record carries non-zero `spawn_gen`; `ClientRoom` rejects `spawn_gen == 0`, mismatched, or unspawned records and omits them from `StateAck::applied_mask`. |
| **Resetting priority before `try_send` succeeds** | Transport `WouldBlock` wipes starvation debt and burns `SentBatchRing` slots | Use two-phase `prepare` -> `try_send` -> `commit` / `discard` (handled automatically inside `ServerRoom::broadcast_tick`). |
| **Static `input_redundancy > 1` on `wss://`** | TCP retransmission + redundant input bundles cause congestion meltdown | Always query `TransportCapabilities::effective_input_redundancy(desired)` — automatically clamps to `1` on `ReliableFallback`. |
| **Leaving AOI-exited rigid bodies enabled** | Exited moving bodies collide invisibly as phantom walls until rollback commit | Place exited bodies into `QuarantineTable::quarantine_on_exit` AND immediately disable live physics collision; reclaim only once `exit_tick < committed`. |
| **Calling `mux.disconnect` instead of `server.disconnect_peer`** | Already-fetched messages in the same `poll()` batch can still promote or deliver input | Always kick peers via `ServerRoom::disconnect_peer(session, reason)` so the peer freezes fail-closed immediately. |
