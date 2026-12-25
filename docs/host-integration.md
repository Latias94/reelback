# Host Engine Integration Best Practices

Practical engineering rules for integrating Reelback (`reelback`, `reelback-core`, `reelback-wire`,
and opt-in transport or physics adapters) into a custom Rust game engine, ECS schedule,
Listen-Server, or Native + Browser Wasm32 cross-play stack.

## Choosing a Synchronization Mode

Select one primary mode per room using the validated presets (`RoomPreset` / `RelayPreset`)
before wiring custom adapters:

| Mode | Preset Entry | Best For | Authoritative Truth |
| --- | --- | --- | --- |
| **Mode B — Authoritative State** *(default)* | `RoomPreset::authoritative_action` | Action RPG, shooters, physics sandboxes, co-op, 2–128p cross-play | Dedicated or Listen-Server `ServerRoom` + `ShadowTable`; local client predicts & reconciles while remote entities interpolate. |
| **Mode A — Deterministic Rollback** | `RoomPreset::try_arena_rollback` | 2–8p fighting, sports, RTS, bit-exact `baryx` arenas | Shared deterministic `RollbackSession` + `InputAck` gap repair + BLAKE3 settled-prefix verification. |
| **Mode C — Shared Relay Authority** | `RelayPreset::cooperative_relay` | Zero-physics cloud relay co-op (e.g. physics party games) | Stateless/lightweight `RoomRelayServer` mediating single-owner leases, collaborator pulls, and atomic `TopologyBarrier` failover. |

- **Start with Mode B unless you explicitly require bit-exact full-world lockstep**: Mode B tolerates
  minor cross-ISA floating-point drift outside a short prediction window, scales smoothly with AOI
  interest management and late-join, and mixes predicted local actors with interpolated remote actors
  in the same room.
- **Always call `preset.validate()?`** after modifying any preset field; it checks cross-field
  invariants across `RollbackConfig`, `InputDelayController`, `ClockDilationController`,
  `DualRadiusInterest` (`exit_radius >= 1.25 * enter_radius`), and `ReconcileThresholds`.

## Canonical Fixed-Tick Frame Order

Keep all networking state transitions strictly Sans-IO inside your fixed simulation tick (`dt = 1/60s`),
and keep presentation smoothing (`SnapshotInterpolationBuffer`, `PresentationSmoother`) isolated
in your variable-rate render step so visual smoothing never feeds back into simulation inputs.

```text
Authoritative Server / Listen-Server Host (fixed tick T):
  1. room.poll(now, budget, &mut server_events)
     - Admit new sessions (they enter PeerStage::Loading — zero state sent yet)
     - Verify BLAKE3 SchemaFingerprint on ClientInGame -> PeerStage::InGame
     - Consume ClientInputReceived, Lane 0 StateAck / BaselineMissing / ClockPing, Lane 2 ScopeAck
  2. Step authoritative gameplay & physics simulation (tick T)
  3. Export dirty quantized components into ShadowTable:
     - room.upsert_component(entity, comp_id, CompletedTick(T), &words, is_sleeping)?
     - Call room.despawn_entity(entity) for destroyed entities
  4. room.broadcast_tick(CompletedTick(T), now, |session, peer, visible, candidates| { ... }, &mut telemetry)?
     - Reconciles ScopedEntities (chunks Spawn/Despawn within max_reliable_message)
     - Packs highest-priority dirty deltas strictly within each peer's dynamic MTU
     - Commits SentBatchRing & resets priority debt ONLY when transport try_send succeeds

Client (Local Host Peer 0 or Remote Native/Wasm Client):
  1. client.poll(now, budget, &mut client_events)
     - On Connected -> load level assets -> call client.signal_in_game()?
     - Handle EntitySpawned / EntityDespawned (guaranteed Spawn before ComponentUpdated)
     - On ComponentUpdated { entity, component, rev, tick, .. }:
       read exact words via client.component_words_at_rev(entity, component, rev)
       - Owned/predicted entity -> feed 3-zone reconciler / RollbackSession
       - Remote entity -> push InterpTransformSample into client.interpolation_mut()
  2. Sample local input -> client.send_input(tick, &encoded_input)?
  3. Periodically probe RTT -> client.send_clock_ping(now)?
  4. Render phase (variable Hz, presentation-only):
     - Query client.interpolation().sample_at(entity, render_tick, render_frac, dt_secs)
     - Apply PresentationSmoother::step_visual(render_dt, vel) to predicted entities
```

- **Readiness fence (`PeerStage::Loading` -> `InGame`)**: Never disable or bypass `signal_in_game()`.
  `ServerRoom` sends zero entity spawns or state snapshots while a peer is loading level assets, and
  disconnects schema-mismatched clients fail-closed with `DisconnectReason::AuthRejected(SCHEMA_MISMATCH_DISCONNECT_CODE)`.
- **Read exact revision words on multi-packet polls**: When a network burst delivers two batches in a
  single `client.poll()`, always read `client.component_words_at_rev(entity, comp, rev)` (instead of
  `latest_component_words`) when pushing historical samples into `SnapshotInterpolationBuffer` so each
  sample pairs with its exact authoritative tick.

## Listen-Server & Cross-Play `TransportMux`

Mount heterogeneous [`TransportDriver`] implementations inside one `ServerRoom` so a local Host
player (Player 0) runs the exact same `ClientRoom` gameplay code as remote Native QUIC, Browser
WebTransport, WebRTC, WebSocket, or Steam SDR players:

```rust
use reelback::core::{
    ClientRoom, ClientRoomConfig, ClientRoomEvent, CompletedTick, EntityKey, InMemoryConfig,
    InMemoryServerDriver, NetDbgBitProfiler, NetworkEntityId, PollBudget, PriorityCandidate,
    SequentialAuthHook, ServerRoom, ServerRoomConfig, Timestamp,
};
use reelback::wire::{
    ComponentSchema, DyadicAxisConfig, FieldDesc, FieldKind, SchemaTable, ViewMask,
    q_abs_from_f64,
};

const AXIS: DyadicAxisConfig = DyadicAxisConfig {
    frac_bits: 10,
    cell_bits: 18,
    cell_min: -512,
    cell_max: 511,
};

static POS_FIELDS: [FieldDesc; 3] = [
    FieldDesc::new("px", FieldKind::DyadicI64(AXIS))
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(12),
    FieldDesc::new("py", FieldKind::DyadicI64(AXIS))
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(12),
    FieldDesc::new("hp", FieldKind::BoundedU32 { min: 0, max: 1023 })
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(4),
];

fn main() {
    let schema = ComponentSchema::new("ActorState", 1, &POS_FIELDS).unwrap();
    let comp_id = schema.id();
    let mut schemas = SchemaTable::new();
    schemas.register(schema).unwrap();

    // 1. Mount InMemoryServerDriver for Host Player 0 (add QUIC/WebRTC/WS/Steam drivers alongside).
    let mem_srv = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let connector = mem_srv.connector();

    let mut server = ServerRoom::new(schemas.clone(), ServerRoomConfig::default());
    server.add_driver(Box::new(mem_srv));

    let mut host_client = ClientRoom::new(
        connector.connect_local_client(Vec::new()),
        schemas,
        ClientRoomConfig::default(),
    );

    let mut s_evs = Vec::new();
    let mut c_evs = Vec::new();
    let mut profiler = NetDbgBitProfiler::new();

    // 2. Connect & cross the schema-verified Loading -> InGame readiness fence.
    let t0 = Timestamp::from_millis(16);
    server.poll(t0, PollBudget::default(), &mut s_evs);
    host_client.poll(t0, PollBudget::default(), &mut c_evs);
    host_client.signal_in_game().unwrap();
    server.poll(t0, PollBudget::default(), &mut s_evs);
    assert_eq!(server.in_game_peer_count(), 1);

    // 3. Upsert quantized shadow words and run the Spawn -> ScopeAck -> Full -> Residual loop.
    let hero = EntityKey::new(NetworkEntityId::new(1).unwrap(), 0);
    let pack = |x: f64, y: f64, hp: u32| -> [u32; 5] {
        let qx = q_abs_from_f64(x, AXIS.frac_bits).unwrap() as u64;
        let qy = q_abs_from_f64(y, AXIS.frac_bits).unwrap() as u64;
        [qx as u32, (qx >> 32) as u32, qy as u32, (qy >> 32) as u32, hp]
    };

    for tick in 1..=4u64 {
        let now = Timestamp::from_millis(tick * 16 + 16);
        server
            .upsert_component(hero, comp_id, CompletedTick(tick), &pack(tick as f64 * 0.25, 1.0, 100), false)
            .unwrap();
        server.poll(now, PollBudget::default(), &mut s_evs);
        server
            .broadcast_tick(
                CompletedTick(tick),
                now,
                |_sid, _peer, vis, cands| {
                    vis.push((hero, ViewMask::PUBLIC));
                    cands.push(PriorityCandidate {
                        entity: hero,
                        component: comp_id,
                        view: ViewMask::PUBLIC,
                        base_relevance: 2000,
                        spawn_gen: 0,
                    });
                },
                &mut profiler,
            )
            .unwrap();
        c_evs.clear();
        host_client.poll(now, PollBudget::default(), &mut c_evs);
    }

    assert!(host_client.is_entity_spawned(hero));
    assert_eq!(host_client.latest_component_words(hero, comp_id).unwrap()[4], 100);
    assert!(profiler.total_component_bits() > 0);
    let _ = c_evs.iter().any(|e| matches!(e, ClientRoomEvent::ComponentUpdated { .. }));
}
```

## Physics & Engine Integration by Capability Tiers

Reelback never locks you into one ECS or physics engine. Implement only the capability tier your
host engine supports:

| Tier | Trait(s) | Unlocked Capabilities | Example Hosts |
| --- | --- | --- | --- |
| **Tier 1** | `ReplicationBridge` | Mode B `PredictiveInterpolate`, `ShadowTable` bit-packing, Mode C shared relay | Any ECS, SlotMap, scene graph, kinematic-only server, or custom gameplay runtime |
| **Tier 2** | + `RollbackBackend` | Full transactional `RollbackSession` (off-ring `pre_plan_rescue`, `AbortDisposition`, `Poisoned` fail-closed guard) | Jolt (`StateRecorder`), Box2D v3, Rapier, custom deterministic steppers |
| **Tier 3** | + `NonDestructiveReconcile`, `PortableCheckpoint`, `DeterminismDiagnostics` | Zero-wake sleeping-stack reconciliation, mid-match hot-join checkpoints (`BARYXWLD v1`), 6-stage desync bisection | First-party `reelback-baryx` (`BaryxHost2d` / `BaryxHost3d`) or custom engines |

- **Transactional rescue invariant**: `RollbackSession::execute_reconcile` (and
  `RollbackSession::execute_advance`) captures an off-ring `pre_plan_rescue` snapshot before
  mutating your host world. Always implement `RollbackBackend::capture` / `restore` to reuse
  pre-allocated snapshot slots (`recycle_slot`) so warm CoW physics captures and restores allocate
  zero heap bytes.
- **Zero-wake sleeping stacks (Mode B)**: In Tier-3 reconciliation, classify divergence via
  `classify_reconcile_zone` before touching physics bodies. Entities inside `ReconcileThresholds`
  return `ReconcileZone::SkipNoOp` and must never wake sleeping islands.
- **Periodic hashing (`digest_interval`)**: For 60 Hz rollback arenas where per-frame BLAKE3 hashing
  is unnecessary overhead, set `RollbackConfig::digest_interval = 8` (hashes every 8th settled frame,
  ~41% faster than per-frame hashing while pinpointing the first divergent *sampled* tick via
  `SettledPrefixLog::locate_first_divergence`; use `digest_interval = 1` or replay the 8-tick
  window for exact single-frame bisection), or set `0` to disable periodic hashing during pure
  throughput runs.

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
use reelback::core::{
    CompletedTick, EntityKey, InterpConfig, InterpTransformSample, NetworkEntityId,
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
    let entity = EntityKey::new(NetworkEntityId::new(7).unwrap(), 0);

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
    let mid = interp.sample_at(entity, 13, 0.0, 1.0 / 60.0).unwrap();
    assert!(!mid.snapped);
    assert!((mid.position_f64[0] - 100_001.0).abs() < 1e-9);

    // Portal jump bumps `teleport_epoch` -> immediate cut, zero wall smear.
    interp.push_sample(entity, InterpTransformSample {
        tick: CompletedTick(14),
        position_f64: [100_003.0, 2.0, -50_000.0],
        teleport_epoch: 1,
        ..Default::default()
    });
    let cut = interp.sample_at(entity, 15, 0.0, 1.0 / 60.0).unwrap();
    assert!(cut.snapped);
    assert!((cut.position_f64[0] - 100_003.0).abs() < 1e-9);
}
```

## Bandwidth Accounting & Zero-Allocation Discipline

- **Field-level view filtering (`ViewMask`)**: Mark prediction-only velocity/cooldown fields with
  `ViewMask::PREDICTED` or `ViewMask::OWNER` so remote interpolated spectators receive only
  `ViewMask::PUBLIC` transform/state fields — cutting spectator bandwidth by 30%–50%.
- **Per-field wire profiling (`FieldBitStats` & `NetDbgBitProfiler`)**: Pass `NetDbgBitProfiler`
  as the `TelemetrySink` to `ServerRoom::broadcast_tick` for passive per-component bit budgets, or
  call `encode_component_delta_profiled` in debug tools to inspect exact bit cost per field index
  without adding a single branch to the unprofiled production encoder.
- **Pre-reserve scratch buffers & warm entity slots for 0-alloc ticks**: When driving
  `MtuStateDatagramPacker` directly in tight server loops, call `peer.reserve_batch_ring_capacity(64)`,
  `priority.reserve_scratch(n)`, `packer.reserve_candidates(n)`, `scoped.reserve_scratch(n)`, and
  `StateBatchDecodeScratch::with_capacity(max_words)` once at startup, and call
  `priority.warm_entity(entity, component)` when an entity spawns so even tight-MTU deferred ticks
  perform strictly zero heap allocations.

## Common Pitfalls & Contract Reference

| Pitfall | Symptom | Reelback Contract & Fix |
| --- | --- | --- |
| **Sending ACKs on `Lane::ReliableOrdered`** | Head-of-line stalls freeze delta baseline advancement during burst loss | `InputAck`, `StateAck`, and `BaselineMissing` MUST stay strictly on `Lane::UnreliableFast`. `ServerRoom` rejects misplaced ACK lanes fail-closed. |
| **Overwriting one client baseline slot** | Multi-frame in-flight deltas sharing one `base_rev` double-apply residuals over 100+ ms RTT | `ClientRoom` indexes baselines in a 32-slot `rev`-keyed ring and records `base_rev` + `record_rev` on every wire record. |
| **Ignoring `spawn_gen` on late Lane 0 packets** | Delayed `Full` datagram resurrects a despawned entity or contaminates re-entry | Every state record carries `spawn_gen`; `ClientRoom` rejects mismatched or unspawned records and omits them from `StateAck::applied_mask`. |
| **Resetting priority before `try_send` succeeds** | Transport `WouldBlock` wipes starvation debt and burns `SentBatchRing` slots | Use two-phase `prepare_for_peer` -> `try_send` -> `commit_prepared` / `discard_prepared` (handled automatically inside `ServerRoom::broadcast_tick`). |
| **Static `input_redundancy > 1` on `wss://`** | TCP retransmission + redundant input bundles cause congestion meltdown | Always query `TransportCapabilities::effective_input_redundancy(desired)` — automatically clamps to `1` on `ReliableFallback`. |
| **Leaving AOI-exited rigid bodies enabled** | Exited moving bodies collide invisibly as phantom walls until rollback commit | Place exited bodies into `QuarantineTable::quarantine_on_exit` AND immediately disable live physics collision; reclaim only once `exit_tick < committed`. |
