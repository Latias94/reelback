//! Live browser WASM netcode lab powered by real `reelback-wire`, `reelback-core`,
//! and `reelback-simnet` with zero JS/WASI imports.

use std::cell::RefCell;

use reelback_core::{
    BeforeFrame, ClientPresentation, ClientRoom, ClientRoomConfig, ClientRoomEvent, CompletedTick,
    DecodedRecordAction, DesyncPolicy, DeterministicSession, EntityKey, FastAckMessage,
    InputBundleLimits, InterpConfig, InterpTransformSample, MtuStateDatagramPacker,
    NetDbgComponentStats, NetworkEntityId, NoopTelemetrySink, OutboundMessage, PeerId,
    PeerInputAckState, PeerReplicationState, PollBudget, PriorityAccumulator, PriorityCandidate,
    RecordApplyOutcome, RepeatLastInputPredictor, RollbackBackend, RollbackConfig, ServerRoom,
    ServerRoomConfig, SessionId, ShadowTable, SingleSessionClient, SmoothingAction,
    StateBatchDecodeScratch, StateBatchSink, TelemetryEvent, TelemetrySink, Timestamp,
    TransportDriver, TransportEvent, compute_base_relevance, decode_compact_state_batch_datagram,
    pack_adaptive_input_bundle_into,
};
use reelback_simnet::{LinkProfile, SimDriver, SimNetwork};
use reelback_wire::{
    BudgetTracker, ComponentId, ComponentSchema, DecodeBudget, DyadicAxisConfig, FieldDesc,
    FieldKind, SchemaTable, StateEncoding, ViewMask, q_abs_from_f64, q_abs_to_f64,
};

const TICK_US: u64 = 16_667;
const DT: f32 = 1.0 / 60.0;

const POS_AXIS: DyadicAxisConfig = DyadicAxisConfig {
    frac_bits: 10,
    cell_bits: 18,
    cell_min: -512,
    cell_max: 511,
};

static ACTOR_FIELDS: [FieldDesc; 4] = [
    FieldDesc::new("px", FieldKind::DyadicI64(POS_AXIS))
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(12),
    FieldDesc::new("py", FieldKind::DyadicI64(POS_AXIS))
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(12),
    FieldDesc::new("tp", FieldKind::BoundedU32 { min: 0, max: 1023 }).with_view(ViewMask::PUBLIC),
    FieldDesc::new("vel_flag", FieldKind::BoundedU32 { min: 0, max: 255 })
        .with_view(ViewMask::OWNER),
];

fn build_actor_schemas() -> (SchemaTable, ComponentId) {
    let schema = ComponentSchema::new("LabActor", 1, &ACTOR_FIELDS).unwrap();
    let id = schema.id();
    let mut table = SchemaTable::new();
    table.register(schema).unwrap();
    (table, id)
}

type ActorWords = [u32; 6];

fn pack_actor(x: f64, y: f64, tp: u32, flag: u32) -> ActorWords {
    let qx = q_abs_from_f64(x, POS_AXIS.frac_bits).unwrap_or(0) as u64;
    let qy = q_abs_from_f64(y, POS_AXIS.frac_bits).unwrap_or(0) as u64;
    [
        qx as u32,
        (qx >> 32) as u32,
        qy as u32,
        (qy >> 32) as u32,
        tp.min(1023),
        flag.min(255),
    ]
}

fn unpack_actor(words: &[u32]) -> (f64, f64, u32) {
    if words.len() < 5 {
        return (0.0, 0.0, 0);
    }
    let qx = (u64::from(words[0]) | (u64::from(words[1]) << 32)) as i64;
    let qy = (u64::from(words[2]) | (u64::from(words[3]) << 32)) as i64;
    (
        q_abs_to_f64(qx, POS_AXIS.frac_bits).unwrap_or_default(),
        q_abs_to_f64(qy, POS_AXIS.frac_bits).unwrap_or_default(),
        words[4],
    )
}

fn make_link_profile(rtt_ms: u32, loss_pct: u32, mtu: usize) -> LinkProfile {
    let one_way = u64::from(rtt_ms.max(2)) * 500;
    let loss_ppm = (loss_pct.min(45) * 10_000).min(450_000);
    LinkProfile {
        one_way_latency_us: one_way,
        jitter_us: (one_way / 5).min(25_000),
        random_loss_ppm: loss_ppm / 2,
        burst_enter_ppm: if loss_pct > 0 {
            (loss_pct.min(20) * 2_500).min(80_000)
        } else {
            0
        },
        burst_exit_ppm: 350_000,
        burst_loss_ppm: if loss_pct > 0 { 650_000 } else { 0 },
        reorder_ppm: if rtt_ms >= 40 { 40_000 } else { 0 },
        reorder_extra_delay_us: if rtt_ms >= 40 { 20_000 } else { 0 },
        duplicate_ppm: if rtt_ms >= 40 { 15_000 } else { 0 },
        bandwidth_bytes_per_sec: None,
        max_unreliable_payload: mtu.clamp(128, 1400),
        max_reliable_message: 128 * 1024,
        max_send_queue_bytes: 512 * 1024,
        reliable_fallback_mode: false,
        ws_backpressure_bytes: 32 * 1024,
    }
}

/// Visual packet blip flying across the top network telemetry lane.
#[derive(Clone, Copy)]
struct PacketBlip {
    progress: f32,
    speed: f32,
    to_client: bool,
    kind: u8, // 0 = state delta, 1 = full/heal, 2 = dropped, 3 = ack/input
}

#[derive(Clone, Copy)]
struct ActorSim {
    entity: EntityKey,
    x: f32,
    y: f32,
    vx: f32,
    vy: f32,
    tp_epoch: u32,
}

// Both actor scenes assign consecutive IDs starting at one and never respawn actors.
fn actor_index(entity: EntityKey) -> Option<usize> {
    if entity.spawn_incarnation != 0 {
        return None;
    }
    usize::try_from(entity.network_id.get() - 1).ok()
}

const MODE_B_ACTORS: usize = 10;

#[derive(Clone, Copy, Default)]
struct ClientActor {
    previous: Option<(u64, f64, f64)>,
    awaiting_heal: bool,
}

// The lab displays only LabActor's average wire cost, so no per-component map is needed.
struct ActorBitMeter {
    component: ComponentId,
    stats: NetDbgComponentStats,
}

impl ActorBitMeter {
    fn new(component: ComponentId) -> Self {
        Self {
            component,
            stats: NetDbgComponentStats::default(),
        }
    }

    fn record(&mut self, component: ComponentId, bits: u32) {
        if component == self.component {
            self.stats.record_count = self.stats.record_count.saturating_add(1);
            self.stats.total_bits = self.stats.total_bits.saturating_add(u64::from(bits));
        }
    }
}

impl TelemetrySink for ActorBitMeter {
    fn on_event(&mut self, event: TelemetryEvent) {
        if let TelemetryEvent::ComponentEncoded {
            component, bits, ..
        } = event
        {
            self.record(component, bits);
        }
    }
}

struct ModeBScene {
    comp_id: ComponentId,
    server: ServerRoom,
    client: ClientRoom<SingleSessionClient<SimDriver>>,
    presentation: ClientPresentation,
    actors: Vec<ActorSim>,
    client_actors: [ClientActor; MODE_B_ACTORS],
    profiler: ActorBitMeter,
    s_evs: Vec<reelback_core::ServerRoomEvent>,
    c_evs: Vec<ClientRoomEvent>,
    tick: u64,
    now_us: u64,
    steer: [f32; 2],
    baseline_heals: u32,
    heal_requests: u32,
    last_heal_flash: u32,
    last_teleport_flash: u32,
    blips: Vec<PacketBlip>,
    digest: [u8; 32],
    last_client_rx_count: u32,
    total_sent_batches: u32,
}

impl ModeBScene {
    fn new(rtt_ms: u32, loss_pct: u32, mtu: usize) -> Self {
        let (schemas, comp_id) = build_actor_schemas();
        let sim = SimNetwork::new(0x5245_454C_0001);
        let srv_drv = sim.create_endpoint();
        let cli_drv = sim.create_endpoint();
        let profile = make_link_profile(rtt_ms, loss_pct, mtu);
        let (_srv_sid, cli_sid) = sim
            .try_connect_pair(&srv_drv, &cli_drv, profile, profile)
            .expect("connect sim pair");

        let mut server = ServerRoom::new(
            schemas.clone(),
            ServerRoomConfig {
                max_datagram_bytes: mtu.clamp(128, 1400),
                ..ServerRoomConfig::default()
            },
        );
        server.mount_driver(srv_drv);

        let mut client = ClientRoom::new(
            SingleSessionClient::new(cli_drv, cli_sid),
            schemas,
            ClientRoomConfig {
                decode_budget: DecodeBudget::default(),
                ..ClientRoomConfig::default()
            },
        );
        let presentation = ClientPresentation::new(InterpConfig {
            interpolation_delay_ticks: 2,
            smoothing_action: SmoothingAction::InterpolateAndExtrapolate {
                max_extrapolation_ticks: 2,
            },
            max_smoothing_distance_m: 3.5,
            ring_capacity: 24,
        });

        let mut actors = Vec::with_capacity(MODE_B_ACTORS);
        for i in 0..MODE_B_ACTORS as u64 {
            let angle = (i as f32) * 0.628_318_5;
            let r = if i == 0 {
                0.0
            } else {
                4.2 + (i % 3) as f32 * 1.1
            };
            let speed = if i == 0 {
                2.4
            } else {
                2.1 + (i % 4) as f32 * 0.55
            };
            actors.push(ActorSim {
                entity: EntityKey::new(NetworkEntityId::new(i + 1).unwrap(), 0),
                x: r * angle.cos(),
                y: r * angle.sin(),
                vx: -speed * angle.sin(),
                vy: speed * angle.cos(),
                tp_epoch: 0,
            });
        }

        let mut s_evs = Vec::new();
        let mut c_evs = Vec::new();
        let mut now_us = 0u64;
        // Bootstrap connection & InGame handshake cleanly.
        for _ in 0..40 {
            now_us += TICK_US;
            let now = Timestamp::from_micros(now_us);
            let _ = server.poll(now, PollBudget::default(), &mut s_evs);
            let _ = client.poll(now, PollBudget::default(), &mut c_evs);
            if client.is_connected() && client.stage() == reelback_core::PeerStage::Loading {
                let _ = client.signal_in_game();
            }
            if client.stage() == reelback_core::PeerStage::InGame {
                break;
            }
        }

        let mut scene = Self {
            comp_id,
            server,
            client,
            presentation,
            actors,
            client_actors: [ClientActor::default(); MODE_B_ACTORS],
            profiler: ActorBitMeter::new(comp_id),
            s_evs,
            c_evs,
            tick: 0,
            now_us,
            steer: [0.0, 0.0],
            baseline_heals: 0,
            heal_requests: 0,
            last_heal_flash: 0,
            last_teleport_flash: 0,
            blips: Vec::new(),
            digest: [0u8; 32],
            last_client_rx_count: 0,
            total_sent_batches: 0,
        };
        scene.recompute_digest();
        scene
    }

    fn step(&mut self) {
        self.tick += 1;
        self.now_us += TICK_US;
        let now = Timestamp::from_micros(self.now_us);
        self.last_heal_flash = self.last_heal_flash.saturating_sub(1);
        self.last_teleport_flash = self.last_teleport_flash.saturating_sub(1);

        // Advance authoritative actors inside [-8.0, 8.0] x [-5.0, 5.0] arena.
        for (idx, a) in self.actors.iter_mut().enumerate() {
            if idx == 0 {
                let target_vx = if self.steer[0].abs() + self.steer[1].abs() > 0.05 {
                    self.steer[0] * 6.5
                } else {
                    let phase = (self.tick as f32) * 0.032;
                    5.2 * phase.cos()
                };
                let target_vy = if self.steer[0].abs() + self.steer[1].abs() > 0.05 {
                    self.steer[1] * 6.5
                } else {
                    let phase = (self.tick as f32) * 0.064;
                    3.2 * phase.cos()
                };
                a.vx += (target_vx - a.vx) * 0.14;
                a.vy += (target_vy - a.vy) * 0.14;
            }
            a.x += a.vx * DT;
            a.y += a.vy * DT;
            if a.x > 7.8 {
                a.x = 7.8;
                a.vx = -a.vx.abs();
            } else if a.x < -7.8 {
                a.x = -7.8;
                a.vx = a.vx.abs();
            }
            if a.y > 4.6 {
                a.y = 4.6;
                a.vy = -a.vy.abs();
            } else if a.y < -4.6 {
                a.y = -4.6;
                a.vy = a.vy.abs();
            }
            let words = pack_actor(f64::from(a.x), f64::from(a.y), a.tp_epoch, 1);
            let _ = self.server.upsert_component(
                a.entity,
                self.comp_id,
                CompletedTick(self.tick),
                &words,
                false,
            );
        }

        self.s_evs.clear();
        let _ = self
            .server
            .poll(now, PollBudget::default(), &mut self.s_evs);

        let actors = &self.actors;
        let comp_id = self.comp_id;
        let sent = self
            .server
            .broadcast_tick(
                CompletedTick(self.tick),
                now,
                |_sid, _peer, vis, cands| {
                    for (idx, a) in actors.iter().enumerate() {
                        vis.push((a.entity, ViewMask::PUBLIC));
                        let dist_sq = ((idx as u64) * 18).pow(2);
                        cands.push(PriorityCandidate {
                            entity: a.entity,
                            component: comp_id,
                            view: ViewMask::PUBLIC,
                            base_relevance: compute_base_relevance(
                                dist_sq,
                                100 * 100,
                                if idx == 0 { 2000 } else { 1000 },
                            ),
                            spawn_gen: 0,
                        });
                    }
                },
                &mut self.profiler,
            )
            .unwrap_or(0);

        if sent > 0 {
            self.total_sent_batches = self.total_sent_batches.saturating_add(sent as u32);
            if self.blips.len() < 48 {
                let kind = if self.last_heal_flash > 0 { 1 } else { 0 };
                self.blips.push(PacketBlip {
                    progress: 0.0,
                    speed: 0.06,
                    to_client: true,
                    kind,
                });
            }
        }

        if self.tick.is_multiple_of(12) {
            let _ = self.client.send_clock_ping(now);
        }

        self.c_evs.clear();
        let _ = self
            .client
            .poll(now, PollBudget::default(), &mut self.c_evs);
        if self.client.is_connected()
            && self.client.stage() == reelback_core::PeerStage::Loading
        {
            let _ = self.client.signal_in_game();
        }
        let mut updated_this_tick = 0u32;
        for ev in &self.c_evs {
            match ev {
                ClientRoomEvent::ComponentUpdated {
                    entity,
                    words,
                    tick,
                    encoding,
                    ..
                } => {
                    let (entity, tick, encoding) = (*entity, *tick, *encoding);
                    let Some(actor) =
                        actor_index(entity).and_then(|i| self.client_actors.get_mut(i))
                    else {
                        continue;
                    };
                    updated_this_tick += 1;
                    let (px, py, tp) = unpack_actor(words);
                    // Estimate client-side velocity strictly from previously received client
                    // snapshots (never peeking at live authoritative server velocity!).
                    let (vx, vy) = match actor.previous {
                        Some((prev_tick, prev_x, prev_y)) if tick.get() > prev_tick => {
                            let dt_s = (tick.get() - prev_tick) as f64 * f64::from(DT);
                            if dt_s > 0.0 {
                                (((px - prev_x) / dt_s) as f32, ((py - prev_y) / dt_s) as f32)
                            } else {
                                (0.0, 0.0)
                            }
                        }
                        _ => (0.0, 0.0),
                    };
                    if actor
                        .previous
                        .is_none_or(|(prev_t, _, _)| tick.get() >= prev_t)
                    {
                        actor.previous = Some((tick.get(), px, py));
                    }
                    self.presentation.interpolation_mut().push_sample(
                        entity,
                        InterpTransformSample {
                            tick,
                            position_f64: [px, py, 0.0],
                            linear_velocity: [vx, vy, 0.0],
                            teleport_epoch: tp,
                            ..Default::default()
                        },
                    );
                    if encoding == StateEncoding::Full {
                        if std::mem::take(&mut actor.awaiting_heal) {
                            self.baseline_heals = self.baseline_heals.saturating_add(1);
                            self.last_heal_flash = 35;
                        }
                        if self.blips.len() < 48 {
                            self.blips.push(PacketBlip {
                                progress: 0.0,
                                speed: 0.08,
                                to_client: false,
                                kind: 3,
                            });
                        }
                    }
                }
                ClientRoomEvent::BaselineMissingSent { entity, .. } => {
                    if let Some(actor) =
                        actor_index(*entity).and_then(|i| self.client_actors.get_mut(i))
                    {
                        actor.awaiting_heal = true;
                    }
                    self.heal_requests = self.heal_requests.saturating_add(1);
                    if self.blips.len() < 48 {
                        self.blips.push(PacketBlip {
                            progress: 0.0,
                            speed: 0.07,
                            to_client: false,
                            kind: 1,
                        });
                    }
                }
                _ => {}
            }
        }
        self.last_client_rx_count = updated_this_tick;
        for b in &mut self.blips {
            b.progress += b.speed;
        }
        self.blips.retain(|b| b.progress <= 1.0);
        self.recompute_digest();
    }

    fn trigger_teleport(&mut self) {
        if let Some(hero) = self.actors.first_mut() {
            hero.x = -hero.x.signum() * 6.4;
            hero.y = -hero.y.signum() * 3.4;
            hero.tp_epoch = (hero.tp_epoch + 1) % 1024;
            self.last_teleport_flash = 30;
            self.recompute_digest();
        }
    }

    fn trigger_baseline_resync(&mut self) {
        for (a, actor) in self.actors.iter().zip(&mut self.client_actors) {
            if self.client.request_baseline_resync(a.entity, self.comp_id) {
                actor.awaiting_heal = true;
            }
        }
        self.last_heal_flash = 30;
    }

    fn recompute_digest(&mut self) {
        let mut h = blake3::Hasher::new_derive_key("reelback.demo.mode_b.v1");
        h.update(&self.tick.to_le_bytes());
        for a in &self.actors {
            h.update(&a.x.to_bits().to_le_bytes());
            h.update(&a.y.to_bits().to_le_bytes());
            h.update(&a.tp_epoch.to_le_bytes());
        }
        self.digest = *h.finalize().as_bytes();
    }
}

// ============================================================================
// Scene 1: Mode A Bit-Exact Rollback Arena (Two Real DeterministicSessions + SimNet)
// ============================================================================

#[derive(Clone, PartialEq)]
struct PuckWorld {
    frame: BeforeFrame,
    // 6 deterministic colliding pucks (fixed-point integer milli-units for bit-exact cross-ISA parity!)
    x: [i32; 6],
    y: [i32; 6],
    vx: [i32; 6],
    vy: [i32; 6],
}

impl PuckWorld {
    fn new() -> Self {
        Self {
            frame: BeforeFrame::ZERO,
            x: [-4500, 4500, -1800, 1800, 0, 0],
            y: [0, 0, -2400, 2400, -1200, 1200],
            vx: [120, -120, 80, -80, 95, -95],
            vy: [65, -65, 110, -110, -70, 70],
        }
    }

    fn step_deterministic(&mut self, inputs: &[u8]) {
        let p0 = inputs.first().copied().unwrap_or(0);
        let p1 = inputs.get(1).copied().unwrap_or(0);
        // Apply player 0 (puck 0) & player 1 (puck 1) steering bits.
        Self::apply_input(&mut self.vx[0], &mut self.vy[0], p0);
        Self::apply_input(&mut self.vx[1], &mut self.vy[1], p1);

        for i in 0..6 {
            self.x[i] = self.x[i].saturating_add(self.vx[i]);
            self.y[i] = self.y[i].saturating_add(self.vy[i]);
            // Gentle damping
            self.vx[i] = (self.vx[i] * 995) / 1000;
            self.vy[i] = (self.vy[i] * 995) / 1000;
            if self.x[i] > 7400 {
                self.x[i] = 7400;
                self.vx[i] = -self.vx[i].abs();
            } else if self.x[i] < -7400 {
                self.x[i] = -7400;
                self.vx[i] = self.vx[i].abs();
            }
            if self.y[i] > 4200 {
                self.y[i] = 4200;
                self.vy[i] = -self.vy[i].abs();
            } else if self.y[i] < -4200 {
                self.y[i] = -4200;
                self.vy[i] = self.vy[i].abs();
            }
        }
        // Pairwise elastic integer separation (radius = 650 milli-units -> min_dist = 1300).
        for i in 0..6 {
            for j in (i + 1)..6 {
                let dx = i64::from(self.x[j] - self.x[i]);
                let dy = i64::from(self.y[j] - self.y[i]);
                let d2 = dx * dx + dy * dy;
                if d2 > 0 && d2 < 1300 * 1300 {
                    let nx = (dx * 120) / 1300;
                    let ny = (dy * 120) / 1300;
                    self.vx[i] = self.vx[i].saturating_sub(nx as i32);
                    self.vy[i] = self.vy[i].saturating_sub(ny as i32);
                    self.vx[j] = self.vx[j].saturating_add(nx as i32);
                    self.vy[j] = self.vy[j].saturating_add(ny as i32);
                    self.x[i] = self.x[i].saturating_sub((nx * 2) as i32);
                    self.y[i] = self.y[i].saturating_sub((ny * 2) as i32);
                    self.x[j] = self.x[j].saturating_add((nx * 2) as i32);
                    self.y[j] = self.y[j].saturating_add((ny * 2) as i32);
                }
            }
        }
    }

    fn apply_input(vx: &mut i32, vy: &mut i32, bits: u8) {
        if (bits & 1) != 0 {
            *vx = vx.saturating_sub(26);
        }
        if (bits & 2) != 0 {
            *vx = vx.saturating_add(26);
        }
        if (bits & 4) != 0 {
            *vy = vy.saturating_sub(26);
        }
        if (bits & 8) != 0 {
            *vy = vy.saturating_add(26);
        }
        if (bits & 16) != 0 {
            // Sudden dash impulse!
            *vx = (*vx * 3) / 2 + 180;
            *vy = (*vy * 3) / 2 - 140;
        }
        *vx = (*vx).clamp(-420, 420);
        *vy = (*vy).clamp(-420, 420);
    }

    fn state_digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new_derive_key("reelback.demo.mode_a.v1");
        for i in 0..6 {
            h.update(&self.x[i].to_le_bytes());
            h.update(&self.y[i].to_le_bytes());
            h.update(&self.vx[i].to_le_bytes());
            h.update(&self.vy[i].to_le_bytes());
        }
        *h.finalize().as_bytes()
    }
}

struct PuckHost {
    world: PuckWorld,
}

impl RollbackBackend for PuckHost {
    type Effect = ();
    type Snapshot = PuckWorld;
    type Input = u8;
    type Error = ();

    fn tick(&self) -> Result<BeforeFrame, Self::Error> {
        Ok(self.world.frame)
    }

    fn capture(&mut self, slot: &mut Option<Self::Snapshot>) -> Result<(), Self::Error> {
        *slot = Some(self.world.clone());
        Ok(())
    }

    fn restore(&mut self, snapshot: &Self::Snapshot) -> Result<(), Self::Error> {
        self.world = snapshot.clone();
        Ok(())
    }

    fn step(
        &mut self,
        frame: BeforeFrame,
        inputs: &[Self::Input],
        _: &mut reelback_core::StepContext<'_, ()>,
    ) -> Result<(), Self::Error> {
        self.world.step_deterministic(inputs);
        self.world.frame = BeforeFrame(frame.get().saturating_add(1));
        Ok(())
    }

    fn state_digest(&self) -> Result<[u8; 32], Self::Error> {
        Ok(self.world.state_digest())
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u32)]
enum ResetReason {
    Input = 4,
    Transport = 5,
    History = 6,
}

struct ModeAScene {
    host0: PuckHost,
    host1: PuckHost,
    histories: [std::collections::BTreeMap<BeforeFrame, u8>; 2],
    sess0: DeterministicSession<PuckWorld, u8>,
    sess1: DeterministicSession<PuckWorld, u8>,
    drv0: SimDriver,
    drv1: SimDriver,
    sid0: SessionId,
    sid1: SessionId,
    evs0: Vec<TransportEvent>,
    evs1: Vec<TransportEvent>,
    tick: u64,
    now_us: u64,
    burst_p1: bool,
    rewind_flash: u32,
    p0_last_replay_steps: u64,
    verified_ticks: u64,
    last_shared_committed: u64,
    ticks_since_commit: u32,
    stalled: bool,
    reset_reason: Option<ResetReason>,
    ack0: PeerInputAckState,
    ack1: PeerInputAckState,
    digest_match: bool,
    confirmed_digest: [u8; 32],
    blips: Vec<PacketBlip>,
}

impl ModeAScene {
    fn new(rtt_ms: u32, loss_pct: u32) -> Result<Self, ()> {
        let cfg0 = RollbackConfig {
            player_count: 2,
            local_player: 0,
            max_prediction: 24,
            max_input_delay: 4,
            initial_input_delay: 1,
            snapshot_capacity: 32,
            input_capacity: 64,
            settled_log_capacity: 128,
            digest_interval: ::core::num::NonZeroU32::new(1),
            desync_policy: DesyncPolicy::DetectAndReport,
        };
        let cfg1 = RollbackConfig {
            local_player: 1,
            ..cfg0
        };
        let sim = SimNetwork::new(0x5245_454C_0002);
        let mut drv0 = sim.create_endpoint();
        let mut drv1 = sim.create_endpoint();
        let profile = make_link_profile(rtt_ms.clamp(2, 300), loss_pct.min(25), 1150);
        let (sid0, sid1) = sim
            .try_connect_pair(&drv0, &drv1, profile, profile)
            .map_err(|_| ())?;

        let mut evs0 = Vec::new();
        let mut evs1 = Vec::new();
        let _ = drv0.poll(Timestamp::ZERO, &mut evs0, PollBudget::default());
        let _ = drv1.poll(Timestamp::ZERO, &mut evs1, PollBudget::default());

        let mut host0 = PuckHost {
            world: PuckWorld::new(),
        };
        let mut host1 = PuckHost {
            world: PuckWorld::new(),
        };
        let mut sess0 = DeterministicSession::new(cfg0, 0).map_err(|_| ())?;
        let mut sess1 = DeterministicSession::new(cfg1, 0).map_err(|_| ())?;
        let _ = sess0.initialize(&mut host0, 0xA11C_E001);
        let _ = sess1.initialize(&mut host1, 0xA11C_E001);
        let confirmed_digest = host0.world.state_digest();

        Ok(Self {
            host0,
            host1,
            histories: std::array::from_fn(|_| {
                (0..u64::from(sess0.input_delay()))
                    .map(|i| (BeforeFrame(i), 0))
                    .collect()
            }),
            sess0,
            sess1,
            drv0,
            drv1,
            sid0,
            sid1,
            evs0,
            evs1,
            tick: 0,
            now_us: 0,
            burst_p1: false,
            rewind_flash: 0,
            p0_last_replay_steps: 0,
            verified_ticks: 0,
            last_shared_committed: 0,
            ticks_since_commit: 0,
            stalled: false,
            reset_reason: None,
            ack0: PeerInputAckState::default(),
            ack1: PeerInputAckState::default(),
            digest_match: false,
            confirmed_digest,
            blips: Vec::new(),
        })
    }

    fn synth_input(player: usize, tick: u64, burst: bool) -> u8 {
        let mut bits = 0u8;
        let phase = (tick / 18 + (player as u64) * 3) % 4;
        bits |= match phase {
            0 => 2 | 4,
            1 => 2 | 8,
            2 => 1 | 8,
            _ => 1 | 4,
        };
        if burst || (tick % 47 == (player as u64) * 19) {
            bits |= 16;
        }
        bits
    }

    fn send_inputs(
        now: Timestamp,
        driver: &mut SimDriver,
        sid: SessionId,
        sess: &mut DeterministicSession<PuckWorld, u8>,
        remote: usize,
        peer_ack: &PeerInputAckState,
        input: u8,
        history: &mut std::collections::BTreeMap<BeforeFrame, u8>,
    ) -> Result<(), ResetReason> {
        // A full prediction window can stall a peer for multiple render ticks. Keep the
        // original input for that frame and continue sending ACKs while waiting.
        let target = BeforeFrame(sess.current_frame().get() + u64::from(sess.input_delay()));
        if !history.contains_key(&target) {
            sess.submit_local_input(input)
                .map_err(|_| ResetReason::Input)?;
            history.insert(target, input);
        }
        let first_gap = peer_ack
            .contiguous_through
            .map_or(0, |f| f.get().saturating_add(1));
        history.retain(|f, _| f.get() >= first_gap);
        if history
            .first_key_value()
            .is_some_and(|(f, _)| f.get() > first_gap)
        {
            return Err(ResetReason::History);
        }
        let caps = driver.capabilities(sid).ok_or(ResetReason::Transport)?;
        let max = driver
            .payload_limits(sid)
            .ok_or(ResetReason::Transport)?
            .max_unreliable_payload;
        let mut header = [0; 32];
        let len = sess
            .build_input_ack_for(remote, 1)
            .ok_or(ResetReason::Input)?
            .encode_into(&mut header)
            .map_err(|_| ResetReason::Input)?;
        if max < 1 + len + 9 {
            return Err(ResetReason::Transport);
        }
        let source = history;
        let mut selected = Vec::new();
        pack_adaptive_input_bundle_into(
            source.iter(),
            BeforeFrame::ZERO,
            peer_ack,
            &caps,
            InputBundleLimits {
                desired_redundancy: 16,
                max_payload_bytes: max,
                header_bytes: 1 + len,
            },
            |_| 9,
            &mut selected,
        );
        let items: Vec<_> = selected
            .into_iter()
            .filter_map(|f| source.get(&f).map(|v| (f, *v)))
            .collect();
        let mut packet = Vec::with_capacity(1 + len + 9 * items.len());
        packet.push(len as u8);
        packet.extend_from_slice(&header[..len]);
        for (frame, value) in items {
            packet.extend_from_slice(&frame.get().to_le_bytes());
            packet.push(value);
        }
        driver
            .try_send(sid, OutboundMessage::fast_input(packet, None), now)
            .map_err(|_| ResetReason::Transport)
    }

    fn ingest_bundles(
        evs: &[TransportEvent],
        remote: usize,
        sess: &mut DeterministicSession<PuckWorld, u8>,
        peer_ack: &mut PeerInputAckState,
    ) -> Result<(), ResetReason> {
        for ev in evs {
            if matches!(ev, TransportEvent::Disconnected { .. }) {
                return Err(ResetReason::Transport);
            }
            let TransportEvent::Message(m) = ev else {
                continue;
            };
            let (&len, rest) = m.payload.split_first().ok_or(ResetReason::Transport)?;
            let (header, body) = rest
                .split_at_checked(usize::from(len))
                .ok_or(ResetReason::Transport)?;
            let ack = FastAckMessage::decode(header).map_err(|_| ResetReason::Transport)?;
            if !matches!(
                ack,
                FastAckMessage::InputAck {
                    membership_epoch: 1,
                    ..
                }
            ) || !body.len().is_multiple_of(9)
            {
                return Err(ResetReason::Transport);
            }
            peer_ack.apply_ack(BeforeFrame::ZERO, ack);
            for item in body.chunks_exact(9) {
                let frame =
                    u64::from_le_bytes(item[..8].try_into().map_err(|_| ResetReason::Transport)?);
                let _ = sess.receive_remote_input(remote, BeforeFrame(frame), item[8]);
            }
        }
        Ok(())
    }

    fn step(&mut self) {
        if self.reset_reason.is_none()
            && let Err(reason) = self.try_step()
        {
            self.reset_reason = Some(reason);
            self.stalled = true;
            self.digest_match = false;
        }
    }

    fn try_step(&mut self) -> Result<(), ResetReason> {
        self.tick += 1;
        self.now_us += TICK_US;
        let now = Timestamp::from_micros(self.now_us);
        self.rewind_flash = self.rewind_flash.saturating_sub(1);

        let inp0 = Self::synth_input(0, self.tick, false);
        let inp1 = Self::synth_input(1, self.tick, self.burst_p1);
        self.burst_p1 = false;

        Self::send_inputs(
            now,
            &mut self.drv0,
            self.sid0,
            &mut self.sess0,
            1,
            &self.ack0,
            inp0,
            &mut self.histories[0],
        )?;
        Self::send_inputs(
            now,
            &mut self.drv1,
            self.sid1,
            &mut self.sess1,
            0,
            &self.ack1,
            inp1,
            &mut self.histories[1],
        )?;
        self.drv0.flush(now);
        self.drv1.flush(now);

        if self.blips.len() < 40 {
            self.blips.push(PacketBlip {
                progress: 0.0,
                speed: 0.07,
                to_client: true,
                kind: 3,
            });
        }

        self.evs0.clear();
        self.evs1.clear();
        let _ = self.drv0.poll(now, &mut self.evs0, PollBudget::default());
        let _ = self.drv1.poll(now, &mut self.evs1, PollBudget::default());

        Self::ingest_bundles(&self.evs0, 1, &mut self.sess0, &mut self.ack0)?;
        Self::ingest_bundles(&self.evs1, 0, &mut self.sess1, &mut self.ack1)?;

        let predictor = RepeatLastInputPredictor;
        let adv0 = self
            .sess0
            .execute_advance(&mut self.host0, &predictor, &mut NoopTelemetrySink);
        let adv1 = self
            .sess1
            .execute_advance(&mut self.host1, &predictor, &mut NoopTelemetrySink);
        if adv0.is_err() || adv1.is_err() {
            return Err(ResetReason::History);
        }

        if self.sess0.total_replay_steps() > self.p0_last_replay_steps {
            self.p0_last_replay_steps = self.sess0.total_replay_steps();
            self.rewind_flash = 20;
        }

        // Compare settled BLAKE3 digest at the highest tick confirmed on BOTH peers!
        // Never report `digest_match = true` until a shared committed tick is verified and advancing.
        let mut progressed = false;
        if let (Some(c0), Some(c1)) = (
            self.sess0.frontier().committed(),
            self.sess1.frontier().committed(),
        ) {
            let shared = c0.min(c1);
            if let (Some(e0), Some(e1)) = (
                self.sess0.settled_log().get(shared),
                self.sess1.settled_log().get(shared),
            ) {
                if shared.get() > self.last_shared_committed || self.verified_ticks == 0 {
                    self.last_shared_committed = shared.get();
                    self.verified_ticks = self.verified_ticks.saturating_add(1);
                    self.ticks_since_commit = 0;
                    self.stalled = false;
                    progressed = true;
                }
                self.digest_match = e0.cumulative_prefix == e1.cumulative_prefix;
                self.confirmed_digest = e0.cumulative_prefix;
            }
        }
        if !progressed {
            self.ticks_since_commit = self.ticks_since_commit.saturating_add(1);
            if self.ticks_since_commit >= 300 {
                return Err(ResetReason::History);
            }
            if self.ticks_since_commit >= 90 {
                self.stalled = true;
            }
        }

        for b in &mut self.blips {
            b.progress += b.speed;
        }
        self.blips.retain(|b| b.progress <= 1.0);
        Ok(())
    }
}

// ============================================================================
// Scene 2: Tight-MTU Priority Anti-Starvation & Residual Bit-Budget Lab
// ============================================================================

const PRIORITY_ACTORS: usize = 24;

struct PriorityLabSink {
    // Only LabActor is replicated. Keep the latest revision inline.
    comp_id: ComponentId,
    baselines: [Option<(u64, ActorWords)>; PRIORITY_ACTORS],
    sent_this_tick: Vec<usize>,
}

impl StateBatchSink for PriorityLabSink {
    fn load_baseline(
        &mut self,
        entity: EntityKey,
        component: ComponentId,
        base_rev: u64,
        out_words: &mut Vec<u32>,
    ) -> bool {
        if component == self.comp_id
            && let Some(Some((rev, words))) =
                actor_index(entity).and_then(|i| self.baselines.get(i))
            && *rev == base_rev
        {
            out_words.clear();
            out_words.extend_from_slice(words);
            true
        } else {
            false
        }
    }

    fn on_record(&mut self, record: reelback_core::DecodedRecord<'_>) -> RecordApplyOutcome {
        let reelback_core::DecodedRecord {
            entity,
            component,
            record_rev,
            action,
            decoded_words,
            ..
        } = record;
        if let DecodedRecordAction::Applied(_) = action
            && component == self.comp_id
            && let Some(index) = actor_index(entity)
            && let Some(slot) = self.baselines.get_mut(index)
        {
            let Ok(words) = ActorWords::try_from(decoded_words) else {
                return RecordApplyOutcome::Rejected;
            };
            *slot = Some((record_rev, words));
            self.sent_this_tick.push(index);
            RecordApplyOutcome::Applied
        } else {
            RecordApplyOutcome::Rejected
        }
    }
}

struct MtuPriorityScene {
    schemas: SchemaTable,
    comp_id: ComponentId,
    shadow: ShadowTable,
    peer: PeerReplicationState,
    priority: PriorityAccumulator,
    packer: MtuStateDatagramPacker,
    decode_scratch: StateBatchDecodeScratch,
    sink: PriorityLabSink,
    profiler: ActorBitMeter,
    actors: Vec<ActorSim>,
    mtu_bytes: usize,
    tick: u64,
    sent_flags: [bool; PRIORITY_ACTORS],
    send_counts: [u32; PRIORITY_ACTORS],
    candidates: Vec<PriorityCandidate>,
    datagram_buf: Vec<u8>,
    digest: [u8; 32],
}

impl MtuPriorityScene {
    fn new(mtu_bytes: usize) -> Self {
        let (schemas, comp_id) = build_actor_schemas();
        let mut peer = PeerReplicationState::new(PeerId(1));
        peer.reserve_batch_ring_capacity(64);
        let mut actors = Vec::with_capacity(PRIORITY_ACTORS);
        for i in 0..PRIORITY_ACTORS as u64 {
            let ring = (i / 8) as f32;
            let angle = ((i % 8) as f32) * 0.785_398_2 + ring * 0.4;
            let radius = 1.8 + ring * 2.1;
            actors.push(ActorSim {
                entity: EntityKey::new(NetworkEntityId::new(i + 1).unwrap(), 0),
                x: radius * angle.cos(),
                y: radius * angle.sin() * 0.68,
                vx: angle,
                vy: radius,
                tp_epoch: 0,
            });
        }
        Self {
            schemas,
            comp_id,
            shadow: ShadowTable::new(),
            peer,
            priority: PriorityAccumulator::new(),
            packer: MtuStateDatagramPacker::new(),
            decode_scratch: StateBatchDecodeScratch::with_capacity(6),
            sink: PriorityLabSink {
                comp_id,
                baselines: [None; PRIORITY_ACTORS],
                sent_this_tick: Vec::new(),
            },
            profiler: ActorBitMeter::new(comp_id),
            actors,
            mtu_bytes: mtu_bytes.clamp(140, 1200),
            tick: 0,
            sent_flags: [false; PRIORITY_ACTORS],
            send_counts: [0; PRIORITY_ACTORS],
            candidates: Vec::with_capacity(PRIORITY_ACTORS),
            datagram_buf: vec![0u8; 1400],
            digest: [0u8; 32],
        }
    }

    fn step(&mut self) {
        self.tick += 1;
        self.candidates.clear();
        for (idx, a) in self.actors.iter_mut().enumerate() {
            let omega = 0.025 + ((idx % 3) as f32) * 0.01;
            a.vx += omega;
            a.x = a.vy * a.vx.cos();
            a.y = a.vy * a.vx.sin() * 0.68;
            let words = pack_actor(f64::from(a.x), f64::from(a.y), a.tp_epoch, 0);
            let _ = self.shadow.upsert(
                &self.schemas,
                a.entity,
                self.comp_id,
                CompletedTick(self.tick),
                &words,
                false,
            );
            let dist_sq = ((a.x * 10.0) as i64).unsigned_abs().pow(2)
                + ((a.y * 10.0) as i64).unsigned_abs().pow(2);
            self.candidates.push(PriorityCandidate {
                entity: a.entity,
                component: self.comp_id,
                view: ViewMask::PUBLIC,
                base_relevance: compute_base_relevance(
                    dist_sq,
                    50 * 50,
                    if idx == 0 { 2000 } else { 1000 },
                ),
                spawn_gen: 1,
            });
        }

        self.sent_flags = [false; PRIORITY_ACTORS];
        if let Ok(summary) = self
            .packer
            .prepare(
                reelback_core::PackRequest {
                    shadow: &self.shadow,
                    schemas: &self.schemas,
                    peer: &self.peer,
                    priority: &self.priority,
                    candidates: &self.candidates,
                    scoped: None,
                    tick: CompletedTick(self.tick),
                    mtu: self.mtu_bytes,
                    pack_budget_bytes: self.mtu_bytes,
                    policy: &|_, _| reelback_core::SendPolicy::default(),
                },
                &mut self.datagram_buf,
            )
            .and_then(|summary| {
                self.packer.commit(&mut self.peer, &mut self.priority)?;
                for t in self.packer.prepared_telemetry() {
                    self.profiler.record(t.component, t.bits_written);
                }
                Ok(summary)
            })
            && summary.record_count > 0
        {
            self.sink.sent_this_tick.clear();
            let mut budget = BudgetTracker::new(DecodeBudget::default());
            if let Ok((hdr, mask)) = decode_compact_state_batch_datagram(
                &self.schemas,
                &self.datagram_buf[..summary.bytes_written],
                &mut budget,
                &mut self.decode_scratch,
                |_| None,
                &mut self.sink,
            ) {
                let _ = self.peer.on_state_ack(hdr.batch_id, mask);
                for &i in &self.sink.sent_this_tick {
                    self.sent_flags[i] = true;
                    self.send_counts[i] = self.send_counts[i].saturating_add(1);
                }
            }
        }

        let mut h = blake3::Hasher::new_derive_key("reelback.demo.mtu.v1");
        h.update(&self.tick.to_le_bytes());
        for c in &self.send_counts {
            h.update(&c.to_le_bytes());
        }
        self.digest = *h.finalize().as_bytes();
    }
}

// ============================================================================
// Unified Demo Container + Flat 2D Draw Buffers
// ============================================================================

enum ActiveScene {
    ModeB(Box<ModeBScene>),
    ModeA(Box<ModeAScene>),
    MtuPriority(Box<MtuPriorityScene>),
}

struct DemoState {
    scene_id: u32,
    rtt_ms: u32,
    loss_pct: u32,
    mtu_bytes: usize,
    scene: ActiveScene,
    /// Flat line buffer: `[x0, y0, x1, y1, rgba_bits]` (stride 5)
    lines: Vec<[f32; 5]>,
    /// Flat circle buffer: `[x, y, radius, fill_rgba_bits, stroke_rgba_bits, flags]` (stride 6)
    circles: Vec<[f32; 6]>,
}

impl DemoState {
    fn new() -> Self {
        Self {
            scene_id: 0,
            rtt_ms: 120,
            loss_pct: 5,
            mtu_bytes: 340,
            scene: ActiveScene::ModeB(Box::new(ModeBScene::new(120, 5, 340))),
            lines: Vec::with_capacity(96),
            circles: Vec::with_capacity(96),
        }
    }

    fn rebuild_scene(&mut self, id: u32) -> bool {
        if id > 2 {
            return false;
        }
        self.scene = match id {
            0 => ActiveScene::ModeB(Box::new(ModeBScene::new(
                self.rtt_ms,
                self.loss_pct,
                self.mtu_bytes,
            ))),
            1 => {
                let Ok(scene) = ModeAScene::new(self.rtt_ms, self.loss_pct) else {
                    return false;
                };
                ActiveScene::ModeA(Box::new(scene))
            }
            _ => ActiveScene::MtuPriority(Box::new(MtuPriorityScene::new(self.mtu_bytes))),
        };
        self.scene_id = id;
        true
    }

    fn render(&mut self) {
        let lines = &mut self.lines;
        let circles = &mut self.circles;
        lines.clear();
        circles.clear();
        let mut line = |x0, y0, x1, y1, rgba| {
            lines.push([x0, y0, x1, y1, f32::from_bits(rgba)]);
        };
        let mut circle = |x, y, r, fill, stroke, flags| {
            circles.push([
                x,
                y,
                r,
                f32::from_bits(fill),
                f32::from_bits(stroke),
                f32::from_bits(flags),
            ]);
        };

        // Subtle arena boundary frame in [-8.2, 8.2] x [-4.8, 4.8].
        let frame_c = 0x243b_4aff;
        line(-8.2, -4.8, 8.2, -4.8, frame_c);
        line(8.2, -4.8, 8.2, 4.8, frame_c);
        line(8.2, 4.8, -8.2, 4.8, frame_c);
        line(-8.2, 4.8, -8.2, -4.8, frame_c);

        if !matches!(self.scene, ActiveScene::MtuPriority(_)) {
            // Shared network bridge and endpoints.
            line(-6.5, 5.45, 6.5, 5.45, 0x2a4d_5eff);
            circle(-6.5, 5.45, 0.24, 0x2dd4_bfff, 0x99f6_e4ff, 2);
            circle(6.5, 5.45, 0.24, 0xfbbf_24ff, 0xfef0_8aff, 2);
        }

        match &self.scene {
            ActiveScene::ModeB(s) => {
                for b in &s.blips {
                    let px = if b.to_client {
                        -6.5 + 13.0 * b.progress
                    } else {
                        6.5 - 13.0 * b.progress
                    };
                    let color = match b.kind {
                        1 => 0xf472_b6ff, // Full / BaselineMissing heal
                        2 => 0xf871_71ff, // Dropped
                        3 => 0x38bd_f8ff, // ACK
                        _ => 0x34d3_99ff, // Residual delta
                    };
                    circle(px, 5.45, 0.14, color, color, 2);
                }

                // Render authoritative server ground truth (dashed) + client interpolated orbs!
                let render_tick = s.client.last_server_tick().map_or(s.tick, |t| t.get());
                for (idx, a) in s.actors.iter().enumerate() {
                    let r = if idx == 0 { 0.44 } else { 0.30 };
                    // Authoritative Server ghost ring (dashed white/cyan).
                    circle(a.x, a.y, r, 0x0000_0000, 0x94a3_b8aa, 1);

                    // Client interpolated presentation position!
                    if let Some(out) = s.presentation.interpolation().sample(
                        a.entity,
                        reelback_core::RenderTime {
                            whole: reelback_core::CompletedTick(render_tick),
                            fraction: 0.5,
                        },
                        DT,
                    ) {
                        let cx = out.position_f64[0] as f32;
                        let cy = out.position_f64[1] as f32;
                        let err_c = if out.snapped {
                            0xf472_b6dd
                        } else if idx == 0 {
                            0x2dd4_bf88
                        } else {
                            0xfbbf_2466
                        };
                        line(a.x, a.y, cx, cy, err_c);
                        let (fill, stroke) = if idx == 0 {
                            if s.last_teleport_flash > 0 {
                                (0xf472_b6ff, 0xfdf2_f8ff)
                            } else {
                                (0x14b8_a6ff, 0x99f6_e4ff)
                            }
                        } else if s.last_heal_flash > 0 {
                            (0x38bd_f8ff, 0xe0f2_feff)
                        } else {
                            (0xf59e_0bff, 0xfde6_8aff)
                        };
                        circle(cx, cy, r * 0.86, fill, stroke, 2);
                    }
                }
            }
            ActiveScene::ModeA(s) => {
                for b in &s.blips {
                    let px = -6.5 + 13.0 * b.progress;
                    circle(px, 5.45, 0.12, 0x38bd_f8ff, 0x38bd_f8ff, 2);
                }
                // Draw Peer 0 world (emerald solid) vs Peer 1 world (amber dashed) + rewind vectors!
                for i in 0..6 {
                    let x0 = (s.host0.world.x[i] as f32) / 1000.0;
                    let y0 = (s.host0.world.y[i] as f32) / 1000.0;
                    let x1 = (s.host1.world.x[i] as f32) / 1000.0;
                    let y1 = (s.host1.world.y[i] as f32) / 1000.0;
                    let r = 0.62;
                    line(x0, y0, x1, y1, 0xf472_b6aa);
                    circle(x1, y1, r, 0x0000_0000, 0xfbbf_24cc, 1);
                    let fill = if s.rewind_flash > 0 && i <= 1 {
                        0xf472_b6ff
                    } else if i == 0 {
                        0x14b8_a6ff
                    } else if i == 1 {
                        0x38bd_f8ff
                    } else {
                        0x4755_69ff
                    };
                    let stroke = if i <= 1 { 0x99f6_e4ff } else { 0x94a3_b8ff };
                    circle(x0, y0, r * 0.88, fill, stroke, 2);
                }
            }
            ActiveScene::MtuPriority(s) => {
                // Observer center beacon at (0, 0)
                circle(0.0, 0.0, 0.35, 0x14b8_a6ff, 0x99f6_e4ff, 2);
                circle(0.0, 0.0, 2.8, 0x0000_0000, 0x1e3a_4a99, 1);
                circle(0.0, 0.0, 5.4, 0x0000_0000, 0x1e3a_4a66, 1);

                for (idx, a) in s.actors.iter().enumerate() {
                    let sent_now = s.sent_flags.get(idx).copied().unwrap_or(false);
                    let (_, waited) = s.priority.inspect(a.entity, s.comp_id).unwrap_or((0, 0));
                    if sent_now {
                        line(0.0, 0.0, a.x, a.y, 0x2dd4_bf88);
                    }
                    // Priority starvation halo grows smoothly with unsent ticks until transmitted!
                    let halo_r = 0.32 + (waited.min(12) as f32) * 0.05;
                    let halo_c = if sent_now {
                        0x5eead4ff
                    } else if waited >= 6 {
                        0xf871_71cc
                    } else {
                        0xfbbf_2499
                    };
                    circle(a.x, a.y, halo_r, 0x0000_0000, halo_c, 1);
                    let fill = if sent_now {
                        0x2dd4_bfff
                    } else if waited >= 6 {
                        0xf59e_0bff
                    } else {
                        0x3341_55ff
                    };
                    circle(a.x, a.y, 0.28, fill, 0xcbd5_e1ff, 2);
                }
            }
        }
    }

    fn current_digest(&self) -> [u8; 32] {
        match &self.scene {
            ActiveScene::ModeB(s) => s.digest,
            ActiveScene::ModeA(s) => s.confirmed_digest,
            ActiveScene::MtuPriority(s) => s.digest,
        }
    }
}

thread_local! {
    static DEMO: RefCell<DemoState> = RefCell::new(DemoState::new());
}

#[unsafe(no_mangle)]
pub extern "C" fn init_scene(id: u32) -> u32 {
    DEMO.with(|d| u32::from(d.borrow_mut().rebuild_scene(id)))
}

#[unsafe(no_mangle)]
pub extern "C" fn reset_scene() -> u32 {
    DEMO.with(|d| {
        let mut state = d.borrow_mut();
        let id = state.scene_id;
        u32::from(state.rebuild_scene(id))
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn set_network_params(rtt_ms: u32, loss_pct: u32, mtu_bytes: u32) -> u32 {
    DEMO.with(|d| {
        let mut state = d.borrow_mut();
        let next_rtt = rtt_ms.clamp(2, 300);
        let next_loss = loss_pct.min(25);
        let next_mtu = (mtu_bytes as usize).clamp(180, 1200);
        let needs_rebuild = match state.scene_id {
            0 => {
                next_rtt != state.rtt_ms
                    || next_loss != state.loss_pct
                    || next_mtu != state.mtu_bytes
            }
            1 => next_rtt != state.rtt_ms || next_loss != state.loss_pct,
            _ => next_mtu != state.mtu_bytes,
        };
        state.rtt_ms = next_rtt;
        state.loss_pct = next_loss;
        state.mtu_bytes = next_mtu;
        if needs_rebuild {
            let id = state.scene_id;
            u32::from(state.rebuild_scene(id))
        } else {
            1
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn step_scene() -> u32 {
    DEMO.with(|d| {
        let mut state = d.borrow_mut();
        match &mut state.scene {
            ActiveScene::ModeB(s) => s.step(),
            ActiveScene::ModeA(s) => s.step(),
            ActiveScene::MtuPriority(s) => s.step(),
        }
        1
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn trigger_teleport() -> u32 {
    DEMO.with(|d| {
        let mut state = d.borrow_mut();
        match &mut state.scene {
            ActiveScene::ModeB(s) => {
                s.trigger_teleport();
                1
            }
            ActiveScene::ModeA(s) => {
                s.burst_p1 = true;
                1
            }
            ActiveScene::MtuPriority(_) => 0,
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn trigger_baseline_resync() -> u32 {
    DEMO.with(|d| {
        let mut state = d.borrow_mut();
        match &mut state.scene {
            ActiveScene::ModeB(s) => {
                s.trigger_baseline_resync();
                1
            }
            _ => 0,
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn set_steer(dx: f32, dy: f32) {
    DEMO.with(|d| {
        let mut state = d.borrow_mut();
        if let ActiveScene::ModeB(s) = &mut state.scene {
            s.steer = [
                if dx.is_finite() {
                    dx.clamp(-1.0, 1.0)
                } else {
                    0.0
                },
                if dy.is_finite() {
                    dy.clamp(-1.0, 1.0)
                } else {
                    0.0
                },
            ];
        }
    });
}

#[unsafe(no_mangle)]
pub extern "C" fn render_frame() {
    DEMO.with(|d| d.borrow_mut().render());
}

#[unsafe(no_mangle)]
pub extern "C" fn get_tick() -> u32 {
    DEMO.with(|d| match &d.borrow().scene {
        ActiveScene::ModeB(s) => s.tick as u32,
        ActiveScene::ModeA(s) => s.tick as u32,
        ActiveScene::MtuPriority(s) => s.tick as u32,
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn get_rtt_ms() -> u32 {
    DEMO.with(|d| {
        let state = d.borrow();
        match &state.scene {
            ActiveScene::ModeB(s) => {
                (s.client
                    .rtt()
                    .srtt_us()
                    .unwrap_or(u64::from(state.rtt_ms) * 1000)
                    / 1000) as u32
            }
            ActiveScene::ModeA(_) => state.rtt_ms,
            ActiveScene::MtuPriority(_) => 0,
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn get_bits_per_record_x100() -> u32 {
    DEMO.with(|d| match &d.borrow().scene {
        ActiveScene::ModeB(s) => s.profiler.stats.avg_bits_x100() as u32,
        ActiveScene::ModeA(_) => 7200, // 9 bytes per input sample (frame u64 + input u8)
        ActiveScene::MtuPriority(s) => s.profiler.stats.avg_bits_x100() as u32,
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn get_rollbacks() -> u32 {
    DEMO.with(|d| match &d.borrow().scene {
        ActiveScene::ModeB(s) => s.baseline_heals,
        ActiveScene::ModeA(s) => s.sess0.total_replay_steps() as u32,
        ActiveScene::MtuPriority(s) => s.send_counts.iter().copied().min().unwrap_or(0),
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn get_entity_count() -> u32 {
    DEMO.with(|d| match &d.borrow().scene {
        ActiveScene::ModeB(s) => s.actors.len() as u32,
        ActiveScene::ModeA(_) => 6,
        ActiveScene::MtuPriority(s) => s.actors.len() as u32,
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn get_digest_match() -> u32 {
    DEMO.with(|d| match &d.borrow().scene {
        ActiveScene::ModeA(s) => u32::from(s.verified_ticks > 0 && s.digest_match && !s.stalled),
        _ => 1,
    })
}

/// Returns Mode A verification status: `0` = awaiting first shared commit, `1` = verified BLAKE3
/// parity, `2` = desync detected, `3` = stalled (no committed progress).
/// Reset required for input (4), transport (5) or history/progress (6) failures.
#[unsafe(no_mangle)]
pub extern "C" fn get_digest_status() -> u32 {
    DEMO.with(|d| match &d.borrow().scene {
        ActiveScene::ModeA(s) => {
            if let Some(reason) = s.reset_reason {
                reason as u32
            } else if s.stalled {
                3
            } else if s.verified_ticks == 0 {
                0
            } else if s.digest_match {
                1
            } else {
                2
            }
        }
        _ => 1,
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn get_verified_tick() -> u32 {
    DEMO.with(|d| match &d.borrow().scene {
        ActiveScene::ModeA(s) => s.last_shared_committed as u32,
        ActiveScene::ModeB(s) => s.tick as u32,
        ActiveScene::MtuPriority(s) => s.tick as u32,
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn get_priority_history_len() -> u32 {
    DEMO.with(|d| match &d.borrow().scene {
        ActiveScene::MtuPriority(s) => s.sink.baselines.iter().flatten().count() as u32,
        _ => 0,
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn get_digest_word(index: u32) -> u32 {
    if index >= 8 {
        return 0;
    }
    DEMO.with(|d| {
        let dig = d.borrow().current_digest();
        let i = (index as usize) * 4;
        u32::from_be_bytes([dig[i], dig[i + 1], dig[i + 2], dig[i + 3]])
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn get_digest_hi() -> u32 {
    get_digest_word(0)
}

#[unsafe(no_mangle)]
pub extern "C" fn get_digest_lo() -> u32 {
    get_digest_word(1)
}

#[unsafe(no_mangle)]
pub extern "C" fn line_buf_ptr() -> *const f32 {
    DEMO.with(|d| d.borrow().lines.as_ptr().cast())
}

#[unsafe(no_mangle)]
pub extern "C" fn line_count() -> u32 {
    DEMO.with(|d| d.borrow().lines.len() as u32)
}

#[unsafe(no_mangle)]
pub extern "C" fn circle_buf_ptr() -> *const f32 {
    DEMO.with(|d| d.borrow().circles.as_ptr().cast())
}

#[unsafe(no_mangle)]
pub extern "C" fn circle_count() -> u32 {
    DEMO.with(|d| d.borrow().circles.len() as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn teleport_refreshes_all_digest_words_before_the_next_step() {
        assert_eq!(init_scene(0), 1);
        let digest = || (0..8).map(|i| get_digest_word(i)).collect::<Vec<_>>();
        let before = digest();
        assert_eq!(trigger_teleport(), 1);
        let after = digest();
        assert_ne!(before, after);
        DEMO.with(|demo| {
            let mut demo = demo.borrow_mut();
            let ActiveScene::ModeB(scene) = &mut demo.scene else {
                panic!()
            };
            assert_eq!(scene.tick, 0);
            scene.recompute_digest();
        });
        assert_eq!(after, digest());
    }

    #[test]
    fn priority_baselines_match_only_the_current_actor_component_and_revision() {
        let mut scene = MtuPriorityScene::new(280);
        for _ in 0..60 {
            scene.step();
        }
        let mut words = Vec::new();
        let component = scene.comp_id;
        for (i, actor) in scene.actors.iter().enumerate() {
            let (rev, expected) = scene.sink.baselines[i].unwrap();
            let key = actor.entity;
            assert!(scene.sink.load_baseline(key, component, rev, &mut words));
            assert_eq!(words, expected);
            assert!(
                !scene
                    .sink
                    .load_baseline(key, component, rev + 1, &mut words)
            );
            let respawn = EntityKey::new(key.network_id, 1);
            assert!(
                !scene
                    .sink
                    .load_baseline(respawn, component, rev, &mut words)
            );
            let other = ComponentId(component.0 ^ 1);
            assert!(!scene.sink.load_baseline(key, other, rev, &mut words));
        }
    }

    #[test]
    fn actor_bit_meter_matches_the_full_profiler() {
        let mut meter = ActorBitMeter::new(ComponentId(1));
        let mut reference = reelback_core::NetDbgBitProfiler::new();
        for (id, bits) in [(1, 77), (2, 150), (1, 40), (1, 59)] {
            let event = TelemetryEvent::ComponentEncoded {
                component: ComponentId(id),
                encoding: StateEncoding::Full,
                bits,
            };
            meter.on_event(event);
            reference.on_event(event);
            let stats = reference.component_stats(meter.component).unwrap();
            assert_eq!(meter.stats.avg_bits_x100(), stats.avg_bits_x100());
        }
    }

    #[test]
    fn first_packet_after_twenty_lost_ticks_carries_the_original_gap() {
        let mut s = ModeAScene::new(2, 0).unwrap();
        // Drop the first twenty bundles before the network, with no ACKs flowing back.
        for _ in 0..20 {
            let (frame, value) = s.sess0.submit_local_input(3).unwrap();
            s.histories[0].insert(frame, value);
            s.sess0
                .execute_advance(
                    &mut s.host0,
                    &RepeatLastInputPredictor,
                    &mut NoopTelemetrySink,
                )
                .unwrap();
        }
        ModeAScene::send_inputs(
            Timestamp::ZERO,
            &mut s.drv0,
            s.sid0,
            &mut s.sess0,
            1,
            &s.ack0,
            4,
            &mut s.histories[0],
        )
        .unwrap();
        s.drv0.flush(Timestamp::from_micros(20 * TICK_US));
        s.evs1.clear();
        let _ = s.drv1.poll(
            Timestamp::from_micros(25 * TICK_US),
            &mut s.evs1,
            PollBudget::default(),
        );
        let [TransportEvent::Message(m)] = s.evs1.as_slice() else {
            panic!("expected one bundle")
        };
        let frames: Vec<_> = m.payload[1 + usize::from(m.payload[0])..]
            .chunks_exact(9)
            .map(|item| (u64::from_le_bytes(item[..8].try_into().unwrap()), item[8]))
            .collect();
        assert!(frames.contains(&(1, 3)));
        assert_eq!(frames.last(), Some(&(21, 4)));
    }

    #[test]
    fn loss_preserves_early_input_and_converges() {
        let mut s = ModeAScene::new(300, 25).unwrap();
        for _ in 0..600 {
            s.step();
        }
        assert_eq!(s.reset_reason, None);
        assert!(s.verified_ticks > 0 && s.digest_match && !s.stalled);
        assert!(s.ack0.contiguous_through.is_some() && s.ack1.contiguous_through.is_some());
    }
}

// NetDbg streams the body through one reusable window, then writes the trailer
// into the same window. No caller-provided addresses are dereferenced.
thread_local! {
    static TRACE_WINDOW: RefCell<[u8; 16384]> = const { RefCell::new([0; 16384]) };
    static TRACE_HASH: RefCell<blake3::Hasher> = RefCell::new(blake3::Hasher::new());
}

#[unsafe(no_mangle)]
pub extern "C" fn trace_begin() -> *mut u8 {
    TRACE_HASH.with_borrow_mut(|hash| {
        hash.reset();
    });
    TRACE_WINDOW.with_borrow_mut(|buf| buf.as_mut_ptr())
}

#[unsafe(no_mangle)]
pub extern "C" fn trace_update(len: usize) -> bool {
    TRACE_WINDOW.with_borrow(|buf| {
        let Some(chunk) = buf.get(..len) else {
            return false;
        };
        TRACE_HASH.with_borrow_mut(|hash| {
            hash.update(chunk);
        });
        true
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn trace_verify() -> bool {
    TRACE_WINDOW.with_borrow(|buf| {
        buf.first_chunk::<32>().is_some_and(|tail| {
            TRACE_HASH.with_borrow(|hash| hash.finalize().eq(&blake3::Hash::from_bytes(*tail)))
        })
    })
}
