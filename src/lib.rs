//! Reelback — Pure-Rust, engine-agnostic, `#![no_std]` (`#![forbid(unsafe_code)]`) Sans-IO L5–L6
//! multiplayer synchronization, transactional rollback, and Iris-style state-replication
//! microkernel (ADR-0001..0006).
//!
//! # Synchronization Modes
//!
//! | Mode | Preset | Best For |
//! | --- | --- | --- |
//! | **Mode B — Authoritative State** *(default)* | [`RoomPreset::authoritative_action`] | Action, shooter, physics sandbox, 2–128p cross-play |
//! | **Mode A — Deterministic Rollback** | [`RoomPreset::try_arena_rollback`] | 2–8p fighting, sports, RTS, bit-exact `baryx` arenas |
//! | **Mode C — Shared Relay Authority** | [`RelayPreset::cooperative_relay`] | Zero-physics co-op cloud relay (`reelback-relay`) |
//!
//! For Mode B over a WAN, pass an [`EgressBudgetConfig`] to [`ServerRoomConfig::wan_tuned`]
//! to pace state updates and piggyback input acknowledgements on eligible snapshots.
//!
//! # Feature Flags
//! - `std` *(default)*: Enables `std` support across re-exported crates (disable for `#![no_std]` / Wasm32).
//! - `simnet`: Re-exports deterministic virtual-time [`simnet`] weak-network conditioner (recommended in `[dev-dependencies]`).
//! - `derive`: Re-exports [`Replicate`] and [`ReplicateEnum`] procedural macros (`#[derive(Replicate)]`, `#[derive(ReplicateEnum)]`).
//! - `verim`: Enables `verim` fixed-point math quantization helpers in [`wire`].
//! - `baryx-2d` / `baryx-3d`: Re-exports Tier-3 [`baryx`] deterministic physics adapters (optionally paired with `baryx-f64`, `baryx-character`, and `baryx-vehicle` for 3D).
//!
//! # Quickstart — Typed `#[derive(Replicate)]` Room & Listen-Server Host
//!
//! ```rust
//! # #[cfg(feature = "derive")]
//! # {
//! use reelback::prelude::*;
//!
//! #[derive(Debug, Default, PartialEq, Replicate)]
//! #[reelback(name = "Actor", version = 1, crate_path = "::reelback::wire")]
//! struct Actor {
//!     #[reelback(bounded_u32(min = 0, max = 1000), view = "public", residual_bits = 6)]
//!     hp: u32,
//!     #[reelback(bounded_u32(min = 0, max = 255), view = "owner")]
//!     ammo: u32,
//! }
//!
//! let preset = RoomPreset::authoritative_action(0xBEEF);
//! preset.validate().unwrap();
//!
//! let mut schemas = SchemaTable::new();
//! let actor = schemas.register_replicated::<Actor>().unwrap();
//!
//! // Closures implement `AuthHook` directly for lightweight token checks:
//! let mem = InMemoryServerDriver::new(InMemoryConfig::default(), |token: &[u8]| {
//!     if token == b"dev" { Ok(PeerId(1)) } else { Err(401) }
//! });
//! let connector = mem.connector();
//! let mut server = ServerRoom::new(schemas.clone(), preset.server_room_config());
//! server.mount_driver(mem);
//!
//! let mut host = ClientRoom::new(
//!     connector.connect_local_client(b"dev".to_vec()),
//!     schemas,
//!     preset.client_room_config(),
//! );
//!
//! let (mut se, mut ce, mut prof) = (Vec::new(), Vec::new(), NetDbgBitProfiler::new());
//! let t0 = Timestamp::from_millis(16);
//! server.poll(t0, PollBudget::default(), &mut se);
//! host.poll(t0, PollBudget::default(), &mut ce);
//! host.signal_in_game().unwrap();
//! server.poll(t0, PollBudget::default(), &mut se);
//!
//! let hero = EntityKey::try_from_raw(1, 0).unwrap();
//! let state = Actor { hp: 920, ammo: 24 };
//! let mut observed = Actor::default();
//! for tick in 1..=4u64 {
//!     let now = Timestamp::from_millis(tick * 16 + 16);
//!     server.upsert_replicated(hero, actor, CompletedTick(tick), &state, false).unwrap();
//!     server.poll(now, PollBudget::default(), &mut se);
//!     server.broadcast_tick(
//!         CompletedTick(tick),
//!         now,
//!         |_, _, vis, cands| {
//!             let full = ViewMask::PUBLIC.union(ViewMask::OWNER);
//!             vis.push((hero, full));
//!             cands.push(PriorityCandidate::typed(hero, actor, full, 2000));
//!         },
//!         &mut prof,
//!     ).unwrap();
//!     ce.clear();
//!     host.poll(now, PollBudget::default(), &mut ce);
//!     for ev in &ce {
//!         if let Some(res) = ev.apply_component(actor, &mut observed) {
//!             res.unwrap();
//!         }
//!     }
//! }
//!
//! assert_eq!(observed, state);
//! assert_eq!(host.decode_latest_replicated::<Actor>(hero, actor).unwrap(), Some(state));
//! let (sid, _) = server.in_game_peers().next().unwrap();
//! server.send_app_message(sid, Lane::ReliableOrdered, b"ready").unwrap();
//! ce.clear();
//! host.poll(Timestamp::from_millis(96), PollBudget::default(), &mut ce);
//! assert!(ce.iter().any(|e| matches!(
//!     e,
//!     ClientRoomEvent::AppMessageReceived { lane: Lane::ReliableOrdered, payload }
//!     if payload == b"ready"
//! )));
//! # }
//! ```

#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![doc(html_logo_url = "https://frankorz.com/reelback/mark.svg")]
#![doc(html_favicon_url = "https://frankorz.com/reelback/mark.svg")]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::indexing_slicing
    )
)]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub use reelback_core as core;
pub use reelback_core::fallback::{
    CandidateSpec, FallbackCommand, FallbackConfigError, FallbackConnector, FallbackEvent,
    FallbackPhase, FallbackStopReason, FallbackTransportDriver, ReconnectPolicy,
};
pub use reelback_core::{
    AppMessage, AppMessageError, AuthoritativeDigest, AuthoritativeEffectPolicy,
    AuthoritativeEffects, AuthoritativePatch, BULK_CHUNK_HEADER_BYTES, BulkChunkConfig,
    BulkChunkSender, BulkError, BulkReassembler, ClientEventRef, ClosureAuthoritativePatch,
    CompletedBulkTransfer, ComponentUpdate, ConfirmationCut, ConfirmationCutEntry,
    ConfirmationCutPlan, CorrectionOutcome, CorrectionPlan, DistanceSendRatePolicy, DriverKey,
    EffectfulBackend, EgressBudgetConfig, EgressBudgetStatus, EntityKey, EntityMap, EntityMapError,
    EntityResolver, InputAckPolicy, InterpolationClock, PredictedSpawns, ReassemblyBudget,
    ReconcileSample, RemoteInputError, RenderTime, ReplayRecordRef, SessionError, SimulationPass,
    SpatialGridConfig, SpatialGridError, SpatialGridInterest, SpatialPos, SpawnError, SpawnKey,
    StepContext, TransportError, WIRE_TAG_CONFIRMATION_CUT, WIRE_TAG_SCOPE_EPOCH,
    WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK, decode_typed_app_message, encode_bulk_chunks,
    patch_clearing_effects, patch_keeping_effects,
};
pub use reelback_wire as wire;
pub use reelback_wire::ReplicatedEnum;

#[cfg(feature = "simnet")]
#[cfg_attr(docsrs, doc(cfg(feature = "simnet")))]
pub use reelback_simnet as simnet;

#[cfg(any(feature = "baryx-2d", feature = "baryx-3d"))]
#[cfg_attr(docsrs, doc(cfg(any(feature = "baryx-2d", feature = "baryx-3d"))))]
pub use reelback_baryx as baryx;

#[cfg(feature = "derive")]
#[cfg_attr(docsrs, doc(cfg(feature = "derive")))]
pub use reelback_derive::{Replicate, ReplicateEnum};

/// Curated host-integration prelude exporting the highest-frequency room, identity, schema,
/// and transport types behind one `use reelback::prelude::*;`.
pub mod prelude {
    pub use crate::{RelayPreset, RoomPreset};
    pub use reelback_core::fallback::{
        CandidateSpec, FallbackPhase, FallbackStopReason, FallbackTransportDriver, ReconnectPolicy,
    };
    pub use reelback_core::{
        AppMessage, ArenaRoom, ArenaRoomEvent, AuthHook, BeforeFrame, ClientEventRef, ClientRoom,
        ClientRoomConfig, ClientRoomEvent, CompletedTick, ComponentUpdate, DisconnectReason,
        EgressBudgetConfig, EntityKey, InMemoryClientDriver, InMemoryConfig, InMemoryServerDriver,
        InputAckPolicy, Lane, NetDbgBitProfiler, NetworkEntityId, NoopTelemetrySink, PeerId,
        PeerStage, PollBudget, PriorityCandidate, SequentialAuthHook, ServerRoom, ServerRoomConfig,
        ServerRoomEvent, SessionId, Timestamp, TransportDriver, TransportMux,
    };
    pub use reelback_wire::{
        ComponentId, ReplicateShadow, ReplicatedEnum, SchemaTable, TypedComponent, ViewMask,
    };

    #[cfg(feature = "derive")]
    #[cfg_attr(docsrs, doc(cfg(feature = "derive")))]
    pub use crate::{Replicate, ReplicateEnum};
}

use reelback_core::{
    ClientRoomConfig, ClockDilationController, DesyncPolicy, DualRadiusInterest,
    InputDelayController, InterpConfig, PeerId, PeerInputBufferConfig, ReconcileThresholds,
    RelayAuthorityTable, RelayConfig, RelayError, RollbackConfig, ServerRoomConfig,
    SessionConfigError, SessionMode, SmoothingAction,
};

/// Opinionated preset bundle encapsulating recommended Reelback defaults (ADR-0006).
///
/// Shields gameplay and engine integration code from hand-assembling low-level clock loops,
/// ring capacities, hysteresis radii, and reconciliation thresholds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RoomPreset {
    /// Rollback/session configuration (call [`Self::validate`] after customizing fields).
    pub rollback: RollbackConfig,
    /// Loop 2 bounded anti-oscillation clock dilation controller.
    pub clock: ClockDilationController,
    /// Loop 3 slow hysteresis-gated discrete input delay controller.
    pub delay: InputDelayController,
    /// Mode B three-zone reconciliation thresholds.
    pub reconcile: ReconcileThresholds,
    /// Dual-radius AOI hysteresis policy (`exit >= 1.25 * enter`).
    pub interest: DualRadiusInterest,
    /// Default Mode A datagram input redundancy (auto-clamped to `1` on `ReliableFallback`).
    pub desired_input_redundancy: u8,
}

impl RoomPreset {
    /// **Recommended Production Default (ADR-0006)**: Mode B (`AuthoritativeState`) preset for
    /// single-client local prediction paired with Tier-3 non-destructive server reconciliation.
    ///
    /// Always satisfies [`Self::validate`].
    #[must_use]
    pub const fn authoritative_action(match_seed: u64) -> Self {
        Self {
            rollback: RollbackConfig {
                mode: SessionMode::AuthoritativeState,
                player_count: 1,
                local_player: 0,
                max_prediction: 12,
                max_input_delay: 2,
                initial_input_delay: 0,
                snapshot_capacity: 16,
                input_capacity: 32,
                settled_log_capacity: 128,
                digest_interval: 1,
                match_seed,
                desync_policy: DesyncPolicy::DetectAndReport,
            },
            clock: ClockDilationController::new(),
            delay: InputDelayController::new(0, 2, 0),
            reconcile: ReconcileThresholds {
                deadband_pos_m: 0.005,
                deadband_rot_rad: 0.01,
                deadband_vel_mps: 0.02,
                deadband_ang_vel_rad_s: 0.02,
                hard_rollback_pos_m: 0.1,
                hard_rollback_rot_rad: 0.1,
                supports_non_destructive: true,
            },
            interest: DualRadiusInterest::new(100 * 100, 125 * 125),
            desired_input_redundancy: 4,
        }
    }

    /// Validated Mode A (`DeterministicRollback`) preset for bounded deterministic rooms
    /// (fighting, sports, RTS, and `baryx` physics sandboxes).
    pub fn try_arena_rollback(
        player_count: usize,
        local_player: usize,
        match_seed: u64,
    ) -> Result<Self, SessionConfigError> {
        let preset = Self {
            rollback: RollbackConfig {
                mode: SessionMode::DeterministicRollback,
                player_count,
                local_player,
                max_prediction: 10,
                max_input_delay: 6,
                initial_input_delay: 2,
                snapshot_capacity: 16,
                input_capacity: 32,
                settled_log_capacity: 256,
                digest_interval: 1,
                match_seed,
                desync_policy: DesyncPolicy::TriggerResync,
            },
            clock: ClockDilationController::new(),
            delay: InputDelayController::new(1, 6, 2),
            reconcile: ReconcileThresholds {
                deadband_pos_m: 0.0,
                deadband_rot_rad: 0.0,
                deadband_vel_mps: 0.0,
                deadband_ang_vel_rad_s: 0.0,
                hard_rollback_pos_m: 0.0,
                hard_rollback_rot_rad: 0.0,
                supports_non_destructive: false,
            },
            interest: DualRadiusInterest::new(u64::MAX / 4, u64::MAX / 2),
            desired_input_redundancy: 6,
        };
        preset.validate()?;
        Ok(preset)
    }

    /// Derives a [`ServerRoomConfig`] aligned with this preset.
    #[must_use]
    pub const fn server_room_config(&self) -> ServerRoomConfig {
        ServerRoomConfig {
            egress_budget: None,
            input_ack_policy: InputAckPolicy::Immediate,
            max_datagram_bytes: 1200,
            max_lifecycle_cmds_per_tick: 64,
            require_spawn_ack_before_state: true,
            batch_ring_record_capacity: 64,
            input_buffer: PeerInputBufferConfig::default_config(),
            parallel_peer_threshold: 16,
            parallel_max_threads: 0,
        }
    }

    /// Derives a [`ClientRoomConfig`] aligned with this preset's interpolation & reconciliation
    /// thresholds (`SmoothingAction::Clamp` for pure deterministic Mode A, bounded extrapolation
    /// for Mode B).
    #[must_use]
    pub fn client_room_config(&self) -> ClientRoomConfig {
        let interp = match self.rollback.mode {
            SessionMode::DeterministicRollback => InterpConfig {
                interpolation_delay_ticks: 0,
                smoothing_action: SmoothingAction::Clamp,
                max_smoothing_distance_m: 4.0,
                ring_capacity: 16,
            },
            SessionMode::AuthoritativeState | SessionMode::SharedRelayAuthority => InterpConfig {
                interpolation_delay_ticks: 2,
                smoothing_action: SmoothingAction::InterpolateAndExtrapolate {
                    max_extrapolation_ticks: 2,
                },
                max_smoothing_distance_m: 4.0,
                ring_capacity: 16,
            },
        };
        ClientRoomConfig {
            clock: self.clock,
            decode_budget: reelback_wire::DecodeBudget::default(),
            interp,
            desired_input_redundancy: self.desired_input_redundancy,
        }
    }

    /// Validates all cross-field invariants on this preset before constructing a session:
    /// - `RollbackConfig` capacities, player bounds, mode, and delay limits
    /// - `InputDelayController` alignment with `RollbackConfig` delay bounds
    /// - `ClockDilationController` sane speed/slew/deadband bounds
    /// - `DualRadiusInterest` hysteresis ratio (`exit >= 1.25 * enter`)
    /// - `ReconcileThresholds` finite non-negative ordered thresholds
    pub fn validate(&self) -> Result<(), SessionConfigError> {
        self.rollback.validate()?;

        if self.desired_input_redundancy == 0 {
            return Err(SessionConfigError::InvalidPresetConstraint);
        }
        if self.delay.min_delay > self.delay.current_delay()
            || self.delay.min_delay > self.delay.max_delay
            || self.delay.max_delay != self.rollback.max_input_delay
            || self.delay.current_delay() != self.rollback.initial_input_delay
            || self.delay.up_hysteresis_windows == 0
            || self.delay.down_hysteresis_windows == 0
        {
            return Err(SessionConfigError::InvalidPresetConstraint);
        }
        if self.clock.min_speed_permille == 0
            || self.clock.min_speed_permille > 1000
            || self.clock.max_speed_permille < 1000
            || self.clock.max_slew_per_step == 0
            || self.clock.deadband_milli_ticks < 0
            || self.clock.required_streak == 0
        {
            return Err(SessionConfigError::InvalidPresetConstraint);
        }
        let min_exit = DualRadiusInterest::new(self.interest.enter_radius_sq, 0).exit_radius_sq;
        if self.interest.exit_radius_sq < min_exit {
            return Err(SessionConfigError::InvalidPresetConstraint);
        }
        let r = &self.reconcile;
        if !r.deadband_pos_m.is_finite()
            || r.deadband_pos_m < 0.0
            || !r.deadband_rot_rad.is_finite()
            || r.deadband_rot_rad < 0.0
            || !r.deadband_vel_mps.is_finite()
            || r.deadband_vel_mps < 0.0
            || !r.deadband_ang_vel_rad_s.is_finite()
            || r.deadband_ang_vel_rad_s < 0.0
            || !r.hard_rollback_pos_m.is_finite()
            || r.hard_rollback_pos_m < r.deadband_pos_m
            || !r.hard_rollback_rot_rad.is_finite()
            || r.hard_rollback_rot_rad < r.deadband_rot_rad
        {
            return Err(SessionConfigError::InvalidPresetConstraint);
        }
        Ok(())
    }
}

/// Opinionated Mode C (`SharedRelayAuthority`) preset for zero-physics co-op relay rooms (ADR-0004,
/// ADR-0006).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RelayPreset {
    /// Mode C single-owner & bounded-island authority configuration.
    pub relay: RelayConfig,
    /// Dual-radius AOI hysteresis policy for relay interest filtering.
    pub interest: DualRadiusInterest,
}

impl RelayPreset {
    /// Default validated Mode C co-op relay preset (single-owner lock, bounded guest islands,
    /// clamped TTL-decayed collaborator pulls, kinematic envelope sentinel).
    #[must_use]
    pub const fn cooperative_relay() -> Self {
        Self {
            relay: RelayConfig {
                max_entities: 2048,
                max_guest_entities_per_peer: 12,
                max_island_hops: 2,
                max_pull_magnitude: 40.0,
                max_pull_ttl_ticks: 12,
                max_pulls_per_entity: 8,
                max_speed_mps: 35.0,
                kinematic_margin_m: 0.5,
                guest_lease_duration_us: 4_000_000,
                topology_barrier_timeout_us: 5_000_000,
            },
            interest: DualRadiusInterest::new(120 * 120, 150 * 150),
        }
    }

    /// Validates both [`RelayConfig`] and [`DualRadiusInterest`] hysteresis invariants.
    pub fn validate(&self) -> Result<(), RelayError> {
        self.relay.validate()?;
        let min_exit = DualRadiusInterest::new(self.interest.enter_radius_sq, 0).exit_radius_sq;
        if self.interest.exit_radius_sq < min_exit {
            return Err(RelayError::InvalidConfig);
        }
        Ok(())
    }

    /// Builds a validated [`RelayAuthorityTable`] rooted at `session_owner`.
    pub fn build_authority_table(
        &self,
        session_owner: PeerId,
    ) -> Result<RelayAuthorityTable, RelayError> {
        self.validate()?;
        RelayAuthorityTable::new(self.relay, session_owner)
    }
}

#[test]
fn minimum_delay_cannot_exceed_active_delay() {
    let mut preset = RoomPreset::try_arena_rollback(2, 0, 1).unwrap();
    preset.delay.min_delay = 3;
    assert_eq!(
        preset.validate(),
        Err(SessionConfigError::InvalidPresetConstraint)
    );
}
