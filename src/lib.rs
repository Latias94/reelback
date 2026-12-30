//! Reelback — Pure-Rust, engine-agnostic, `#![no_std]` (`#![forbid(unsafe_code)]`) Sans-IO L5–L6
//! multiplayer synchronization, transactional rollback, and Iris-style state-replication
//! microkernel (ADR-0001..0006).
//!
//! # Synchronization Modes
//!
//! | Mode | Preset | Best For |
//! | --- | --- | --- |
//! | **Mode B — Authoritative State** *(default)* | [`AuthoritativePreset::authoritative_action`] | Action, shooter, physics sandbox, 2–128p cross-play |
//! | **Mode A — Deterministic Rollback** | [`ArenaRollbackPreset::try_arena_rollback`] | 2–8p fighting, sports, RTS, bit-exact `baryx` arenas |
//! | **Mode C — Shared Relay Authority** | `RelayConfig::cooperative` | Zero-physics co-op cloud relay (`reelback-relay`) |
//!
//! # Architecture & Key Entry Points
//! - **Unified wire schemas & projections ([`wire`])**: Data-driven [`wire::SchemaTable`],
//!   [`wire::ProtocolManifest`] readiness fingerprinting, typed [`wire::TypedComponent`] /
//!   [`wire::ComponentProjection`], canonical dyadic `i64` large-world coordinates, and optional
//!   `#[derive(Replicate)]` / `#[derive(ReplicateEnum)]` macros (`derive` feature).
//! - **Rooms, presentation, rollback & forensics ([`core`])**: [`core::ServerRoom`] (with
//!   optional `parallel` worker-pool peer packing), [`core::ClientRoom`],
//!   [`core::PredictedClientRoom`], [`core::ClientPresentation`] / [`core::SampleHistory`],
//!   Mode A [`core::ArenaRoom`] (with bounded 16-way online desync bisection and
//!   [`core::SettledRollupCheckpoint`] XOR rollups), unified `StepContext` stage-digest forensics,
//!   balanced external [`core::TelemetrySink`] transaction & frontier hooks
//!   ([`core::RollbackTransaction`], [`core::RollbackCommit`]), `#![no_std]`
//!   [`core::SpeculativeEffectReconciler`], portable `#![no_std]` [`core::ReplayRecorder`] /
//!   [`core::ReplaySegment`] (`RBRPLY01`), and live/VOD [`core::SpectatorSession`].
//! - **Semantic six-lane transports & failover**: Isolated transport crates (`reelback-udp`,
//!   `reelback-driver-tokio`, `reelback-webtransport-native`, `reelback-webtransport-web`,
//!   `reelback-ws`, `reelback-webrtc`, `reelback-steam`) multiplexed via [`core::TransportMux`]
//!   with two-phase deferred server auth ([`core::ServerTransport::poll_auth_requests`] /
//!   [`core::ServerTransport::complete_auth`]) and RFC 8305 Happy Eyeballs
//!   [`core::FallbackTransportDriver`] (forwarding `notify_visibility` / `take_resync_needed`
//!   and failing closed on typed [`core::AuthRejectReason`]).
//! - **Tier-3 deterministic physics (`baryx-2d` / `baryx-3d`)**: Symmetric 2D & 3D `baryx 0.7.0`
//!   + `verim 0.4.3` adapters (`BaryxAdapter` / `BaryxHost` / `BaryxBackendRef` /
//!   `PortableState<Dim>`) with zero-alloc CoW snapshots, native `OverThresholdAction::RejectWithoutMutation`,
//!   `reconcile_body_state_with_sleep`, `reconcile_vehicle_with_tolerance`, `validate_rollback_capacity`,
//!   atomic `destroy_bodies_batch` AOI quarantine, and 100 km swept 2D/3D lag compensation
//!   (`LagCompRing2d` / `LagCompRing3d`).
//!
//! For Mode B over a WAN, pass a [`core::EgressBudgetConfig`] to [`core::ServerRoomConfig::wan_tuned`]
//! to pace state updates and piggyback input acknowledgements on eligible snapshots.
//!
//! # Feature Flags
//! - `std` *(default)*: Enables `std` support across re-exported crates (disable for `#![no_std]` / Wasm32).
//! - `parallel`: Enables zero-dependency worker-pool parallel peer packing inside `ServerRoom` (implies `std`).
//! - `relay`: Re-exports Mode C authority and relay support (`reelback-relay`).
//! - `simnet`: Re-exports deterministic virtual-time [`simnet`] weak-network conditioner (recommended in `[dev-dependencies]`).
//! - `derive`: Re-exports [`Replicate`] and [`ReplicateEnum`] procedural macros (`#[derive(Replicate)]`, `#[derive(ReplicateEnum)]`).
//! - `verim`: Enables `verim 0.4.3` deterministic quantization helpers in [`wire`] and [`core`].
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
//! let preset = AuthoritativePreset::authoritative_action(0xBEEF);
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
#[cfg(feature = "relay")]
#[cfg_attr(docsrs, doc(cfg(feature = "relay")))]
pub use reelback_relay as relay;
#[cfg(feature = "relay")]
#[cfg_attr(docsrs, doc(cfg(feature = "relay")))]
pub use reelback_relay::RelayConfig;
pub use reelback_wire as wire;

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
    pub use crate::{ArenaRollbackPreset, AuthoritativePreset};
    pub use reelback_core::fallback::{
        BoxedTransportFactory, CandidateSpec, DEFAULT_STAGGER_DELAY_US, FallbackConfigError,
        FallbackStopReason, FallbackTransportDriver, ReconnectPolicy, TransportFactory,
    };
    pub use reelback_core::{
        AbortDisposition, AppMessage, ApplyGroupId, ArenaPacing, ArenaRoom, ArenaRoomConfig,
        ArenaRoomEvent, AuthHook, AuthRejectReason, AuthorityCoverage, BeforeFrame,
        BudgetAdmission, BulkChunkSender, BulkDriveError, BulkDriveOutcome, BulkError,
        BulkManagerConfig, BulkReassembler, BulkReassemblerConfig, BulkSenderConfig,
        BulkTransferManager, ClientAsDriver, ClientEvent, ClientEventRef, ClientPresentation,
        ClientRoom, ClientRoomConfig, ClientRoomEvent, ClientTransport, ClientTransportEvent,
        CompletedBulkTransfer, CompletedTick, ComposedInterest, CoverageError, CoverageRule,
        CutAssembler, CutToken, DeferredReason, DeliveryDependency, DesyncReport, DisconnectReason,
        DiscontinuityPolicy, DivergenceInterval, DriverKey, EffectSyncError, EgressBudgetConfig,
        EgressBudgetStatus, EntityBindings, EntityKey, EntityTarget, EventAudience, ExitReason,
        GameplayEvent, GoodputEstimator, InMemoryClientDriver, InMemoryConfig, InMemoryConnector,
        InMemoryServerDriver, InputAckPolicy, InputPacingAdvice, InterestFilter, InterestRoomId,
        InterpConfig, InterpOutput, InterpTransformSample, Interpolatable, Lane, LifecycleStamp,
        MembershipSlot, NetDbgBitProfiler, NetworkEntityId, NoopTelemetrySink, OutboundMessage,
        OversizedUnitReport, OwnershipProjection, PacingSource, PackingGroupId, Payload,
        PayloadLimits, PeerId, PeerStage, PendingAuthId, PendingAuthRequest, PlayerDisposition,
        PlayerSlot, PollBudget, PollOutcome, PredictedClientRoom, PredictedPollReport,
        PredictedRegisterOutcome, PredictedSpawnRegistry, PredictionContext, PredictionError,
        PredictionKey, PreflightDecision, PriorityCandidate, ProjectionId, ProjectionSpec,
        ProjectionTable, ReferenceResolver, ReferenceResolverError, ReplacementInput,
        ReplayCheckpointAnchor, ReplayHeader, ReplayPlayer, ReplayRecorder, ReplaySegment,
        ReplaySegmentBuilder, ReplicationWorld, ResolveOutcome, ResolvedReference, RetireOutcome,
        RollbackCommit, RollbackTransaction, RollupDivergence, SampleHistory, SendError,
        SendPolicy, SequentialAuthHook, ServerRoom, ServerRoomConfig, ServerRoomEvent,
        ServerTimeline, ServerTransport, SessionId, SessionMembership, SettledFrame,
        SettledRollupCheckpoint, SingleSessionClient, SmoothingAction, SpawnLayout, SpawnLayoutId,
        SpawnLayoutRegistry, SpectatorAdvanceOutcome, SpectatorConfig, SpectatorError,
        SpectatorSession, SpeculativeEffectEvent, SpeculativeEffectReconciler, StageDigestEntry,
        StaticRoomInterest, TeamVisibility, TelemetryEvent, TelemetrySink, Timestamp, TrafficClass,
        TransportCapabilities, TransportDriver, TransportEvent, TransportFaultKind, TransportMux,
        TransportTelemetry, decode_tagged_bulk, encode_bulk_cancel_frame, encode_tagged_bulk,
    };
    #[cfg(feature = "relay")]
    #[cfg_attr(docsrs, doc(cfg(feature = "relay")))]
    pub use reelback_relay::{
        AuthorityPolicy, AuthorityStatus, CommandFailReason, CommandOutcome, CommandTarget,
        LeaseDecisionOutcome, LeaseDenyReason, PropertyKey, PropertyRecord, PropertyScope,
        RelayAppTarget, RelayClient, RelayClientEvent, RelayClientState, RelayConfig, RelayError,
        RelayEventDelivery, RelayEventTarget, RelayServerConfig, RelaySyncDiagnostics,
        RoomRelayServer,
    };
    pub use reelback_wire::{
        ComponentId, ComponentProjection, ManifestComponent, ManifestEvent, ManifestLayout,
        ManifestMismatch, ProtocolManifest, ReplicateShadow, ReplicatedEntityId, ReplicatedEnum,
        SchemaTable, TypedComponent, ViewMask,
    };

    #[cfg(feature = "derive")]
    #[cfg_attr(docsrs, doc(cfg(feature = "derive")))]
    pub use crate::{Replicate, ReplicateEnum};
}

use reelback_core::{
    ClientRoomConfig, ClockDilationConfig, DesyncPolicy, DualRadiusInterest, InputDelayConfig,
    ReconcileThresholds, RollbackConfig, ServerRoomConfig, SessionConfigError,
};

/// Authoritative preset bundle encapsulating recommended Reelback defaults (ADR-0006).
///
/// Shields gameplay and engine integration code from hand-assembling low-level clock loops,
/// ring capacities, hysteresis radii, and reconciliation thresholds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AuthoritativePreset {
    /// Seed passed to session initialization for this match.
    pub match_seed: u64,
    /// Room policy shared by all authenticated peers.
    pub egress_budget: Option<core::EgressBudgetConfig>,
    /// Rollback/session configuration (call [`Self::validate`] after customizing fields).
    pub rollback: RollbackConfig,
    /// Loop 2 bounded anti-oscillation clock dilation controller.
    pub clock: ClockDilationConfig,
    /// Mode B three-zone reconciliation thresholds.
    pub reconcile: ReconcileThresholds,
    /// Dual-radius AOI hysteresis policy (`exit >= 1.25 * enter`).
    pub interest: DualRadiusInterest,
    /// Default Mode B datagram input redundancy (auto-clamped to `1` on `ReliableFallback`).
    pub desired_input_redundancy: u8,
}

impl AuthoritativePreset {
    /// **Recommended Production Default (ADR-0006)**: Mode B (`AuthoritativeState`) preset for
    /// single-client local prediction paired with Tier-3 non-destructive server reconciliation.
    ///
    /// Always satisfies [`Self::validate`].
    #[must_use]
    pub fn authoritative_action(match_seed: u64) -> Self {
        Self {
            match_seed,
            egress_budget: None,
            rollback: RollbackConfig {
                player_count: 1,
                local_player: 0,
                max_prediction: 12,
                max_input_delay: 2,
                initial_input_delay: 0,
                snapshot_capacity: 16,
                input_capacity: 32,
                settled_log_capacity: 128,
                digest_interval: ::core::num::NonZeroU32::new(1),

                desync_policy: DesyncPolicy::DetectAndReport,
            },
            clock: ClockDilationConfig::new(),

            reconcile: ReconcileThresholds::default(),
            interest: DualRadiusInterest::new(100 * 100, 125 * 125),
            desired_input_redundancy: 4,
        }
    }

    /// Server transport and scheduling policy. The host evaluates interest using the preset.
    pub fn server_room_config(&self) -> ServerRoomConfig {
        ServerRoomConfig {
            interest: self.interest,
            ..self
                .egress_budget
                .map(ServerRoomConfig::wan_tuned)
                .unwrap_or_default()
        }
    }
    /// Pass prediction history, clock and input policy to the client.
    pub fn client_room_config(&self) -> ClientRoomConfig {
        ClientRoomConfig {
            prediction: Some(core::PredictionConfig {
                match_seed: self.match_seed,
                rollback: self.rollback,
                reconcile: self.reconcile,
            }),
            clock: self.clock,
            desired_input_redundancy: self.desired_input_redundancy,
            ..ClientRoomConfig::default()
        }
    }
    /// Validate the single-player prediction session and its host policies.
    pub fn validate(&self) -> Result<(), SessionConfigError> {
        if !(1..=16).contains(&self.desired_input_redundancy)
            || self.rollback.player_count != 1
            || self.rollback.max_prediction == 0
            || self.egress_budget.is_some_and(|b| b.nominal_tick_hz == 0)
        {
            return Err(SessionConfigError::InvalidPresetConstraint);
        }
        self.rollback.validate()?;
        self.interest.validate()?;
        self.reconcile.validate()?;
        self.clock.validate()
    }
}

/// Deterministic Mode A rollback configuration.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ArenaRollbackPreset {
    /// Arena match seed.
    pub match_seed: u64,
    /// Arena rollback.
    pub rollback: RollbackConfig,
    /// Arena clock.
    pub clock: ClockDilationConfig,
    /// Arena delay.
    pub delay: InputDelayConfig,
    /// Arena desired input redundancy.
    pub desired_input_redundancy: u8,
}
impl ArenaRollbackPreset {
    /// Construct a validated arena for the given local player.
    pub fn try_arena_rollback(
        player_count: usize,
        local_player: usize,
        match_seed: u64,
    ) -> Result<Self, SessionConfigError> {
        let preset = Self {
            match_seed,

            rollback: RollbackConfig {
                player_count,
                local_player,
                max_prediction: 10,
                max_input_delay: 6,
                initial_input_delay: 2,
                snapshot_capacity: 16,
                input_capacity: 32,
                settled_log_capacity: 256,
                digest_interval: ::core::num::NonZeroU32::new(1),

                desync_policy: DesyncPolicy::TriggerResync,
            },
            clock: ClockDilationConfig::new(),
            delay: InputDelayConfig::new(1, 6, 2),
            desired_input_redundancy: 6,
        };
        preset.validate()?;
        Ok(preset)
    }

    /// Build the room policy for the host fixed-step duration.
    pub fn room_config(
        &self,
        tick_duration_us: ::core::num::NonZeroU64,
    ) -> reelback_core::ArenaRoomConfig {
        reelback_core::ArenaRoomConfig {
            desired_redundancy: self.desired_input_redundancy,
            tick_duration_us,
            clock: self.clock,
            delay: self.delay,
            ..Default::default()
        }
    }

    /// Validate arena capacities, clock and delay alignment.
    pub fn validate(&self) -> Result<(), SessionConfigError> {
        self.rollback.validate()?;

        if !(1..=16).contains(&self.desired_input_redundancy) {
            return Err(SessionConfigError::InvalidPresetConstraint);
        }
        self.clock.validate()?;
        self.delay.validate()?;
        if self.delay.max_delay != self.rollback.max_input_delay
            || self.delay.initial_delay != self.rollback.initial_input_delay
        {
            return Err(SessionConfigError::InvalidPresetConstraint);
        }
        Ok(())
    }
}
