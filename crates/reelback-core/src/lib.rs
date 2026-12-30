//! Sans-IO multiplayer synchronization, semantic transport, transactional rollback,
//! and Iris-style shadow replication microkernel (ADR-0001..0006).
//!
//! # Crate Map
//! - [`room`]: High-level [`ServerRoom`] / [`ClientRoom`] / [`PredictedClientRoom`] runtime with
//!   `Loading -> InGame` unified [`reelback_wire::ProtocolManifest`] readiness fence,
//!   [`ReplicationWorld`] structural metadata, ACK-confirmed Spawn/Despawn scopes, bounded
//!   multi-part [`CutAssembler`], typed [`reelback_wire::ComponentProjection`] & `ReplicateShadow`
//!   upserts/decodes, optional `parallel` worker-pool packing, application RPC &
//!   `Lane::ReliableBulk` pass-through, and RTT/clock dilation helpers.
//!   [`EgressBudgetConfig`] controls WAN pacing and [`InputAckPolicy`] controls ACK delivery.
//! - [`fallback`]: RFC 8305 Happy Eyeballs [`FallbackTransportDriver`] selecting candidate
//!   transports in priority order, forwarding browser visibility/foreground-resync signals
//!   (`notify_visibility` / `take_resync_needed`), scheduling reconnects, and failing closed on
//!   typed [`AuthRejectReason`] rejections.
//! - [`bulk`]: Lazy, bounded [`BulkTransferManager`], [`BulkChunkSender`], and [`BulkReassembler`]
//!   with wire-level cancellation frames and atomic dynamic MTU shrinkage.
//! - [`interp`]: Presentation-space `f64` [`ClientPresentation`] & [`SampleHistory`] with
//!   generic [`Interpolatable`] traits, [`SmoothingAction`], shortest-path NLERP,
//!   `teleport_epoch`, and `MaxSmoothingDistance` anti-rubberband cuts.
//! - [`replication`]: Iris-style shared read-only [`ShadowTable`], [`PeerReplicationState`],
//!   anti-starvation [`PriorityAccumulator`], two-phase [`MtuStateDatagramPacker`], whole-batch
//!   atomic [`decode_compact_state_batch_datagram`], [`ScopedEntities`], [`SpatialGridInterest`],
//!   [`QuarantineTable`], and swept `f64` [`LagCompBackend`].
//! - [`reconcile`]: 3-zone reconciliation (`classify_reconcile_zone`), [`PresentationSmoother`],
//!   and [`ReconcileThresholds`] (aligned with `baryx` soft-reconcile defaults).
//! - [`rollback`]: Transactional [`DeterministicSession`] and [`AuthoritativeSession`], off-ring
//!   rescue capture, unified `StepContext` stage-digest forensics (`wants_stage_digests`,
//!   `record_stage_digest`, `record_stage_entries`), [`SettledRollupCheckpoint`] XOR rollups,
//!   balanced external [`TelemetrySink`] transaction & frontier hooks ([`RollbackTransaction`],
//!   [`RollbackCommit`]), `#![no_std]` [`SpeculativeEffectReconciler`]
//!   ([`SpeculativeEffectEvent`], [`EffectSyncError`]), `InputAck`, `SettledPrefixLog`, and
//!   capability-tiered physics traits (`RollbackBackend`, `NonDestructiveReconcile`,
//!   `PortableCheckpoint`, `DeterminismDiagnostics`).
//! - [`arena`]: Turnkey Mode A [`ArenaRoom`] with `with_telemetry`, `send_app_message`,
//!   `export_portable_checkpoint`, and bounded 16-way online desync bisection
//!   ([`ArenaRoomConfig::enable_online_desync_bisection`], [`ArenaRoomEvent::DesyncLocalized`],
//!   [`DesyncReport::last_matched_tick`]).
//! - [`replay`]: Portable `#![no_std]` [`ReplayRecorder`] / [`ReplayPlayer`] (`RBRPLY01`),
//!   [`ReplaySegment`], and live/VOD [`SpectatorSession`].
//! - [`transport`], [`memory_transport`] & [`driver_spi`]: Semantic six-lane [`ClientTransport`] /
//!   [`ServerTransport`] (with two-phase deferred auth `poll_auth_requests` / `complete_auth` and
//!   [`PendingAuthRequest`]) / [`TransportDriver`], zero-copy [`Payload`], typed [`TransportMux`],
//!   typed [`DisconnectReason::AuthRejected`] ([`AuthRejectReason`]) & [`TransportFaultKind`],
//!   unified [`GoodputEstimator`], and `#![no_std]` Listen-Server [`InMemoryServerDriver`] /
//!   [`InMemoryClientDriver`].
//! - [`identity`], [`timeline`], [`diagnostics`] & [`low_level`]: Three-domain identity
//!   ([`EntityKey`], [`PeerId`], [`SessionId`]), RFC 6298 [`RttEstimator`],
//!   [`ClockDilationController`], [`InputDelayController`], zero-cost [`TelemetrySink`] /
//!   [`NetDbgBitProfiler`], and raw wire-tag / codec building blocks.
//!
//! # Feature Flags
//! - `std` *(default)*: Enables `std` support in `reelback-core` and `reelback-wire` (disable for `#![no_std]` / Wasm32).
//! - `parallel`: Enables zero-dependency worker-pool parallel peer packing inside `ServerRoom` (implies `std`).
//! - `verim`: Enables `verim 0.4.3` deterministic fixed-point quantization helpers.
//!
//! # Example — Listen-Server Room & Application RPC
//!
//! ```rust
//! use reelback_core::{
//!     ClientRoom, ClientRoomConfig, ClientRoomEvent, CompletedTick, EntityKey, InMemoryConfig,
//!     InMemoryServerDriver, Lane, NetDbgBitProfiler, NetworkEntityId, PollBudget,
//!     PriorityCandidate, SequentialAuthHook, ServerRoom, ServerRoomConfig, Timestamp,
//! };
//! use reelback_wire::{ComponentSchema, FieldDesc, FieldKind, SchemaTable, ViewMask};
//!
//! static FIELDS: [FieldDesc; 1] = [
//!     FieldDesc::new("hp", FieldKind::BoundedU32 { min: 0, max: 100 })
//!         .with_view(ViewMask::PUBLIC),
//! ];
//! let schema = ComponentSchema::new("Health", 1, &FIELDS).unwrap();
//! let comp_id = schema.id();
//! let mut schemas = SchemaTable::new();
//! schemas.register(schema).unwrap();
//!
//! let mem = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
//! let connector = mem.connector();
//! let mut server = ServerRoom::new(schemas.clone(), ServerRoomConfig::default());
//! server.mount_driver(mem);
//! let mut host = ClientRoom::new(
//!     connector.connect_local_client(Vec::new()),
//!     schemas,
//!     ClientRoomConfig::default(),
//! );
//!
//! let (mut se, mut ce, mut prof) = (Vec::new(), Vec::new(), NetDbgBitProfiler::new());
//! let t0 = Timestamp::from_millis(16);
//! server.poll(t0, PollBudget::default(), &mut se);
//! host.poll(t0, PollBudget::default(), &mut ce);
//! host.signal_in_game().unwrap();
//! server.poll(t0, PollBudget::default(), &mut se);
//!
//! // Send an application RPC on Lane::ReliableOrdered to the InGame host peer:
//! let (sid, _) = server.in_game_peers().next().unwrap();
//! server.send_app_message(sid, Lane::ReliableOrdered, b"round_start").unwrap();
//! ce.clear();
//! host.poll(t0, PollBudget::default(), &mut ce);
//! assert!(ce.iter().any(|e| matches!(
//!     e,
//!     ClientRoomEvent::AppMessageReceived { lane: Lane::ReliableOrdered, payload }
//!     if payload == b"round_start"
//! )));
//!
//! // Replicate entity state within dynamic MTU budget:
//! let hero = EntityKey::new(NetworkEntityId::new(1).unwrap(), 0);
//! server.upsert_component(hero, comp_id, CompletedTick(1), &[95], false).unwrap();
//! for tick in 1..=3u64 {
//!     let now = Timestamp::from_millis(tick * 16 + 16);
//!     server.poll(now, PollBudget::default(), &mut se);
//!     server.broadcast_tick(
//!         CompletedTick(tick),
//!         now,
//!         |_, _, vis, cands| {
//!             vis.push((hero, ViewMask::PUBLIC));
//!             cands.push(PriorityCandidate {
//!                 entity: hero,
//!                 component: comp_id,
//!                 view: ViewMask::PUBLIC,
//!                 base_relevance: 1500,
//!                 spawn_gen: 0,
//!             });
//!         },
//!         &mut prof,
//!     ).unwrap();
//!     host.poll(now, PollBudget::default(), &mut ce);
//! }
//! assert_eq!(host.latest_component_words(hero, comp_id), Some(&[95][..]));
//! ```

#![no_std]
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

#[cfg(test)]
extern crate self as reelback_core;
#[cfg(any(feature = "std", test))]
extern crate std;
// The lifecycle oracles inject baseline eviction through a test-only room hook.
#[cfg(test)]
#[path = "../tests/room_runtime_oracles/mod.rs"]
mod room_runtime_oracles;

pub mod bulk;
pub use bulk::{
    BULK_INTERVAL_OVERHEAD_BYTES, BulkChunkSender, BulkDriveError, BulkDriveOutcome, BulkError,
    BulkManagerConfig, BulkReassembler, BulkReassemblerConfig, BulkSenderConfig,
    BulkTransferManager, CompletedBulkTransfer, MAX_BULK_DISJOINT_RANGES, decode_tagged_bulk,
    encode_bulk_cancel_frame, encode_tagged_bulk,
};
pub mod diagnostics;
pub mod fallback;
pub mod identity;
pub mod interp;
mod math;

pub mod memory_transport;

pub mod reconcile;
pub use reconcile::*;
pub mod replication;
pub mod rollback;
pub mod room;
pub mod timeline;
pub mod transport;
pub mod transport_framing;

pub use diagnostics::{
    DesyncReport, NetDbgBitProfiler, NetDbgComponentStats, NoopTelemetrySink, ParityMismatch,
    StageDigestEntry, TelemetryEvent, TelemetrySink,
};
pub use fallback::{
    BoxedTransportFactory, CandidateSpec, DEFAULT_STAGGER_DELAY_US, FallbackConfigError,
    FallbackStopReason, FallbackTransportDriver, ReconnectPolicy, TransportFactory,
};
pub use identity::{
    AuthorityBinding, EffectId, EntityKey, NetworkEntityId, PeerId, ScopeId, SessionEntitySlot,
    SessionId,
};
pub use interp::{
    ClientPresentation, DiscontinuityPolicy, EntityInterpTrack, InterpConfig, InterpOutput,
    InterpTransformSample, Interpolatable, InterpolationClock, RenderTime, SampleHistory,
    SmoothingAction, SnapshotInterpolationBuffer,
};
pub use memory_transport::{
    InMemoryClientDriver, InMemoryConfig, InMemoryConnector, InMemoryServerDriver,
};
pub use reelback_wire as wire;
pub use replication::*;
/// Protocol discriminants and byte limits for low-level encoders and drivers.
pub mod wire_tags;
pub use rollback::*;
pub use room::*;
pub use timeline::{
    BeforeFrame, ClockDilationConfig, ClockDilationController, CompletedTick, InputDelayConfig,
    InputDelayController, RttEstimator, Timestamp, VerificationFrontier,
};
pub use transport::{
    AuthHook, AuthRejectReason, BoundedEventQueue, BulkCapability, ClientAsDriver, ClientTransport,
    ClientTransportEvent, DEFAULT_GOODPUT_MIN_WINDOW_US, DisconnectReason, DriverKey,
    EarlyFrameBuffer, EarlyPushOutcome, FastAckMessage, GoodputEstimator, InboundMessage,
    IngressError, Lane, LaneTelemetry, MAX_EARLY_FRAMES, OutboundMessage, OutboundSendDisposition,
    Payload, PayloadLimits, PendingAuthId, PendingAuthRequest, PollBudget, PollBudgetDecision,
    PollBudgetTracker, PollOutcome, RejectedMessage, ReliabilityOwner, RttSmoother,
    SERVER_FULL_CODE, SERVER_FULL_MARKER, SendError, SequentialAuthHook, ServerTransport,
    SessionIdAllocator, SingleSessionClient, TransportCapabilities, TransportDriver,
    TransportEvent, TransportFaultKind, TransportMux, TransportTelemetry, UnreliableCapability,
    drain_session_fenced_events, is_server_full_close_reason, is_server_full_handshake_reject,
    validate_outbound_send,
};

/// Transport-driver authoring SPI: traits, bounded queues, handshake helpers, and wire framing
/// intended for custom [`TransportDriver`] / [`ClientTransport`] / [`ServerTransport`] crates.
pub mod driver_spi {
    pub use crate::transport::{
        AuthHook, AuthRejectReason, BoundedEventQueue, BulkCapability, ClientAsDriver,
        ClientTransport, ClientTransportEvent, DEFAULT_GOODPUT_MIN_WINDOW_US, DisconnectReason,
        DriverKey, EarlyFrameBuffer, EarlyPushOutcome, GoodputEstimator, InboundMessage,
        IngressError, Lane, LaneTelemetry, MAX_EARLY_FRAMES, OutboundMessage,
        OutboundSendDisposition, Payload, PayloadLimits, PendingAuthId, PendingAuthRequest,
        PollBudget, PollBudgetDecision, PollBudgetTracker, PollOutcome, RejectedMessage,
        ReliabilityOwner, RttSmoother, SERVER_FULL_CODE, SERVER_FULL_MARKER, SendError,
        SequentialAuthHook, ServerTransport, SessionIdAllocator, SingleSessionClient,
        TransportCapabilities, TransportDriver, TransportEvent, TransportFaultKind, TransportMux,
        TransportTelemetry, UnreliableCapability, drain_session_fenced_events,
        is_server_full_close_reason, is_server_full_handshake_reject, validate_outbound_send,
    };
    pub use crate::transport_framing as framing;
    pub use crate::wire_tags;
}

/// Low-level replication, packing, and deterministic timeline primitives for custom room
/// implementations and diagnostic tooling.
pub mod low_level {
    pub use crate::arena::pack_adaptive_input_bundle_into;
    pub use crate::identity::SessionEntitySlot;
    pub use crate::replication::{
        MtuStateDatagramPacker, PeerBaseline, PeerReplicationState, PriorityAccumulator,
        ScopedEntities, SentRecordMeta, ShadowSlot, ShadowTable, StateBatchDecodeScratch,
        StateBatchSink, decode_compact_state_batch_datagram,
    };
    pub use crate::rollback::{
        AuthoritativeEffects, ChecksumBasis, ConfirmedEffectQueue, DEFAULT_ROLLUP_CAPACITY,
        DEFAULT_ROLLUP_STRIDE, DivergenceInterval, EffectSyncError, InputQueue,
        MAX_FORENSICS_STAGES, RollupDivergence, SettledPrefixEntry, SettledPrefixLog,
        SettledRollupCheckpoint, SpeculativeEffectEvent, SpeculativeEffectReconciler,
    };
    pub use crate::timeline::VerificationFrontier;
    pub use crate::transport::FastAckMessage;
    pub use crate::transport_framing;
    pub use crate::wire_tags;
}

pub mod arena;
pub mod replay;

pub use arena::{
    ArenaPacing, ArenaRoom, ArenaRoomConfig, ArenaRoomError, ArenaRoomEvent, InputBundleLimits,
    InputCodec, PeerInputAckState, PeerTimeSync, PlayerSlot, pack_adaptive_input_bundle_into,
};
pub use replay::{
    CheckpointAnchor as ReplayCheckpointAnchor, REELBACK_REPLAY_MAGIC, REELBACK_SEGMENT_MAGIC,
    ReplayHeader, ReplayPlayer, ReplayRecordKind, ReplayRecordRef, ReplayRecorder, ReplaySegment,
    ReplaySegmentBuilder, ReplaySegmentFrame, ReplaySegmentHeader,
};
