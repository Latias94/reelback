//! Sans-IO multiplayer synchronization, semantic transport, transactional rollback,
//! and Iris-style shadow replication microkernel (ADR-0001..0006).
//!
//! # Crate Map
//! - [`room`]: High-level [`ServerRoom`] / [`ClientRoom`] runtime with `Loading -> InGame` BLAKE3
//!   schema fence, ACK-confirmed Spawn/Despawn scopes, typed `ReplicateShadow` upserts/decodes,
//!   application RPC & `Lane::ReliableBulk` pass-through, and RTT/clock dilation helpers.
//!   [`EgressBudgetConfig`] controls WAN pacing and [`InputAckPolicy`] controls ACK delivery.
//! - [`fallback`]: [`FallbackTransportDriver`] selects transports in
//!   priority order, schedules reconnects, and stops on authentication rejection.
//! - [`priority`]: Anti-starvation [`PriorityAccumulator`], two-phase [`MtuStateDatagramPacker`],
//!   whole-batch atomic [`decode_state_batch_datagram`], and [`ScopedEntities`].
//! - [`interp`]: Presentation-space `f64` [`SnapshotInterpolationBuffer`] with `SmoothingAction`,
//!   shortest-path NLERP, `teleport_epoch`, and `MaxSmoothingDistance` anti-rubberband cuts.
//! - [`replication`]: Iris-style shared [`ShadowTable`], [`PeerReplicationState`], 3-zone
//!   reconciliation (`classify_reconcile_zone`), [`QuarantineTable`], [`PresentationSmoother`],
//!   and swept `f64` [`LagCompBackend`].
//! - [`rollback`]: Transactional [`RollbackSession`] with off-ring rescue capture, `InputAck`,
//!   `SettledPrefixLog`, and capability-tiered physics traits (`RollbackBackend`,
//!   `NonDestructiveReconcile`, `PortableCheckpoint`, `DeterminismDiagnostics`).
//! - [`transport`] & [`memory_transport`]: Semantic 3-lane [`TransportDriver`], [`TransportMux`],
//!   and `#![no_std]` Listen-Server [`InMemoryServerDriver`] / [`InMemoryClientDriver`].
//! - [`relay`]: Mode C zero-physics single-owner lease and `TopologyBarrier` authority table.
//! - [`timeline`] & [`diagnostics`]: RFC 6298 [`RttEstimator`], [`ClockDilationController`],
//!   [`InputDelayController`], and zero-cost [`TelemetrySink`] / [`NetDbgBitProfiler`].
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

#[cfg(feature = "std")]
extern crate std;

pub mod bulk;
pub use bulk::{
    BULK_CHUNK_HEADER_BYTES, BulkChunkConfig, BulkChunkSender, BulkError, BulkReassembler,
    CompletedBulkTransfer, encode_bulk_chunks,
};
pub mod diagnostics;
pub mod fallback;
pub mod identity;
pub mod interp;

pub mod memory_transport;
pub mod priority;
pub mod relay;
pub mod replication;
pub mod rollback;
pub mod room;
pub mod timeline;
pub mod transport;
pub mod transport_framing;

pub use diagnostics::{
    DesyncReport, NetDbgBitProfiler, NetDbgComponentStats, NetDbgSnapshot, NoopTelemetrySink,
    StageDigestEntry, TelemetryEvent, TelemetrySink,
};
pub use fallback::{
    CandidateSpec, FallbackConfigError, FallbackStopReason, FallbackTransportDriver,
    ReconnectPolicy,
};
pub use identity::{
    AuthorityBinding, EffectId, EntityKey, EntityMap, EntityMapError, EntityResolver,
    NetworkEntityId, PeerId, PeerProjection, PredictedSpawns, ScopeId, SessionEntitySlot,
    SessionId, SpawnError, SpawnKey,
};
pub use interp::{
    EntityInterpTrack, InterpConfig, InterpOutput, InterpTransformSample, InterpolationClock,
    RenderTime, SmoothingAction, SnapshotInterpolationBuffer,
};
pub use memory_transport::{
    InMemoryClientDriver, InMemoryConfig, InMemoryConnector, InMemoryServerDriver,
};
pub use priority::{
    COMPACT_STATE_RECORD_MAX_PREFIX_BYTES, COMPACT_STATE_RECORD_MIN_PREFIX_BYTES,
    DecodedBatchHeader, DecodedRecordAction, DistanceSendRatePolicy, MAX_SINGLE_RECORD_BYTES,
    MtuStateDatagramPacker, PackedBatchSummary, PreparedRecordTelemetry, PriorityAccumulator,
    PriorityCandidate, RecordApplyOutcome, STATE_BATCH_HEADER_BYTES, STATE_RECORD_PREFIX_BYTES,
    ScheduledRecord, ScopeLifecycleCmd, ScopedEntities, ScopedEntityPhase, StateBatchDecodeScratch,
    StateBatchSink, WIRE_TAG_STATE_BATCH, WIRE_TAG_STATE_BATCH_COMPACT, compute_base_relevance,
    decode_compact_state_batch_datagram, decode_state_batch_datagram,
};
pub use reelback_wire as wire;
pub use relay::{
    AuthorityLease, BarrierTimeoutReport, CollaboratorPull, KinematicSample, OwnerPullBatch,
    PeerDisconnectReport, RelayAuthorityTable, RelayConfig, RelayError, TopologyBarrier,
    UnregisterOutcome,
};
pub use replication::{
    ConfirmationCutPart, ConfirmationCutTracker, DefaultAllowVetoPolicy, DualRadiusInterest,
    HistoryHandle, InterestDecision, InterestEvaluator, LagCompBackend, LagCompHit, LagCompQuery,
    LagCompRay, LagCompVetoDecision, LagCompVetoPolicy, MAX_RECORDS_PER_STATE_BATCH, PeerBaseline,
    PeerReplicationState, PresentationSmoother, QuarantineEntry, QuarantineTable, ReconcileSample,
    ReconcileThresholds, ReconcileZone, ReplicationBridge, ReplicationError, ScopeEpochTracker,
    SentRecordMeta, ShadowSlot, ShadowTable, SpatialGridConfig, SpatialGridError,
    SpatialGridInterest, SpatialPos, classify_reconcile_zone, decay_analog_input_mode_b,
};
pub use rollback::{
    AbortDisposition, AdvanceOutcome, AuthoritativeDigest, AuthoritativeEffectPolicy,
    AuthoritativeEffects, AuthoritativePatch, CheckpointAnchor, CheckpointDelayPolicy,
    ChecksumBasis, ClosureAuthoritativePatch, ConfirmedEffectQueue, DesyncPolicy,
    DeterminismDiagnostics, DigestVerifyOutcome, EffectfulBackend, InputBundleLimits,
    InputPredictor, InputQueue, InsertInputOutcome, MissingConfirmedInput, NonDestructiveOutcome,
    NonDestructiveReconcile, PeerInputAckState, PortableCheckpoint, ReconcileKinematics,
    ReconcileOutcome, RemoteDigestSample, RemoteInputError, RepeatLastInputPredictor,
    RescueFailure, RollbackAbort, RollbackAbortReason, RollbackBackend, RollbackConfig,
    RollbackSession, SessionConfigError, SessionError, SessionMode, SessionStatus,
    SettledPrefixEntry, SettledPrefixLog, SimulationPass, SnapshotRing, StepContext,
    SubmitInputError, first_divergent_stage, pack_adaptive_input_bundle,
    pack_adaptive_input_bundle_into, patch_clearing_effects, patch_keeping_effects,
};
pub use room::{
    AppMessage, AppMessageError, ClientEventRef, ClientRoom, ClientRoomConfig, ClientRoomEvent,
    ComponentUpdate, ConfirmationCut, ConfirmationCutEntry, ConfirmationCutPlan, CorrectionOutcome,
    CorrectionPlan, DUPLICATE_PEER_DISCONNECT_CODE, EgressBudgetConfig, EgressBudgetStatus,
    InputAckPolicy, InputIngestOutcome, InputSubmitError, PeerInputBuffer, PeerInputBufferConfig,
    PeerStage, PredictedCorrectionResult, PredictedEntityController, PredictedPose,
    SCHEMA_MISMATCH_DISCONNECT_CODE, ServerRoom, ServerRoomConfig, ServerRoomEvent, SyncTier,
    WIRE_TAG_APP_MESSAGE, WIRE_TAG_CLIENT_IN_GAME, WIRE_TAG_CLIENT_INPUT,
    WIRE_TAG_CLIENT_INPUT_BUNDLE, WIRE_TAG_CLOCK_PING, WIRE_TAG_CLOCK_PONG,
    WIRE_TAG_CONFIRMATION_CUT, WIRE_TAG_FAST_ACK, WIRE_TAG_SCOPE_ACK, WIRE_TAG_SCOPE_EPOCH,
    WIRE_TAG_SCOPE_LIFECYCLE, WIRE_TAG_SERVER_IN_GAME_ACK, WIRE_TAG_SERVER_INPUT_ACK,
    WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK, decode_typed_app_message,
};
pub use timeline::{
    BeforeFrame, ClockDilationController, CompletedTick, InputDelayController, RttEstimator,
    Timestamp, VerificationFrontier,
};
pub use transport::{
    AuthHook, BoundedEventQueue, BulkCapability, DisconnectReason, DriverKey, EarlyFrameBuffer,
    FastAckMessage, FragmentHeader, InboundMessage, IngressError, Lane, LaneTelemetry,
    LazyFragmentPool, MAX_EARLY_FRAMES, OutboundMessage, OutboundSendDisposition, PayloadLimits,
    PollBudget, PollBudgetDecision, PollBudgetTracker, PollOutcome, ReassemblyBudget,
    RejectedMessage, ReliabilityOwner, RttSmoother, SendError, SequentialAuthHook,
    SessionIdAllocator, TransportCapabilities, TransportDriver, TransportEvent, TransportMux,
    TransportTelemetry, UnreliableCapability, drain_session_fenced_events, validate_outbound_send,
};

pub mod arena;
pub mod replay;

pub use arena::{
    ArenaRoom, ArenaRoomError, ArenaRoomEvent, InputCodec, WIRE_TAG_ARENA_ACK_PING,
    WIRE_TAG_ARENA_DIGEST, WIRE_TAG_ARENA_INPUT_ACK, WIRE_TAG_ARENA_INPUT_BUNDLE,
};
pub use replay::{
    REELBACK_REPLAY_MAGIC, ReplayHeader, ReplayPlayer, ReplayRecordKind, ReplayRecordRef,
    ReplayRecorder,
};

macro_rules! debug_error {
    ($($ty:ty),*) => {$(
        impl core::fmt::Display for $ty {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "{} ({self:?})", stringify!($ty))
            }
        }
        impl core::error::Error for $ty {}
    )*};
}
debug_error!(
    EntityMapError,
    SpawnError,
    ArenaRoomError,
    SubmitInputError,
    RemoteInputError,
    AppMessageError
);
impl core::error::Error for ReplicationError {}
