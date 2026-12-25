//! Sans-IO multiplayer synchronization, semantic transport, transactional rollback,
//! and Iris-style shadow replication microkernel.

#![no_std]
#![forbid(unsafe_code)]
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

pub mod diagnostics;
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

pub use diagnostics::{
    DesyncReport, NetDbgBitProfiler, NetDbgComponentStats, NetDbgSnapshot, NoopTelemetrySink,
    StageDigestEntry, TelemetryEvent, TelemetrySink,
};
pub use identity::{
    AuthorityBinding, EffectId, EntityKey, NetworkEntityId, PeerId, PeerProjection, ScopeId,
    SessionEntitySlot, SessionId, SpawnKey,
};
pub use interp::{
    EntityInterpTrack, InterpConfig, InterpOutput, InterpTransformSample, SmoothingAction,
    SnapshotInterpolationBuffer,
};
pub use memory_transport::{
    InMemoryClientDriver, InMemoryConfig, InMemoryConnector, InMemoryServerDriver,
};
pub use priority::{
    DecodedBatchHeader, DecodedRecordAction, MAX_SINGLE_RECORD_BYTES, MtuStateDatagramPacker,
    PackedBatchSummary, PreparedRecordTelemetry, PriorityAccumulator, PriorityCandidate,
    RecordApplyOutcome, STATE_BATCH_HEADER_BYTES, STATE_RECORD_PREFIX_BYTES, ScheduledRecord,
    ScopeLifecycleCmd, ScopedEntities, ScopedEntityPhase, StateBatchDecodeScratch, StateBatchSink,
    WIRE_TAG_STATE_BATCH, compute_base_relevance, decode_state_batch_datagram,
};
pub use reelback_wire as wire;
pub use relay::{
    AuthorityLease, BarrierTimeoutReport, CollaboratorPull, KinematicSample, OwnerPullBatch,
    PeerDisconnectReport, RelayAuthorityTable, RelayConfig, RelayError, TopologyBarrier,
};
pub use replication::{
    ConfirmationCutPart, ConfirmationCutTracker, DefaultAllowVetoPolicy, DualRadiusInterest,
    HistoryHandle, InterestDecision, InterestEvaluator, LagCompBackend, LagCompHit, LagCompQuery,
    LagCompRay, LagCompVetoDecision, LagCompVetoPolicy, MAX_RECORDS_PER_STATE_BATCH, PeerBaseline,
    PeerReplicationState, PresentationSmoother, QuarantineEntry, QuarantineTable,
    ReconcileThresholds, ReconcileZone, ReplicationBridge, ReplicationError, ScopeEpochTracker,
    SentRecordMeta, ShadowSlot, ShadowTable, classify_reconcile_zone, decay_analog_input_mode_b,
};
pub use rollback::{
    AbortDisposition, AdvanceOutcome, CheckpointAnchor, CheckpointDelayPolicy, ChecksumBasis,
    ConfirmedEffectQueue, DesyncPolicy, DeterminismDiagnostics, DigestVerifyOutcome,
    InputBundleLimits, InputPredictor, InputQueue, InsertInputOutcome, MissingConfirmedInput,
    NonDestructiveOutcome, NonDestructiveReconcile, PeerInputAckState, PortableCheckpoint,
    ReconcileKinematics, ReconcileOutcome, RemoteDigestSample, RepeatLastInputPredictor,
    RescueFailure, RollbackAbort, RollbackAbortReason, RollbackBackend, RollbackConfig,
    RollbackSession, SessionConfigError, SessionMode, SessionStatus, SettledPrefixEntry,
    SettledPrefixLog, SnapshotRing, SubmitInputError, first_divergent_stage,
    pack_adaptive_input_bundle,
};
pub use room::{
    ClientRoom, ClientRoomConfig, ClientRoomEvent, PeerStage, SCHEMA_MISMATCH_DISCONNECT_CODE,
    ServerRoom, ServerRoomConfig, ServerRoomEvent, WIRE_TAG_CLIENT_IN_GAME, WIRE_TAG_CLIENT_INPUT,
    WIRE_TAG_CLOCK_PING, WIRE_TAG_CLOCK_PONG, WIRE_TAG_FAST_ACK, WIRE_TAG_SCOPE_ACK,
    WIRE_TAG_SCOPE_LIFECYCLE,
};
pub use timeline::{
    BeforeFrame, ClockDilationController, CompletedTick, InputDelayController, RttEstimator,
    Timestamp, VerificationFrontier,
};
pub use transport::{
    AuthHook, BulkCapability, DisconnectReason, FastAckMessage, FragmentHeader, InboundMessage,
    Lane, LaneTelemetry, LazyFragmentPool, LostRunTracker, OutboundMessage, PayloadLimits,
    PollBudget, PollOutcome, RejectedMessage, ReliabilityOwner, SendError, SequentialAuthHook,
    TransportCapabilities, TransportDriver, TransportEvent, TransportMux, TransportTelemetry,
    UnreliableCapability,
};
