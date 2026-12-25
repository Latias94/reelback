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
pub mod relay;
pub mod replication;
pub mod rollback;
pub mod timeline;
pub mod transport;

pub use diagnostics::{
    DesyncReport, NetDbgSnapshot, NoopTelemetrySink, StageDigestEntry, TelemetryEvent,
    TelemetrySink,
};
pub use identity::{
    AuthorityBinding, EffectId, EntityKey, NetworkEntityId, PeerId, PeerProjection, ScopeId,
    SessionEntitySlot, SessionId, SpawnKey,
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
