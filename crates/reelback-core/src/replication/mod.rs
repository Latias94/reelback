//! Iris-style read-only shared `ShadowTable`, `PeerBaseline` view-promotion safety,
//! per-scope `ConfirmationCut`, zero-phantom-wall `QuarantineTable`, 3-zone Mode B
//! reconciliation, presentation smoothing, and swept lag-compensation traits (ADR-0004, ADR-0005).

mod interest;
mod lag_comp;
mod peer;
mod shadow;
mod spatial;

use core::fmt;

use reelback_wire::{ComponentId, DecodeError, EncodeError};

use crate::identity::EntityKey;
use crate::timeline::CompletedTick;

pub use interest::{
    ConfirmationCutPart, ConfirmationCutTracker, DualRadiusInterest, InterestDecision,
    InterestEvaluator, QuarantineEntry, QuarantineTable, ScopeEpochTracker,
};
pub use lag_comp::{
    DefaultAllowVetoPolicy, LagCompBackend, LagCompHit, LagCompQuery, LagCompRay,
    LagCompVetoDecision, LagCompVetoPolicy, PresentationSmoother, ReconcileSample,
    ReconcileThresholds, ReconcileZone, classify_reconcile_zone, decay_analog_input_mode_b,
};
pub use peer::{MAX_RECORDS_PER_STATE_BATCH, PeerBaseline, PeerReplicationState, SentRecordMeta};
pub use shadow::{ShadowSlot, ShadowTable};
pub use spatial::{SpatialGridConfig, SpatialGridError, SpatialGridInterest, SpatialPos};

/// Tier-1 engine-agnostic replication bridge reading/writing flat quantized `[u32]` component
/// records between a host world and Reelback's [`ShadowTable`] (ADR-0001).
pub trait ReplicationBridge {
    /// Host error type.
    type Error;

    /// Quantizes live state of `(entity, component)` into `out_words`, returning `is_sleeping`.
    fn export_component_words(
        &self,
        entity: EntityKey,
        component: ComponentId,
        out_words: &mut [u32],
    ) -> Result<bool, Self::Error>;

    /// Applies decoded authoritative quantized `words` for `(entity, component)` at `tick`.
    /// Preserve fields hidden by `view` even when their word slots contain zeros.
    fn apply_component_words(
        &mut self,
        entity: EntityKey,
        component: ComponentId,
        tick: CompletedTick,
        view: reelback_wire::ViewMask,
        words: &[u32],
    ) -> Result<(), Self::Error>;
}

/// Errors returned by [`ShadowTable`] and [`PeerReplicationState`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplicationError {
    /// The peer or transport rejected a send.
    Send(crate::SendError),
    /// Referenced `ComponentId` was not registered in [`reelback_wire::SchemaTable`].
    UnknownSchema(ComponentId),
    /// Referenced `(EntityKey, ComponentId)` does not exist in [`ShadowTable`].
    MissingShadowEntry,
    /// A shadow update would rewind a component.
    StaleTick {
        /// Most recent accepted tick.
        latest: CompletedTick,
        /// Rejected update tick.
        provided: CompletedTick,
    },
    /// Provided word slice length disagreed with schema `word_count()`.
    WordLengthMismatch {
        /// Expected schema word length.
        expected: usize,
        /// Provided slice length.
        actual: usize,
    },
    /// Batch exceeded 64 records or a confirmation cut exceeded 64 parts.
    BatchTooLarge {
        /// Attempted record or part count.
        actual: usize,
    },
    /// Two-phase `commit_prepared` did not match the peer or `batch_id` captured in `prepare_for_peer`.
    PreparedBatchMismatch,
    /// Wire encoding or validation failure.
    Encode(EncodeError),
    /// Wire decoding failure.
    Decode(DecodeError),
}

impl From<crate::SendError> for ReplicationError {
    fn from(value: crate::SendError) -> Self {
        Self::Send(value)
    }
}

impl From<EncodeError> for ReplicationError {
    fn from(value: EncodeError) -> Self {
        Self::Encode(value)
    }
}

impl From<DecodeError> for ReplicationError {
    fn from(value: DecodeError) -> Self {
        Self::Decode(value)
    }
}

impl fmt::Display for ReplicationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Send(e) => write!(f, "replication send error: {e}"),
            Self::UnknownSchema(id) => write!(f, "unknown component schema {:#018x}", id.0),
            Self::StaleTick { latest, provided } => write!(
                f,
                "shadow tick {} precedes {}",
                provided.get(),
                latest.get()
            ),
            Self::MissingShadowEntry => f.write_str("missing shadow table entry"),
            Self::WordLengthMismatch { expected, actual } => {
                write!(
                    f,
                    "word length mismatch (expected {expected}, got {actual})"
                )
            }
            Self::BatchTooLarge { actual } => {
                write!(f, "replication batch exceeds mask limit ({actual} > 64)")
            }
            Self::PreparedBatchMismatch => {
                f.write_str("prepared batch does not match target peer or next batch_id")
            }
            Self::Encode(e) => write!(f, "replication encode error: {e}"),
            Self::Decode(e) => write!(f, "replication decode error: {e}"),
        }
    }
}

/// Opaque generational handle referencing a historical word snapshot inside [`ShadowTable`].
///
/// Uses table-global non-zero `u64` generations so deleting and re-creating an entity with the
/// same `EntityKey` can never alias an old baseline handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HistoryHandle {
    is_dense: bool,
    slot: u8,
    generation: u64,
}

impl HistoryHandle {
    /// Table-global non-zero generation identifier for diagnostics and testing.
    #[inline]
    #[must_use]
    pub const fn generation_id(self) -> u64 {
        self.generation
    }
}
