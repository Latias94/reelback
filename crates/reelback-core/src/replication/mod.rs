//! Iris-style read-only shared `ShadowTable`, `PeerBaseline` view-promotion safety,
//! per-scope `ConfirmationCut`, zero-phantom-wall `QuarantineTable`, 3-zone Mode B
//! reconciliation, presentation smoothing, and swept lag-compensation traits (ADR-0004, ADR-0005).

pub mod batch_codec;
pub mod scheduler;
pub mod scope;
pub use batch_codec::*;
pub use scheduler::*;
pub use scope::*;
pub mod bindings;
/// Spatial hysteresis, projection policies and composable visibility.
pub mod interest;
pub use bindings::*;
mod lag_comp;
mod peer;
mod shadow;
mod spatial;

use core::fmt;

use reelback_wire::{ComponentId, DecodeError, EncodeError};

use crate::timeline::CompletedTick;

pub use interest::*;
pub use lag_comp::{LagCompBackend, LagCompHit, LagCompQuery, LagCompRay};
pub use peer::{MAX_RECORDS_PER_STATE_BATCH, PeerBaseline, PeerReplicationState, SentRecordMeta};
pub use shadow::{ShadowSlot, ShadowTable};
pub use spatial::{SpatialGridConfig, SpatialGridError, SpatialGridInterest, SpatialPos};

/// Errors returned by [`ShadowTable`] and [`PeerReplicationState`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplicationError {
    /// The peer or transport rejected a send.
    Send(crate::SendError),
    /// Referenced `ComponentId` was not registered in [`reelback_wire::SchemaTable`].
    UnknownSchema(ComponentId),
    /// Referenced `(EntityKey, ComponentId)` does not exist in [`ShadowTable`].
    MissingShadowEntry,
    /// A newer incarnation already owns this network ID.
    StaleIncarnation(crate::EntityKey),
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
    /// Two-phase `commit` did not match the peer or `batch_id` captured in `prepare`.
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
            Self::StaleIncarnation(e) => write!(f, "stale entity incarnation {e:?}"),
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

impl core::error::Error for ReplicationError {}
