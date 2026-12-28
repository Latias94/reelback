//! First-party Tier-3 `baryx` + `verim` physics adapter for Reelback (ADR-0001, ADR-0005).
//!
//! Connects `baryx-3d` (and optional `baryx-2d`, `baryx-character`, `baryx-vehicle`) to
//! `reelback-core`'s capability-tiered traits with zero-allocation CoW snapshot reuse +
//! `recycle_snapshot`, non-destructive `reconcile_body_state`, `BARYXWLD v1` portable
//! checkpoints, 6-stage `DeterminismLog` diagnostics, `DeterministicFpGuard`, zero-phantom-wall
//! AOI quarantine, and 100 km `f64`-rebased swept `[T, T+1]` `Bvh4Tree3d` lag compensation.
//!
//! Both hosts use local f32 physics with an f64 global origin. The f64-world feature
//! forwards Baryx support for its separate double-precision types. Neither adapter wraps
//! those types. Only the 3D host exposes rollback capacity reservation in Baryx 0.5.
//!
//! Portable envelopes retain the `RBBX2D02` and `RBBX3D02` layouts and v2 digest domains.
//! A 3D checkpoint import preserves the receiver's capacity budget. Oversized worlds
//! fail atomically. Local snapshots instead restore their captured budget.
//!
//! # Stateful rollback
//!
//! Pass state through the extra parameter of the driver's step method. A capture-only
//! implementation cannot accidentally inherit empty restore, digest, codec or shift hooks.
//!
//! ```compile_fail,E0046
//! use reelback_baryx::{BaryxError, BaryxRollbackExtra};
//! struct Incomplete(u32);
//! impl BaryxRollbackExtra<baryx_3d::Vec3> for Incomplete {
//!     type Snapshot = u32;
//!     fn capture(&self, slot: &mut Option<u32>) -> Result<(), BaryxError> {
//!         *slot = Some(self.0);
//!         Ok(())
//!     }
//! }
//! ```
//!
//! # Capacity parity handshake
//!
//! ```rust
//! use reelback_baryx::{BaryxCapacityParity, BaryxError};
//!
//! let server_parity = BaryxCapacityParity { bodies: 256, shapes: 512, pairs: 1024, pages: 64 };
//! let client_parity = server_parity;
//! assert_eq!(server_parity.verify_matches(client_parity), Ok(()));
//!
//! let mismatched = BaryxCapacityParity { pages: 16, ..server_parity };
//! assert_eq!(
//!     server_parity.verify_matches(mismatched),
//!     Err(BaryxError::CapacityParityMismatch)
//! );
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

#[cfg(any(feature = "2d", feature = "3d"))]
mod engine;
#[cfg(any(feature = "2d", feature = "3d"))]
mod host;
#[cfg(any(feature = "2d", feature = "3d"))]
mod metadata;
pub mod origin;

#[cfg(feature = "3d")]
mod dim3d;
#[cfg(feature = "3d")]
pub mod lag_comp;

#[cfg(feature = "2d")]
mod dim2d;

/// Re-export of `reelback-core` so host crates depending on `reelback-baryx` do not need to add
/// a redundant direct `reelback-core` dependency just to implement `BaryxSimDriver2d/3d` or drive
/// `BaryxHost2d/3d`.
pub use reelback_core;
pub use reelback_core::{
    BeforeFrame, CompletedTick, DeterminismDiagnostics, EntityKey, NetworkEntityId,
    NonDestructiveOutcome, NonDestructiveReconcile, PortableCheckpoint, QuarantineEntry,
    QuarantineTable, ReconcileKinematics, ReconcileSample, ReconcileThresholds, ReconcileZone,
    RollbackBackend, StageDigestEntry,
};
#[cfg(feature = "3d")]
pub use reelback_core::{LagCompBackend, LagCompHit, LagCompQuery, LagCompRay};

pub use origin::{
    BaryxCapacityParity, BaryxError, DEFAULT_MAX_CHECKPOINT_ENVELOPE_BYTES, OriginRegistry,
};

#[cfg(feature = "2d")]
pub use dim2d::{BaryxHost2d, BaryxSimDriver2d, BaryxSnapshot2d, Dim2d};
#[cfg(all(feature = "2d", feature = "character"))]
pub use dim2d::{reconcile_character_2d, reconcile_character_2d_with_rotation};
#[cfg(feature = "3d")]
pub use dim3d::{BaryxHost3d, BaryxSimDriver3d, BaryxSnapshot3d, Dim3d};
#[cfg(all(feature = "3d", feature = "character"))]
pub use dim3d::{reconcile_character_3d, reconcile_character_3d_with_rotation};
#[cfg(any(feature = "2d", feature = "3d"))]
pub use engine::BaryxDim;
/// Alternate spelling of the unified trait with its default `Vec3` displacement.
#[cfg(feature = "3d")]
pub use host::BaryxRollbackExtra as BaryxRollbackExtra3d;
#[cfg(any(feature = "2d", feature = "3d"))]
pub use host::{BaryxHost, BaryxRollbackExtra, BaryxSimDriver, BaryxSnapshot};
#[cfg(feature = "3d")]
pub use lag_comp::{DuplicateVolume, LagCompRing3d, LagCompVolume3d};
