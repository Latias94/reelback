//! First-party Tier-3 `baryx 0.8.0` + `verim 0.4.4` physics adapter for Reelback (ADR-0001, ADR-0005).
//!
//! Connects `baryx-3d` (and optional `baryx-2d`, `baryx-character`, `baryx-vehicle`) to
//! `reelback-core`'s capability-tiered traits with zero-allocation CoW snapshot reuse +
//! `recycle_snapshot`, non-destructive `reconcile_body_state_with_sleep` and
//! `reconcile_vehicle_with_tolerance`, `BARYXWLD v1` portable checkpoints with `&Dim::World`
//! rebinding via [`PortableState`], 6-stage `DeterminismLog` diagnostics automatically forwarded
//! into `StepContext` stage digests when enabled, `DeterministicFpGuard`, transactional
//! `unbind_replicated_body` / `rebind_replicated_body`, explicit `world_state_digest()`,
//! zero-phantom-wall AOI quarantine, and 100 km `f64`-rebased swept `[T, T+1]` 2D/3D lag
//! compensation (`LagCompRing2d` / `LagCompRing3d`).
//!
//! Both hosts use local `f32` physics with an `f64` global origin and share symmetric Baryx 0.8.0
//! rollback capacity reservation (`reserve_capacity_parity`), native broadphase capacity
//! validation (`validate_rollback_capacity`), zero-allocation `SyncTransactionScratch2d`/`3d`
//! transactions (`TransactionError`), zero-mutation `OverThresholdAction::RejectWithoutMutation`
//! reconciliation, infallible O(1) `DeterminismLog` toggles (`set_determinism_log_enabled`), and
//! atomic `destroy_bodies_batch` quarantine reclamation. The `f64-world` feature forwards Baryx
//! support for its separate double-precision types; neither adapter wraps those types directly.
//!
//! Portable envelopes use the `RBBX2D01` and `RBBX3D01` layouts and v1 digest domains.
//! Both 2D and 3D checkpoint imports preserve the receiver's capacity budget and fail atomically
//! on oversized worlds. Local snapshots instead restore their captured budget.
//!
//! # Feature Flags
//! - `3d` *(default)*: Enables 3D physics integration (`BaryxAdapter3d`, `BaryxHost3d`, `LagCompRing3d`).
//! - `2d`: Enables 2D physics integration (`BaryxAdapter2d`, `BaryxHost2d`, `LagCompRing2d`).
//! - `std`: Forwards `std` to `reelback-core`, `verim`, and enabled `baryx` crates.
//! - `f64-world`: Forwards `baryx` double-precision world support.
//! - `character`: Enables `baryx-character` virtual character rollback & reconciliation adapters.
//! - `vehicle`: Enables `baryx-vehicle` 3D vehicle rollback & `reconcile_vehicle_with_tolerance` adapters (implies `3d`).
//!
//! # Stateful rollback
//!
//! Local rollback requires only [RollbackState]. Implement [PortableState] for portable
//! checkpoints and [OriginShiftable] for floating origins. Stateful digests are mandatory.
//!
//! ```compile_fail,E0046
//! use reelback_baryx::{BaryxError, RollbackState};
//! struct Incomplete(u32);
//! impl RollbackState for Incomplete {
//!     type Snapshot = u32;
//!     fn capture_into(&self, slot: &mut Option<u32>) -> Result<(), BaryxError> { *slot = Some(self.0); Ok(()) }
//!     fn restore(&mut self, snapshot: &u32) -> Result<(), BaryxError> { self.0 = *snapshot; Ok(()) }
//! }
//! ```
//!
//! # Borrowed ECS resources
//!
//! ```rust
//! # #[cfg(feature = "3d")]
//! # {
//! use baryx_3d::World3d;
//! use reelback_baryx::{BaryxAdapter3d, BaryxError, BaryxSimDriver, BaryxStep, BeforeFrame,
//!     Dim3d, RollbackBackend, StepContext};
//!
//! struct Driver;
//! impl BaryxSimDriver<Dim3d> for Driver {
//!     type Input = ();
//!     type Effect = ();
//!     fn step_world(&self, step: &mut BaryxStep<'_, Dim3d>, _: BeforeFrame,
//!         dt: f32, _: &[()], _: &mut StepContext<'_, ()>) -> Result<(), BaryxError> {
//!         step.world_mut().step(dt)?;
//!         Ok(())
//!     }
//! }
//! let mut adapter = BaryxAdapter3d::new(1.0 / 60.0);
//! let mut world = World3d::new();
//! let mut extra = ();
//! let mut snapshot = None;
//! let mut backend = adapter.bind_backend(&mut world, &Driver, &mut extra);
//! backend.capture(&mut snapshot)?;
//! backend.recycle_slot(&mut snapshot);
//! assert_eq!(adapter.recycled_pool_len(), 1);
//! # }
//! # Ok::<(), reelback_baryx::BaryxError>(())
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
#[cfg(any(feature = "2d", feature = "3d"))]
pub mod lag_comp;

#[cfg(feature = "2d")]
mod dim2d;

/// Re-export of `reelback-core` so host crates depending on `reelback-baryx` do not need to add
/// a redundant direct `reelback-core` dependency just to implement `BaryxSimDriver` or drive
/// `BaryxHost2d/3d`.
pub use reelback_core;
pub use reelback_core::{
    AbortDisposition, BeforeFrame, CompletedTick, DeterminismDiagnostics, EffectSyncError,
    EntityKey, NetworkEntityId, NonDestructiveOutcome, NonDestructiveReconcile, PeerId,
    PortableCheckpoint, QuarantineEntry, QuarantineTable, ReconcileKinematics, ReconcileSample,
    ReconcileThresholds, ReconcileZone, RollbackBackend, RollbackCommit, RollbackTransaction,
    SpeculativeEffectEvent, SpeculativeEffectReconciler, StageDigestEntry, StepContext,
    TelemetryEvent, TelemetrySink,
};
#[cfg(any(feature = "2d", feature = "3d"))]
pub use reelback_core::{LagCompBackend, LagCompHit, LagCompQuery, LagCompRay};

pub use origin::{
    BaryxCapacityParity, BaryxError, DEFAULT_MAX_CHECKPOINT_ENVELOPE_BYTES, OriginRegistry,
};

#[cfg(feature = "2d")]
pub use dim2d::{BaryxAdapter2d, BaryxBackendRef2d, BaryxHost2d, BaryxSnapshot2d, Dim2d};
#[cfg(all(feature = "2d", feature = "character"))]
pub use dim2d::{reconcile_character_2d, reconcile_character_2d_with_rotation};
#[cfg(feature = "3d")]
pub use dim3d::{BaryxAdapter3d, BaryxBackendRef3d, BaryxHost3d, BaryxSnapshot3d, Dim3d};
#[cfg(all(feature = "3d", feature = "character"))]
pub use dim3d::{reconcile_character_3d, reconcile_character_3d_with_rotation};
#[cfg(any(feature = "2d", feature = "3d"))]
pub use engine::BaryxDim;
#[cfg(any(feature = "2d", feature = "3d"))]
pub use host::{
    BaryxAdapter, BaryxBackendRef, BaryxHost, BaryxSimDriver, BaryxSnapshot, BaryxStep,
    OriginShiftable, PortableState, ReconcileContext, RollbackState,
};
#[cfg(any(feature = "2d", feature = "3d"))]
pub use lag_comp::{DuplicateVolume, LagCompShape};
#[cfg(feature = "2d")]
pub use lag_comp::{LagCompRing2d, LagCompVolume2d};
#[cfg(feature = "3d")]
pub use lag_comp::{LagCompRing3d, LagCompVolume3d};
