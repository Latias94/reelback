//! Allocation-free checked bit-packing, deterministic quantization wire gates,
//! and data-driven runtime [`SchemaTable`] encoding for Reelback (ADR-0002).
//!
//! # Architecture
//! - [`bits`]: Zero-allocation [`BitWriter`], sliding-window [`BitReader`], and exact [`BitMeasure`].
//! - [`quant`]: Global dyadic fixed-point [`DyadicAxisConfig`], smallest-three quaternion codecs
//!   (`Quat32` / `Quat62`), canonical `SimF32` gates (`NaN`/`±Inf`/subnormal/`< 1e-20` rejection).
//! - [`schema`]: Closed-algebra [`ComponentSchema`], order-independent BLAKE3 [`SchemaTable`],
//!   view-filtered `Full`/`FieldMask`/`Residual` codecs, opt-in [`FieldBitStats`], and
//!   [`validate_component_delta_without_baseline`] for whole-batch atomic decoding.
//! - [`error`]: Typed [`EncodeError`], [`DecodeError`], and layered [`DecodeBudget`] /
//!   [`BudgetTracker`] DoS guards.
//!
//! # Example
//!
//! ```rust
//! use reelback_wire::{
//!     BitReader, BitWriter, BudgetTracker, ComponentSchema, DecodeBudget, FieldBitStats,
//!     FieldDesc, FieldKind, ViewMask, decode_component, encode_component_delta_profiled,
//!     encode_component_full_profiled,
//! };
//!
//! static FIELDS: [FieldDesc; 2] = [
//!     FieldDesc::new("hp", FieldKind::BoundedU32 { min: 0, max: 1023 })
//!         .with_view(ViewMask::PUBLIC)
//!         .with_residual_bits(4),
//!     FieldDesc::new("ammo", FieldKind::BoundedU32 { min: 0, max: 255 })
//!         .with_view(ViewMask::OWNER),
//! ];
//!
//! let schema = ComponentSchema::new("Actor", 1, &FIELDS).unwrap();
//! let base = [100u32, 30];
//! let next = [98u32, 29];
//! let mut buf = [0u8; 16];
//!
//! // Full encode for PUBLIC view skips OWNER `ammo` completely (0 bits).
//! let mut full_stats = FieldBitStats::new();
//! let mut w = BitWriter::new(&mut buf);
//! encode_component_full_profiled(&schema, &base, ViewMask::PUBLIC, &mut w, &mut full_stats).unwrap();
//! let _ = w.finish().unwrap();
//! assert_eq!(full_stats.field_bits[1], 0);
//!
//! // Residual delta encodes only `hp` delta (-2) in 5 payload bits!
//! let mut delta_stats = FieldBitStats::new();
//! let mut wd = BitWriter::new(&mut buf);
//! let dirty = encode_component_delta_profiled(
//!     &schema, &base, &next, ViewMask::PUBLIC, ViewMask::PUBLIC, true, &mut wd, &mut delta_stats,
//! ).unwrap();
//! let len = wd.finish().unwrap();
//! assert_eq!(dirty, 1);
//! assert_eq!(delta_stats.field_bits[0], 5);
//!
//! let mut out = [0u32; 2];
//! let mut r = BitReader::new(&buf[..len]);
//! let mut budget = BudgetTracker::new(DecodeBudget::default());
//! decode_component(&schema, Some(&base), ViewMask::PUBLIC, &mut r, &mut budget, &mut out).unwrap();
//! r.finish().unwrap();
//! assert_eq!(out[0], 98);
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

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod bits;
pub mod error;
pub mod quant;
pub mod schema;

pub use bits::{BitMeasure, BitReader, BitWriter, bits_required_u32};
pub use error::{BudgetTracker, DecodeBudget, DecodeError, EncodeError};
pub use quant::{
    CellCoord, DyadicAxisConfig, SUBNORMAL_FLUSH_THRESHOLD_F32, decode_sim_f32, dyadic_residual,
    encode_sim_f32, join_cell, q_abs_from_f64, q_abs_to_f64, split_cell,
    validate_quat_smallest_three_u32, validate_quat_smallest_three_u64, validate_unit_i16,
};
pub use schema::{
    ComponentId, ComponentSchema, FieldBitStats, FieldDesc, FieldKind, ReplicateShadow,
    SchemaFingerprint, StateEncoding, TypedComponent, ViewMask, decode_component,
    decode_component_materialized, diff_component_words, encode_component_delta,
    encode_component_delta_prevalidated, encode_component_delta_prevalidated_profiled,
    encode_component_delta_profiled, encode_component_full, encode_component_full_prevalidated,
    encode_component_full_prevalidated_profiled, encode_component_full_profiled,
    mask_unused_high_bits, measure_component_delta, measure_component_full,
    validate_component_delta_without_baseline, validate_component_words,
    validate_component_words_for_view,
};

#[cfg(feature = "alloc")]
pub use schema::SchemaTable;

/// Dense wire ordinals with a signature over ordered protocol variant names.
pub trait ReplicatedEnum: Copy {
    /// Ordered names by wire ordinal.
    const VARIANT_NAMES: &'static [&'static str];
    /// Stable hash of ordered names.
    const VARIANT_SIGNATURE: u64;
    /// Returns the dense ordinal.
    fn to_wire(self) -> u32;
    /// Validates and decodes a dense ordinal.
    fn from_wire(raw: u32) -> Result<Self, DecodeError>;
}
