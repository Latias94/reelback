//! Allocation-free checked bit-packing, deterministic quantization wire gates,
//! and data-driven runtime [`SchemaTable`] encoding for Reelback (ADR-0002).
//!
//! # Architecture
//! - [`bits`]: Zero-allocation [`BitWriter`], sliding-window [`BitReader`].
//! - [`quant`]: Global dyadic fixed-point [`DyadicAxisConfig`], smallest-three quaternion codecs
//!   (`Quat32` / `Quat62`), canonical `SimF32` gates (`NaN`/`±Inf`/subnormal/`< 1e-20` rejection).
//! - [`schema`]: Closed-algebra [`ComponentSchema`], order-independent BLAKE3 [`SchemaTable`],
//!   typed [`TypedComponent`] / [`ComponentProjection`], view-filtered `Full`/`Delta` codecs,
//!   opt-in [`FieldBitStats`], and [`ComponentSchema::decode_into`] for whole-batch atomic decoding.
//! - [`manifest`]: Unified [`ProtocolManifest`] fingerprinting registered components, gameplay
//!   events, and spawn layouts under a single readiness digest (`alloc` feature).
//! - [`error`]: Typed [`EncodeError`], [`DecodeError`], and layered [`DecodeBudget`] /
//!   [`BudgetTracker`] DoS guards.
//!
//! # Feature Flags
//! - `alloc` *(default)*: Enables owned schema tables, [`ProtocolManifest`], and heap-backed helpers.
//! - `std`: Enables `std::error::Error` and standard-library conversions (implies `alloc`).
//! - `verim`: Enables `verim 0.4.4` deterministic fixed-point quantization helpers in [`quant`].
//!
//! # Example
//!
//! ```rust
//! use reelback_wire::{
//!     BitReader, BitWriter, BudgetTracker, ComponentSchema, DecodeBudget, FieldBitStats,
//!     FieldDesc, FieldKind, ViewMask,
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
//! let baseline = schema.validate_words(&base).unwrap();
//! schema.encode_full(baseline, ViewMask::PUBLIC, &mut w, Some(&mut full_stats)).unwrap();
//! let _ = w.finish().unwrap();
//! assert_eq!(full_stats.field_bits[1], 0);
//!
//! // Residual delta encodes only `hp` delta (-2) in 5 payload bits!
//! let mut delta_stats = FieldBitStats::new();
//! let mut wd = BitWriter::new(&mut buf);
//! let current = schema.validate_words(&next).unwrap();
//! let dirty = schema.encode_delta(
//!     baseline, current, ViewMask::PUBLIC, ViewMask::PUBLIC, &mut wd, Some(&mut delta_stats),
//! ).unwrap();
//! let len = wd.finish().unwrap();
//! assert_eq!(dirty, 1);
//! assert_eq!(delta_stats.field_bits[0], 5);
//!
//! let mut out = [0u32; 2];
//! let mut r = BitReader::new(&buf[..len]);
//! let mut budget = BudgetTracker::new(DecodeBudget::default());
//! let visible = schema.fields_for_view(ViewMask::PUBLIC);
//! schema.decode_into(Some((&base, visible)), ViewMask::PUBLIC, &mut r, &mut budget, &mut out).unwrap();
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

mod bytes;
pub use bytes::ByteReader;
pub mod bits;
pub mod error;
#[cfg(feature = "alloc")]
pub mod manifest;
pub mod quant;
pub mod schema;

pub use bits::{BitReader, BitWriter, bits_required_u32};
pub use error::{BudgetTracker, DecodeBudget, DecodeError, EncodeError};
#[cfg(feature = "alloc")]
pub use manifest::{
    ManifestComponent, ManifestEvent, ManifestLayout, ManifestMismatch, ProtocolManifest,
    SchemaError,
};
pub use quant::{
    CellCoord, DyadicAxisConfig, SUBNORMAL_FLUSH_THRESHOLD_F32, decode_sim_f32, dyadic_residual,
    encode_sim_f32, join_cell, pack_quat_smallest_three, q_abs_from_f64, q_abs_to_f64, split_cell,
    unpack_quat_smallest_three, validate_quat_smallest_three_u32, validate_quat_smallest_three_u64,
    validate_unit_i16,
};
pub use schema::{
    ComponentId, ComponentProjection, ComponentSchema, DecodedComponent, FieldBitStats, FieldDesc,
    FieldKind, ReplicateShadow, ReplicatedEntityId, ReplicatedEnum, SchemaFingerprint,
    StateEncoding, TypedComponent, ValidatedWords, ViewMask, diff_component_words,
    mask_unused_high_bits, shadow_codec,
};
#[cfg(feature = "alloc")]
pub use schema::{SchemaTable, ValidatedWordArena, ValidatedWordSlab};
