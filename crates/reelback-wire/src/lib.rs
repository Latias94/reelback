//! Allocation-free checked bit-packing, deterministic quantization wire gates,
//! and data-driven runtime [`SchemaTable`] encoding for Reelback (ADR-0002).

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
    SchemaFingerprint, StateEncoding, ViewMask, decode_component, diff_component_words,
    encode_component_delta, encode_component_delta_prevalidated,
    encode_component_delta_prevalidated_profiled, encode_component_delta_profiled,
    encode_component_full, encode_component_full_prevalidated,
    encode_component_full_prevalidated_profiled, encode_component_full_profiled,
    mask_unused_high_bits, measure_component_delta, measure_component_full,
    validate_component_delta_without_baseline, validate_component_words,
    validate_component_words_for_view,
};

#[cfg(feature = "alloc")]
pub use schema::SchemaTable;
