//! Data-driven runtime `SchemaTable` and flat `[u32]` pre-quantized codec (ADR-0002).
//!
//! Every component's quantized state is stored as an aligned `[u32]` word slice with unused high
//! bits strictly zeroed, enabling single-pass quantization shared across peers, view-mask
//! filtering, residual delta compression, zero-physics relay execution, and zero-callback bulk FFI.

use crate::bits::{
    BitMeasure, BitReader, BitWriter, bits_required_u32, zigzag_decode_i64, zigzag_encode_i64,
};
use crate::error::{BudgetTracker, DecodeError, EncodeError};
use crate::quant::{
    CellCoord, DyadicAxisConfig, decode_sim_f32, dyadic_residual, join_cell, split_cell,
    validate_quat_smallest_three_u32, validate_quat_smallest_three_u64, validate_unit_i16,
};

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

/// Maximum number of logical fields per component schema (backed by a `u64` change/view bitmask).
pub const MAX_FIELDS_PER_SCHEMA: usize = 64;

/// Stable 64-bit component protocol identifier derived from BLAKE3 domain-separated schema hashing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ComponentId(pub u64);

/// 256-bit BLAKE3 schema or table fingerprint exchanged at session handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SchemaFingerprint(pub [u8; 32]);

/// Bitmask defining which observer views receive a field (`SendTypeOptimization`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ViewMask(pub u8);

impl ViewMask {
    /// Empty view mask (no observer).
    pub const NONE: Self = Self(0);
    /// Publicly replicated to all observers.
    pub const PUBLIC: Self = Self(0b0001);
    /// Replicated to interpolated remote observers.
    pub const INTERPOLATED: Self = Self(0b0010);
    /// Replicated to predicted/reconciling peers.
    pub const PREDICTED: Self = Self(0b0100);
    /// Replicated exclusively to the entity's current owner.
    pub const OWNER: Self = Self(0b1000);
    /// Replicated to every observer view.
    pub const ALL: Self = Self(0b1111);

    /// Returns true if `self` and `other` share at least one view bit.
    #[inline]
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Combines two view masks.
    #[inline]
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Wire encoding mode for a component state record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StateEncoding {
    /// Complete view-filtered state without baseline reference.
    Full = 0,
    /// Per-field dirty mask with absolute encoded values for changed fields.
    FieldMask = 1,
    /// Per-field dirty mask choosing compact signed residuals or absolute values per field.
    Residual = 2,
}

impl StateEncoding {
    /// Decodes a 2-bit wire discriminant.
    pub const fn from_bits(bits: u32) -> Result<Self, DecodeError> {
        match bits {
            0 => Ok(Self::Full),
            1 => Ok(Self::FieldMask),
            2 => Ok(Self::Residual),
            _ => Err(DecodeError::ValueOutOfRange),
        }
    }
}

/// Closed-algebra field types permitted inside hot flat `[u32]` quantized shadows (ADR-0002).
///
/// Inline variable-length strings and per-connection closures are intentionally excluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FieldKind {
    /// Single boolean bit stored as `0` or `1` in one `u32` word.
    Bool,
    /// Closed bounded unsigned integer `[min, max]` stored shifted (`val - min`) in one `u32` word.
    BoundedU32 {
        /// Minimum inclusive value.
        min: u32,
        /// Maximum inclusive value.
        max: u32,
    },
    /// Closed bounded signed integer `[min, max]` stored shifted (`val.abs_diff(min)`) in one `u32` word.
    BoundedI32 {
        /// Minimum inclusive value.
        min: i32,
        /// Maximum inclusive value.
        max: i32,
    },
    /// Signed symmetric unit scalar `-32767..=32767` stored as `(code as u16) as u32` (rejects `-32768`).
    UnitI16,
    /// 32-bit smallest-three quaternion (1 `u32` word, integer unit-sphere validated).
    Quat32,
    /// 62-bit smallest-three quaternion (2 `u32` words: `[lo32, hi30]` with top 2 bits zeroed).
    Quat62,
    /// Canonical absolute global dyadic `i64` coordinate (2 `u32` words: `[lo32, hi32]`).
    ///
    /// `Full` encodes unique half-open `(cell, local)`; `Residual` encodes unwrapped `dq: i64`.
    DyadicI64(DyadicAxisConfig),
    /// Deterministic `f32` wire bits (1 `u32` word, finite and `>= 1e-20` or `+0.0`).
    SimF32,
    /// Cross-entity `NetworkEntityId` reference (`0` = `None`, 2 `u32` words `[lo32, hi32]`).
    ///
    /// Explicitly tagged so replication dependency closure can discover entity links without callbacks.
    EntityRef,
    /// Fixed-width interned identifier (`1..=32` bits, e.g., string table or asset handle).
    InternedId {
        /// Bit width (`1..=32`).
        bits: u8,
    },
}

impl FieldKind {
    /// Number of aligned `u32` words occupied by this field in the flat shadow buffer.
    #[inline]
    #[must_use]
    pub const fn word_count(self) -> u16 {
        match self {
            Self::Bool
            | Self::BoundedU32 { .. }
            | Self::BoundedI32 { .. }
            | Self::UnitI16
            | Self::Quat32
            | Self::SimF32
            | Self::InternedId { .. } => 1,
            Self::Quat62 | Self::DyadicI64(_) | Self::EntityRef => 2,
        }
    }

    /// Maximum wire bits needed to encode this field in `Full` mode.
    #[must_use]
    pub const fn full_bits(self) -> u32 {
        match self {
            Self::Bool => 1,
            Self::BoundedU32 { min, max } => {
                if min > max {
                    0
                } else {
                    bits_required_u32(max - min) as u32
                }
            }
            Self::BoundedI32 { min, max } => {
                if min > max {
                    0
                } else {
                    bits_required_u32(max.abs_diff(min)) as u32
                }
            }
            Self::UnitI16 => 16,
            Self::Quat32 | Self::SimF32 => 32,
            Self::Quat62 => 62,
            Self::DyadicI64(cfg) => {
                if cfg.cell_min > cfg.cell_max {
                    0
                } else {
                    bits_required_u32(cfg.cell_max.abs_diff(cfg.cell_min)) as u32
                        + cfg.cell_bits as u32
                }
            }
            Self::EntityRef => 64,
            Self::InternedId { bits } => bits as u32,
        }
    }

    /// Returns true if this field kind supports compact signed integer residuals.
    #[inline]
    #[must_use]
    pub const fn supports_residual(self) -> bool {
        matches!(
            self,
            Self::BoundedU32 { .. } | Self::BoundedI32 { .. } | Self::UnitI16 | Self::DyadicI64(_)
        )
    }

    /// Validates static field descriptor parameters.
    pub const fn validate(self) -> Result<(), EncodeError> {
        match self {
            Self::Bool
            | Self::UnitI16
            | Self::Quat32
            | Self::Quat62
            | Self::SimF32
            | Self::EntityRef => Ok(()),
            Self::BoundedU32 { min, max } => {
                if min > max {
                    Err(EncodeError::InvalidSchema)
                } else {
                    Ok(())
                }
            }
            Self::BoundedI32 { min, max } => {
                if min > max {
                    Err(EncodeError::InvalidSchema)
                } else {
                    Ok(())
                }
            }
            Self::DyadicI64(cfg) => cfg.validate(),
            Self::InternedId { bits } => {
                if bits == 0 || bits > 32 {
                    Err(EncodeError::InvalidSchema)
                } else {
                    Ok(())
                }
            }
        }
    }

    fn hash_into(self, hasher: &mut blake3::Hasher) {
        match self {
            Self::Bool => {
                hasher.update(&[0u8]);
            }
            Self::BoundedU32 { min, max } => {
                hasher.update(&[1u8]);
                hasher.update(&min.to_le_bytes());
                hasher.update(&max.to_le_bytes());
            }
            Self::BoundedI32 { min, max } => {
                hasher.update(&[2u8]);
                hasher.update(&min.to_le_bytes());
                hasher.update(&max.to_le_bytes());
            }
            Self::UnitI16 => {
                hasher.update(&[3u8]);
            }
            Self::Quat32 => {
                hasher.update(&[4u8]);
            }
            Self::Quat62 => {
                hasher.update(&[5u8]);
            }
            Self::DyadicI64(cfg) => {
                hasher.update(&[6u8, cfg.frac_bits, cfg.cell_bits]);
                hasher.update(&cfg.cell_min.to_le_bytes());
                hasher.update(&cfg.cell_max.to_le_bytes());
            }
            Self::SimF32 => {
                hasher.update(&[7u8]);
            }
            Self::EntityRef => {
                hasher.update(&[8u8]);
            }
            Self::InternedId { bits } => {
                hasher.update(&[9u8, bits]);
            }
        }
    }
}

/// Static descriptor for one field inside a [`ComponentSchema`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FieldDesc {
    /// Stable protocol field name (participates in schema fingerprint).
    pub name: &'static str,
    /// Wire & shadow representation kind.
    pub kind: FieldKind,
    /// Which observer views receive this field.
    pub view_mask: ViewMask,
    /// Optional small signed residual width (`0` disables small fixed-width residual; `2..=24`
    /// uses a 1-bit selector + `residual_bits` signed residual vs absolute fallback).
    pub residual_bits: u8,
}

impl FieldDesc {
    /// Convenience constructor for a field visible to all views without fixed residual tuning.
    #[must_use]
    pub const fn new(name: &'static str, kind: FieldKind) -> Self {
        Self {
            name,
            kind,
            view_mask: ViewMask::ALL,
            residual_bits: 0,
        }
    }

    /// Sets the observer view mask (`SendTypeOptimization`).
    #[must_use]
    pub const fn with_view(mut self, view_mask: ViewMask) -> Self {
        self.view_mask = view_mask;
        self
    }

    /// Enables compact signed residual encoding of width `bits` (`2..=24`).
    #[must_use]
    pub const fn with_residual_bits(mut self, bits: u8) -> Self {
        self.residual_bits = bits;
        self
    }
}

/// Validated runtime schema descriptor for one replicated component type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComponentSchema {
    name: &'static str,
    version: u16,
    id: ComponentId,
    fingerprint: SchemaFingerprint,
    fields: &'static [FieldDesc],
    word_offsets: [u16; MAX_FIELDS_PER_SCHEMA],
    word_count: u16,
    max_full_bits: u32,
    entity_ref_mask: u64,
}

impl ComponentSchema {
    /// Builds and validates a schema descriptor, computing its deterministic BLAKE3 fingerprint.
    pub fn new(
        name: &'static str,
        version: u16,
        fields: &'static [FieldDesc],
    ) -> Result<Self, EncodeError> {
        if name.is_empty() || fields.len() > MAX_FIELDS_PER_SCHEMA {
            return Err(EncodeError::InvalidSchema);
        }
        let mut word_offsets = [0u16; MAX_FIELDS_PER_SCHEMA];
        let mut word_count = 0u16;
        // Start with the 2-bit `StateEncoding::Full` discriminant so `max_full_bits()` bounds
        // the complete record encoded by `encode_component_full`.
        let mut max_full_bits = 2u32;
        let mut entity_ref_mask = 0u64;

        let mut hasher = blake3::Hasher::new_derive_key("reelback.schema.v1");
        hasher.update(&(name.len() as u32).to_le_bytes());
        hasher.update(name.as_bytes());
        hasher.update(&version.to_le_bytes());
        hasher.update(&(fields.len() as u16).to_le_bytes());

        for (idx, field) in fields.iter().enumerate() {
            field.kind.validate()?;
            if field.name.is_empty() {
                return Err(EncodeError::InvalidSchema);
            }
            if field.residual_bits != 0
                && (!field.kind.supports_residual()
                    || field.residual_bits < 2
                    || field.residual_bits > 24)
            {
                return Err(EncodeError::InvalidSchema);
            }
            if let Some(slot) = word_offsets.get_mut(idx) {
                *slot = word_count;
            }
            word_count = word_count
                .checked_add(field.kind.word_count())
                .ok_or(EncodeError::InvalidSchema)?;
            max_full_bits = max_full_bits
                .checked_add(field.kind.full_bits())
                .ok_or(EncodeError::InvalidSchema)?;
            if matches!(field.kind, FieldKind::EntityRef) {
                entity_ref_mask |= 1u64 << idx;
            }
            hasher.update(&(field.name.len() as u32).to_le_bytes());
            hasher.update(field.name.as_bytes());
            field.kind.hash_into(&mut hasher);
            hasher.update(&[field.view_mask.0, field.residual_bits]);
        }

        let digest = *hasher.finalize().as_bytes();
        let id = ComponentId(u64::from_le_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ]));
        Ok(Self {
            name,
            version,
            id,
            fingerprint: SchemaFingerprint(digest),
            fields,
            word_offsets,
            word_count,
            max_full_bits,
            entity_ref_mask,
        })
    }

    /// Component logical name.
    #[inline]
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// Explicit protocol schema version.
    #[inline]
    #[must_use]
    pub const fn version(&self) -> u16 {
        self.version
    }

    /// Deterministic 64-bit component ID (truncated BLAKE3 fingerprint).
    #[inline]
    #[must_use]
    pub const fn id(&self) -> ComponentId {
        self.id
    }

    /// Full 256-bit BLAKE3 schema fingerprint.
    #[inline]
    #[must_use]
    pub const fn fingerprint(&self) -> SchemaFingerprint {
        self.fingerprint
    }

    /// Static field descriptors in wire order.
    #[inline]
    #[must_use]
    pub const fn fields(&self) -> &'static [FieldDesc] {
        self.fields
    }

    /// Aligned `u32` word count occupied in a flat shadow record.
    #[inline]
    #[must_use]
    pub const fn word_count(&self) -> usize {
        self.word_count as usize
    }

    /// Starting `u32` word offset of field `idx`.
    #[inline]
    #[must_use]
    pub fn field_word_offset(&self, idx: usize) -> Option<usize> {
        if idx >= self.fields.len() {
            return None;
        }
        self.word_offsets.get(idx).map(|&o| usize::from(o))
    }

    /// Worst-case bit budget for a `Full` encoding of all fields.
    #[inline]
    #[must_use]
    pub const fn max_full_bits(&self) -> u32 {
        self.max_full_bits
    }

    /// Bitmask of fields whose kind is [`FieldKind::EntityRef`].
    #[inline]
    #[must_use]
    pub const fn entity_ref_mask(&self) -> u64 {
        self.entity_ref_mask
    }

    /// Computes the bitmask of fields visible under `observer_view`.
    #[must_use]
    pub fn fields_for_view(&self, observer_view: ViewMask) -> u64 {
        let mut mask = 0u64;
        for (idx, field) in self.fields.iter().enumerate() {
            if field.view_mask.intersects(observer_view) {
                mask |= 1u64 << idx;
            }
        }
        mask
    }

    /// Extracts all non-zero `EntityRef` (`u64`) values present in `words` into `out` up to capacity.
    pub fn collect_entity_refs(
        &self,
        words: &[u32],
        out: &mut [u64],
    ) -> Result<usize, EncodeError> {
        if words.len() != self.word_count() {
            return Err(EncodeError::WordCountMismatch);
        }
        let mut written = 0usize;
        let mut refs = self.entity_ref_mask;
        while refs != 0 {
            let idx = refs.trailing_zeros() as usize;
            refs &= refs - 1;
            let off = self
                .field_word_offset(idx)
                .ok_or(EncodeError::InvalidSchema)?;
            let lo = *words.get(off).ok_or(EncodeError::WordCountMismatch)?;
            let hi = *words.get(off + 1).ok_or(EncodeError::WordCountMismatch)?;
            let val = u64::from(lo) | (u64::from(hi) << 32);
            if val != 0 {
                let slot = out.get_mut(written).ok_or(EncodeError::BufferFull)?;
                *slot = val;
                written += 1;
            }
        }
        Ok(written)
    }
}

/// Trait implemented by `#[derive(Replicate)]` (from `reelback-derive`) bridging typed Rust
/// component structs directly to [`ComponentSchema`] and flat `[u32]` pre-quantized shadow words
/// (ADR-0002).
pub trait ReplicateShadow: Sized {
    /// Constructs the validated static [`ComponentSchema`] descriptor with deterministic BLAKE3
    /// fingerprint.
    fn component_schema() -> Result<ComponentSchema, EncodeError>;

    /// Encodes `self` into aligned `[u32]` shadow words with unused high bits zeroed and all
    /// deterministic wire gates enforced.
    fn encode_shadow(&self, words: &mut [u32]) -> Result<(), EncodeError>;

    /// Decodes a typed component value from aligned `[u32]` shadow words (validating all fields).
    fn decode_shadow(words: &[u32]) -> Result<Self, DecodeError>;

    /// Applies only the fields visible to `view` from aligned `[u32]` shadow words onto `self`,
    /// preserving hidden fields unchanged so partial-view decodes (whose hidden words are zeroed)
    /// never fail domain checks on non-zero-origin fields (e.g. `DyadicI64` with `cell_min > 0`).
    fn apply_shadow_for_view(&mut self, words: &[u32], view: ViewMask) -> Result<(), DecodeError> {
        let _ = view;
        *self = Self::decode_shadow(words)?;
        Ok(())
    }
}

/// Masks unused high bits in every word of `words` to zero so `Eq`, `memcmp`, and BLAKE3 hashing
/// are strictly immune to uninitialized padding bits (ADR-0002).
pub fn mask_unused_high_bits(
    schema: &ComponentSchema,
    words: &mut [u32],
) -> Result<(), EncodeError> {
    if words.len() != schema.word_count() {
        return Err(EncodeError::WordCountMismatch);
    }
    for (idx, field) in schema.fields().iter().enumerate() {
        let off = schema
            .field_word_offset(idx)
            .ok_or(EncodeError::InvalidSchema)?;
        match field.kind {
            FieldKind::Bool => {
                let w = words.get_mut(off).ok_or(EncodeError::WordCountMismatch)?;
                *w &= 1;
            }
            FieldKind::BoundedU32 { min, max } => {
                let bits = bits_required_u32(max - min);
                let mask = if bits == 0 {
                    0
                } else if bits >= 32 {
                    u32::MAX
                } else {
                    (1u32 << bits) - 1
                };
                let w = words.get_mut(off).ok_or(EncodeError::WordCountMismatch)?;
                *w &= mask;
            }
            FieldKind::BoundedI32 { min, max } => {
                let bits = bits_required_u32(max.abs_diff(min));
                let mask = if bits == 0 {
                    0
                } else if bits >= 32 {
                    u32::MAX
                } else {
                    (1u32 << bits) - 1
                };
                let w = words.get_mut(off).ok_or(EncodeError::WordCountMismatch)?;
                *w &= mask;
            }
            FieldKind::UnitI16 => {
                let w = words.get_mut(off).ok_or(EncodeError::WordCountMismatch)?;
                *w &= 0xffff;
            }
            FieldKind::Quat62 => {
                let hi = words
                    .get_mut(off + 1)
                    .ok_or(EncodeError::WordCountMismatch)?;
                *hi &= 0x3fff_ffff;
            }
            FieldKind::InternedId { bits } => {
                let mask = if bits >= 32 {
                    u32::MAX
                } else {
                    (1u32 << bits) - 1
                };
                let w = words.get_mut(off).ok_or(EncodeError::WordCountMismatch)?;
                *w &= mask;
            }
            FieldKind::Quat32
            | FieldKind::DyadicI64(_)
            | FieldKind::SimF32
            | FieldKind::EntityRef => {}
        }
    }
    Ok(())
}

/// Validates that every field in `words` satisfies its schema domain and wire invariants.
pub fn validate_component_words(
    schema: &ComponentSchema,
    words: &[u32],
) -> Result<(), EncodeError> {
    validate_component_words_for_view(schema, words, ViewMask::ALL)
}

/// Validates all fields visible under `observer_view` in `words`, allowing hidden non-zero-origin
/// fields to remain zeroed in view-filtered relay/client buffers.
pub fn validate_component_words_for_view(
    schema: &ComponentSchema,
    words: &[u32],
    observer_view: ViewMask,
) -> Result<(), EncodeError> {
    if words.len() != schema.word_count() {
        return Err(EncodeError::WordCountMismatch);
    }
    let visible = schema.fields_for_view(observer_view);
    for (idx, field) in schema.fields().iter().enumerate() {
        if (visible & (1u64 << idx)) == 0 {
            continue;
        }
        let off = schema
            .field_word_offset(idx)
            .ok_or(EncodeError::InvalidSchema)?;
        let w0 = *words.get(off).ok_or(EncodeError::WordCountMismatch)?;
        match field.kind {
            FieldKind::Bool => {
                if w0 > 1 {
                    return Err(EncodeError::ValueOutOfRange);
                }
            }
            FieldKind::BoundedU32 { min, max } => {
                if w0 > (max - min) {
                    return Err(EncodeError::ValueOutOfRange);
                }
            }
            FieldKind::BoundedI32 { min, max } => {
                if w0 > max.abs_diff(min) {
                    return Err(EncodeError::ValueOutOfRange);
                }
            }
            FieldKind::UnitI16 => {
                if w0 > 0xffff {
                    return Err(EncodeError::ValueOutOfRange);
                }
                validate_unit_i16(w0 as u16 as i16)
                    .map_err(|_| EncodeError::InvalidQuantizedState)?;
            }
            FieldKind::Quat32 => {
                validate_quat_smallest_three_u32(w0)
                    .map_err(|_| EncodeError::InvalidQuantizedState)?;
            }
            FieldKind::Quat62 => {
                let w1 = *words.get(off + 1).ok_or(EncodeError::WordCountMismatch)?;
                let packed = u64::from(w0) | (u64::from(w1) << 32);
                validate_quat_smallest_three_u64(packed)
                    .map_err(|_| EncodeError::InvalidQuantizedState)?;
            }
            FieldKind::DyadicI64(cfg) => {
                let w1 = *words.get(off + 1).ok_or(EncodeError::WordCountMismatch)?;
                let q_abs = (u64::from(w0) | (u64::from(w1) << 32)) as i64;
                let _ = split_cell(q_abs, cfg)?;
            }
            FieldKind::SimF32 => {
                decode_sim_f32(w0).map_err(|e| match e {
                    DecodeError::NonFiniteFloat => EncodeError::NonFiniteFloat,
                    _ => EncodeError::NonCanonicalFloat,
                })?;
            }
            FieldKind::EntityRef => {}
            FieldKind::InternedId { bits } => {
                if bits < 32 && w0 >= (1u32 << bits) {
                    return Err(EncodeError::ValueOutOfRange);
                }
            }
        }
    }
    Ok(())
}

/// Computes the bitmask of fields visible under `observer_view` that differ between `base` and
/// `current`, OR'd with any fields newly exposed by a view/ownership promotion (`newly_exposed`).
pub fn diff_component_words(
    schema: &ComponentSchema,
    base: &[u32],
    current: &[u32],
    observer_view: ViewMask,
    acked_view: ViewMask,
) -> Result<(u64, u64), EncodeError> {
    if base.len() != schema.word_count() || current.len() != schema.word_count() {
        return Err(EncodeError::WordCountMismatch);
    }
    let visible = schema.fields_for_view(observer_view);
    let prev_visible = schema.fields_for_view(acked_view);
    let newly_exposed = visible & !prev_visible;
    let mut dirty = newly_exposed;

    for (idx, field) in schema.fields().iter().enumerate() {
        let bit = 1u64 << idx;
        if (visible & bit) == 0 || (dirty & bit) != 0 {
            continue;
        }
        let off = schema
            .field_word_offset(idx)
            .ok_or(EncodeError::InvalidSchema)?;
        let count = usize::from(field.kind.word_count());
        let b_slice = base
            .get(off..off + count)
            .ok_or(EncodeError::WordCountMismatch)?;
        let c_slice = current
            .get(off..off + count)
            .ok_or(EncodeError::WordCountMismatch)?;
        if b_slice != c_slice {
            dirty |= bit;
        }
    }
    Ok((dirty, newly_exposed))
}

/// Measures the exact bit cost of [`encode_component_full`] starting at `start_bit_offset`.
pub fn measure_component_full(
    schema: &ComponentSchema,
    words: &[u32],
    observer_view: ViewMask,
    start_bit_offset: usize,
) -> Result<usize, EncodeError> {
    validate_component_words_for_view(schema, words, observer_view)?;
    let mut m = BitMeasure::from_bit_offset(start_bit_offset);
    m.measure_bits(2)?; // StateEncoding::Full
    let visible = schema.fields_for_view(observer_view);
    for (idx, field) in schema.fields().iter().enumerate() {
        if (visible & (1u64 << idx)) == 0 {
            continue;
        }
        let off = schema
            .field_word_offset(idx)
            .ok_or(EncodeError::InvalidSchema)?;
        measure_field_full(field, words, off, &mut m)?;
    }
    Ok(m.bits_measured())
}

/// Encodes all fields visible under `observer_view` in `StateEncoding::Full` mode.
pub fn encode_component_full(
    schema: &ComponentSchema,
    words: &[u32],
    observer_view: ViewMask,
    writer: &mut BitWriter<'_>,
) -> Result<(), EncodeError> {
    validate_component_words_for_view(schema, words, observer_view)?;
    writer.write_bits(StateEncoding::Full as u32, 2)?;
    let visible = schema.fields_for_view(observer_view);
    for (idx, field) in schema.fields().iter().enumerate() {
        if (visible & (1u64 << idx)) == 0 {
            continue;
        }
        let off = schema
            .field_word_offset(idx)
            .ok_or(EncodeError::InvalidSchema)?;
        write_field_full(field, words, off, writer)?;
    }
    Ok(())
}

/// Measures the exact bit cost of [`encode_component_delta`] starting at `start_bit_offset`.
pub fn measure_component_delta(
    schema: &ComponentSchema,
    base: &[u32],
    current: &[u32],
    observer_view: ViewMask,
    acked_view: ViewMask,
    use_residual: bool,
    start_bit_offset: usize,
) -> Result<usize, EncodeError> {
    let base_view = ViewMask(observer_view.0 & acked_view.0);
    validate_component_words_for_view(schema, base, base_view)?;
    validate_component_words_for_view(schema, current, observer_view)?;
    let (dirty, newly_exposed) =
        diff_component_words(schema, base, current, observer_view, acked_view)?;
    let mut m = BitMeasure::from_bit_offset(start_bit_offset);
    m.measure_bits(2)?; // StateEncoding
    let visible = schema.fields_for_view(observer_view);
    let visible_count = visible.count_ones() as u8;
    if visible_count > 0 {
        m.measure_bits_u64(visible_count)?;
    }
    for (idx, field) in schema.fields().iter().enumerate() {
        let bit = 1u64 << idx;
        if (dirty & bit) == 0 {
            continue;
        }
        let off = schema
            .field_word_offset(idx)
            .ok_or(EncodeError::InvalidSchema)?;
        let force_absolute = (newly_exposed & bit) != 0;
        if use_residual && field.kind.supports_residual() && !force_absolute {
            measure_field_residual(field, base, current, off, &mut m)?;
        } else if use_residual && field.kind.supports_residual() && force_absolute {
            // Mode selector `1` = absolute fallback when newly exposed so decoder stays unambiguous.
            m.measure_bool()?;
            measure_field_full(field, current, off, &mut m)?;
        } else {
            measure_field_full(field, current, off, &mut m)?;
        }
    }
    Ok(m.bits_measured())
}

/// Encodes a delta between `base` and `current` for `observer_view`.
///
/// Any field newly exposed by view promotion (`observer_view & !acked_view`) is forced into the
/// change mask and encoded in absolute form so the receiver never applies a residual against an
/// uninitialized field (ADR-0002 / ADR-0004).
pub fn encode_component_delta(
    schema: &ComponentSchema,
    base: &[u32],
    current: &[u32],
    observer_view: ViewMask,
    acked_view: ViewMask,
    use_residual: bool,
    writer: &mut BitWriter<'_>,
) -> Result<bool, EncodeError> {
    let base_view = ViewMask(observer_view.0 & acked_view.0);
    validate_component_words_for_view(schema, base, base_view)?;
    validate_component_words_for_view(schema, current, observer_view)?;
    let (dirty, newly_exposed) =
        diff_component_words(schema, base, current, observer_view, acked_view)?;
    let mode = if use_residual {
        StateEncoding::Residual
    } else {
        StateEncoding::FieldMask
    };
    writer.write_bits(mode as u32, 2)?;
    let visible = schema.fields_for_view(observer_view);
    let mut compact_mask = 0u64;
    let mut compact_bits = 0u8;
    for idx in 0..schema.fields().len() {
        let bit = 1u64 << idx;
        if (visible & bit) != 0 {
            if (dirty & bit) != 0 {
                compact_mask |= 1u64 << compact_bits;
            }
            compact_bits += 1;
        }
    }
    if compact_bits > 0 {
        writer.write_bits_u64(compact_mask, compact_bits)?;
    }

    for (idx, field) in schema.fields().iter().enumerate() {
        let bit = 1u64 << idx;
        if (dirty & bit) == 0 {
            continue;
        }
        let off = schema
            .field_word_offset(idx)
            .ok_or(EncodeError::InvalidSchema)?;
        let force_absolute = (newly_exposed & bit) != 0;
        if use_residual && field.kind.supports_residual() && !force_absolute {
            write_field_residual(field, base, current, off, writer)?;
        } else if use_residual && field.kind.supports_residual() && force_absolute {
            writer.write_bool(true)?; // 1 = absolute
            write_field_full(field, current, off, writer)?;
        } else {
            write_field_full(field, current, off, writer)?;
        }
    }
    Ok(dirty != 0)
}

/// Decodes a `Full`, `FieldMask`, or `Residual` component record into `out_words`.
///
/// For delta modes, `baseline` must contain the materialized quantized state referenced by the
/// sender. Unused high bits are zeroed and all wire gates are verified before returning.
pub fn decode_component(
    schema: &ComponentSchema,
    baseline: Option<&[u32]>,
    observer_view: ViewMask,
    reader: &mut BitReader<'_>,
    budget: &mut BudgetTracker,
    out_words: &mut [u32],
) -> Result<StateEncoding, DecodeError> {
    if out_words.len() != schema.word_count() {
        return Err(DecodeError::WordCountMismatch);
    }
    budget.charge_record()?;
    let mode = StateEncoding::from_bits(reader.read_bits(2)?)?;
    let visible = schema.fields_for_view(observer_view);

    match mode {
        StateEncoding::Full => {
            out_words.fill(0);
            for (idx, field) in schema.fields().iter().enumerate() {
                if (visible & (1u64 << idx)) == 0 {
                    continue;
                }
                budget.charge_work(1)?;
                let off = schema
                    .field_word_offset(idx)
                    .ok_or(DecodeError::SchemaMismatch)?;
                read_field_full(field, reader, out_words, off)?;
            }
        }
        StateEncoding::FieldMask | StateEncoding::Residual => {
            let base = baseline.ok_or(DecodeError::SchemaMismatch)?;
            if base.len() != schema.word_count() {
                return Err(DecodeError::WordCountMismatch);
            }
            out_words.copy_from_slice(base);
            let visible_count = visible.count_ones() as u8;
            let compact_mask = if visible_count > 0 {
                reader.read_bits_u64(visible_count)?
            } else {
                0
            };
            let mut compact_bit = 0u8;
            for (idx, field) in schema.fields().iter().enumerate() {
                let bit = 1u64 << idx;
                if (visible & bit) == 0 {
                    continue;
                }
                let changed = ((compact_mask >> compact_bit) & 1) != 0;
                compact_bit += 1;
                if !changed {
                    continue;
                }
                budget.charge_work(1)?;
                let off = schema
                    .field_word_offset(idx)
                    .ok_or(DecodeError::SchemaMismatch)?;
                if mode == StateEncoding::Residual && field.kind.supports_residual() {
                    read_field_residual(field, base, reader, out_words, off)?;
                } else {
                    read_field_full(field, reader, out_words, off)?;
                }
            }
        }
    }
    mask_unused_high_bits(schema, out_words).map_err(|_| DecodeError::WordCountMismatch)?;
    Ok(mode)
}

fn measure_field_full(
    field: &FieldDesc,
    words: &[u32],
    off: usize,
    m: &mut BitMeasure,
) -> Result<(), EncodeError> {
    match field.kind {
        FieldKind::Bool => m.measure_bool(),
        FieldKind::BoundedU32 { min, max } => m.measure_bounded_u32(min, max),
        FieldKind::BoundedI32 { min, max } => m.measure_bounded_i32(min, max),
        FieldKind::UnitI16 => m.measure_bits(16),
        FieldKind::Quat32 | FieldKind::SimF32 => m.measure_bits(32),
        FieldKind::Quat62 => m.measure_bits_u64(62),
        FieldKind::DyadicI64(cfg) => {
            let lo = *words.get(off).ok_or(EncodeError::WordCountMismatch)?;
            let hi = *words.get(off + 1).ok_or(EncodeError::WordCountMismatch)?;
            let _ = split_cell((u64::from(lo) | (u64::from(hi) << 32)) as i64, cfg)?;
            m.measure_bounded_i32(cfg.cell_min, cfg.cell_max)?;
            m.measure_bits(cfg.cell_bits)
        }
        FieldKind::EntityRef => m.measure_bits_u64(64),
        FieldKind::InternedId { bits } => m.measure_bits(bits),
    }
}

fn write_field_full(
    field: &FieldDesc,
    words: &[u32],
    off: usize,
    writer: &mut BitWriter<'_>,
) -> Result<(), EncodeError> {
    let w0 = *words.get(off).ok_or(EncodeError::WordCountMismatch)?;
    match field.kind {
        FieldKind::Bool => writer.write_bool(w0 != 0),
        FieldKind::BoundedU32 { min, max } => {
            let bits = bits_required_u32(max - min);
            if bits == 0 {
                Ok(())
            } else {
                writer.write_bits(w0, bits)
            }
        }
        FieldKind::BoundedI32 { min, max } => {
            let bits = bits_required_u32(max.abs_diff(min));
            if bits == 0 {
                Ok(())
            } else {
                writer.write_bits(w0, bits)
            }
        }
        FieldKind::UnitI16 => writer.write_bits(w0 & 0xffff, 16),
        FieldKind::Quat32 | FieldKind::SimF32 => writer.write_bits(w0, 32),
        FieldKind::Quat62 => {
            let w1 = *words.get(off + 1).ok_or(EncodeError::WordCountMismatch)?;
            let packed = u64::from(w0) | (u64::from(w1) << 32);
            writer.write_bits_u64(packed, 62)
        }
        FieldKind::DyadicI64(cfg) => {
            let w1 = *words.get(off + 1).ok_or(EncodeError::WordCountMismatch)?;
            let q_abs = (u64::from(w0) | (u64::from(w1) << 32)) as i64;
            let coord = split_cell(q_abs, cfg)?;
            writer.write_bounded_i32(coord.cell, cfg.cell_min, cfg.cell_max)?;
            writer.write_bits(coord.local, cfg.cell_bits)
        }
        FieldKind::EntityRef => {
            let w1 = *words.get(off + 1).ok_or(EncodeError::WordCountMismatch)?;
            let id = u64::from(w0) | (u64::from(w1) << 32);
            writer.write_bits_u64(id, 64)
        }
        FieldKind::InternedId { bits } => writer.write_bits(w0, bits),
    }
}

fn read_field_full(
    field: &FieldDesc,
    reader: &mut BitReader<'_>,
    out_words: &mut [u32],
    off: usize,
) -> Result<(), DecodeError> {
    match field.kind {
        FieldKind::Bool => {
            let b = reader.read_bool()?;
            let dst = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *dst = u32::from(b);
            Ok(())
        }
        FieldKind::BoundedU32 { min, max } => {
            let val = reader.read_bounded_u32(min, max)?;
            let dst = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *dst = val - min;
            Ok(())
        }
        FieldKind::BoundedI32 { min, max } => {
            let val = reader.read_bounded_i32(min, max)?;
            let dst = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *dst = val.abs_diff(min);
            Ok(())
        }
        FieldKind::UnitI16 => {
            let raw = reader.read_bits(16)? as u16;
            let _ = validate_unit_i16(raw as i16)?;
            let dst = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *dst = u32::from(raw);
            Ok(())
        }
        FieldKind::Quat32 => {
            let raw = reader.read_bits(32)?;
            let valid = validate_quat_smallest_three_u32(raw)?;
            let dst = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *dst = valid;
            Ok(())
        }
        FieldKind::Quat62 => {
            let raw = reader.read_bits_u64(62)?;
            let valid = validate_quat_smallest_three_u64(raw)?;
            let lo = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *lo = valid as u32;
            let hi = out_words
                .get_mut(off + 1)
                .ok_or(DecodeError::WordCountMismatch)?;
            *hi = (valid >> 32) as u32;
            Ok(())
        }
        FieldKind::DyadicI64(cfg) => {
            let cell = reader.read_bounded_i32(cfg.cell_min, cfg.cell_max)?;
            let local = reader.read_bits(cfg.cell_bits)?;
            let q_abs = join_cell(CellCoord { cell, local }, cfg)? as u64;
            let lo = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *lo = q_abs as u32;
            let hi = out_words
                .get_mut(off + 1)
                .ok_or(DecodeError::WordCountMismatch)?;
            *hi = (q_abs >> 32) as u32;
            Ok(())
        }
        FieldKind::SimF32 => {
            let raw = reader.read_bits(32)?;
            let _ = decode_sim_f32(raw)?;
            let dst = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *dst = raw;
            Ok(())
        }
        FieldKind::EntityRef => {
            let id = reader.read_bits_u64(64)?;
            let lo = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *lo = id as u32;
            let hi = out_words
                .get_mut(off + 1)
                .ok_or(DecodeError::WordCountMismatch)?;
            *hi = (id >> 32) as u32;
            Ok(())
        }
        FieldKind::InternedId { bits } => {
            let val = reader.read_bits(bits)?;
            let dst = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *dst = val;
            Ok(())
        }
    }
}

fn signed_delta_for_field(
    field: &FieldDesc,
    base: &[u32],
    current: &[u32],
    off: usize,
) -> Result<i64, EncodeError> {
    let b0 = *base.get(off).ok_or(EncodeError::WordCountMismatch)?;
    let c0 = *current.get(off).ok_or(EncodeError::WordCountMismatch)?;
    match field.kind {
        FieldKind::BoundedU32 { .. } | FieldKind::BoundedI32 { .. } => {
            Ok(i64::from(c0) - i64::from(b0))
        }
        FieldKind::UnitI16 => {
            let bv = i64::from((b0 as u16) as i16);
            let cv = i64::from((c0 as u16) as i16);
            Ok(cv - bv)
        }
        FieldKind::DyadicI64(_) => {
            let b1 = *base.get(off + 1).ok_or(EncodeError::WordCountMismatch)?;
            let c1 = *current.get(off + 1).ok_or(EncodeError::WordCountMismatch)?;
            let bq = (u64::from(b0) | (u64::from(b1) << 32)) as i64;
            let cq = (u64::from(c0) | (u64::from(c1) << 32)) as i64;
            dyadic_residual(bq, cq).ok_or(EncodeError::ValueOutOfRange)
        }
        _ => Err(EncodeError::InvalidSchema),
    }
}

#[inline]
fn small_residual_bounds(bits: u8) -> (i64, i64) {
    let min = -(1i64 << (bits - 1));
    let max = (1i64 << (bits - 1)) - 1;
    (min, max)
}

fn measure_field_residual(
    field: &FieldDesc,
    base: &[u32],
    current: &[u32],
    off: usize,
    m: &mut BitMeasure,
) -> Result<(), EncodeError> {
    let delta = signed_delta_for_field(field, base, current, off)?;
    m.measure_bool()?; // 0 = residual, 1 = absolute
    if field.residual_bits != 0 {
        let (rmin, rmax) = small_residual_bounds(field.residual_bits);
        if delta >= rmin && delta <= rmax {
            return m.measure_bits(field.residual_bits);
        }
        return measure_field_full(field, current, off, m);
    }
    // Without fixed residual_bits, compare ZigZag varint against full bit cost.
    let mut probe = BitMeasure::from_bit_offset(m.cursor());
    probe.measure_zigzag_i64(delta, u64::MAX)?;
    let mut full_probe = BitMeasure::from_bit_offset(m.cursor());
    measure_field_full(field, current, off, &mut full_probe)?;
    if probe.bits_measured() < full_probe.bits_measured() {
        m.measure_zigzag_i64(delta, u64::MAX)
    } else {
        measure_field_full(field, current, off, m)
    }
}

fn write_field_residual(
    field: &FieldDesc,
    base: &[u32],
    current: &[u32],
    off: usize,
    writer: &mut BitWriter<'_>,
) -> Result<(), EncodeError> {
    let delta = signed_delta_for_field(field, base, current, off)?;
    if field.residual_bits != 0 {
        let (rmin, rmax) = small_residual_bounds(field.residual_bits);
        if delta >= rmin && delta <= rmax {
            writer.write_bool(false)?; // 0 = compact residual
            let mask = (1u32 << field.residual_bits) - 1;
            return writer.write_bits((delta as i32 as u32) & mask, field.residual_bits);
        }
        writer.write_bool(true)?; // 1 = absolute fallback
        return write_field_full(field, current, off, writer);
    }
    let mut var_probe = BitMeasure::from_bit_offset(writer.bits_written() + 1);
    var_probe.measure_zigzag_i64(delta, u64::MAX)?;
    let mut full_probe = BitMeasure::from_bit_offset(writer.bits_written() + 1);
    measure_field_full(field, current, off, &mut full_probe)?;
    if var_probe.bits_measured() < full_probe.bits_measured() {
        writer.write_bool(false)?;
        writer.write_zigzag_i64(delta, u64::MAX)
    } else {
        writer.write_bool(true)?;
        write_field_full(field, current, off, writer)
    }
}

fn read_field_residual(
    field: &FieldDesc,
    base: &[u32],
    reader: &mut BitReader<'_>,
    out_words: &mut [u32],
    off: usize,
) -> Result<(), DecodeError> {
    let is_absolute = reader.read_bool()?;
    if is_absolute {
        return read_field_full(field, reader, out_words, off);
    }
    let delta = if field.residual_bits != 0 {
        let raw = reader.read_bits(field.residual_bits)?;
        let shift = 32 - u32::from(field.residual_bits);
        i64::from(((raw << shift) as i32) >> shift)
    } else {
        let raw_zz = reader.read_var_u64(u64::MAX)?;
        zigzag_decode_i64(raw_zz)
    };
    let b0 = *base.get(off).ok_or(DecodeError::WordCountMismatch)?;
    match field.kind {
        FieldKind::BoundedU32 { min, max } => {
            let next = i64::from(b0)
                .checked_add(delta)
                .ok_or(DecodeError::ValueOutOfRange)?;
            if next < 0 || next > i64::from(max - min) {
                return Err(DecodeError::ValueOutOfRange);
            }
            let dst = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *dst = next as u32;
            Ok(())
        }
        FieldKind::BoundedI32 { min, max } => {
            let next = i64::from(b0)
                .checked_add(delta)
                .ok_or(DecodeError::ValueOutOfRange)?;
            if next < 0 || next > i64::from(max.abs_diff(min)) {
                return Err(DecodeError::ValueOutOfRange);
            }
            let dst = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *dst = next as u32;
            Ok(())
        }
        FieldKind::UnitI16 => {
            let bv = i64::from((b0 as u16) as i16);
            let next = bv.checked_add(delta).ok_or(DecodeError::ValueOutOfRange)?;
            let code = i16::try_from(next).map_err(|_| DecodeError::ValueOutOfRange)?;
            let valid = validate_unit_i16(code)?;
            let dst = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *dst = u32::from(valid as u16);
            Ok(())
        }
        FieldKind::DyadicI64(cfg) => {
            let b1 = *base.get(off + 1).ok_or(DecodeError::WordCountMismatch)?;
            let bq = (u64::from(b0) | (u64::from(b1) << 32)) as i64;
            let next = bq.checked_add(delta).ok_or(DecodeError::ValueOutOfRange)?;
            // Enforce configured global cell bounds after applying unwrapped residual.
            let _ = split_cell(next, cfg).map_err(|_| DecodeError::ValueOutOfRange)?;
            let raw = next as u64;
            let lo = out_words
                .get_mut(off)
                .ok_or(DecodeError::WordCountMismatch)?;
            *lo = raw as u32;
            let hi = out_words
                .get_mut(off + 1)
                .ok_or(DecodeError::WordCountMismatch)?;
            *hi = (raw >> 32) as u32;
            Ok(())
        }
        _ => Err(DecodeError::SchemaMismatch),
    }
}

/// Deterministic, order-independent registry of [`ComponentSchema`] descriptors.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, Default)]
pub struct SchemaTable {
    schemas: Vec<ComponentSchema>,
}

#[cfg(feature = "alloc")]
impl SchemaTable {
    /// Creates an empty schema table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            schemas: Vec::new(),
        }
    }

    /// Registers a component schema, rejecting duplicate IDs with conflicting fingerprints.
    pub fn register(&mut self, schema: ComponentSchema) -> Result<ComponentId, EncodeError> {
        match self.schemas.binary_search_by_key(&schema.id(), |s| s.id()) {
            Ok(idx) => {
                let existing = self.schemas.get(idx).ok_or(EncodeError::InvalidSchema)?;
                if existing.fingerprint() != schema.fingerprint() {
                    return Err(EncodeError::InvalidSchema);
                }
                Ok(schema.id())
            }
            Err(insert_at) => {
                self.schemas.insert(insert_at, schema);
                Ok(schema.id())
            }
        }
    }

    /// Looks up a registered component schema by ID in `O(log N)`.
    #[must_use]
    pub fn get(&self, id: ComponentId) -> Option<&ComponentSchema> {
        let idx = self.schemas.binary_search_by_key(&id, |s| s.id()).ok()?;
        self.schemas.get(idx)
    }

    /// Returns all registered schemas in canonical `ComponentId` order.
    #[inline]
    #[must_use]
    pub fn schemas(&self) -> &[ComponentSchema] {
        &self.schemas
    }

    /// Computes an order-independent 256-bit BLAKE3 fingerprint over the entire table.
    #[must_use]
    pub fn fingerprint(&self) -> SchemaFingerprint {
        let mut hasher = blake3::Hasher::new_derive_key("reelback.schema-table.v1");
        hasher.update(&(self.schemas.len() as u32).to_le_bytes());
        for schema in &self.schemas {
            hasher.update(&schema.id().0.to_le_bytes());
            hasher.update(&schema.fingerprint().0);
        }
        SchemaFingerprint(*hasher.finalize().as_bytes())
    }
}

/// Helper to pack a canonical `i64` into two little-endian `u32` shadow words.
#[inline]
#[must_use]
pub const fn i64_to_words(value: i64) -> [u32; 2] {
    let raw = value as u64;
    [raw as u32, (raw >> 32) as u32]
}

/// Helper to unpack two little-endian `u32` shadow words back into `i64`.
#[inline]
#[must_use]
pub const fn words_to_i64(lo: u32, hi: u32) -> i64 {
    ((lo as u64) | ((hi as u64) << 32)) as i64
}

/// Helper to verify that `zigzag_encode_i64` stays consistent in callers building custom codecs.
#[inline]
#[must_use]
pub const fn residual_wire_cost_bound(max_abs_delta: u64) -> u64 {
    zigzag_encode_i64(if max_abs_delta > i64::MAX as u64 {
        i64::MAX
    } else {
        max_abs_delta as i64
    })
}
