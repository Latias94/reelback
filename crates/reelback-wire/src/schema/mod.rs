//! Data-driven runtime `SchemaTable` and flat `[u32]` pre-quantized codec (ADR-0002).
//!
//! Every component's quantized state is stored as an aligned `[u32]` word slice with unused high
//! bits strictly zeroed, enabling single-pass quantization shared across peers, view-mask
//! filtering, residual delta compression, zero-physics relay execution, and zero-callback bulk FFI.

use crate::{DecodeError, DyadicAxisConfig, EncodeError, bits_required_u32};
mod codec;
mod profile;
mod projection;
mod shadow;
pub mod shadow_codec;
#[cfg(feature = "alloc")]
mod table;
pub use codec::DecodedComponent;
pub use profile::FieldBitStats;
pub use projection::ComponentProjection;
pub use shadow::*;
#[cfg(feature = "alloc")]
pub use table::SchemaTable;

/// Maximum number of logical fields per component schema (backed by a `u64` change/view bitmask).
pub const MAX_FIELDS_PER_SCHEMA: usize = 64;

/// Stable 64-bit component protocol identifier, derived from the schema hash by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ComponentId(pub u64);

/// 256-bit BLAKE3 schema or table fingerprint exchanged at session handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SchemaFingerprint(pub [u8; 32]);

/// Bitmask defining which observer views receive a field (`SendTypeOptimization`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ViewMask(u8);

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
    /// Replicated to every observer view (`0b0000_1111`).
    pub const ALL: Self = Self(0b1111);
    /// Upper reserved bits forbidden in v0.1.0 schemas and wire frames (`0b1111_0000`).
    const RESERVED_MASK: u8 = 0xf0;

    /// Return the four wire bits.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Whether this mask selects no views.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether every bit of the other mask is selected.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Keep only the shared views.
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Constructs a validated 4-bit [`ViewMask`], returning `None` if any reserved upper bit is set.
    #[inline]
    #[must_use]
    pub const fn from_bits(bits: u8) -> Option<Self> {
        if (bits & Self::RESERVED_MASK) == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Returns true if `self` and `other` share at least one valid view bit.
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
    /// Dirty fields, with automatic residual selection where supported.
    Delta = 1,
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
    /// `Full` encodes unique half-open `(cell, local)`; `Delta` encodes unwrapped `dq: i64`.
    DyadicI64(DyadicAxisConfig),
    /// Deterministic `f32` wire bits (1 `u32` word, finite and `>= 1e-20` or `+0.0`).
    SimF32,
    /// Cross-entity `NetworkEntityId` reference (`0` = `None`, 2 `u32` words `[lo32, hi32]`).
    ///
    /// Explicitly tagged so replication dependency closure can discover entity links without callbacks.
    EntityRef,
    /// Enum code with inclusive maximum. Typed codecs also check manual mappings.
    EnumU32 {
        /// Largest permitted code.
        max: u32,
    },
    /// Fixed-width interned identifier (`1..=32` bits, e.g., string table or asset handle).
    InternedId {
        /// Bit width (`1..=32`).
        bits: u8,
    },
}

impl FieldKind {
    /// Upper limit for a biased integer or enum shadow word.
    const fn code_max(self) -> u32 {
        match self {
            Self::BoundedU32 { min, max } => max.abs_diff(min),
            Self::BoundedI32 { min, max } => max.abs_diff(min),
            Self::EnumU32 { max } => max,
            _ => u32::MAX,
        }
    }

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
            | Self::EnumU32 { .. }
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
            Self::EnumU32 { max } => bits_required_u32(max) as u32,
            Self::InternedId { bits } => bits as u32,
        }
    }

    /// Returns true if this field kind supports compact signed integer residuals.
    #[inline]
    #[must_use]
    pub const fn supports_residual(self) -> bool {
        matches!(
            self,
            Self::EnumU32 { .. }
                | Self::BoundedU32 { .. }
                | Self::BoundedI32 { .. }
                | Self::UnitI16
                | Self::DyadicI64(_)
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
            | Self::EnumU32 { .. }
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
            Self::EnumU32 { max } => {
                hasher.update(&[10u8]);
                hasher.update(&max.to_le_bytes());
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
    /// Optional protocol identity, including enum variant order.
    pub semantic_tag: Option<&'static str>,
    /// Index of the Boolean presence field for an optional payload.
    pub optional_presence_field: Option<u8>,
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
            semantic_tag: None,
            optional_presence_field: None,
        }
    }

    /// Marks a payload as guarded by an earlier Boolean in the same view.
    #[must_use]
    pub const fn with_optional_presence_index(mut self, index: u8) -> Self {
        self.optional_presence_field = Some(index);
        self
    }

    /// Sets the observer view mask (`SendTypeOptimization`).
    #[must_use]
    pub const fn with_view(mut self, view_mask: ViewMask) -> Self {
        self.view_mask = view_mask;
        self
    }

    /// Associates a stable protocol signature with this field.
    #[must_use]
    pub const fn with_semantic_tag(mut self, tag: &'static str) -> Self {
        self.semantic_tag = Some(tag);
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
    /// Precomputed bit width per field (`cell_bits_req` for `DyadicI64`, full width for others).
    field_bit_widths: [u8; MAX_FIELDS_PER_SCHEMA],
    /// Precomputed visible field bitmask for every 4-bit `ViewMask(0..16)`.
    view_field_masks: [u64; 16],
    word_count: u16,
    max_full_bits: u32,
    entity_ref_mask: u64,
    /// Bitmask of fields that have unused high bits requiring masking in `mask_unused_high_bits`.
    partial_word_mask: u64,
}

impl ComponentSchema {
    /// Whether decoding an entire component is safe for this observer.
    pub fn is_full_view(&self, view: ViewMask) -> bool {
        self.fields_for_view(view).count_ones() as usize == self.fields().len()
    }

    /// Assigns an application-managed protocol ID. The schema fingerprint still describes
    /// the entire layout. Tables reject conflicting layouts registered under the same ID.
    #[must_use]
    pub const fn with_id(mut self, id: ComponentId) -> Self {
        self.id = id;
        self
    }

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
        let mut field_bit_widths = [0u8; MAX_FIELDS_PER_SCHEMA];
        let mut view_field_masks = [0u64; 16];
        let mut word_count = 0u16;
        let mut max_full_bits = 1u32; // Full tag
        let mut entity_ref_mask = 0u64;
        let mut partial_word_mask = 0u64;

        let mut hasher = blake3::Hasher::new_derive_key("reelback.schema.v2");
        hasher.update(&(name.len() as u32).to_le_bytes());
        hasher.update(name.as_bytes());
        hasher.update(&version.to_le_bytes());
        hasher.update(&(fields.len() as u16).to_le_bytes());

        for (idx, field) in fields.iter().enumerate() {
            field.kind.validate()?;
            if field.name.is_empty()
                || field.view_mask == ViewMask::NONE
                || fields
                    .iter()
                    .take(idx)
                    .any(|prior| prior.name == field.name)
            {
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
            let width = match field.kind {
                FieldKind::DyadicI64(cfg) => bits_required_u32(cfg.cell_max.abs_diff(cfg.cell_min)),
                kind => kind.full_bits() as u8,
            };
            *field_bit_widths
                .get_mut(idx)
                .ok_or(EncodeError::InvalidSchema)? = width;
            let is_partial = (field.kind.word_count() == 1 && width < 32)
                || matches!(field.kind, FieldKind::Quat62);
            let bit = 1u64 << idx;
            if is_partial {
                partial_word_mask |= bit;
            }
            for (v, mask_slot) in view_field_masks.iter_mut().enumerate() {
                if (field.view_mask.bits() & (v as u8)) != 0 {
                    *mask_slot |= bit;
                }
            }
            word_count = word_count
                .checked_add(field.kind.word_count())
                .ok_or(EncodeError::InvalidSchema)?;
            max_full_bits = max_full_bits
                .checked_add(field.kind.full_bits())
                .ok_or(EncodeError::InvalidSchema)?;
            if matches!(field.kind, FieldKind::EntityRef) {
                entity_ref_mask |= bit;
            }
            if let Some(index) = field.optional_presence_field {
                let flag = fields
                    .get(..idx)
                    .and_then(|prefix| prefix.get(usize::from(index)))
                    .ok_or(EncodeError::InvalidSchema)?;
                if !matches!(flag.kind, FieldKind::Bool)
                    || flag.view_mask != field.view_mask
                    || flag.optional_presence_field.is_some()
                {
                    return Err(EncodeError::InvalidSchema);
                }
            }
            hasher.update(&[field.optional_presence_field.unwrap_or(u8::MAX)]);
            hasher.update(&(field.name.len() as u64).to_le_bytes());
            hasher.update(field.name.as_bytes());
            field.kind.hash_into(&mut hasher);
            hasher.update(&[
                field.view_mask.bits(),
                field.residual_bits,
                u8::from(field.semantic_tag.is_some()),
            ]);
            let tag = field.semantic_tag.unwrap_or_default().as_bytes();
            hasher.update(&(tag.len() as u64).to_le_bytes());
            hasher.update(tag);
        }
        let digest = *hasher.finalize().as_bytes();
        let id = ComponentId(u64::from_le_bytes(
            *digest.first_chunk().ok_or(EncodeError::InvalidSchema)?,
        ));
        Ok(Self {
            name,
            version,
            id,
            fingerprint: SchemaFingerprint(digest),
            fields,
            word_offsets,
            field_bit_widths,
            view_field_masks,
            word_count,
            max_full_bits,
            entity_ref_mask,
            partial_word_mask,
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

    /// Protocol ID, defaulting to the first 64 bits of the BLAKE3 fingerprint.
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

    /// Computes the bitmask of fields visible under `observer_view` in `O(1)`.
    ///
    #[inline]
    #[must_use]
    pub fn fields_for_view(&self, observer_view: ViewMask) -> u64 {
        self.view_field_masks
            .get(usize::from(observer_view.bits()))
            .copied()
            .unwrap_or(0)
    }

    #[inline(always)]
    fn field_width(&self, idx: usize) -> u8 {
        self.field_bit_widths.get(idx).copied().unwrap_or(0)
    }

    /// Extracts all non-zero `EntityRef` (`u64`) values present in `words` into `out` up to capacity.
    pub fn collect_entity_refs(
        &self,
        words: &[u32],
        out: &mut [u64],
    ) -> Result<usize, EncodeError> {
        self.collect_entity_refs_for_view(words, ViewMask::ALL, out)
    }

    /// Extracts non-zero `EntityRef` (`u64`) values visible under `observer_view` into `out`,
    /// ensuring `OWNER`- or `PREDICTED`-restricted references never leak into `PUBLIC` scopes.
    pub fn collect_entity_refs_for_view(
        &self,
        words: &[u32],
        observer_view: ViewMask,
        out: &mut [u64],
    ) -> Result<usize, EncodeError> {
        if words.len() != self.word_count() {
            return Err(EncodeError::WordCountMismatch);
        }
        let mut written = 0usize;
        let mut refs = self.entity_ref_mask & self.fields_for_view(observer_view);
        while refs != 0 {
            let idx = refs.trailing_zeros() as usize;
            refs &= refs - 1;
            let off = self
                .field_word_offset(idx)
                .ok_or(EncodeError::InvalidSchema)?;
            if let Some(index) = self
                .fields
                .get(idx)
                .and_then(|field| field.optional_presence_field)
            {
                let flag = self
                    .field_word_offset(usize::from(index))
                    .ok_or(EncodeError::InvalidSchema)?;
                if words.get(flag) != Some(&1) {
                    continue;
                }
            }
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
