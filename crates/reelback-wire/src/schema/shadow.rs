use super::*;

/// Converts a host entity identifier to and from the two-word entity reference payload.
/// Optional references have a separate presence field, so zero need not represent absence.
pub trait ReplicatedEntityId: Copy {
    /// Returns the stable wire representation.
    fn to_wire_u64(self) -> u64;
    /// Validates and reconstructs a host identifier.
    fn from_wire_u64(raw: u64) -> Result<Self, DecodeError>;
}

impl ReplicatedEntityId for u64 {
    fn to_wire_u64(self) -> u64 {
        self
    }
    fn from_wire_u64(raw: u64) -> Result<Self, DecodeError> {
        Ok(raw)
    }
}

impl ReplicatedEntityId for core::num::NonZeroU64 {
    fn to_wire_u64(self) -> u64 {
        self.get()
    }
    fn from_wire_u64(raw: u64) -> Result<Self, DecodeError> {
        Self::new(raw).ok_or(DecodeError::ValueOutOfRange)
    }
}

/// Trait implemented by `#[derive(Replicate)]` (from `reelback-derive`) bridging typed Rust
/// component structs directly to [`ComponentSchema`] and flat `[u32]` pre-quantized shadow words
/// (ADR-0002).
pub trait ReplicateShadow: Sized {
    /// Constructs the validated static [`ComponentSchema`] descriptor with deterministic BLAKE3
    /// fingerprint.
    fn component_schema() -> Result<ComponentSchema, EncodeError>;

    /// Returns the flat `[u32]` shadow word count required by [`Self::encode_shadow`] and
    /// [`Self::decode_shadow`].
    ///
    /// `#[derive(Replicate)]` generates an `O(1)` constant override; custom implementations inherit
    /// a default fallback via [`Self::component_schema`].
    fn word_count() -> Result<usize, EncodeError> {
        Ok(Self::component_schema()?.word_count())
    }

    /// Encodes `self` into aligned `[u32]` shadow words with unused high bits zeroed and all
    /// deterministic wire gates enforced.
    fn encode_shadow(&self, words: &mut [u32]) -> Result<(), EncodeError>;

    /// Decodes a typed component value from aligned `[u32]` shadow words (validating all fields).
    fn decode_shadow(words: &[u32]) -> Result<Self, DecodeError>;

    /// Delegates to [`Self::apply_shadow_for_view`] with [`ViewMask::ALL`].
    /// The derive updates replicated fields in place and preserves `#[reelback(skip)]` fields.
    /// Manual implementations with local-only state **must** override
    /// [`Self::apply_shadow_for_view`] to preserve that state.
    fn apply_shadow(&mut self, words: &[u32]) -> Result<(), DecodeError> {
        self.apply_shadow_for_view(words, ViewMask::ALL)
    }

    /// Applies only the fields visible to `view` from aligned `[u32]` shadow words onto `self`,
    /// preserving hidden fields unchanged so partial-view decodes (whose hidden words are zeroed)
    /// never fail domain checks on non-zero-origin fields (e.g. `DyadicI64` with `cell_min > 0`).
    ///
    /// **Atomicity & safety contract**: implementations MUST validate all visible fields before
    /// mutating `self` (so returning `Err` leaves `self` untouched).
    ///
    /// The default rejects partial views and replaces the entire value with
    /// `*self = Self::decode_shadow(words)?` for [`ViewMask::ALL`]. Manual implementations
    /// with local-only fields **must** override this method and commit only visible fields.
    /// `#[derive(Replicate)]` does this for every view, leaving `#[reelback(skip)]` fields
    /// untouched. Their defaults are used only when constructing a new value.
    fn apply_shadow_for_view(&mut self, words: &[u32], view: ViewMask) -> Result<(), DecodeError> {
        if view != ViewMask::ALL {
            return Err(DecodeError::SchemaMismatch);
        }
        *self = Self::decode_shadow(words)?;
        Ok(())
    }
}

/// Typed handle binding a [`ReplicateShadow`] type to its protocol ID and schema layout.
///
/// Returned by [`SchemaTable::register_replicated`] or constructed via [`TypedComponent::new`],
/// preventing mismatched `(T, ComponentId)` arguments on typed room upserts and decodes without
/// re-hashing schemas per tick.
pub struct TypedComponent<T: ReplicateShadow> {
    id: ComponentId,
    fingerprint: SchemaFingerprint,
    word_count: usize,
    complete_views: u16,
    _marker: core::marker::PhantomData<fn() -> T>,
}

impl<T: ReplicateShadow> TypedComponent<T> {
    /// Derives the typed component handle from `T::component_schema()`.
    pub fn new() -> Result<Self, EncodeError> {
        Ok(Self::from_schema(&T::component_schema()?))
    }

    pub(super) fn from_schema(schema: &ComponentSchema) -> Self {
        // One bit for each possible union of the four observer permissions.
        let mut complete_views = 0u16;
        for bits in 0..=ViewMask::ALL.bits() {
            if schema.is_full_view(ViewMask(bits)) {
                complete_views |= 1 << bits;
            }
        }
        Self {
            id: schema.id(),
            fingerprint: schema.fingerprint(),
            word_count: schema.word_count(),
            complete_views,
            _marker: core::marker::PhantomData,
        }
    }

    /// Returns the underlying deterministic 64-bit [`ComponentId`].
    #[inline]
    #[must_use]
    pub const fn id(self) -> ComponentId {
        self.id
    }

    /// Returns the cached layout fingerprint, independent of any explicit ID.
    #[must_use]
    pub const fn fingerprint(self) -> SchemaFingerprint {
        self.fingerprint
    }

    /// Returns the exact full-width shadow length, including hidden fields.
    #[must_use]
    pub const fn word_count(self) -> usize {
        self.word_count
    }

    pub(super) fn is_full_view(self, view: ViewMask) -> bool {
        self.complete_views & (1 << view.bits()) != 0
    }

    pub(super) fn matches(self, schema: &ComponentSchema) -> bool {
        self.id == schema.id()
            && self.fingerprint == schema.fingerprint()
            && self.word_count == schema.word_count()
    }

    /// Rebuilds the full descriptor on demand and checks it against the cached identity.
    pub fn schema(self) -> Result<ComponentSchema, DecodeError> {
        let schema = T::component_schema().map_err(|_| DecodeError::SchemaMismatch)?;
        if !self.matches(&schema) {
            return Err(DecodeError::SchemaMismatch);
        }
        Ok(schema)
    }
}

impl<T: ReplicateShadow> Copy for TypedComponent<T> {}

impl<T: ReplicateShadow> Clone for TypedComponent<T> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: ReplicateShadow> core::fmt::Debug for TypedComponent<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TypedComponent")
            .field("id", &self.id)
            .field("fingerprint", &self.fingerprint)
            .field("word_count", &self.word_count)
            .finish()
    }
}

impl<T: ReplicateShadow> PartialEq for TypedComponent<T> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id && self.fingerprint == other.fingerprint
    }
}

impl<T: ReplicateShadow> Eq for TypedComponent<T> {}

impl<T: ReplicateShadow> PartialOrd for TypedComponent<T> {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<T: ReplicateShadow> Ord for TypedComponent<T> {
    #[inline]
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        (self.id, &self.fingerprint.0).cmp(&(other.id, &other.fingerprint.0))
    }
}

impl<T: ReplicateShadow> core::hash::Hash for TypedComponent<T> {
    #[inline]
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.id.hash(state);
        self.fingerprint.hash(state);
    }
}

impl<T: ReplicateShadow> From<TypedComponent<T>> for ComponentId {
    #[inline]
    fn from(value: TypedComponent<T>) -> Self {
        value.id
    }
}

/// Masks unused high bits in every word of `words` to zero so `Eq`, `memcmp`, and BLAKE3 hashing
/// are strictly immune to uninitialized padding bits (ADR-0002).
#[inline]
pub fn mask_unused_high_bits(
    schema: &ComponentSchema,
    words: &mut [u32],
) -> Result<(), EncodeError> {
    if words.len() != schema.word_count() {
        return Err(EncodeError::WordCountMismatch);
    }
    let mut rem = schema.partial_word_mask;
    if rem == 0 {
        return Ok(());
    }
    while rem != 0 {
        let idx = rem.trailing_zeros() as usize;
        rem &= rem - 1;
        let field = schema.fields.get(idx).ok_or(EncodeError::InvalidSchema)?;
        let off = schema
            .field_word_offset(idx)
            .ok_or(EncodeError::InvalidSchema)?;
        if matches!(field.kind, FieldKind::Quat62) {
            let hi = words
                .get_mut(off + 1)
                .ok_or(EncodeError::WordCountMismatch)?;
            *hi &= 0x3fff_ffff;
        } else {
            let mask = crate::bits::mask_u64(schema.field_width(idx)) as u32;
            let w = words.get_mut(off).ok_or(EncodeError::WordCountMismatch)?;
            *w &= mask;
        }
    }
    Ok(())
}

#[inline(always)]
fn validate_field_at(
    schema: &ComponentSchema,
    field: &FieldDesc,
    words: &[u32],
    off: usize,
) -> Result<(), EncodeError> {
    if !schema.present(field, words) {
        let payload = words
            .get(off..off + usize::from(field.kind.word_count()))
            .ok_or(EncodeError::WordCountMismatch)?;
        return if payload.iter().all(|&w| w == 0) {
            Ok(())
        } else {
            Err(EncodeError::InvalidQuantizedState)
        };
    }
    use super::shadow_codec as scalar;
    let result = match field.kind {
        FieldKind::Bool => scalar::decode_bool(words, off).map(|_| ()),
        FieldKind::BoundedU32 { min, max } => {
            scalar::decode_bounded_u32(words, off, min, max).map(|_| ())
        }
        FieldKind::BoundedI32 { min, max } => {
            scalar::decode_bounded_i32(words, off, min, max).map(|_| ())
        }
        FieldKind::EnumU32 { max } => scalar::decode_enum_u32(words, off, max).map(|_| ()),
        FieldKind::UnitI16 => scalar::decode_unit_i16(words, off).map(|_| ()),
        FieldKind::Quat32 => scalar::decode_quat32(words, off).map(|_| ()),
        FieldKind::Quat62 => scalar::decode_quat62(words, off).map(|_| ()),
        FieldKind::DyadicI64(cfg) => scalar::decode_dyadic_i64(words, off, cfg).map(|_| ()),
        FieldKind::SimF32 => scalar::decode_sim_f32(words, off).map(|_| ()),
        FieldKind::EntityRef => Ok(()),
        FieldKind::InternedId { bits } => scalar::decode_interned_id(words, off, bits).map(|_| ()),
    };
    result.map_err(|e| match e {
        DecodeError::WordCountMismatch => EncodeError::WordCountMismatch,
        DecodeError::NonFiniteFloat => EncodeError::NonFiniteFloat,
        DecodeError::NonCanonicalFloat => EncodeError::NonCanonicalFloat,
        DecodeError::ValueOutOfRange => EncodeError::ValueOutOfRange,
        _ => EncodeError::InvalidQuantizedState,
    })
}

fn validate_fields(
    schema: &ComponentSchema,
    words: &[u32],
    mut rem: u64,
) -> Result<(), EncodeError> {
    while rem != 0 {
        let idx = rem.trailing_zeros() as usize;
        rem &= rem - 1;
        let field = schema.fields.get(idx).ok_or(EncodeError::InvalidSchema)?;
        let off = schema
            .field_word_offset(idx)
            .ok_or(EncodeError::InvalidSchema)?;
        validate_field_at(schema, field, words, off)?;
    }
    Ok(())
}

/// Return the dirty mask and its subset requiring absolute values. Newly
/// visible or newly present payloads cannot inherit a prior value.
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
    let acked = schema.fields_for_view(acked_view);
    let mut dirty = 0;
    let mut exposed = 0;
    let mut check = visible;
    while check != 0 {
        let idx = check.trailing_zeros() as usize;
        check &= check - 1;
        let bit = 1u64 << idx;
        let field = schema.fields.get(idx).ok_or(EncodeError::InvalidSchema)?;
        if !schema.present(field, current) {
            continue;
        }
        if acked & bit == 0 || !schema.present(field, base) {
            dirty |= bit;
            exposed |= bit;
            continue;
        }
        let off = schema
            .field_word_offset(idx)
            .ok_or(EncodeError::InvalidSchema)?;
        let differs = if field.kind.word_count() == 1 {
            base.get(off) != current.get(off)
        } else {
            base.get(off) != current.get(off) || base.get(off + 1) != current.get(off + 1)
        };
        if differs {
            dirty |= 1u64 << idx;
        }
    }
    Ok((dirty, exposed))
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

/// Dense ordinal mapping. The tag records the ordered variant names and ordinals.
pub trait ReplicatedEnum: Copy {
    /// Names in declaration order.
    const VARIANT_NAMES: &'static [&'static str];
    /// Largest dense wire ordinal.
    const MAX_ORDINAL: u32;
    /// Canonical mapping included in the schema fingerprint.
    const TAG: &'static str;
    /// Return the dense ordinal.
    fn to_wire(self) -> u32;
    /// Reject unknown ordinals.
    fn from_wire(raw: u32) -> Result<Self, DecodeError>;
}

// Application-managed IDs can outlive a layout revision. Bind validation proofs to both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SchemaKey {
    id: ComponentId,
    fingerprint: SchemaFingerprint,
}

impl ComponentSchema {
    fn key(&self) -> SchemaKey {
        SchemaKey {
            id: self.id,
            fingerprint: self.fingerprint,
        }
    }
}

/// Immutable proof bound to a schema and its validated projection.
#[derive(Clone, Copy, Debug)]
pub struct ValidatedWords<'a> {
    words: &'a [u32],
    key: SchemaKey,
    fields: u64,
}

impl<'a> ValidatedWords<'a> {
    /// Borrow the underlying words.
    #[must_use]
    pub const fn as_slice(self) -> &'a [u32] {
        self.words
    }
    pub(super) fn checked(
        self,
        schema: &ComponentSchema,
        required: u64,
    ) -> Result<&'a [u32], EncodeError> {
        if self.key != schema.key() || required & !self.fields != 0 {
            return Err(EncodeError::InvalidSchema);
        }
        Ok(self.words)
    }
}

impl ComponentSchema {
    #[inline(always)]
    pub(super) fn present(&self, field: &FieldDesc, words: &[u32]) -> bool {
        field.optional_presence_field.is_none_or(|index| {
            self.field_word_offset(usize::from(index))
                .and_then(|off| words.get(off))
                == Some(&1)
        })
    }

    /// Validate the length and all field domains, including absent payloads.
    pub fn validate_words<'a>(&self, words: &'a [u32]) -> Result<ValidatedWords<'a>, EncodeError> {
        self.validate_words_for_view(words, ViewMask::ALL)
    }

    /// Permit relaying a partial projection without authorizing hidden fields.
    pub fn validate_words_for_view<'a>(
        &self,
        words: &'a [u32],
        view: ViewMask,
    ) -> Result<ValidatedWords<'a>, EncodeError> {
        if words.len() != self.word_count() {
            return Err(EncodeError::WordCountMismatch);
        }
        let fields = self.fields_for_view(view);
        validate_fields(self, words, fields)?;
        Ok(ValidatedWords {
            words,
            key: self.key(),
            fields,
        })
    }
}

/// Fixed-width history. All slots start with the same validated snapshot.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug)]
pub struct ValidatedWordSlab {
    words: alloc::vec::Vec<u32>,
    width: usize,
    slots: usize,
    key: SchemaKey,
    fields: u64,
}

#[cfg(feature = "alloc")]
impl ValidatedWordSlab {
    /// Allocate a fixed number of slots initialized to the first snapshot.
    pub fn new(first: ValidatedWords<'_>, slots: usize) -> Result<Self, EncodeError> {
        let width = first.words.len();
        let len = width
            .checked_mul(slots)
            .ok_or(EncodeError::BudgetExceeded)?;
        let mut words = alloc::vec::Vec::new();
        words
            .try_reserve_exact(len)
            .map_err(|_| EncodeError::BudgetExceeded)?;
        if width != 0 {
            for _ in 0..slots {
                words.extend_from_slice(first.words);
            }
        }
        Ok(Self {
            words,
            width,
            slots,
            key: first.key,
            fields: first.fields,
        })
    }

    /// Borrow a validated snapshot by slot.
    pub fn get(&self, index: usize) -> Option<ValidatedWords<'_>> {
        if index >= self.slots {
            return None;
        }
        let start = index * self.width;
        Some(ValidatedWords {
            words: self.words.get(start..start + self.width)?,
            key: self.key,
            fields: self.fields,
        })
    }

    /// Store a snapshot of the same schema and projection.
    pub fn set(&mut self, index: usize, value: ValidatedWords<'_>) -> Result<(), EncodeError> {
        if index >= self.slots
            || self.key != value.key
            || self.fields != value.fields
            || value.words.len() != self.width
        {
            return Err(EncodeError::InvalidSchema);
        }
        let start = index * self.width;
        self.words
            .get_mut(start..start + self.width)
            .ok_or(EncodeError::WordCountMismatch)?
            .copy_from_slice(value.words);
        Ok(())
    }
}

/// Contiguous heterogeneous snapshots. Span boundaries and validation tags
/// are private so a caller cannot splice valid records into unchecked ones.
#[cfg(feature = "alloc")]
#[derive(Debug, Default)]
pub struct ValidatedWordArena {
    words: alloc::vec::Vec<u32>,
    spans: alloc::vec::Vec<(core::ops::Range<usize>, SchemaKey, u64)>,
}

#[cfg(feature = "alloc")]
impl ValidatedWordArena {
    /// Creates an empty arena.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            words: alloc::vec::Vec::new(),
            spans: alloc::vec::Vec::new(),
        }
    }

    /// Number of allocated shadow words.
    #[must_use]
    pub fn word_len(&self) -> usize {
        self.words.len()
    }

    /// Append a snapshot and return its stable slot index.
    pub fn push(&mut self, value: ValidatedWords<'_>) -> usize {
        let index = self.spans.len();
        let start = self.words.len();
        self.words.extend_from_slice(value.words);
        self.spans
            .push((start..self.words.len(), value.key, value.fields));
        index
    }

    /// Replace one entire snapshot, including its schema and projection.
    pub fn set(&mut self, index: usize, value: ValidatedWords<'_>) -> Result<(), EncodeError> {
        let (range, key, fields) = self
            .spans
            .get_mut(index)
            .ok_or(EncodeError::WordCountMismatch)?;
        if range.len() != value.words.len() {
            return Err(EncodeError::WordCountMismatch);
        }
        self.words
            .get_mut(range.clone())
            .ok_or(EncodeError::WordCountMismatch)?
            .copy_from_slice(value.words);
        *key = value.key;
        *fields = value.fields;
        Ok(())
    }

    /// Borrow an intact snapshot without revalidation.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<ValidatedWords<'_>> {
        let (range, key, fields) = self.spans.get(index)?;
        Some(ValidatedWords {
            words: self.words.get(range.clone())?,
            key: *key,
            fields: *fields,
        })
    }
}
