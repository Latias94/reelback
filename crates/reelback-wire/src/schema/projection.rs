use super::{
    ComponentId, ComponentSchema, DecodeError, ReplicateShadow, SchemaFingerprint, TypedComponent,
    ViewMask,
};

/// A borrowed shadow in schema order. Hidden fields retain their word slots but their
/// contents are unspecified and must never be decoded as observed values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComponentProjection<'a> {
    /// Component identifier of the materialized record.
    pub id: ComponentId,
    /// Source layout, absent for raw shadows without schema provenance.
    pub schema_fingerprint: Option<SchemaFingerprint>,
    /// Observer permissions used to materialize this record.
    pub view: ViewMask,
    /// Full-width shadow storage, including hidden slots.
    pub words: &'a [u32],
}

impl<'a> ComponentProjection<'a> {
    /// Borrows raw words. The caller is responsible for their source layout when IDs
    /// can be reused. Prefer [`Self::from_schema`] when materializing a projection.
    #[must_use]
    pub const fn new(id: ComponentId, view: ViewMask, words: &'a [u32]) -> Self {
        Self {
            id,
            schema_fingerprint: None,
            view,
            words,
        }
    }

    /// Binds the projection to the descriptor used to materialize the words.
    #[must_use]
    pub const fn from_schema(schema: &ComponentSchema, view: ViewMask, words: &'a [u32]) -> Self {
        Self::with_fingerprint(schema.id(), schema.fingerprint(), view, words)
    }

    /// Binds the projection to a previously recorded source identity.
    #[must_use]
    pub const fn with_fingerprint(
        id: ComponentId,
        fingerprint: SchemaFingerprint,
        view: ViewMask,
        words: &'a [u32],
    ) -> Self {
        Self {
            id,
            schema_fingerprint: Some(fingerprint),
            view,
            words,
        }
    }

    fn check(
        &self,
        id: ComponentId,
        fingerprint: SchemaFingerprint,
        word_count: usize,
    ) -> Result<(), DecodeError> {
        if self.id != id
            || self
                .schema_fingerprint
                .is_some_and(|source| source != fingerprint)
        {
            return Err(DecodeError::SchemaMismatch);
        }
        if self.words.len() != word_count {
            return Err(DecodeError::WordCountMismatch);
        }
        Ok(())
    }

    /// Checks identity, word count and visibility without decoding any payload.
    #[must_use]
    pub fn is_complete_for(&self, schema: &ComponentSchema) -> bool {
        self.check(schema.id(), schema.fingerprint(), schema.word_count())
            .is_ok()
            && schema.is_full_view(self.view)
    }

    /// Applies visible fields atomically and leaves hidden fields untouched.
    pub fn apply<T: ReplicateShadow>(
        &self,
        component: TypedComponent<T>,
        target: &mut T,
    ) -> Result<(), DecodeError> {
        self.check(
            component.id(),
            component.fingerprint(),
            component.word_count(),
        )?;
        target.apply_shadow_for_view(self.words, self.view)
    }

    /// Applies visible fields after checking the registered descriptor against the handle.
    pub fn apply_with_schema<T: ReplicateShadow>(
        &self,
        component: TypedComponent<T>,
        schema: &ComponentSchema,
        target: &mut T,
    ) -> Result<(), DecodeError> {
        if !component.matches(schema) {
            return Err(DecodeError::SchemaMismatch);
        }
        self.apply(component, target)
    }

    /// Decodes a complete value after checking the registered descriptor against the handle.
    pub fn decode<T: ReplicateShadow>(
        &self,
        component: TypedComponent<T>,
        schema: &ComponentSchema,
    ) -> Result<T, DecodeError> {
        if !component.matches(schema) {
            return Err(DecodeError::SchemaMismatch);
        }
        self.decode_complete(component)
    }

    /// Decodes using the cached typed layout, rejecting any omitted field.
    pub fn decode_complete<T: ReplicateShadow>(
        &self,
        component: TypedComponent<T>,
    ) -> Result<T, DecodeError> {
        self.check(
            component.id(),
            component.fingerprint(),
            component.word_count(),
        )?;
        if !component.is_full_view(self.view) {
            return Err(DecodeError::SchemaMismatch);
        }
        T::decode_shadow(self.words)
    }
}
