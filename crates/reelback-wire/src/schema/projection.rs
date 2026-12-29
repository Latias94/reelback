use super::{ComponentId, ComponentSchema, DecodeError, ReplicateShadow, TypedComponent, ViewMask};

/// A borrowed shadow in schema order. Hidden fields retain their word slots but their
/// contents are unspecified and must never be decoded as observed values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComponentProjection<'a> {
    /// Component identifier of the materialized record.
    pub id: ComponentId,
    /// Observer permissions used to materialize this record.
    pub view: ViewMask,
    /// Full-width shadow storage, including hidden slots.
    pub words: &'a [u32],
}

impl<'a> ComponentProjection<'a> {
    /// Borrows a shadow. Typed operations check its identity and length before use.
    #[must_use]
    pub const fn new(id: ComponentId, view: ViewMask, words: &'a [u32]) -> Self {
        Self { id, view, words }
    }

    fn check(&self, schema: &ComponentSchema) -> Result<(), DecodeError> {
        if self.id != schema.id() {
            return Err(DecodeError::SchemaMismatch);
        }
        if self.words.len() != schema.word_count() {
            return Err(DecodeError::WordCountMismatch);
        }
        Ok(())
    }

    /// Checks identity, word count and visibility without decoding any payload.
    #[must_use]
    pub fn is_complete_for(&self, schema: &ComponentSchema) -> bool {
        self.check(schema).is_ok() && schema.is_full_view(self.view)
    }

    /// Applies visible fields atomically and leaves hidden fields untouched.
    pub fn apply<T: ReplicateShadow>(
        &self,
        component: TypedComponent<T>,
        target: &mut T,
    ) -> Result<(), DecodeError> {
        self.check(&component.schema()?)?;
        target.apply_shadow_for_view(self.words, self.view)
    }

    /// Decodes a complete value against a registered descriptor. Explicit IDs can be
    /// shared across protocol revisions, so also verify the typed layout fingerprint.
    pub fn decode<T: ReplicateShadow>(
        &self,
        component: TypedComponent<T>,
        schema: &ComponentSchema,
    ) -> Result<T, DecodeError> {
        if component.id() != self.id || schema.fingerprint() != component.schema()?.fingerprint() {
            return Err(DecodeError::SchemaMismatch);
        }
        self.decode_with(schema)
    }

    /// Decodes using the typed descriptor, rejecting any omitted field.
    pub fn decode_complete<T: ReplicateShadow>(
        &self,
        component: TypedComponent<T>,
    ) -> Result<T, DecodeError> {
        self.decode_with(&component.schema()?)
    }

    fn decode_with<T: ReplicateShadow>(&self, schema: &ComponentSchema) -> Result<T, DecodeError> {
        self.check(schema)?;
        if !schema.is_full_view(self.view) {
            return Err(DecodeError::SchemaMismatch);
        }
        T::decode_shadow(self.words)
    }
}
