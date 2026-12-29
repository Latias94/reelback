use super::*;
use alloc::vec::Vec;

/// Deterministic, order-independent registry of [`ComponentSchema`] descriptors.
#[derive(Debug, Clone, Default)]
pub struct SchemaTable {
    schemas: Vec<ComponentSchema>,
}

impl SchemaTable {
    /// Whether a registered component can be decoded in full under these permissions.
    #[must_use]
    pub fn is_full_view(&self, id: ComponentId, view: ViewMask) -> bool {
        self.get(id).is_some_and(|schema| schema.is_full_view(view))
    }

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
                if self.schemas.len() >= usize::from(u16::MAX) {
                    return Err(EncodeError::InvalidSchema);
                }
                self.schemas.insert(insert_at, schema);
                Ok(schema.id())
            }
        }
    }

    /// Returns the deterministic compact `u16` wire index for `id` (registration-order
    /// independent because `SchemaTable` maintains schemas strictly sorted by [`ComponentId`]).
    #[inline]
    #[must_use]
    pub fn compact_index(&self, id: ComponentId) -> Option<u16> {
        self.schemas
            .binary_search_by_key(&id, |s| s.id())
            .ok()
            .and_then(|idx| u16::try_from(idx).ok())
    }

    /// Looks up a registered [`ComponentSchema`] by its compact `u16` wire index in `O(1)`.
    #[inline]
    #[must_use]
    pub fn get_by_compact_index(&self, idx: u16) -> Option<&ComponentSchema> {
        self.schemas.get(usize::from(idx))
    }

    /// Registers a `#[derive(Replicate)]` (or manual [`ReplicateShadow`]) component type directly
    /// and returns a [`TypedComponent<T>`] cached from the same descriptor.
    pub fn register_replicated<T: ReplicateShadow>(
        &mut self,
    ) -> Result<TypedComponent<T>, EncodeError> {
        let schema = T::component_schema()?;
        let component = TypedComponent::from_schema(&schema);
        self.register(schema)?;
        Ok(component)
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
