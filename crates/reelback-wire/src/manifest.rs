//! Canonical protocol metadata and peer compatibility diagnostics.
use crate::{ComponentId, SchemaTable};
use alloc::{borrow::Cow, string::String, vec::Vec};
use core::cmp::Ordering;

/// Component identity and the layout summary used during negotiation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ManifestComponent {
    /// Stable component ID.
    pub id: ComponentId,
    /// Schema name.
    pub name: String,
    /// Full component schema digest.
    pub schema_hash: [u8; 32],
    /// Number of shadow words.
    pub word_count: usize,
    /// Number of expanded fields.
    pub field_count: usize,
}

/// Versioned event payload contract.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ManifestEvent {
    /// Event ID.
    pub id: u16,
    /// Protocol name.
    pub name: String,
    /// Revision of the payload codec.
    pub payload_version: u16,
}

/// Required component set for a spawn layout.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ManifestLayout {
    /// Layout ID.
    pub id: u16,
    /// Protocol name.
    pub name: String,
    /// Component IDs in ascending order without duplicates.
    pub required_components: Vec<ComponentId>,
}

impl ManifestLayout {
    fn canonicalize(&mut self) {
        self.required_components.sort_unstable();
        self.required_components.dedup();
    }
}

/// A registration conflict within one manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaError {
    /// Event ID is already registered.
    DuplicateEvent(u16),
    /// Layout ID is already registered.
    DuplicateLayout(u16),
}

impl core::fmt::Display for SchemaError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::DuplicateEvent(id) => write!(f, "duplicate event ID {id}"),
            Self::DuplicateLayout(id) => write!(f, "duplicate layout ID {id}"),
        }
    }
}
impl core::error::Error for SchemaError {}

/// A difference from the local manifest. Missing means absent on the remote peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestMismatch {
    /// The protocol versions differ.
    ProtocolVersion {
        /// Local version.
        local: u8,
        /// Remote version.
        remote: u8,
    },
    /// Local component absent on the peer.
    MissingComponent {
        /// Local ID.
        id: ComponentId,
        /// Local name.
        name: String,
    },
    /// Remote component absent locally.
    ExtraComponent {
        /// Remote ID.
        id: ComponentId,
        /// Remote name.
        name: String,
    },
    /// Same component ID with different schema metadata.
    ComponentSchemaChanged {
        /// Shared ID.
        id: ComponentId,
        /// Local schema name.
        local_name: String,
        /// Remote schema name.
        remote_name: String,
    },
    /// Local event absent on the peer.
    MissingEvent {
        /// Local ID.
        id: u16,
        /// Local name.
        name: String,
    },
    /// Remote event absent locally.
    ExtraEvent {
        /// Remote ID.
        id: u16,
        /// Remote name.
        name: String,
    },
    /// Event payload version or protocol name changed.
    EventVersionChanged {
        /// Shared ID.
        id: u16,
        /// Local name.
        local_name: String,
        /// Remote name.
        remote_name: String,
        /// Local payload version.
        local: u16,
        /// Remote payload version.
        remote: u16,
    },
    /// Local layout absent on the peer.
    MissingLayout {
        /// Local ID.
        id: u16,
        /// Local name.
        name: String,
    },
    /// Remote layout absent locally.
    ExtraLayout {
        /// Remote ID.
        id: u16,
        /// Remote name.
        name: String,
    },
    /// Layout requirements or protocol name changed.
    LayoutComponentsChanged {
        /// Shared ID.
        id: u16,
        /// Local name.
        local_name: String,
        /// Remote name.
        remote_name: String,
        /// Local requirements.
        local: Vec<ComponentId>,
        /// Remote requirements.
        remote: Vec<ComponentId>,
    },
}

/// Owned peer negotiation data. Builders keep each registry sorted by ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolManifest {
    /// Revision of the enclosing protocol.
    pub protocol_version: u8,
    /// Replicated component contracts.
    pub components: Vec<ManifestComponent>,
    /// Event contracts.
    pub events: Vec<ManifestEvent>,
    /// Spawn contracts.
    pub layouts: Vec<ManifestLayout>,
}

impl ProtocolManifest {
    /// Snapshots the registered schemas in canonical order.
    #[must_use]
    pub fn from_schemas(protocol_version: u8, schemas: &SchemaTable) -> Self {
        Self {
            protocol_version,
            components: schemas
                .schemas()
                .iter()
                .map(|s| ManifestComponent {
                    id: s.id(),
                    name: s.name().into(),
                    schema_hash: s.fingerprint().0,
                    word_count: s.word_count(),
                    field_count: s.fields().len(),
                })
                .collect(),
            events: Vec::new(),
            layouts: Vec::new(),
        }
    }

    /// Adds a unique event, even if another layout uses the same numeric ID.
    pub fn add_event(&mut self, event: ManifestEvent) -> Result<(), SchemaError> {
        if self.events.iter().any(|e| e.id == event.id) {
            return Err(SchemaError::DuplicateEvent(event.id));
        }
        self.events.push(event);
        self.events.sort_unstable();
        Ok(())
    }

    /// Registers a unique layout, treating required components as a set.
    pub fn add_layout(&mut self, mut layout: ManifestLayout) -> Result<(), SchemaError> {
        if self.layouts.iter().any(|l| l.id == layout.id) {
            return Err(SchemaError::DuplicateLayout(layout.id));
        }
        layout.canonicalize();
        self.layouts.push(layout);
        self.layouts.sort_unstable();
        Ok(())
    }

    // Public vectors may be edited by hosts. Avoid allocating for builder-produced data.
    fn canonical(&self) -> Cow<'_, Self> {
        if self.components.is_sorted()
            && self.events.is_sorted()
            && self.layouts.is_sorted()
            && self
                .layouts
                .iter()
                .all(|l| l.required_components.is_sorted_by(|a, b| a < b))
        {
            return Cow::Borrowed(self);
        }
        let mut sorted = self.clone();
        sorted.components.sort_unstable();
        sorted.events.sort_unstable();
        for layout in &mut sorted.layouts {
            layout.canonicalize();
        }
        sorted.layouts.sort_unstable();
        Cow::Owned(sorted)
    }

    /// Hashes length-prefixed sections and UTF-8 names with fixed-width little-endian integers.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        fn name(h: &mut blake3::Hasher, s: &str) {
            h.update(&(s.len() as u64).to_le_bytes());
            h.update(s.as_bytes());
        }
        let m = self.canonical();
        let mut h = blake3::Hasher::new_derive_key("reelback.protocol-manifest.v1");
        h.update(&[m.protocol_version]);
        h.update(&(m.components.len() as u64).to_le_bytes());
        for c in &m.components {
            h.update(&c.id.0.to_le_bytes());
            name(&mut h, &c.name);
            h.update(&c.schema_hash);
            h.update(&(c.word_count as u64).to_le_bytes());
            h.update(&(c.field_count as u64).to_le_bytes());
        }
        h.update(&(m.events.len() as u64).to_le_bytes());
        for e in &m.events {
            h.update(&e.id.to_le_bytes());
            name(&mut h, &e.name);
            h.update(&e.payload_version.to_le_bytes());
        }
        h.update(&(m.layouts.len() as u64).to_le_bytes());
        for l in &m.layouts {
            h.update(&l.id.to_le_bytes());
            name(&mut h, &l.name);
            h.update(&(l.required_components.len() as u64).to_le_bytes());
            for id in &l.required_components {
                h.update(&id.0.to_le_bytes());
            }
        }
        *h.finalize().as_bytes()
    }

    /// Reports version, component, event and layout differences in that order, then by ID.
    #[must_use]
    pub fn diff(&self, remote: &Self) -> Vec<ManifestMismatch> {
        use ManifestMismatch::*;
        let (a, b) = (self.canonical(), remote.canonical());
        let mut out = Vec::new();
        if a.protocol_version != b.protocol_version {
            out.push(ProtocolVersion {
                local: a.protocol_version,
                remote: b.protocol_version,
            });
        }
        compare(
            &a.components,
            &b.components,
            |c| c.id,
            &mut out,
            |c| MissingComponent {
                id: c.id,
                name: c.name.clone(),
            },
            |c| ExtraComponent {
                id: c.id,
                name: c.name.clone(),
            },
            |l, r| ComponentSchemaChanged {
                id: l.id,
                local_name: l.name.clone(),
                remote_name: r.name.clone(),
            },
        );
        compare(
            &a.events,
            &b.events,
            |e| e.id,
            &mut out,
            |e| MissingEvent {
                id: e.id,
                name: e.name.clone(),
            },
            |e| ExtraEvent {
                id: e.id,
                name: e.name.clone(),
            },
            |l, r| EventVersionChanged {
                id: l.id,
                local_name: l.name.clone(),
                remote_name: r.name.clone(),
                local: l.payload_version,
                remote: r.payload_version,
            },
        );
        compare(
            &a.layouts,
            &b.layouts,
            |l| l.id,
            &mut out,
            |l| MissingLayout {
                id: l.id,
                name: l.name.clone(),
            },
            |l| ExtraLayout {
                id: l.id,
                name: l.name.clone(),
            },
            |l, r| LayoutComponentsChanged {
                id: l.id,
                local_name: l.name.clone(),
                remote_name: r.name.clone(),
                local: l.required_components.clone(),
                remote: r.required_components.clone(),
            },
        );
        out
    }
}

// Merge sorted registries in linear time, cloning details only for mismatches.
fn compare<T: Eq, K: Ord>(
    mut local: &[T],
    mut remote: &[T],
    id: impl Fn(&T) -> K,
    out: &mut Vec<ManifestMismatch>,
    missing: impl Fn(&T) -> ManifestMismatch,
    extra: impl Fn(&T) -> ManifestMismatch,
    changed: impl Fn(&T, &T) -> ManifestMismatch,
) {
    while let (Some((l, ls)), Some((r, rs))) = (local.split_first(), remote.split_first()) {
        match id(l).cmp(&id(r)) {
            Ordering::Less => {
                out.push(missing(l));
                local = ls;
            }
            Ordering::Greater => {
                out.push(extra(r));
                remote = rs;
            }
            Ordering::Equal => {
                if l != r {
                    out.push(changed(l, r));
                }
                local = ls;
                remote = rs;
            }
        }
    }
    out.extend(local.iter().map(missing));
    out.extend(remote.iter().map(extra));
}
