//! Shared error types, Mode A capacity parity descriptors, single-owner floating-origin
//! registry, and bounded portable-checkpoint envelope framing for `reelback-baryx`.

#[cfg(any(feature = "2d", feature = "3d"))]
use alloc::collections::{BTreeMap, BTreeSet};
#[cfg(any(feature = "2d", feature = "3d"))]
use alloc::vec::Vec;
use core::fmt;

use baryx_foundation::error::PhysicsError;
use baryx_foundation::id::BodyId;
use reelback_core::EntityKey;
#[cfg(any(feature = "2d", feature = "3d"))]
use reelback_core::{CompletedTick, NetworkEntityId, QuarantineTable};

/// Default defensive cap (`4 MiB`) on **reassembled** `reelback-baryx` portable checkpoint
/// envelopes (`RBBX2D02` / `RBBX3D02`).
///
/// Transport drivers typically enforce a smaller single-message ceiling (for example, `256 KiB`
/// default `max_reliable_message` in `reelback-udp` and `reelback-ws`) to preserve DoS and
/// latency isolation. Only when the envelope fits this cap but exceeds the message limit, pair checkpoints with `reelback_core::BulkChunkSender` and
/// `reelback_core::BulkReassembler` (sized from `PayloadLimits`) over `Lane::ReliableBulk`.
pub const DEFAULT_MAX_CHECKPOINT_ENVELOPE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum warmed snapshot shells retained in per-host `recycled_pool` for steady-state reuse.
#[cfg(any(feature = "2d", feature = "3d"))]
pub(crate) const MAX_RECYCLED_SNAPSHOT_POOL: usize = 16;

/// Adapter error surfaced from `reelback-baryx` operations to `reelback-core` transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaryxError {
    /// Underlying `baryx` physics engine error.
    Physics(PhysicsError),
    /// Requested entity key has no bound body handle inside this adapter.
    UnknownEntity(EntityKey),
    /// Provided physics body handle is null or does not exist in the underlying `baryx` world.
    UnknownBody(BodyId),
    /// Entity is currently quarantined and cannot be unbound or rebound until re-entered or reclaimed.
    EntityQuarantined(EntityKey),
    /// Attempted to create a replicated body for an `EntityKey` that is already bound.
    DuplicateEntity(EntityKey),
    /// Attempted to bind a `BodyId` that is already bound to another `EntityKey`.
    DuplicateBody(BodyId),
    /// Body's `user_data` did not match the canonical `entity.network_id.get()` invariant.
    UserDataMismatch,
    /// The context or world disagrees with the requested simulation frame.
    StepIndexMismatch {
        /// Expected frame or post-step index (`before.wrapping_add(1)`).
        expected: u64,
        /// Actual context frame or world index.
        actual: u64,
    },
    /// Handshake rollback capacities differed across peers (breaks `ExactInternal` parity).
    CapacityParityMismatch,
    /// Portable checkpoint framing or extra-state payload was truncated or malformed.
    MalformedCheckpointFrame,
    /// Portable checkpoint envelope exceeded the configured byte limit or `u32` section length bound.
    CheckpointTooLarge {
        /// Required bytes.
        actual: usize,
        /// Maximum permitted bytes.
        max_envelope: usize,
    },
    /// A section length cannot be represented in the checkpoint format.
    SectionTooLarge,
    /// A stateful rollback participant supplied no snapshot.
    InvalidExtraSnapshot,
    /// Internal rollback rescue failed after a mid-operation error; caller MUST fail closed.
    RollbackRescueFailed,
    /// Non-finite or zero-length quaternion or kinematics rejected before mutating physics.
    InvalidKinematics,
    /// World or gameplay rebasing failed and the before-image was restored.
    OriginShiftFailed,
    /// No further origin shifts can be represented.
    OriginEpochExhausted,
}

impl From<PhysicsError> for BaryxError {
    #[inline]
    fn from(value: PhysicsError) -> Self {
        Self::Physics(value)
    }
}

impl fmt::Display for BaryxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Physics(err) => write!(f, "baryx physics error: {err:?}"),
            Self::UnknownEntity(e) => {
                write!(
                    f,
                    "unknown baryx entity (net_id={}, inc={})",
                    e.network_id.get(),
                    e.spawn_incarnation
                )
            }
            Self::UnknownBody(id) => {
                write!(
                    f,
                    "unknown or null baryx body handle (index={}, gen={})",
                    id.index, id.generation
                )
            }
            Self::EntityQuarantined(e) => {
                write!(
                    f,
                    "entity is quarantined and cannot be unbound/rebound (net_id={}, inc={})",
                    e.network_id.get(),
                    e.spawn_incarnation
                )
            }
            Self::DuplicateEntity(e) => {
                write!(
                    f,
                    "duplicate baryx entity (net_id={}, inc={})",
                    e.network_id.get(),
                    e.spawn_incarnation
                )
            }
            Self::DuplicateBody(id) => {
                write!(
                    f,
                    "duplicate baryx body handle (index={}, gen={})",
                    id.index, id.generation
                )
            }
            Self::UserDataMismatch => {
                f.write_str("body user_data did not match canonical entity network_id")
            }
            Self::StepIndexMismatch { expected, actual } => {
                write!(
                    f,
                    "simulation frame mismatch (expected {expected}, actual {actual})"
                )
            }
            Self::CapacityParityMismatch => {
                f.write_str("rollback capacity parity mismatch across peers")
            }
            Self::MalformedCheckpointFrame => {
                f.write_str("malformed reelback-baryx portable checkpoint frame")
            }
            Self::CheckpointTooLarge {
                actual,
                max_envelope,
            } => write!(
                f,
                "checkpoint requires {actual} bytes, exceeding the {max_envelope} byte envelope cap. Reduce state or raise the envelope cap"
            ),
            Self::SectionTooLarge => {
                f.write_str("checkpoint section exceeds format limits. Reduce state")
            }
            Self::InvalidExtraSnapshot => f.write_str("missing rollback extension snapshot"),
            Self::RollbackRescueFailed => {
                f.write_str("internal rollback rescue failed; host world consistency unverified")
            }
            Self::OriginShiftFailed => f.write_str("origin shift failed"),
            Self::OriginEpochExhausted => f.write_str("origin epoch exhausted"),
            Self::InvalidKinematics => f.write_str("non-finite or invalid kinematics"),
        }
    }
}

/// Mode A handshake descriptor verifying identical `reserve_rollback_capacity` across peers.
///
/// Because `baryx` pool/directory layouts participate in `DigestMode::ExactInternal`, Mode A
/// sessions MUST initialize every peer with matching capacity parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaryxCapacityParity {
    /// Reserved live body capacity.
    pub bodies: usize,
    /// Reserved live shape capacity.
    pub shapes: usize,
    /// Reserved broadphase pair capacity. Import validates both cached contacts and awake
    /// broadphase candidate pairs natively via Baryx's `validate_rollback_capacity`.
    pub pairs: usize,
    /// Reserved sleeping/CoW page capacity.
    pub pages: usize,
}

impl Default for BaryxCapacityParity {
    fn default() -> Self {
        Self {
            bodies: 256,
            shapes: 512,
            pairs: 1024,
            pages: 64,
        }
    }
}

impl BaryxCapacityParity {
    /// Verifies exact equality between local and remote Mode A handshake capacities.
    pub const fn verify_matches(self, remote: Self) -> Result<(), BaryxError> {
        if self.bodies == remote.bodies
            && self.shapes == remote.shapes
            && self.pairs == remote.pairs
            && self.pages == remote.pages
        {
            Ok(())
        } else {
            Err(BaryxError::CapacityParityMismatch)
        }
    }
}

/// Single-owner world-origin shift registry preventing double-shifting across physics worlds,
/// characters, vehicles, and `reelback-wire` global dyadic coordinates (ADR-0005).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OriginRegistry {
    origin_f64: [f64; 3],
    origin_epoch: u32,
}

impl Default for OriginRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl OriginRegistry {
    /// Creates an origin registry anchored at `[0.0, 0.0, 0.0]`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            origin_f64: [0.0; 3],
            origin_epoch: 0,
        }
    }

    /// Reconstructs an origin registry from persisted `(origin_f64, origin_epoch)` validating finiteness.
    pub fn from_parts(origin_f64: [f64; 3], origin_epoch: u32) -> Result<Self, BaryxError> {
        if !origin_f64[0].is_finite() || !origin_f64[1].is_finite() || !origin_f64[2].is_finite() {
            return Err(BaryxError::InvalidKinematics);
        }
        Ok(Self {
            origin_f64,
            origin_epoch,
        })
    }

    /// Current cumulative world origin offset in double precision.
    #[inline]
    #[must_use]
    pub const fn origin_f64(&self) -> [f64; 3] {
        self.origin_f64
    }

    /// Monotonic epoch incremented on every origin shift.
    #[inline]
    #[must_use]
    pub const fn epoch(&self) -> u32 {
        self.origin_epoch
    }

    /// Validates that applying `delta_f64` produces finite coordinates without mutating state.
    pub fn validate_shift(&self, delta_f64: [f64; 3]) -> Result<[f64; 3], BaryxError> {
        if !delta_f64[0].is_finite() || !delta_f64[1].is_finite() || !delta_f64[2].is_finite() {
            return Err(BaryxError::InvalidKinematics);
        }
        let next = [
            self.origin_f64[0] + delta_f64[0],
            self.origin_f64[1] + delta_f64[1],
            self.origin_f64[2] + delta_f64[2],
        ];
        if !next[0].is_finite() || !next[1].is_finite() || !next[2].is_finite() {
            return Err(BaryxError::InvalidKinematics);
        }
        Ok(next)
    }

    /// Computes a complete replacement before the host mutates any physics state.
    pub fn prepare_shift(&self, delta_f64: [f64; 3]) -> Result<Self, BaryxError> {
        Ok(Self {
            origin_f64: self.validate_shift(delta_f64)?,
            origin_epoch: self
                .origin_epoch
                .checked_add(1)
                .ok_or(BaryxError::OriginEpochExhausted)?,
        })
    }

    /// Records a relative origin shift atomically.
    pub fn record_shift(&mut self, delta_f64: [f64; 3]) -> Result<u32, BaryxError> {
        *self = self.prepare_shift(delta_f64)?;
        Ok(self.origin_epoch)
    }

    /// Converts a local-origin physics position to global `f64` world coordinates.
    #[inline]
    #[must_use]
    pub fn local_to_global(&self, local: [f64; 3]) -> [f64; 3] {
        [
            local[0] + self.origin_f64[0],
            local[1] + self.origin_f64[1],
            local[2] + self.origin_f64[2],
        ]
    }

    /// Converts a global `f64` world coordinate into local physics space.
    #[inline]
    #[must_use]
    pub fn global_to_local(&self, global: [f64; 3]) -> [f64; 3] {
        [
            global[0] - self.origin_f64[0],
            global[1] - self.origin_f64[1],
            global[2] - self.origin_f64[2],
        ]
    }
}

#[cfg(any(feature = "2d", feature = "3d"))]
pub(crate) struct DecodedEnvelope<'a> {
    pub origin: OriginRegistry,
    pub entities: BTreeMap<EntityKey, BodyId>,
    pub reverse: BTreeMap<BodyId, EntityKey>,
    pub quarantine: QuarantineTable,
    pub previously_disabled: BTreeSet<EntityKey>,
    pub world_bytes: &'a [u8],
    pub extra_bytes: &'a [u8],
}

#[cfg(any(feature = "2d", feature = "3d"))]
pub(crate) struct EnvelopeEncodeInputs<'a> {
    pub magic: &'static [u8; 8],
    pub origin: &'a OriginRegistry,
    pub entities: &'a BTreeMap<EntityKey, BodyId>,
    pub quarantine: &'a QuarantineTable,
    pub previously_disabled: &'a BTreeSet<EntityKey>,
    pub world_bytes: &'a [u8],
    pub extra_bytes: &'a [u8],
    pub max_envelope_bytes: usize,
}

#[cfg(any(feature = "2d", feature = "3d"))]
pub(crate) fn encode_adapter_envelope(
    inputs: EnvelopeEncodeInputs<'_>,
    out: &mut Vec<u8>,
) -> Result<(), BaryxError> {
    let entity_count =
        u32::try_from(inputs.entities.len()).map_err(|_| BaryxError::SectionTooLarge)?;
    let quarantine_count =
        u32::try_from(inputs.quarantine.len()).map_err(|_| BaryxError::SectionTooLarge)?;
    let world_len =
        u32::try_from(inputs.world_bytes.len()).map_err(|_| BaryxError::SectionTooLarge)?;
    let extra_len =
        u32::try_from(inputs.extra_bytes.len()).map_err(|_| BaryxError::SectionTooLarge)?;

    // Header: 8 magic + 24 origin_f64 + 4 origin_epoch + 4 entity_count + 4 quarantine_count
    //         + 4 world_len + 4 extra_len = 52 bytes.
    let entity_bytes = inputs
        .entities
        .len()
        .checked_mul(20)
        .ok_or(BaryxError::SectionTooLarge)?;
    let quarantine_bytes = inputs
        .quarantine
        .len()
        .checked_mul(21)
        .ok_or(BaryxError::SectionTooLarge)?;
    let total_len = 52usize
        .checked_add(entity_bytes)
        .and_then(|v| v.checked_add(quarantine_bytes))
        .and_then(|v| v.checked_add(inputs.world_bytes.len()))
        .and_then(|v| v.checked_add(inputs.extra_bytes.len()))
        .ok_or(BaryxError::SectionTooLarge)?;
    if total_len > inputs.max_envelope_bytes {
        return Err(BaryxError::CheckpointTooLarge {
            actual: total_len,
            max_envelope: inputs.max_envelope_bytes,
        });
    }

    let mut staged = Vec::with_capacity(total_len);
    staged.extend_from_slice(inputs.magic);
    for coord in inputs.origin.origin_f64() {
        staged.extend_from_slice(&coord.to_bits().to_le_bytes());
    }
    staged.extend_from_slice(&inputs.origin.epoch().to_le_bytes());

    staged.extend_from_slice(&entity_count.to_le_bytes());
    for (&entity, &body_id) in inputs.entities {
        staged.extend_from_slice(&entity.network_id.get().to_le_bytes());
        staged.extend_from_slice(&entity.spawn_incarnation.to_le_bytes());
        staged.extend_from_slice(&body_id.index.to_le_bytes());
        staged.extend_from_slice(&body_id.generation.to_le_bytes());
    }

    staged.extend_from_slice(&quarantine_count.to_le_bytes());
    for (entity, entry) in inputs.quarantine.iter() {
        staged.extend_from_slice(&entity.network_id.get().to_le_bytes());
        staged.extend_from_slice(&entity.spawn_incarnation.to_le_bytes());
        staged.extend_from_slice(&entry.exit_tick.get().to_le_bytes());
        staged.push(u8::from(inputs.previously_disabled.contains(&entity)));
    }

    staged.extend_from_slice(&world_len.to_le_bytes());
    staged.extend_from_slice(inputs.world_bytes);
    staged.extend_from_slice(&extra_len.to_le_bytes());
    staged.extend_from_slice(inputs.extra_bytes);

    *out = staged;
    Ok(())
}

#[cfg(any(feature = "2d", feature = "3d"))]
pub(crate) fn decode_adapter_envelope<'a>(
    expected_magic: &'static [u8; 8],
    bytes: &'a [u8],
    max_envelope_bytes: usize,
) -> Result<DecodedEnvelope<'a>, BaryxError> {
    if bytes.len() > max_envelope_bytes {
        return Err(BaryxError::CheckpointTooLarge {
            actual: bytes.len(),
            max_envelope: max_envelope_bytes,
        });
    }
    if bytes.len() < 52 {
        return Err(BaryxError::MalformedCheckpointFrame);
    }
    let mut cursor = 0usize;
    let take = |cur: &mut usize, n: usize| -> Result<&'a [u8], BaryxError> {
        let end = cur
            .checked_add(n)
            .ok_or(BaryxError::MalformedCheckpointFrame)?;
        let slice = bytes
            .get(*cur..end)
            .ok_or(BaryxError::MalformedCheckpointFrame)?;
        *cur = end;
        Ok(slice)
    };
    let read_u32 = |cur: &mut usize| -> Result<u32, BaryxError> {
        let s = take(cur, 4)?;
        let arr: [u8; 4] = s
            .try_into()
            .map_err(|_| BaryxError::MalformedCheckpointFrame)?;
        Ok(u32::from_le_bytes(arr))
    };
    let read_u64 = |cur: &mut usize| -> Result<u64, BaryxError> {
        let s = take(cur, 8)?;
        let arr: [u8; 8] = s
            .try_into()
            .map_err(|_| BaryxError::MalformedCheckpointFrame)?;
        Ok(u64::from_le_bytes(arr))
    };

    let magic = take(&mut cursor, 8)?;
    if magic != expected_magic {
        return Err(BaryxError::MalformedCheckpointFrame);
    }

    let ox = f64::from_bits(read_u64(&mut cursor)?);
    let oy = f64::from_bits(read_u64(&mut cursor)?);
    let oz = f64::from_bits(read_u64(&mut cursor)?);
    let origin_epoch = read_u32(&mut cursor)?;
    let origin = OriginRegistry::from_parts([ox, oy, oz], origin_epoch)?;

    let entity_count = read_u32(&mut cursor)? as usize;
    let remaining_after_ent_hdr = bytes.len().saturating_sub(cursor);
    if entity_count
        .checked_mul(20)
        .is_none_or(|need| need > remaining_after_ent_hdr)
    {
        return Err(BaryxError::MalformedCheckpointFrame);
    }
    let mut entities = BTreeMap::new();
    let mut reverse = BTreeMap::new();
    for _ in 0..entity_count {
        let net_raw = read_u64(&mut cursor)?;
        let net_id = NetworkEntityId::new(net_raw).ok_or(BaryxError::MalformedCheckpointFrame)?;
        let inc = read_u32(&mut cursor)?;
        let idx = read_u32(&mut cursor)?;
        let generation = read_u32(&mut cursor)?;
        let key = EntityKey::new(net_id, inc);
        let body = BodyId::from_raw(idx, generation);
        if body.is_null()
            || reverse.insert(body, key).is_some()
            || entities.insert(key, body).is_some()
        {
            return Err(BaryxError::MalformedCheckpointFrame);
        }
    }

    let quarantine_count = read_u32(&mut cursor)? as usize;
    let remaining_after_q_hdr = bytes.len().saturating_sub(cursor);
    if quarantine_count
        .checked_mul(21)
        .is_none_or(|need| need > remaining_after_q_hdr)
    {
        return Err(BaryxError::MalformedCheckpointFrame);
    }
    let mut quarantine = QuarantineTable::new();
    let mut previously_disabled = BTreeSet::new();
    for _ in 0..quarantine_count {
        let net_raw = read_u64(&mut cursor)?;
        let net_id = NetworkEntityId::new(net_raw).ok_or(BaryxError::MalformedCheckpointFrame)?;
        let inc = read_u32(&mut cursor)?;
        let exit_tick = CompletedTick(read_u64(&mut cursor)?);
        let key = EntityKey::new(net_id, inc);
        match take(&mut cursor, 1)? {
            [0] => {}
            [1] => {
                previously_disabled.insert(key);
            }
            _ => return Err(BaryxError::MalformedCheckpointFrame),
        }
        if quarantine.is_quarantined(key) {
            return Err(BaryxError::MalformedCheckpointFrame);
        }
        quarantine.quarantine_on_exit(key, exit_tick);
    }

    let world_len = read_u32(&mut cursor)? as usize;
    let world_bytes = take(&mut cursor, world_len)?;
    let extra_len = read_u32(&mut cursor)? as usize;
    let extra_bytes = take(&mut cursor, extra_len)?;

    if cursor != bytes.len() {
        return Err(BaryxError::MalformedCheckpointFrame);
    }

    Ok(DecodedEnvelope {
        origin,
        entities,
        reverse,
        quarantine,
        previously_disabled,
        world_bytes,
        extra_bytes,
    })
}

#[cfg(any(feature = "2d", feature = "3d"))]
pub(crate) fn next_host_id() -> u64 {
    use core::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

#[cfg(any(feature = "2d", feature = "3d"))]
pub(crate) fn metadata_digest(
    magic: &[u8],
    entities: &BTreeMap<EntityKey, BodyId>,
    quarantine: &QuarantineTable,
    previously_disabled: &BTreeSet<EntityKey>,
    origin: &OriginRegistry,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("reelback.baryx.adapter_metadata.v1");
    h.update(magic);
    h.update(&(entities.len() as u64).to_le_bytes());
    for (key, body) in entities {
        h.update(&key.network_id.get().to_le_bytes());
        h.update(&key.spawn_incarnation.to_le_bytes());
        h.update(&body.index.to_le_bytes());
        h.update(&body.generation.to_le_bytes());
    }
    h.update(&(quarantine.len() as u64).to_le_bytes());
    for (key, entry) in quarantine.iter() {
        h.update(&key.network_id.get().to_le_bytes());
        h.update(&key.spawn_incarnation.to_le_bytes());
        h.update(&entry.exit_tick.get().to_le_bytes());
        h.update(&[u8::from(previously_disabled.contains(&key))]);
    }
    for coord in origin.origin_f64() {
        h.update(&coord.to_le_bytes());
    }
    h.update(&origin.epoch().to_le_bytes());
    *h.finalize().as_bytes()
}
