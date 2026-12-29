//! Transactional state packing and atomic batch decoding.
use alloc::vec::Vec;
use reelback_wire::{
    BitReader, BitWriter, BudgetTracker, ByteReader, ComponentId, DecodeError, EncodeError,
    SchemaTable, StateEncoding, ViewMask,
};

use super::{ApplyGroupId, PackingGroupId, SendPolicy};
use crate::identity::{EntityKey, NetworkEntityId, PeerId, SessionEntitySlot};
use crate::replication::{
    MAX_RECORDS_PER_STATE_BATCH, PeerReplicationState, ReplicationError, SentRecordMeta,
    ShadowTable,
};
use crate::timeline::CompletedTick;
use crate::wire_tags::*;
/// Why a unit was deferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeferredReason {
    /// Packet already contains other records.
    MtuFull,
    /// Applied mask is full.
    RecordCap,
    /// Pacing allowance exhausted.
    EgressBudget,
    /// Component interval has not elapsed.
    RateLimited,
    /// Cannot fit even in an empty packet.
    OversizedUnit,
}
/// Identity of an unsendable unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OversizedUnitReport {
    /// Packing constraint of the first record.
    pub packing_group: PackingGroupId,
    /// Commit constraint of the first record.
    pub apply_group: ApplyGroupId,
    /// First record identity.
    pub first_entity: EntityKey,
    /// Size in records.
    pub record_count: usize,
}
/// Summary of one MTU-bounded state batch datagram produced by [`MtuStateDatagramPacker`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PackedBatchSummary {
    /// Monotonic batch ID registered in `PeerReplicationState` (`0` if zero records were packed).
    pub batch_id: u32,
    /// Number of component records packed into the datagram (`0..=64`).
    pub record_count: usize,
    /// Total datagram byte length written into the caller buffer (`<= max_unreliable_payload`).
    pub bytes_written: usize,
    /// Number of dirty candidates deferred to a future tick due to MTU or 64-record cap.
    pub deferred_count: usize,
    /// Number of records in units too large for an empty datagram or its record limit.
    pub oversized_count: usize,
    /// First permanently oversized unit, if any.
    pub oversized_unit: Option<OversizedUnitReport>,
    /// Most recent deferral, with permanent failures taking precedence.
    pub deferred_reason: Option<DeferredReason>,
    /// Candidates excluded by send intervals.
    pub rate_limited_count: usize,
}

/// Telemetry tuple retained for one prepared record until [`MtuStateDatagramPacker::commit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreparedRecordTelemetry {
    /// Replicated component ID.
    pub component: ComponentId,
    /// Wire encoding mode selected.
    pub encoding: StateEncoding,
    /// Exact payload bits written.
    pub bits_written: u32,
}

use super::{
    PriorityAccumulator, PriorityCandidate, ScopedEntities,
    scheduler::{RankedCandidate, normalize_candidates, rank_units},
};
/// One read-only fanout request. The output slice and MTU bound all sends, including fences.
pub struct PackRequest<'a> {
    /// Immutable world snapshot.
    pub shadow: &'a ShadowTable,
    /// Registered component schemas.
    pub schemas: &'a SchemaTable,
    /// ACK history of the destination.
    pub peer: &'a PeerReplicationState,

    /// Committed scheduling state.
    pub priority: &'a PriorityAccumulator,
    /// Visible records to normalize.
    pub candidates: &'a [PriorityCandidate],
    /// Latest permissible shadow tick.
    pub tick: CompletedTick,

    /// Slot bindings and spawn authorization, if available.
    pub scoped: Option<&'a ScopedEntities>,
    /// Atomic group (zero for independent records) and minimum interval in ticks.
    pub policy: &'a dyn Fn(EntityKey, ComponentId) -> SendPolicy,

    /// Normal payload allowance after control traffic.
    pub pack_budget_bytes: usize,
    /// Remaining MTU including any borrowing allowed for a critical fence.
    pub mtu: usize,
}
/// Staging keeps rejected groups out of the caller's output buffer.
#[derive(Debug, Default)]
struct BatchStage {
    metas_scratch: Vec<SentRecordMeta>,
    telemetry_scratch: Vec<PreparedRecordTelemetry>,
    group_bytes: Vec<u8>,
}
impl BatchStage {
    fn encode_unit(
        &mut self,
        req: &PackRequest<'_>,
        unit: &[RankedCandidate],
        out_buf: &mut [u8],
        limit: usize,
    ) -> Result<Option<usize>, ReplicationError> {
        let peer = req.peer;
        let shadow = req.shadow;
        let schemas = req.schemas;
        let tick = req.tick;
        let mut rec_buf = [0u8; MAX_SINGLE_RECORD_BYTES];
        let mut prefix = [0u8; COMPACT_STATE_RECORD_MAX_PREFIX_BYTES];
        let before = self.metas_scratch.len();
        let stage = unit.len() > 1;
        self.group_bytes.clear();
        // A residual can be individually valid yet leave too little space for
        // a sibling (including the extra compact base revision). Retry the
        // staged unit as Full before classifying it as oversized.
        let mut full_group = false;
        let (bytes, too_large) = loop {
            let mut bytes = 0;
            let mut too_large = false;
            let mut has_delta = false;
            for item in unit {
                let cand = item.candidate;
                let mut force_full = full_group;
                let encoded = loop {
                    let mut writer = BitWriter::new(&mut rec_buf);
                    let result = peer
                        .encode_at(shadow, schemas, item.record, tick, force_full, &mut writer)
                        .and_then(|(encoding, meta)| {
                            let bits = writer.bits_written() as u32;
                            Ok((encoding, meta, bits, writer.finish()?))
                        });
                    match result {
                        Ok((encoding, meta, bits, len)) => {
                            if let Some(prefix_len) = encode_record_prefix(
                                req.scoped,
                                schemas,
                                (cand, item.policy.apply_group),
                                &meta,
                                len,
                                &mut prefix,
                            ) && bytes + prefix_len + len <= limit
                            {
                                break Some((encoding, meta, bits, len, prefix_len));
                            }
                            if encoding != StateEncoding::Delta {
                                break None;
                            }
                        }
                        Err(ReplicationError::Encode(EncodeError::BufferFull)) if !force_full => {}
                        Err(ReplicationError::Encode(EncodeError::BufferFull)) => break None,
                        Err(e) => {
                            return Err(e);
                        }
                    }
                    force_full = true;
                };
                let Some((encoding, meta, bits_written, payload_len, prefix_len)) = encoded else {
                    too_large = true;
                    break;
                };
                has_delta |= encoding == StateEncoding::Delta;
                bytes += prefix_len + payload_len;
                let (Some(header), Some(payload)) =
                    (prefix.get(..prefix_len), rec_buf.get(..payload_len))
                else {
                    too_large = true;
                    break;
                };
                if out_buf.is_empty() {
                    // Size-only pass for an empty datagram.
                    continue;
                }
                if stage {
                    self.group_bytes.extend_from_slice(header);
                    self.group_bytes.extend_from_slice(payload);
                } else if let Some((head, body)) = out_buf
                    .get_mut(..bytes)
                    .and_then(|record| record.split_at_mut_checked(prefix_len))
                {
                    head.copy_from_slice(header);
                    body.copy_from_slice(payload);
                }
                self.metas_scratch.push(meta);
                self.telemetry_scratch.push(PreparedRecordTelemetry {
                    component: cand.component,
                    encoding,
                    bits_written,
                });
            }
            if stage && !full_group && has_delta && too_large {
                self.metas_scratch.truncate(before);
                self.telemetry_scratch.truncate(before);
                self.group_bytes.clear();
                full_group = true;
                continue;
            }
            break (bytes, too_large);
        };
        if out_buf.is_empty() {
            return Ok((!too_large).then_some(bytes));
        }
        if too_large || self.metas_scratch.len() - before != unit.len() {
            self.metas_scratch.truncate(before);
            self.telemetry_scratch.truncate(before);
            return Ok(None);
        }
        if stage {
            out_buf
                .get_mut(..bytes)
                .ok_or(EncodeError::BufferFull)?
                .copy_from_slice(&self.group_bytes);
        }
        Ok(Some(bytes))
    }
}
/// Prepare once, then commit on transport acceptance or discard on failure.
#[derive(Debug, Default)]
pub struct MtuStateDatagramPacker {
    stage: BatchStage,
    candidates_scratch: Vec<PriorityCandidate>,
    ranked: Vec<RankedCandidate>,
    retry_without_prefix: bool,
    prepared_binding: Option<(PeerId, u32, CompletedTick)>,
}
impl MtuStateDatagramPacker {
    /// Allocate reusable staging space for a full batch.
    pub fn new() -> Self {
        let mut p = Self::default();
        p.reserve_mtu(MAX_SINGLE_RECORD_BYTES);
        p.stage.metas_scratch.reserve(MAX_RECORDS_PER_STATE_BATCH);
        p.stage
            .telemetry_scratch
            .reserve(MAX_RECORDS_PER_STATE_BATCH);
        p
    }
    /// Reserve atomic staging for a custom maximum datagram size before warm ticks.
    pub fn reserve_mtu(&mut self, mtu: usize) {
        let bytes = &mut self.stage.group_bytes;
        bytes.reserve(mtu.saturating_sub(bytes.len()));
    }
    pub(crate) fn retry_without_prefix(&self) -> bool {
        self.retry_without_prefix
    }
    /// Pre-reserves candidate scratch buffer so warm ticks perform zero heap allocations.
    pub fn reserve_candidates(&mut self, capacity: usize) {
        if self.ranked.capacity() < capacity {
            self.ranked.reserve(capacity - self.ranked.len());
        }
        if self.candidates_scratch.capacity() < capacity {
            self.candidates_scratch
                .reserve(capacity - self.candidates_scratch.len());
        }
    }

    /// Telemetry records captured during the most recent [`Self::prepare`] call.
    #[inline]
    #[must_use]
    pub fn prepared_telemetry(&self) -> &[PreparedRecordTelemetry] {
        &self.stage.telemetry_scratch
    }

    /// Stage one datagram without mutating the ACK ring or scheduler.
    pub fn prepare(
        &mut self,
        req: PackRequest<'_>,
        out_buf: &mut [u8],
    ) -> Result<PackedBatchSummary, ReplicationError> {
        let physical_mtu = req.mtu.min(out_buf.len());
        self.prepare_bounded(req, out_buf, physical_mtu, 0)
    }

    pub(crate) fn prepare_bounded(
        &mut self,
        req: PackRequest<'_>,
        out_buf: &mut [u8],
        physical_mtu: usize,
        reserved: usize,
    ) -> Result<PackedBatchSummary, ReplicationError> {
        self.discard();
        let result = self.stage_batch(req, out_buf, physical_mtu, reserved);
        if result.is_err() {
            self.discard();
        }
        result
    }

    fn stage_batch(
        &mut self,
        req: PackRequest<'_>,
        out_buf: &mut [u8],
        physical_mtu: usize,
        reserved: usize,
    ) -> Result<PackedBatchSummary, ReplicationError> {
        normalize_candidates(&mut self.candidates_scratch, req.candidates, req.scoped);
        let rate_limited_count = rank_units(&req, &self.candidates_scratch, &mut self.ranked);
        let mut deferred_reason = (rate_limited_count > 0).then_some(DeferredReason::RateLimited);
        let mut oversized_unit = None;
        let mtu = req.mtu.min(out_buf.len());
        let mut cursor = STATE_BATCH_HEADER_BYTES;
        let mut oversized = 0;
        for unit in self.ranked.chunk_by(RankedCandidate::same_unit) {
            let mut report = || {
                oversized += unit.len();
                if let Some(first) = unit.first() {
                    oversized_unit.get_or_insert(OversizedUnitReport {
                        packing_group: first.policy.packing_group,
                        apply_group: first.policy.apply_group,
                        first_entity: first.candidate.entity,
                        record_count: unit.len(),
                    });
                }
            };
            if unit.len() > MAX_RECORDS_PER_STATE_BATCH {
                report();
                continue;
            }
            if self.stage.metas_scratch.len() + unit.len() > MAX_RECORDS_PER_STATE_BATCH {
                deferred_reason = Some(DeferredReason::RecordCap);
                continue;
            }
            let end = if unit.first().is_some_and(|v| v.critical) {
                mtu
            } else {
                mtu.min(req.pack_budget_bytes)
            };
            let dst = out_buf.get_mut(cursor..end).unwrap_or_default();
            let remaining = dst.len();
            if let Some(n) = self.stage.encode_unit(&req, unit, dst, remaining)? {
                cursor += n;
                continue;
            }
            deferred_reason = Some(if end.saturating_add(reserved) < physical_mtu {
                DeferredReason::EgressBudget
            } else {
                DeferredReason::MtuFull
            });
            // Test the empty physical packet independently of remaining space, ACK
            // reservation and rate limits. The sizing pass publishes no metadata.
            let empty = physical_mtu.saturating_sub(STATE_BATCH_HEADER_BYTES);
            if remaining == empty {
                report();
                continue;
            }
            let reclaimed = end.saturating_add(reserved).saturating_sub(cursor);
            let retry = reserved > 0
                && reclaimed > remaining
                && (unit.len() > 1 || cursor == STATE_BATCH_HEADER_BYTES);
            if retry
                && self
                    .stage
                    .encode_unit(&req, unit, &mut [], reclaimed)?
                    .is_some()
            {
                self.retry_without_prefix = true;
                continue;
            }
            if (retry && reclaimed == empty)
                || self
                    .stage
                    .encode_unit(&req, unit, &mut [], empty)?
                    .is_none()
            {
                report();
            }
        }
        if oversized > 0 {
            deferred_reason = Some(DeferredReason::OversizedUnit);
        }
        let peer = req.peer;
        let tick = req.tick;
        self.prepared_binding = Some((peer.peer(), peer.peek_next_batch_id(), tick));
        let deferred = self.ranked.len() - self.stage.metas_scratch.len();
        if self.stage.metas_scratch.is_empty() {
            return Ok(PackedBatchSummary {
                batch_id: 0,
                record_count: 0,
                bytes_written: 0,
                deferred_count: deferred,
                oversized_count: oversized,
                oversized_unit,
                deferred_reason,
                rate_limited_count,
            });
        }

        let batch_id = peer.peek_next_batch_id();
        let record_count = self.stage.metas_scratch.len();
        if let Some(hdr) = out_buf.get_mut(0..STATE_BATCH_HEADER_BYTES) {
            let mut h = [0u8; STATE_BATCH_HEADER_BYTES];
            h[0] = WIRE_TAG_STATE_BATCH_COMPACT;
            h[1] = record_count as u8;
            h[2..6].copy_from_slice(&batch_id.to_le_bytes());
            h[6..14].copy_from_slice(&tick.get().to_le_bytes());
            hdr.copy_from_slice(&h);
        }

        Ok(PackedBatchSummary {
            batch_id,
            record_count,
            bytes_written: cursor,
            deferred_count: deferred,
            oversized_count: oversized,
            oversized_unit,
            deferred_reason,
            rate_limited_count,
        })
    }

    /// Phase 2 (commit): verifies that `(peer.peer(), peer.peek_next_batch_id())` still matches
    /// the prepared datagram, registers the batch in `peer`'s `SentBatchRing`, resets sent record
    /// priority, and commits one tick of starvation debt for deferred records.
    pub fn commit(
        &mut self,
        peer: &mut PeerReplicationState,
        priority: &mut PriorityAccumulator,
    ) -> Result<u32, ReplicationError> {
        let Some((expected_peer, expected_batch_id, tick)) = self.prepared_binding else {
            return Ok(0);
        };
        if peer.peer() != expected_peer || peer.peek_next_batch_id() != expected_batch_id {
            self.discard();
            return Err(ReplicationError::PreparedBatchMismatch);
        }
        let batch_id = if self.stage.metas_scratch.is_empty() {
            0
        } else {
            peer.record_sent_batch_slice(&self.stage.metas_scratch)?
        };
        self.ranked
            .retain(|item| peer.commit_sleep_debt(&item.record));
        priority.commit_deferred_and_sent(&self.ranked, tick, &self.stage.metas_scratch);
        self.prepared_binding = None;

        self.stage.metas_scratch.clear();
        Ok(batch_id)
    }
    /// Cancel a staged send without spending a batch ID or resetting debt.
    pub fn discard(&mut self) {
        self.retry_without_prefix = false;
        self.prepared_binding = None;
        self.stage.metas_scratch.clear();
        self.stage.telemetry_scratch.clear();
        self.candidates_scratch.clear();
    }
}
/// Decoded header metadata of an incoming state batch datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedBatchHeader {
    /// Sender batch identifier (echoed back in `FastAckMessage::StateAck`).
    pub batch_id: u32,
    /// Authoritative simulation tick of this batch.
    pub tick: CompletedTick,
    /// Number of component records declared in the datagram (`1..=64`).
    pub record_count: u8,
}

/// Per-record decode outcome produced by [`decode_compact_state_batch_datagram`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodedRecordAction {
    /// Component decoded cleanly into staged words.
    Applied(StateEncoding),
    /// Record used delta encoding (`Delta`) while client lacked `base_rev`.
    MissingBaseline,
}

/// Sink decision returned by [`StateBatchSink::on_record`] controlling `StateAck::applied_mask`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordApplyOutcome {
    /// Record materialized new or upgraded state; set bit in `StateAck::applied_mask`.
    Applied,
    /// Record was an idempotent duplicate of already-materialized state; set bit in `StateAck::applied_mask`.
    AlreadyMaterialized,
    /// Record was rejected (unspawned entity, stale `spawn_gen`, stale `rev`, or `MissingBaseline`);
    /// MUST NOT set bit in `StateAck::applied_mask`.
    Rejected,
}

#[derive(Debug, Clone, Copy)]
struct StagedRecord {
    apply_group: ApplyGroupId,
    rec_idx: usize,
    entity: EntityKey,
    spawn_gen: u64,
    component: ComponentId,
    record_rev: u64,
    view: ViewMask,
    action: DecodedRecordAction,
    word_start: usize,
    word_len: usize,
}

/// Reusable scratch buffers for zero-allocation, whole-batch atomic [`decode_compact_state_batch_datagram`].
#[derive(Debug, Default, Clone)]
pub struct StateBatchDecodeScratch {
    /// Reusable per-record decoded word buffer.
    pub decoded_words: Vec<u32>,
    /// Reusable baseline word copy buffer.
    pub baseline_words: Vec<u32>,
    /// Flat word arena staging all decoded records until the entire datagram validates cleanly.
    staged_words: Vec<u32>,
    /// Metadata staging all decoded records until the entire datagram validates cleanly.
    staged_records: Vec<StagedRecord>,
}

impl StateBatchDecodeScratch {
    /// Creates reusable decode scratch pre-sized for `max_words` per component (64 records max).
    #[must_use]
    pub fn with_capacity(max_words: usize) -> Self {
        Self {
            decoded_words: Vec::with_capacity(max_words),
            baseline_words: Vec::with_capacity(max_words),
            staged_words: Vec::with_capacity(max_words.saturating_mul(MAX_RECORDS_PER_STATE_BATCH)),
            staged_records: Vec::with_capacity(MAX_RECORDS_PER_STATE_BATCH),
        }
    }
}

/// A fully validated batch record. Missing baselines have no decoded words.
#[derive(Debug, Clone, Copy)]
pub struct DecodedRecord<'a> {
    /// Datagram-local atomic commit group.
    pub apply_group: ApplyGroupId,
    /// Datagram identifier used by the state ACK.
    pub batch_id: u32,
    /// Resolved entity incarnation.
    pub entity: EntityKey,
    /// Structural lifetime on this connection.
    pub spawn_gen: u64,
    /// Registered schema.
    pub component: ComponentId,
    /// Authoritative shadow revision.
    pub record_rev: u64,
    /// Fields delivered to this observer.
    pub view: ViewMask,
    /// Server tick in the batch header.
    pub tick: CompletedTick,
    /// Decoding outcome for this record.
    pub action: DecodedRecordAction,
    /// Materialized view, valid for the callback duration.
    pub decoded_words: &'a [u32],
}
/// Authorization before an atomic group is applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreflightDecision {
    /// Accept this record if all other members pass.
    Ready,
    /// Reject the group without delivery.
    Reject,
    /// Reject the group. The sink must handle this record only for recovery
    /// bookkeeping when on_record is called with the original record.
    NeedsBaselineResync,
}
/// Callback sink invoked per record during [`decode_compact_state_batch_datagram`].
///
/// Whole-batch atomic: [`Self::on_record`] is ONLY invoked after every record in the datagram
/// passes framing, wire-gate, trailing-data, and `BudgetTracker` checks.
pub trait StateBatchSink {
    /// Read-only authorization before any member is delivered. A positive answer
    /// commits the sink to accepting this record in the subsequent callback.
    fn preflight_record(&self, _record: &DecodedRecord<'_>) -> PreflightDecision {
        PreflightDecision::Ready
    }
    /// Fields materialized in a successfully loaded baseline. Override for partial field coverage.
    fn materialized_fields(&self, _entity: EntityKey, _component: ComponentId, _rev: u64) -> u64 {
        u64::MAX
    }
    /// Copies the cached client baseline words for `(entity, component)` at `base_rev` into
    /// `out_words`, returning `true` if present or `false` if missing/evicted locally.
    fn load_baseline(
        &mut self,
        entity: EntityKey,
        component: ComponentId,
        base_rev: u64,
        out_words: &mut Vec<u32>,
    ) -> bool;

    /// Receives one validated (or baseline-missing) component record from the batch and returns
    /// whether this record's bit should be set in `StateAck::applied_mask`.
    fn on_record(&mut self, record: DecodedRecord<'_>) -> RecordApplyOutcome;
}

/// Decodes a compact `SessionEntitySlot` state batch datagram (`WIRE_TAG_STATE_BATCH_COMPACT`)
/// produced by [`MtuStateDatagramPacker::prepare`], resolving each 18-bit slot via
/// `resolve_slot` into `(EntityKey, spawn_gen)`.
///
/// Whole-batch atomic: validates framing, canonical LEB128 varints, reserved header bits, wire
/// gates, decode budget, and exact trailing-byte boundaries before invoking `sink.on_record`.
/// Delayed records referencing an unmapped/expired slot still pass structural wire validation so
/// malformed payloads fail atomically while legitimate stale slots are ignored without rejecting
/// live sibling records in the same datagram.
pub fn decode_compact_state_batch_datagram(
    schemas: &SchemaTable,
    datagram: &[u8],
    budget: &mut BudgetTracker,
    scratch: &mut StateBatchDecodeScratch,
    mut resolve_slot: impl FnMut(SessionEntitySlot) -> Option<(EntityKey, u64)>,
    sink: &mut impl StateBatchSink,
) -> Result<(DecodedBatchHeader, u64), DecodeError> {
    budget.check_datagram_len(datagram.len())?;
    if datagram.len() < STATE_BATCH_HEADER_BYTES {
        return Err(DecodeError::UnexpectedEof);
    }
    let mut bytes = ByteReader::new(datagram);
    let tag = bytes.read_u8()?;
    if tag != WIRE_TAG_STATE_BATCH_COMPACT {
        return Err(DecodeError::SchemaMismatch);
    }
    let record_count = bytes.read_u8()?;
    if record_count == 0 {
        return Err(DecodeError::ValueOutOfRange);
    }
    if usize::from(record_count) > MAX_RECORDS_PER_STATE_BATCH {
        return Err(DecodeError::BudgetExceeded);
    }

    let batch_id = bytes.read_u32_le()?;
    if batch_id == 0 {
        return Err(DecodeError::ValueOutOfRange);
    }
    let tick = CompletedTick(bytes.read_u64_le()?);
    let header = DecodedBatchHeader {
        batch_id,
        tick,
        record_count,
    };

    scratch.staged_records.clear();
    scratch.staged_words.clear();

    // Most packets fit both limits even in the worst case. Scan earlier
    // records only when a cap could bind (at most 64 records per batch).
    let caps = budget.budget();
    let count_by_entity = u16::from(record_count) > caps.max_components_per_entity
        || u16::from(record_count) > caps.max_entities_per_packet;
    let mut failed = [ApplyGroupId(0); MAX_RECORDS_PER_STATE_BATCH];
    let mut failures = 0;
    let mut has_groups = false;
    let mut reject = |group: ApplyGroupId| {
        if group.0 != 0
            && let Some(slot) = failed.get_mut(failures)
        {
            *slot = group;
            failures += 1;
        }
    };
    // Phase 1: Decode and validate EVERY record into staging buffers (zero sink mutations on error).
    for rec_idx in 0..usize::from(record_count) {
        let RecordPrefix {
            apply_group,
            target,
            schema,
            base_rev,
            record_rev,
            view,
            payload_len,
        } = parse_prefix(schemas, &mut bytes, &mut resolve_slot)?;
        has_groups |= apply_group.0 != 0;
        let comp_id = schema.id();
        if payload_len > MAX_SINGLE_RECORD_BYTES {
            return Err(DecodeError::BudgetExceeded);
        }
        let payload = bytes.read_bytes(payload_len)?;

        // A compact record for a stale slot still consumes the packet budget.
        if count_by_entity {
            let previous = target.map_or(0, |(entity, _)| {
                scratch
                    .staged_records
                    .iter()
                    .filter(|record| record.entity == entity)
                    .count()
            });
            budget.select_entity(previous)?;
        }
        let word_len = schema.word_count();
        scratch.decoded_words.clear();
        scratch.decoded_words.resize(word_len, 0);

        scratch.baseline_words.clear();
        let baseline = if let Some((entity, _)) = target
            && base_rev != 0
            && sink.load_baseline(entity, comp_id, base_rev, &mut scratch.baseline_words)
        {
            Some((
                scratch.baseline_words.as_slice(),
                sink.materialized_fields(entity, comp_id, base_rev),
            ))
        } else {
            None
        };
        let mut reader = BitReader::new(payload);
        let decoded = schema.decode_into(
            baseline,
            view,
            &mut reader,
            budget,
            &mut scratch.decoded_words,
        )?;
        reader.finish()?;
        if (decoded.encoding == StateEncoding::Full) != (base_rev == 0) {
            return Err(DecodeError::ValueOutOfRange);
        }
        let Some((entity, spawn_gen)) = target else {
            reject(apply_group);
            continue;
        };
        // A second write to the same destination could invalidate a preflight
        // decision during commit. Grouped datagrams must have disjoint writes.
        if has_groups
            && scratch.staged_records.iter().any(|prev| {
                (prev.apply_group.0 != 0 || apply_group.0 != 0)
                    && prev.entity == entity
                    && prev.component == comp_id
            })
        {
            return Err(DecodeError::ValueOutOfRange);
        }
        let enc = ((base_rev == 0 || baseline.is_some())
            && decoded.materialized_mask == schema.fields_for_view(view))
        .then_some(decoded.encoding);
        let word_start = scratch.staged_words.len();
        let word_len = if enc.is_some() {
            scratch
                .staged_words
                .extend_from_slice(&scratch.decoded_words);
            word_len
        } else {
            0
        };
        scratch.staged_records.push(StagedRecord {
            apply_group,
            rec_idx,
            entity,
            spawn_gen,
            component: comp_id,
            record_rev,
            view,
            action: enc.map_or(
                DecodedRecordAction::MissingBaseline,
                DecodedRecordAction::Applied,
            ),
            word_start,
            word_len,
        });
    }

    if bytes.remaining() != 0 {
        return Err(DecodeError::TrailingData);
    }

    let record = |rec: &StagedRecord| DecodedRecord {
        apply_group: rec.apply_group,
        batch_id,
        entity: rec.entity,
        spawn_gen: rec.spawn_gen,
        component: rec.component,
        record_rev: rec.record_rev,
        view: rec.view,
        tick,
        action: rec.action,
        decoded_words: scratch
            .staged_words
            .get(rec.word_start..rec.word_start + rec.word_len)
            .unwrap_or_default(),
    };
    // Preflight the complete datagram, including noncontiguous groups and expired slots.
    let mut resync_mask = 0u64;
    for rec in &scratch.staged_records {
        if rec.apply_group.0 == 0 {
            continue;
        }
        if rec.action == DecodedRecordAction::MissingBaseline {
            reject(rec.apply_group);
            continue;
        }
        match sink.preflight_record(&record(rec)) {
            PreflightDecision::Ready => {}
            PreflightDecision::Reject => reject(rec.apply_group),
            PreflightDecision::NeedsBaselineResync => {
                reject(rec.apply_group);
                // Preserve the full record so the sink advances its eviction watermark.
                resync_mask |= 1u64 << rec.rec_idx;
            }
        }
    }
    let mut applied_mask = 0;
    for rec in &scratch.staged_records {
        if rec.action == DecodedRecordAction::MissingBaseline
            || resync_mask & (1u64 << rec.rec_idx) != 0
        {
            sink.on_record(record(rec));
            continue;
        }
        if rec.apply_group.0 != 0 && failed.contains(&rec.apply_group) {
            continue;
        }
        let outcome = sink.on_record(record(rec));
        if matches!(
            outcome,
            RecordApplyOutcome::Applied | RecordApplyOutcome::AlreadyMaterialized
        ) {
            applied_mask |= 1u64 << rec.rec_idx;
        }
    }

    Ok((header, applied_mask))
}

fn encode_record_prefix(
    compact: Option<&ScopedEntities>,
    schemas: &SchemaTable,
    (cand, apply_group): (PriorityCandidate, ApplyGroupId),
    meta: &SentRecordMeta,
    payload_len: usize,
    dst: &mut [u8; COMPACT_STATE_RECORD_MAX_PREFIX_BYTES],
) -> Option<usize> {
    let slot = compact.and_then(|scope| scope.slot_for(cand.entity));
    let schema_idx = schemas.compact_index(cand.component)?;
    let view = cand.view;
    let record_rev = meta.rev;
    let base_rev = meta.base_rev;
    if view == ViewMask::NONE || record_rev == 0 {
        return None;
    }
    let has_base_rev = base_rev != 0;
    let rev_diff = if has_base_rev {
        record_rev.checked_sub(base_rev)?
    } else {
        0
    };
    let hdr24 = slot.map_or(1 << 23, SessionEntitySlot::to_u32_18)
        | (u32::from(view.bits()) << 18)
        | (u32::from(has_base_rev) << 22);
    let hdr_bytes = hdr24.to_le_bytes();
    dst[0] = hdr_bytes[0];
    dst[1] = hdr_bytes[1];
    dst[2] = hdr_bytes[2];
    let mut pos = 3usize;

    if slot.is_none() {
        dst.get_mut(3..11)?
            .copy_from_slice(&cand.entity.network_id.get().to_le_bytes());
        dst.get_mut(11..15)?
            .copy_from_slice(&cand.entity.spawn_incarnation.to_le_bytes());
        dst.get_mut(15..23)?
            .copy_from_slice(&cand.spawn_gen.to_le_bytes());
        pos = 23;
    }
    // Low 16 bits are the compact schema. Zero group leaves its canonical bytes unchanged.
    pos = write_varint_u64(
        u64::from(schema_idx) | (u64::from(apply_group.0) << 16),
        dst,
        pos,
    )?;
    pos = write_varint_u64(record_rev, dst, pos)?;
    if has_base_rev {
        pos = write_varint_u64(rev_diff, dst, pos)?;
    }
    pos = write_varint_u64(payload_len as u64, dst, pos)?;
    Some(pos)
}

#[inline]
fn write_varint_u64(mut val: u64, dst: &mut [u8], mut pos: usize) -> Option<usize> {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        *dst.get_mut(pos)? = byte;
        pos += 1;
        if val == 0 {
            return Some(pos);
        }
    }
}

#[inline]
fn read_canonical_varint_u64(src: &mut ByteReader<'_>) -> Result<u64, DecodeError> {
    let mut value = 0u64;
    let mut shift = 0u32;
    let mut byte_count = 0u8;
    loop {
        let byte = src.read_u8()?;
        byte_count += 1;
        let low = u64::from(byte & 0x7f);
        // Reject overflow on the 10th LEB128 byte (only bit 0 is valid for u64).
        if byte_count == 10 && low > 1 {
            return Err(DecodeError::ValueOutOfRange);
        }
        // Reject non-canonical overlong varints (final byte after byte 1 cannot be 0).
        if (byte & 0x80) == 0 && byte_count > 1 && low == 0 {
            return Err(DecodeError::NonCanonicalVarint);
        }
        value |= low << shift;
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
        if byte_count >= 10 {
            return Err(DecodeError::ValueOutOfRange);
        }
        shift += 7;
    }
}

struct RecordPrefix<'a> {
    apply_group: ApplyGroupId,
    target: Option<(EntityKey, u64)>,
    schema: &'a reelback_wire::ComponentSchema,
    base_rev: u64,
    record_rev: u64,
    view: ViewMask,
    payload_len: usize,
}
fn parse_prefix<'a>(
    schemas: &'a SchemaTable,
    bytes: &mut ByteReader<'_>,
    resolve_slot: &mut impl FnMut(SessionEntitySlot) -> Option<(EntityKey, u64)>,
) -> Result<RecordPrefix<'a>, DecodeError> {
    let hdr24 = u32::from(bytes.read_u16_le()?) | (u32::from(bytes.read_u8()?) << 16);
    let slot = hdr24 & 0x3_ffff;
    let target = if hdr24 & (1 << 23) != 0 {
        if slot != 0 {
            return Err(DecodeError::ValueOutOfRange);
        }
        let id = NetworkEntityId::new(bytes.read_u64_le()?).ok_or(DecodeError::ValueOutOfRange)?;
        Some((
            EntityKey::new(id, bytes.read_u32_le()?),
            bytes.read_u64_le()?,
        ))
    } else {
        resolve_slot(SessionEntitySlot::from_u32_18(slot).ok_or(DecodeError::ValueOutOfRange)?)
    };
    let raw_view = ((hdr24 >> 18) & 0x0f) as u8;
    if raw_view == 0 {
        return Err(DecodeError::ValueOutOfRange);
    }
    let view = ViewMask::from_bits(raw_view).ok_or(DecodeError::ValueOutOfRange)?;
    let has_base_rev = ((hdr24 >> 22) & 1) != 0;

    let schema_idx_raw = read_canonical_varint_u64(bytes)?;
    let schema_idx = schema_idx_raw as u16;
    let apply_group =
        ApplyGroupId(u16::try_from(schema_idx_raw >> 16).map_err(|_| DecodeError::SchemaMismatch)?);
    let schema = schemas
        .get_by_compact_index(schema_idx)
        .ok_or(DecodeError::SchemaMismatch)?;

    let record_rev = read_canonical_varint_u64(bytes)?;
    if record_rev == 0 {
        return Err(DecodeError::ValueOutOfRange);
    }
    let base_rev = if has_base_rev {
        let rev_diff = read_canonical_varint_u64(bytes)?;
        let base = record_rev
            .checked_sub(rev_diff)
            .ok_or(DecodeError::ValueOutOfRange)?;
        if base == 0 {
            return Err(DecodeError::ValueOutOfRange);
        }
        base
    } else {
        0
    };

    let payload_len_raw = read_canonical_varint_u64(bytes)?;
    let payload_len = usize::try_from(payload_len_raw).map_err(|_| DecodeError::BudgetExceeded)?;
    Ok(RecordPrefix {
        apply_group,
        target,
        schema,
        base_rev,
        record_rev,
        view,
        payload_len,
    })
}

/// Decodes a wire component record produced by [`PeerReplicationState::encode_component_for_peer`] into `target_words`.
/// Pair baseline words with the view actually materialized for that revision.
/// Unchanged fields outside that view cannot be inherited during promotion.
pub fn decode_component_record(
    schemas: &SchemaTable,
    component: ComponentId,
    current_view: ViewMask,
    baseline: Option<(&[u32], ViewMask)>,
    reader: &mut BitReader<'_>,
    budget: &mut BudgetTracker,
    target_words: &mut [u32],
) -> Result<StateEncoding, ReplicationError> {
    let schema = schemas
        .get(component)
        .ok_or(ReplicationError::UnknownSchema(component))?;
    let decoded = schema.decode_into(
        baseline.map(|(words, view)| (words, schema.fields_for_view(view))),
        current_view,
        reader,
        budget,
        target_words,
    )?;
    if decoded.materialized_mask != schema.fields_for_view(current_view)
        || (decoded.encoding == StateEncoding::Delta && baseline.is_none())
    {
        return Err(reelback_wire::DecodeError::SchemaMismatch.into());
    }
    Ok(decoded.encoding)
}
