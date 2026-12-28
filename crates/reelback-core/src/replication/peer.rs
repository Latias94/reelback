//! Per-peer baseline tracking, ACK ring, sleeping debt, and view-promotion-safe encoding.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use reelback_wire::{
    BitReader, BitWriter, BudgetTracker, ComponentId, EncodeError, SchemaTable, StateEncoding,
    ViewMask,
};

use crate::identity::{EntityKey, PeerId};
use crate::timeline::CompletedTick;

use super::{HistoryHandle, ReplicationError, ShadowSlot, ShadowTable};

/// Per-peer confirmed baseline state for one `(EntityKey, ComponentId)` pair (ADR-0002, ADR-0004).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerBaseline {
    /// Highest shadow revision acknowledged by the peer.
    pub acked_rev: u64,
    /// Completed tick of the acknowledged baseline.
    pub acked_tick: CompletedTick,
    /// Generational history handle pointing into `&ShadowTable`.
    pub acked_history: Option<HistoryHandle>,
    /// Exact [`ViewMask`] confirmed received at `acked_rev`.
    ///
    /// Replaced (NOT unioned) when `acked_rev` advances OR when a newer same-revision `Full`
    /// record arrives so view demotion -> re-promotion never computes residuals against stale words.
    pub acked_view_mask: ViewMask,

    /// Monotonic send sequence of the latest acknowledged record for this baseline.
    pub acked_send_seq: u64,
}

impl Default for PeerBaseline {
    fn default() -> Self {
        Self {
            acked_rev: 0,
            acked_tick: CompletedTick(0),
            acked_history: None,
            acked_view_mask: ViewMask::NONE,

            acked_send_seq: 0,
        }
    }
}

/// Metadata stored per transmitted record inside `SentBatchRing` (64-slot bounded ring).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SentRecordMeta {
    /// Target entity.
    pub entity: EntityKey,
    /// Target component.
    pub component: ComponentId,
    /// Baseline shadow revision referenced by delta encoding (`0` when `is_full == true`).
    pub base_rev: u64,
    /// Shadow revision transmitted.
    pub rev: u64,
    /// Tick transmitted.
    pub tick: CompletedTick,
    /// History handle matching transmitted words.
    pub history: Option<HistoryHandle>,
    /// View mask encoded in this record.
    pub sent_view: ViewMask,

    /// True if this record carried a sleeping final-state update.
    pub is_sleeping: bool,
    /// True if this record was encoded as `StateEncoding::Full` (replaces client view mask).
    pub is_full: bool,
    /// Peer invalidation epoch stamped at encode time so pre-invalidation records registered late
    /// are automatically rejected without unbounded tombstone maps.
    pub encode_epoch: u64,
    /// Monotonic per-peer send sequence assigned by `record_sent_batch`.
    pub send_seq: u64,
    /// True if superseded in-place by `clear_entity` or `on_baseline_missing` (O(64) bounded guard).
    pub invalidated: bool,
    shadow_slot: Option<ShadowSlot>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct PeerBaselineEntry {
    baseline: PeerBaseline,
    shadow_slot: Option<ShadowSlot>,
    // Materialized words can outlive the observer view that exposed them.
    last_sent_view: Option<ViewMask>,
    view_change_seq: u64,
    acked_observer_view: Option<ViewMask>,
}

impl PeerBaselineEntry {
    fn covers_view(&self, view: ViewMask) -> bool {
        self.acked_observer_view == Some(view) && self.baseline.acked_view_mask.contains(view)
    }

    fn record_view(&mut self, rec: &SentRecordMeta) {
        if self.last_sent_view != Some(rec.sent_view) {
            self.last_sent_view = Some(rec.sent_view);
            self.view_change_seq = rec.send_seq;
            self.acked_observer_view = None;
        }
        // First-principles unacked-demotion guard: if the server transmits a narrower view at the
        // currently ACKed revision or later, a compliant receiver calling `decode_component_from_wire`
        // zeroes hidden fields immediately upon receipt — even if its `StateAck` is later dropped!
        // Conservatively narrowing `acked_view_mask` on send guarantees any future re-promotion
        // forces `Absolute` encoding instead of emitting a residual against zeroed hidden words.
        if rec.rev >= self.baseline.acked_rev
            && !rec.sent_view.contains(self.baseline.acked_view_mask)
        {
            self.baseline.acked_view_mask =
                self.baseline.acked_view_mask.intersection(rec.sent_view);
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SentBatchSlot {
    batch_id: Option<u32>,
    records: Vec<SentRecordMeta>,
}

const SENT_BATCH_RING_CAPACITY: usize = 64;
/// Maximum component records tracked per `SentBatchRing` slot (matches 64-bit `applied_mask`).
pub const MAX_RECORDS_PER_STATE_BATCH: usize = 64;

/// Per-peer replication tracker managing baselines, view promotion/demotion, O(64) in-place
/// stale-ACK invalidation, sleeping final-state debt, and 64-slot `SentBatchRing` resolution (ADR-0004).
#[derive(Debug, PartialEq, Eq)]
pub struct PeerReplicationState {
    peer: PeerId,
    baselines: BTreeMap<(EntityKey, ComponentId), PeerBaselineEntry>,
    /// Map of `(EntityKey, ComponentId) -> required sleep_enter_rev` awaiting confirmation.
    sleeping_debt: BTreeMap<(EntityKey, ComponentId), u64>,
    batch_ring: Vec<SentBatchSlot>,
    next_batch_id: u32,

    invalidation_epoch: u64,
    next_send_seq: u64,
}

impl PeerReplicationState {
    /// Creates an empty per-peer replication tracker.
    #[must_use]
    pub fn new(peer: PeerId) -> Self {
        Self {
            peer,
            baselines: BTreeMap::new(),
            sleeping_debt: BTreeMap::new(),
            batch_ring: (0..SENT_BATCH_RING_CAPACITY)
                .map(|_| SentBatchSlot::default())
                .collect(),
            next_batch_id: 1,

            invalidation_epoch: 1,
            next_send_seq: 1,
        }
    }

    /// Pre-reserves per-slot `SentBatchRing` capacity (clamped to [`MAX_RECORDS_PER_STATE_BATCH`])
    /// so [`Self::record_sent_batch_slice`] performs strictly zero heap allocations from tick 0.
    pub fn reserve_batch_ring_capacity(&mut self, records_per_batch: usize) {
        let cap = records_per_batch.min(MAX_RECORDS_PER_STATE_BATCH);
        for slot in &mut self.batch_ring {
            if slot.records.capacity() < cap {
                slot.records.reserve(cap - slot.records.len());
            }
        }
    }

    /// Associated [`PeerId`].
    #[inline]
    #[must_use]
    pub const fn peer(&self) -> PeerId {
        self.peer
    }

    /// Returns the monotonic `batch_id` that will be assigned to the next committed batch,
    /// enabling two-phase datagram packing before transport `try_send` succeeds.
    #[inline]
    #[must_use]
    pub const fn peek_next_batch_id(&self) -> u32 {
        self.next_batch_id
    }

    /// Returns the peer's current acknowledged baseline for `(entity, component)`.
    #[must_use]
    pub fn baseline(&self, entity: EntityKey, component: ComponentId) -> Option<PeerBaseline> {
        self.baselines
            .get(&(entity, component))
            .filter(|e| e.baseline.acked_rev != 0)
            .map(|e| e.baseline)
    }

    /// Pending sleeping final-state debt map (`(entity, component) -> required_sleep_rev`).
    #[inline]
    #[must_use]
    pub const fn sleeping_debt(&self) -> &BTreeMap<(EntityKey, ComponentId), u64> {
        &self.sleeping_debt
    }

    /// Refreshes sleeping final-state debt against `&ShadowTable` for `(entity, component)`.
    pub fn refresh_sleeping_debt(
        &mut self,
        shadow: &ShadowTable,
        entity: EntityKey,
        component: ComponentId,
    ) {
        let key = (entity, component);
        let baseline = self.baselines.get(&key);
        let hint = baseline.and_then(|e| e.shadow_slot);
        let Some((_, entry)) = shadow.resolve_entry(entity, component, hint) else {
            self.sleeping_debt.remove(&key);
            return;
        };
        let acked_rev = baseline.map_or(0, |e| e.baseline.acked_rev);
        if entry.is_sleeping && entry.sleep_enter_rev > acked_rev {
            self.sleeping_debt.insert(key, entry.sleep_enter_rev);
        } else if !entry.is_sleeping || acked_rev >= entry.sleep_enter_rev {
            self.sleeping_debt.remove(&key);
        }
    }

    pub(super) fn commit_sleep_debt(&mut self, record: &ResolvedRecord) {
        let key = (record.entity, record.component);
        if let Some(rev) = record.sleep_rev {
            self.sleeping_debt.insert(key, rev);
        } else if !self.sleeping_debt.is_empty() {
            self.sleeping_debt.remove(&key);
        }
    }

    pub(super) fn resolve_record(
        &self,
        shadow: &ShadowTable,
        entity: EntityKey,
        component: ComponentId,
        view: ViewMask,
    ) -> Option<ResolvedRecord> {
        if view == ViewMask::NONE {
            return None;
        }
        let key = (entity, component);
        let entry = self.baselines.get(&key);
        let (slot, state) =
            shadow.resolve_entry(entity, component, entry.and_then(|e| e.shadow_slot))?;
        let base = entry.map(|e| e.baseline);
        let urgency = if entry.is_none_or(|e| {
            e.baseline.acked_history.is_none()
                || !e.covers_view(view)
                || (state.is_sleeping && state.sleep_enter_rev > e.baseline.acked_rev)
        }) {
            RecordUrgency::CriticalFence
        } else if base.is_some_and(|b| state.has_changes_for_view(view, b.acked_rev))
            || self.sleeping_debt.contains_key(&key)
        {
            RecordUrgency::Normal
        } else {
            return None;
        };
        Some(ResolvedRecord {
            entity,
            component,
            view,
            slot,
            base,
            urgency,
            sleep_rev: state
                .is_sleeping
                .then_some(state.sleep_enter_rev)
                .filter(|&rev| rev > base.map_or(0, |b| b.acked_rev)),
        })
    }
    /// Whether this observer requires a new projection.
    pub fn needs_send(
        &self,
        shadow: &ShadowTable,
        entity: EntityKey,
        component: ComponentId,
        view: ViewMask,
    ) -> bool {
        self.resolve_record(shadow, entity, component, view)
            .is_some()
    }
    /// Encodes one component record for this peer using strictly immutable `&ShadowTable`.
    ///
    /// Automatically selects `Delta` delta when the peer's generational baseline is still
    /// resident in `shadow` (forcing `Absolute` on newly promoted view bits via `acked_view_mask`),
    /// or falls back safely to `Full` whenever the baseline is missing or evicted.
    pub fn encode_component_for_peer(
        &self,
        shadow: &ShadowTable,
        schemas: &SchemaTable,
        entity: EntityKey,
        component: ComponentId,
        current_view: ViewMask,
        writer: &mut BitWriter<'_>,
    ) -> Result<(StateEncoding, SentRecordMeta), ReplicationError> {
        let entry = self.baselines.get(&(entity, component));
        let slot = shadow
            .resolve_entry(entity, component, entry.and_then(|e| e.shadow_slot))
            .ok_or(ReplicationError::MissingShadowEntry)?
            .0;
        self.encode_at(
            shadow,
            schemas,
            ResolvedRecord {
                entity,
                component,
                view: current_view,
                slot,
                base: entry.map(|e| e.baseline),
                urgency: RecordUrgency::Normal,
                sleep_rev: None,
            },
            CompletedTick(u64::MAX),
            false,
            writer,
        )
    }
    pub(super) fn encode_at(
        &self,
        shadow: &ShadowTable,
        schemas: &SchemaTable,
        record: ResolvedRecord,
        tick: CompletedTick,
        force_full: bool,
        writer: &mut BitWriter<'_>,
    ) -> Result<(StateEncoding, SentRecordMeta), ReplicationError> {
        let ResolvedRecord {
            entity,
            component,
            view: current_view,
            slot,
            base,
            ..
        } = record;
        if current_view == ViewMask::NONE {
            return Err(EncodeError::InvalidSchema.into());
        }
        let (slot, shadow_entry, current_words) =
            shadow.resolve_for_tick(entity, component, tick, Some(slot))?;
        let schema = schemas
            .get(component)
            .ok_or(ReplicationError::UnknownSchema(component))?;

        let maybe_base = base
            .filter(|b| !force_full && b.acked_view_mask != ViewMask::NONE && b.acked_rev != 0)
            .and_then(|b| {
                let words = shadow_entry.lookup_history(b.acked_history?)?;
                Some((words, b.acked_view_mask, b.acked_rev))
            });
        let (encoding, base_rev) = if let Some((base_words, acked_view, acked_rev)) = maybe_base
            && schema.encode_delta(
                base_words,
                current_words,
                current_view,
                acked_view,
                writer,
                None,
            )? != 0
        {
            (StateEncoding::Delta, acked_rev)
        } else {
            // Explicit sends (including sleep transitions) still need a complete record.
            schema.encode_full(current_words, current_view, writer, None)?;
            (StateEncoding::Full, 0)
        };

        let meta = SentRecordMeta {
            entity,
            component,
            base_rev,
            rev: shadow_entry.latest_rev,
            tick: shadow_entry.latest_tick,
            history: shadow_entry.latest_handle,
            sent_view: current_view,

            is_sleeping: shadow_entry.is_sleeping,
            is_full: matches!(encoding, StateEncoding::Full),
            encode_epoch: self.invalidation_epoch,
            send_seq: 0,
            invalidated: false,
            shadow_slot: Some(slot),
        };
        Ok((encoding, meta))
    }

    /// Decodes a wire component record produced by [`Self::encode_component_for_peer`] into `target_words`.
    pub fn decode_component_from_wire(
        schemas: &SchemaTable,
        component: ComponentId,
        current_view: ViewMask,
        baseline_words: Option<&[u32]>,
        reader: &mut BitReader<'_>,
        budget: &mut BudgetTracker,
        target_words: &mut [u32],
    ) -> Result<StateEncoding, ReplicationError> {
        let schema = schemas
            .get(component)
            .ok_or(ReplicationError::UnknownSchema(component))?;
        let decoded = schema.decode_into(
            baseline_words.map(|words| (words, u64::MAX)),
            current_view,
            reader,
            budget,
            target_words,
        )?;
        if decoded.materialized_mask != schema.fields_for_view(current_view)
            || (decoded.encoding == StateEncoding::Delta && baseline_words.is_none())
        {
            return Err(reelback_wire::DecodeError::SchemaMismatch.into());
        }
        Ok(decoded.encoding)
    }

    /// Records an outbound batch (at most [`MAX_RECORDS_PER_STATE_BATCH`] records) from a caller
    /// slice into the 64-slot ring, reusing each ring slot's backing `Vec` capacity (zero heap
    /// allocations once warmed or pre-reserved via [`Self::reserve_batch_ring_capacity`]).
    ///
    /// Any record encoded prior to an intervening `clear_entity` or `on_baseline_missing`
    /// (`rec.encode_epoch != self.invalidation_epoch`) is automatically marked `invalidated = true`.
    pub fn record_sent_batch_slice(
        &mut self,
        records: &[SentRecordMeta],
    ) -> Result<u32, ReplicationError> {
        self.record_batch(records.len(), |slot| {
            slot.clear();
            slot.extend_from_slice(records);
        })
    }

    /// Records an outbound batch (at most [`MAX_RECORDS_PER_STATE_BATCH`] records) in the 64-slot
    /// ring and returns its monotonic `batch_id`.
    ///
    /// Prefer [`Self::record_sent_batch_slice`] with a caller-reused scratch buffer for zero-alloc
    /// steady-state Iris fanout.
    pub fn record_sent_batch(
        &mut self,
        records: Vec<SentRecordMeta>,
    ) -> Result<u32, ReplicationError> {
        self.record_batch(records.len(), |slot| *slot = records)
    }

    fn record_batch(
        &mut self,
        count: usize,
        fill: impl FnOnce(&mut Vec<SentRecordMeta>),
    ) -> Result<u32, ReplicationError> {
        if count > MAX_RECORDS_PER_STATE_BATCH {
            return Err(ReplicationError::BatchTooLarge { actual: count });
        }
        let live_epoch = self.invalidation_epoch;
        let batch_id = self.next_batch_id;
        self.next_batch_id = self.next_batch_id.wrapping_add(1).max(1);
        let idx = (batch_id as usize) % SENT_BATCH_RING_CAPACITY;
        let start_seq = self.next_send_seq.max(1);
        self.next_send_seq = start_seq.saturating_add(count as u64);

        if let Some(slot) = self.batch_ring.get_mut(idx) {
            slot.batch_id = Some(batch_id);
            fill(&mut slot.records);
            for (i, rec) in slot.records.iter_mut().enumerate() {
                if rec.encode_epoch != live_epoch {
                    rec.invalidated = true;
                }
                rec.send_seq = start_seq.saturating_add(i as u64);
                if !rec.invalidated {
                    self.baselines
                        .entry((rec.entity, rec.component))
                        .or_insert_with(|| PeerBaselineEntry {
                            shadow_slot: rec.shadow_slot,
                            ..PeerBaselineEntry::default()
                        })
                        .record_view(rec);
                }
            }
        }
        Ok(batch_id)
    }

    /// Processes a `FastAckMessage::StateAck`, monotonically advancing baselines while:
    /// - Rejecting in-place invalidated records (`clear_entity` / `on_baseline_missing`)
    /// - Replacing `acked_view_mask` when `rev` advances OR on a newer same-rev `Full` record
    /// - Restoring `acked_history` on same-rev `Full` recovery after `BaselineMissing`
    /// - Clearing `sleeping_debt` strictly when `acked_rev >= required_sleep_rev`.
    pub fn on_state_ack(&mut self, batch_id: u32, applied_mask: u64) -> usize {
        let idx = (batch_id as usize) % SENT_BATCH_RING_CAPACITY;
        let Some(slot) = self.batch_ring.get(idx) else {
            return 0;
        };
        if slot.batch_id != Some(batch_id) {
            return 0;
        }

        let mut advanced = 0usize;
        for (rec_idx, rec) in slot.records.iter().enumerate() {
            if rec_idx >= MAX_RECORDS_PER_STATE_BATCH {
                break;
            }
            if ((applied_mask >> rec_idx) & 1) == 0 || rec.invalidated {
                continue;
            }
            let key = (rec.entity, rec.component);
            let Some(slot_entry) = self.baselines.get_mut(&key) else {
                continue;
            };
            // An older ACK can still establish a delta base, but cannot prove that
            // the client has not since applied a different observer view.
            let observer_advanced = rec.send_seq >= slot_entry.view_change_seq
                && slot_entry.acked_observer_view != Some(rec.sent_view);
            if observer_advanced {
                slot_entry.acked_observer_view = Some(rec.sent_view);
            }
            let mut changed = observer_advanced;
            if rec.shadow_slot.is_some() {
                slot_entry.shadow_slot = rec.shadow_slot;
            }
            let entry = &mut slot_entry.baseline;
            let safe_view = if rec.send_seq < slot_entry.view_change_seq {
                entry.acked_view_mask.intersection(rec.sent_view)
            } else {
                rec.sent_view
            };
            if rec.rev > entry.acked_rev {
                entry.acked_rev = rec.rev;
                entry.acked_tick = rec.tick;
                entry.acked_history = rec.history;
                entry.acked_view_mask = safe_view;

                changed = true;
            } else if rec.rev == entry.acked_rev {
                if rec.is_full {
                    let needs_history_restore =
                        entry.acked_history.is_none() && rec.history.is_some();
                    if needs_history_restore || rec.send_seq > entry.acked_send_seq {
                        entry.acked_tick = rec.tick;
                        entry.acked_history = rec.history;
                        // A newer same-rev Full overwrote hidden fields on the client -> REPLACE view mask!
                        entry.acked_view_mask = safe_view;

                        changed = true;
                    }
                } else if rec.send_seq > entry.acked_send_seq {
                    // Both `Full` and `Delta` decodes zero hidden fields in
                    // `decode_component_from_wire`, so a newer same-rev ACK MUST replace
                    // `acked_view_mask` symmetrically instead of leaving stale wider bits behind,
                    // while stale out-of-order ACKs (`send_seq <= acked_send_seq`) never re-widen.
                    if entry.acked_view_mask != safe_view {
                        entry.acked_view_mask = safe_view;

                        changed = true;
                    }
                }
            }

            if changed {
                entry.acked_send_seq = entry.acked_send_seq.max(rec.send_seq);
                advanced += 1;
            }
            if !self.sleeping_debt.is_empty()
                && let Some(&required_sleep_rev) = self.sleeping_debt.get(&key)
                && entry.acked_rev >= required_sleep_rev
            {
                self.sleeping_debt.remove(&key);
            }
        }
        advanced
    }

    /// Handles a client's `BaselineMissing` hint by invalidating all in-flight batch records for
    /// `(entity, component)` in-place, bumping `invalidation_epoch`, and clearing `acked_history`.
    pub fn on_baseline_missing(&mut self, entity: EntityKey, component: ComponentId) {
        self.invalidation_epoch = self.invalidation_epoch.saturating_add(1);
        for slot in &mut self.batch_ring {
            for rec in &mut slot.records {
                if rec.entity == entity && rec.component == component {
                    rec.invalidated = true;
                }
            }
        }
        if let Some(entry) = self.baselines.get_mut(&(entity, component)) {
            entry.acked_observer_view = None;
            entry.baseline.acked_history = None;
            entry.baseline.acked_view_mask = ViewMask::NONE;
        }
    }

    /// Drops all peer baseline state for an entity that left AOI or despawned, invalidating all
    /// in-flight batch records in the bounded 64-slot ring in-place (`O(log N + K_entity)` range
    /// deletion rather than scanning all unrelated entities).
    pub fn clear_entity(&mut self, entity: EntityKey) {
        self.invalidation_epoch = self.invalidation_epoch.saturating_add(1);
        for slot in &mut self.batch_ring {
            for rec in &mut slot.records {
                if rec.entity == entity {
                    rec.invalidated = true;
                }
            }
        }
        let range = (entity, ComponentId(0))..=(entity, ComponentId(u64::MAX));

        while let Some((&key, _)) = self.baselines.range(range.clone()).next() {
            self.baselines.remove(&key);
        }
        while let Some((&key, _)) = self.sleeping_debt.range(range.clone()).next() {
            self.sleeping_debt.remove(&key);
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RecordUrgency {
    CriticalFence,
    Normal,
}
#[derive(Debug, Clone, Copy)]
pub(super) struct ResolvedRecord {
    pub entity: EntityKey,
    pub component: ComponentId,
    pub view: ViewMask,
    pub slot: ShadowSlot,
    pub base: Option<PeerBaseline>,
    pub urgency: RecordUrgency,
    pub sleep_rev: Option<u64>,
}
