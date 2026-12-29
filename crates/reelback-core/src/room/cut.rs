//! View-filtered full component records. Lengths count bytes including zero bit padding.
use super::{ConfirmationCutEntry, CutToken, WIRE_TAG_CONFIRMATION_CUT};
use crate::{
    BeforeFrame, CompletedTick, ConfirmationCut, EntityKey, ReplicationError, ScopeId, ShadowTable,
    Timestamp,
};
use alloc::{vec, vec::Vec};
use reelback_wire::{
    BitReader, BitWriter, BudgetTracker, ByteReader, ComponentId, DecodeError, EncodeError,
    SchemaTable, StateEncoding, ViewMask,
};

const HEADER: usize = 25;
const RECORD: usize = 31;

pub(super) struct CutEncodeMeta {
    pub scope: ScopeId,
    pub tick: CompletedTick,
    pub epoch: u32,
    pub cut_gen: u32,
}

pub(super) fn encode_parts(
    schemas: &SchemaTable,
    shadow: &ShadowTable,
    mtu: usize,
    meta: CutEncodeMeta,
    entries: &[(EntityKey, ComponentId, ViewMask)],
) -> Result<Vec<Vec<u8>>, ReplicationError> {
    let CutEncodeMeta {
        scope,
        tick,
        epoch,
        cut_gen,
    } = meta;
    if cut_gen == 0 {
        return Err(EncodeError::ValueOutOfRange.into());
    }
    if mtu < HEADER {
        return Err(EncodeError::BufferFull.into());
    }
    let mut header = vec![WIRE_TAG_CONFIRMATION_CUT];
    header.extend_from_slice(&scope.0.to_le_bytes());
    header.extend_from_slice(&tick.get().to_le_bytes());
    header.extend_from_slice(&epoch.to_le_bytes());
    header.extend_from_slice(&cut_gen.to_le_bytes());
    header.resize(HEADER, 0);
    let mut parts = Vec::new();
    let mut packet = header.clone();
    let mut count = 0u16;
    let mut encoded = Vec::new();
    let mut part_count = 1;
    for &(entity, component, view) in entries {
        let schema = schemas
            .get(component)
            .ok_or(ReplicationError::UnknownSchema(component))?;
        if view == ViewMask::NONE {
            return Err(EncodeError::ValueOutOfRange.into());
        }
        let (_, entry, words) = shadow.resolve_for_tick(entity, component, tick, None)?;
        encoded.resize((schema.max_full_bits() as usize).div_ceil(8), 0);
        let mut writer = BitWriter::new(&mut encoded);
        schema.encode_full(words, view, &mut writer, None)?;
        let len = writer.finish()?;
        let size = u16::try_from(len).map_err(|_| EncodeError::BufferFull)?;
        if HEADER + RECORD + len > mtu {
            return Err(EncodeError::BufferFull.into());
        }
        if count == u16::MAX || RECORD + len > mtu - packet.len() {
            // Continue counting oversized cuts without retaining more than 64 packets.
            if part_count <= 64 {
                parts.push((packet, count));
            }
            packet = header.clone();
            part_count += 1;
            count = 0;
        }
        packet.extend_from_slice(&entity.network_id.get().to_le_bytes());
        packet.extend_from_slice(&entity.spawn_incarnation.to_le_bytes());
        packet.extend_from_slice(&component.0.to_le_bytes());
        packet.extend_from_slice(&entry.latest_rev.to_le_bytes());
        packet.push(view.bits());
        packet.extend_from_slice(&size.to_le_bytes());
        packet.extend_from_slice(encoded.get(..len).ok_or(EncodeError::BufferFull)?);
        count += 1;
    }
    if part_count > 64 {
        return Err(ReplicationError::BatchTooLarge { actual: part_count });
    }
    parts.push((packet, count));
    parts
        .into_iter()
        .enumerate()
        .map(|(index, (mut packet, count))| {
            let tail = packet.get_mut(21..HEADER).ok_or(EncodeError::BufferFull)?;
            let [lo, hi] = count.to_le_bytes();
            tail.copy_from_slice(&[index as u8, part_count as u8, lo, hi]);
            Ok(packet)
        })
        .collect()
}

pub(super) fn decode_header(
    bytes: &[u8],
    budget: &mut BudgetTracker,
) -> Result<(ConfirmationCutPart, u32), DecodeError> {
    budget.check_datagram_len(bytes.len())?;
    let mut header = ByteReader::at(bytes, 1)?;
    let scope = ScopeId(header.read_u32_le()?);
    let tick = CompletedTick(header.read_u64_le()?);
    let required_structural_epoch = header.read_u32_le()?;
    let cut_gen = header.read_u32_le()?;
    if cut_gen == 0 {
        return Err(DecodeError::ValueOutOfRange);
    }
    let part_index = header.read_u8()?;
    let expected_parts = header.read_u8()?;
    if expected_parts == 0 || expected_parts > 64 || part_index >= expected_parts {
        return Err(DecodeError::ValueOutOfRange);
    }
    let count = header.read_u16_le()?;
    let caps = budget.budget();
    if u32::from(count)
        > u32::from(caps.max_entities_per_packet) * u32::from(caps.max_components_per_entity)
    {
        return Err(DecodeError::BudgetExceeded);
    }
    Ok((
        ConfirmationCutPart {
            scope,
            tick,
            required_structural_epoch,
            part_index,
            expected_parts,
        },
        cut_gen,
    ))
}

/// Charge both wire bytes and expanded projections so sparse views cannot evade the cap.
pub(super) fn measure_entries(bytes: &[u8], schemas: &SchemaTable) -> Result<usize, DecodeError> {
    let mut charge = bytes.len();
    visit_entries(bytes, schemas, |_, _, _, _, schema, _| {
        charge = charge.saturating_add(
            size_of::<ConfirmationCutEntry>() + schema.word_count() * size_of::<u32>(),
        );
        Ok(())
    })?;
    Ok(charge)
}

fn visit_entries(
    bytes: &[u8],
    schemas: &SchemaTable,
    mut visit: impl FnMut(
        EntityKey,
        ComponentId,
        u64,
        ViewMask,
        &reelback_wire::ComponentSchema,
        &[u8],
    ) -> Result<(), DecodeError>,
) -> Result<(), DecodeError> {
    let mut reader = ByteReader::at(bytes, 23)?;
    let count = usize::from(reader.read_u16_le()?);
    if count > reader.remaining() / RECORD {
        return Err(DecodeError::UnexpectedEof);
    }
    for _ in 0..count {
        let entity = EntityKey::try_from_raw(reader.read_u64_le()?, reader.read_u32_le()?)
            .ok_or(DecodeError::ValueOutOfRange)?;
        let component = ComponentId(reader.read_u64_le()?);
        let record_rev = reader.read_u64_le()?;
        let view = ViewMask::from_bits(reader.read_u8()?).ok_or(DecodeError::ValueOutOfRange)?;
        if record_rev == 0 || view == ViewMask::NONE {
            return Err(DecodeError::ValueOutOfRange);
        }
        let len = usize::from(reader.read_u16_le()?);
        let data = reader.read_bytes(len)?;
        let schema = schemas.get(component).ok_or(DecodeError::SchemaMismatch)?;
        visit(entity, component, record_rev, view, schema, data)?;
    }
    reader.finish()
}

pub(super) fn decode_entries(
    bytes: &[u8],
    schemas: &SchemaTable,
    budget: &mut BudgetTracker,
) -> Result<Vec<ConfirmationCutEntry>, DecodeError> {
    let mut entries = Vec::new();
    let mut counts = alloc::collections::BTreeMap::new();
    visit_entries(
        bytes,
        schemas,
        |entity, component, record_rev, view, schema, data| {
            let count = counts.entry(entity).or_insert(0);
            budget.select_entity(*count)?;
            *count += 1;
            let mut words = vec![0; schema.word_count()];
            let mut reader = BitReader::new(data);
            // The wire codec charges one record and all visible fields to this shared budget.
            if schema
                .decode_into(None, view, &mut reader, budget, &mut words)?
                .encoding
                != StateEncoding::Full
            {
                return Err(DecodeError::SchemaMismatch);
            }
            reader.finish()?;
            entries.push(ConfirmationCutEntry {
                record_rev,
                entity,
                component,
                view,
                words,
            });
            Ok(())
        },
    )?;
    entries.shrink_to_fit();
    Ok(entries)
}

use alloc::collections::BTreeMap;

/// Per-scope structural epoch tracker replacing world-global `required_struct_seq` (ADR-0004).
#[derive(Debug, Default, Clone)]
pub struct ScopeEpochTracker {
    epochs: Vec<(ScopeId, u32)>,
}

impl ScopeEpochTracker {
    /// Creates an empty per-scope tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self { epochs: Vec::new() }
    }

    /// Current structural epoch for `scope` (`0` if untouched).
    #[must_use]
    pub fn epoch(&self, scope: ScopeId) -> u32 {
        self.epochs
            .binary_search_by_key(&scope, |&(s, _)| s)
            .ok()
            .and_then(|i| self.epochs.get(i))
            .map_or(0, |&(_, e)| e)
    }

    fn set_epoch(&mut self, scope: ScopeId, epoch: u32) {
        match self.epochs.binary_search_by_key(&scope, |&(s, _)| s) {
            Ok(i) => {
                if let Some(slot) = self.epochs.get_mut(i) {
                    slot.1 = epoch;
                }
            }
            Err(i) => self.epochs.insert(i, (scope, epoch)),
        }
    }

    /// Bumps ONLY `scope`'s structural epoch, never stalling unrelated scopes.
    pub fn bump(&mut self, scope: ScopeId) -> u32 {
        let next = self.epoch(scope).saturating_add(1);
        self.set_epoch(scope, next);
        next
    }

    /// Advances `scope` monotonically when a Lane 4 structural update is applied on the client.
    pub fn advance_to(&mut self, scope: ScopeId, epoch: u32) {
        let cur = self.epoch(scope);
        if epoch > cur {
            self.set_epoch(scope, epoch);
        }
    }
}

/// Explicit per-scope split-batch completion descriptor for Mode B (ADR-0004).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfirmationCutPart {
    /// Authoritative simulation tick this batch represents.
    pub tick: CompletedTick,
    /// Prediction or AOI scope owning this cut.
    pub scope: ScopeId,
    /// Minimum Lane 4 structural epoch required for `scope` before materialization.
    pub required_structural_epoch: u32,
    /// Zero-based part index (`0..expected_parts`).
    pub part_index: u8,
    /// Total parts belonging to `(scope, tick)` (`1..=64`).
    pub expected_parts: u8,
}

type CutKey = (ScopeId, CompletedTick);
type Arrival = (Timestamp, u64);
const MAX_PENDING_CUT_BYTES: usize = 2 * 1024 * 1024;
const CUT_TTL_US: u64 = 30_000_000;
#[derive(Debug, Clone)]
struct PendingCut {
    arrival: Arrival,
    exposed: core::cell::Cell<bool>,
    notified: bool,
    generation: u32,
    parts: Vec<(u8, Vec<ConfirmationCutEntry>)>,
    bytes: usize,
    required_structural_epoch: u32,
    expected_parts: u8,
    received_mask: u64,
}

impl PendingCut {
    fn full_mask(expected_parts: u8) -> u64 {
        if expected_parts >= 64 {
            u64::MAX
        } else if expected_parts == 0 {
            0
        } else {
            (1u64 << expected_parts) - 1
        }
    }

    fn is_parts_complete(&self) -> bool {
        self.expected_parts > 0 && self.received_mask == Self::full_mask(self.expected_parts)
    }
}

const MAX_PENDING_CUTS_PER_SCOPE: usize = 32;

/// Tracks multi-part Mode B state batches per `(ScopeId, CompletedTick)` without blocking `StateAck`
/// or unrelated scopes on Lane 4 HOL delays, automatically pruning superseded older ticks (ADR-0004).
#[derive(Debug, Default, Clone)]
pub struct CutAssembler {
    instance_id: u64,
    pending: BTreeMap<CutKey, PendingCut>,
    bytes: usize,
    serial: u64,
    last_expire_at: Option<Timestamp>,
    confirmed: Vec<(ScopeId, CompletedTick)>,
}

impl CutAssembler {
    /// Creates an empty tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            instance_id: 0,
            pending: BTreeMap::new(),
            bytes: 0,
            serial: 0,
            last_expire_at: None,
            confirmed: Vec::new(),
        }
    }

    /// Clears session state and advances the instance identifier so tokens exposed
    /// before a reconnect can never match assemblies from the new connection.
    pub fn reset_for_reconnect(&mut self) {
        self.instance_id = self.instance_id.wrapping_add(1);
        self.pending.clear();
        self.bytes = 0;
        self.serial = 0;
        self.last_expire_at = None;
        self.confirmed.clear();
    }

    /// Number of incomplete and unconfirmed cuts across all scopes.
    #[inline]
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    fn remove(&mut self, key: CutKey) -> Option<PendingCut> {
        let cut = self.pending.remove(&key)?;
        self.bytes -= cut.bytes;
        Some(cut)
    }

    /// Expire both incomplete and unconfirmed cuts.
    pub fn expire(&mut self, now: Timestamp) {
        if self.last_expire_at == Some(now) {
            return;
        }
        self.last_expire_at = Some(now);
        if self.pending.is_empty() {
            return;
        }
        self.pending
            .retain(|_, cut| now.saturating_sub(cut.arrival.0) < CUT_TTL_US);
        self.bytes = self.pending.values().map(|c| c.bytes).sum();
    }

    /// Decode one tagged part. Completion only identifies a candidate for epoch checks.
    pub fn ingest_part(
        &mut self,
        payload: &[u8],
        schemas: &SchemaTable,
        budget: &mut BudgetTracker,
        now: Timestamp,
    ) -> Result<Option<(ScopeId, CompletedTick)>, DecodeError> {
        if payload.first() != Some(&WIRE_TAG_CONFIRMATION_CUT) {
            return Err(DecodeError::SchemaMismatch);
        }
        let (part, generation) = decode_header(payload, budget)?;
        let charge = measure_entries(payload, schemas)?;
        self.admit(part, generation, now, charge, || {
            decode_entries(payload, schemas, budget)
        })
    }
    /// Ingest already decoded entries, charging their resident size.
    pub fn ingest_entries(
        &mut self,
        part: ConfirmationCutPart,
        generation: u32,
        now: Timestamp,
        entries: Vec<ConfirmationCutEntry>,
    ) -> Result<Option<(ScopeId, CompletedTick)>, DecodeError> {
        if entries
            .iter()
            .any(|e| e.view == ViewMask::NONE || e.record_rev == 0)
        {
            return Err(DecodeError::ValueOutOfRange);
        }
        let charge = entries.iter().fold(
            entries
                .capacity()
                .saturating_mul(size_of::<ConfirmationCutEntry>()),
            |n, e| n.saturating_add(e.words.capacity().saturating_mul(size_of::<u32>())),
        );
        self.admit(part, generation, now, charge, || Ok(entries))
    }
    fn admit(
        &mut self,
        part: ConfirmationCutPart,
        generation: u32,
        now: Timestamp,
        charge: usize,
        decode: impl FnOnce() -> Result<Vec<ConfirmationCutEntry>, DecodeError>,
    ) -> Result<Option<CutKey>, DecodeError> {
        self.expire(now);
        if generation == 0
            || !(1..=64).contains(&part.expected_parts)
            || part.part_index >= part.expected_parts
        {
            return Err(DecodeError::ValueOutOfRange);
        }
        let key = (part.scope, part.tick);
        if self
            .confirmed_frontier(part.scope)
            .is_some_and(|t| part.tick <= t)
        {
            return Ok(None);
        }
        let bit = 1u64 << part.part_index;
        let mut scope_victim = None;
        let mut replaced = 0;
        let mut retained = 0;
        if let Some(cut) = self.pending.get(&key) {
            match generation.wrapping_sub(cut.generation) {
                0 => {
                    if cut.expected_parts != part.expected_parts
                        || cut.required_structural_epoch != part.required_structural_epoch
                    {
                        return Err(DecodeError::ValueOutOfRange);
                    }
                    if cut.received_mask & bit != 0 {
                        return Ok(None);
                    }
                    retained = cut.bytes;
                }
                1..=0x7fff_ffff => replaced = cut.bytes,
                _ => return Ok(None),
            }
        } else {
            let mut scope = self
                .pending
                .range((part.scope, CompletedTick(0))..=(part.scope, CompletedTick(u64::MAX)));
            if let Some((&oldest, _)) = scope.next()
                && scope.nth(MAX_PENDING_CUTS_PER_SCOPE - 2).is_some()
            {
                if key <= oldest {
                    return Ok(None);
                }
                scope_victim = Some(oldest);
            }
        }
        let charge = if retained == 0 {
            charge.saturating_add(
                size_of::<PendingCut>()
                    + usize::from(part.expected_parts)
                        * size_of::<(u8, Vec<ConfirmationCutEntry>)>(),
            )
        } else {
            charge
        };
        if charge > MAX_PENDING_CUT_BYTES - retained {
            return Err(DecodeError::BudgetExceeded);
        }
        // The incoming part fits alongside its own retained parts. Validate its
        // entire payload before freeing any unrelated, still usable cut.
        let entries = decode()?;
        if let Some(oldest) = scope_victim {
            self.remove(oldest);
        }
        while self.bytes - replaced > MAX_PENDING_CUT_BYTES - charge {
            let victim = self
                .pending
                .iter()
                .filter(|&(&k, _)| k != key)
                .min_by_key(|&(&k, c)| (c.is_parts_complete(), c.arrival, k))
                .map(|(&k, _)| k)
                .ok_or(DecodeError::BudgetExceeded)?;
            self.remove(victim);
        }
        if replaced != 0 {
            self.remove(key);
        }
        let cut = self.pending.entry(key).or_insert_with(|| {
            self.serial = self.serial.wrapping_add(1);
            PendingCut {
                notified: false,
                exposed: core::cell::Cell::new(false),
                generation,
                arrival: (now, self.serial),
                parts: Vec::with_capacity(usize::from(part.expected_parts)),
                bytes: 0,
                required_structural_epoch: part.required_structural_epoch,
                expected_parts: part.expected_parts,
                received_mask: 0,
            }
        });
        cut.required_structural_epoch = cut
            .required_structural_epoch
            .max(part.required_structural_epoch);
        cut.received_mask |= bit;
        match cut
            .parts
            .binary_search_by_key(&part.part_index, |&(i, _)| i)
        {
            Ok(i) => {
                if let Some(slot) = cut.parts.get_mut(i) {
                    slot.1 = entries;
                }
            }
            Err(i) => cut.parts.insert(i, (part.part_index, entries)),
        }
        cut.bytes += charge;
        self.bytes += charge;
        if !cut.is_parts_complete() {
            return Ok(None);
        }
        Ok(Some(key))
    }

    fn ready(&self, key: CutKey, epochs: &ScopeEpochTracker) -> Option<ConfirmationCut> {
        let cut = self.pending.get(&key)?;
        if !cut.is_parts_complete() || epochs.epoch(key.0) < cut.required_structural_epoch {
            return None;
        }
        cut.exposed.set(true);
        Some(ConfirmationCut {
            instance_id: self.instance_id,
            generation: cut.generation,
            scope: key.0,
            tick: key.1,
            required_structural_epoch: cut.required_structural_epoch,
            entries: cut
                .parts
                .iter()
                .flat_map(|(_, v)| v.iter().cloned())
                .collect(),
        })
    }
    pub(super) fn drain_notifications(
        &mut self,
        epochs: &ScopeEpochTracker,
    ) -> Vec<ConfirmationCut> {
        let mut ready: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, c)| !c.notified)
            .filter_map(|(&key, _)| self.ready(key, epochs))
            .collect();
        ready.sort_unstable_by_key(|c| (c.tick, c.scope));
        for cut in &ready {
            if let Some(c) = self.pending.get_mut(&(cut.scope, cut.tick)) {
                c.notified = true;
            }
        }
        ready
    }
    /// Latest structurally eligible snapshot for one scope. Retained until explicit confirmation.
    pub fn peek_ready_cut(
        &self,
        scope: ScopeId,
        epochs: &ScopeEpochTracker,
    ) -> Option<ConfirmationCut> {
        self.pending
            .range((scope, CompletedTick(0))..=(scope, CompletedTick(u64::MAX)))
            .rev()
            .find_map(|(&key, _)| self.ready(key, epochs))
    }
    /// Every eligible snapshot in tick then scope order.
    pub fn ready_cuts(&self, epochs: &ScopeEpochTracker) -> Vec<ConfirmationCut> {
        self.ready_before(epochs, None)
    }
    pub(super) fn ready_before(
        &self,
        epochs: &ScopeEpochTracker,
        before: Option<BeforeFrame>,
    ) -> Vec<ConfirmationCut> {
        let mut ready: Vec<_> = self
            .pending
            .iter()
            .filter(|((_, tick), _)| before.is_none_or(|frame| tick.get() < frame.get()))
            .filter_map(|(&key, _)| self.ready(key, epochs))
            .collect();
        ready.sort_unstable_by_key(|c| (c.tick, c.scope));
        ready
    }
    /// Commit an exposed cut after host success, pruning the superseded prefix.
    pub fn confirm_applied(&mut self, token: CutToken) -> bool {
        self.take_confirmed(token).is_some()
    }
    pub(super) fn take_confirmed(
        &mut self,
        token: CutToken,
    ) -> Option<impl Iterator<Item = ConfirmationCutEntry> + use<>> {
        let CutToken {
            instance_id,
            scope,
            tick,
            generation,
        } = token;
        if instance_id != self.instance_id {
            return None;
        }
        let key = (scope, tick);
        if !self
            .pending
            .get(&key)
            .is_some_and(|c| c.exposed.get() && c.generation == generation)
        {
            return None;
        }
        let cut = self.remove(key)?;
        while let Some((&old, _)) = self.pending.range((scope, CompletedTick(0))..=key).next() {
            self.remove(old);
        }
        match self.confirmed.binary_search_by_key(&scope, |&(s, _)| s) {
            Ok(i) => {
                if let Some(slot) = self.confirmed.get_mut(i) {
                    slot.1 = tick;
                }
            }
            Err(i) => self.confirmed.insert(i, (scope, tick)),
        }
        Some(cut.parts.into_iter().flat_map(|(_, entries)| entries))
    }
    /// Reject a specific assembly without moving the confirmed frontier.
    pub fn discard_cut(&mut self, token: CutToken) -> bool {
        if token.instance_id != self.instance_id {
            return false;
        }
        let key = (token.scope, token.tick);
        self.pending
            .get(&key)
            .is_some_and(|c| c.generation == token.generation)
            && self.remove(key).is_some()
    }
    // Server-authoritative assemblies and in-progress parts on the wire are
    // independent of local prediction replays. Rewind only the confirmed frontier.
    pub(super) fn rewind_replay(&mut self, restore_frame: BeforeFrame) {
        self.confirmed.retain_mut(|(_, tick)| {
            if let Some(previous) = restore_frame.checked_sub(1) {
                *tick = (*tick).min(previous.after_step());
                true
            } else {
                false
            }
        });
    }
    /// Rewinds an external split-batch tracker alongside a restored rollback branch.
    /// Incomplete parts from the discarded suffix must not combine with new arrivals.
    pub fn rewind_to(&mut self, restore_frame: BeforeFrame) {
        self.pending
            .retain(|&(_, tick), _| tick.get() < restore_frame.get());
        self.bytes = self.pending.values().map(|c| c.bytes).sum();
        self.rewind_replay(restore_frame);
    }

    /// Highest confirmed tick for `scope`.
    #[must_use]
    pub fn confirmed_frontier(&self, scope: ScopeId) -> Option<CompletedTick> {
        self.confirmed
            .binary_search_by_key(&scope, |&(s, _)| s)
            .ok()
            .and_then(|i| self.confirmed.get(i))
            .map(|&(_, tick)| tick)
    }
}

#[cfg(test)]
mod cut_admission_tests {
    use super::*;

    #[test]
    fn invalid_parts_cannot_evict_scope_or_global_budget_victims() {
        let mut tracker = CutAssembler::new();
        let part = ConfirmationCutPart {
            scope: ScopeId(1),
            tick: CompletedTick(0),
            part_index: 0,
            expected_parts: 2,
            required_structural_epoch: 0,
        };
        let charge = MAX_PENDING_CUT_BYTES / MAX_PENDING_CUTS_PER_SCOPE
            - size_of::<PendingCut>()
            - 2 * size_of::<(u8, Vec<ConfirmationCutEntry>)>();
        for t in 0..32 {
            assert!(
                tracker
                    .admit(
                        ConfirmationCutPart {
                            tick: CompletedTick(t),
                            ..part
                        },
                        1,
                        Timestamp::ZERO,
                        charge,
                        || Ok(Vec::new())
                    )
                    .is_ok()
            );
        }
        let snapshot = |t: &CutAssembler| -> Vec<(Arrival, CutKey)> {
            t.pending
                .iter()
                .filter(|(_, c)| !c.is_parts_complete())
                .map(|(&k, c)| (c.arrival, k))
                .collect()
        };
        let arrivals = snapshot(&tracker);
        for scope in [ScopeId(1), ScopeId(2)] {
            for size in [usize::MAX, MAX_PENDING_CUT_BYTES, charge] {
                let result = tracker.admit(
                    ConfirmationCutPart {
                        scope,
                        tick: CompletedTick(32),
                        ..part
                    },
                    1,
                    Timestamp::ZERO,
                    size,
                    || Err(DecodeError::UnexpectedEof),
                );
                assert!(result.is_err());
                assert_eq!(snapshot(&tracker), arrivals);
                assert_eq!(tracker.pending_len(), 32);
                assert_eq!(tracker.bytes, MAX_PENDING_CUT_BYTES);
            }
        }
        assert!(
            tracker
                .admit(
                    ConfirmationCutPart {
                        part_index: 1,
                        ..part
                    },
                    1,
                    Timestamp::ZERO,
                    0,
                    || Ok(Vec::new())
                )
                .is_ok_and(|cut| cut.is_some_and(|c| c.1 == CompletedTick(0)))
        );
    }
}

/// Minimum coverage for a scope. Extra visible fields are allowed.
#[derive(Debug, Default, Clone)]
pub struct CoverageRule {
    /// Accept a cut containing no records when there are no required entries.
    pub allow_empty: bool,
    /// Mandatory exact identities and views.
    pub required_entries: Vec<(EntityKey, ComponentId, ViewMask)>,
    /// Mandatory components on every represented entity.
    pub required_components_per_entity: Vec<(ComponentId, ViewMask)>,
}
/// Authoritative snapshot failed projection validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverageError {
    /// Empty snapshot forbidden.
    Empty(ScopeId),
    /// Entry absent or missing required view bits.
    Missing(EntityKey, ComponentId, ViewMask),
    /// Ambiguous repeated record.
    Duplicate(EntityKey, ComponentId),
}
/// Local projection contract independent of transport assembly.
#[derive(Debug, Default)]
pub struct AuthorityCoverage {
    rules: Vec<(ScopeId, CoverageRule)>,
}
impl AuthorityCoverage {
    /// Start with nonempty cuts required everywhere.
    pub fn new() -> Self {
        Self::default()
    }
    /// Set the contract for one scope.
    pub fn set_rule(&mut self, scope: ScopeId, rule: CoverageRule) {
        match self.rules.binary_search_by_key(&scope, |&(s, _)| s) {
            Ok(i) => {
                if let Some(slot) = self.rules.get_mut(i) {
                    slot.1 = rule;
                }
            }
            Err(i) => self.rules.insert(i, (scope, rule)),
        }
    }
    /// Verify exact entries and minimum bit coverage before a rollback transaction.
    pub fn validate_cut(&self, cut: &ConfirmationCut) -> Result<(), CoverageError> {
        let default = CoverageRule::default();
        let rule = self
            .rules
            .binary_search_by_key(&cut.scope, |&(s, _)| s)
            .ok()
            .and_then(|i| self.rules.get(i))
            .map_or(&default, |(_, r)| r);
        if cut.entries.is_empty() && !rule.allow_empty {
            return Err(CoverageError::Empty(cut.scope));
        }
        let mut index: Vec<((EntityKey, ComponentId), ViewMask)> =
            Vec::with_capacity(cut.entries.len());
        let mut entities: Vec<EntityKey> = Vec::with_capacity(cut.entries.len());
        for e in &cut.entries {
            entities.push(e.entity);
            index.push(((e.entity, e.component), e.view));
        }
        index.sort_unstable_by_key(|&(k, _)| k);
        for w in index.windows(2) {
            if let [a, b] = w
                && a.0 == b.0
            {
                return Err(CoverageError::Duplicate(a.0.0, a.0.1));
            }
        }
        entities.sort_unstable();
        entities.dedup();
        for (entity, component, view) in
            rule.required_entries
                .iter()
                .copied()
                .chain(entities.into_iter().flat_map(|e| {
                    rule.required_components_per_entity
                        .iter()
                        .map(move |&(c, v)| (e, c, v))
                }))
        {
            let found = index
                .binary_search_by_key(&(entity, component), |&(k, _)| k)
                .ok()
                .and_then(|i| index.get(i))
                .is_some_and(|&(_, v)| v.contains(view));
            if !found {
                return Err(CoverageError::Missing(entity, component, view));
            }
        }
        Ok(())
    }
}
