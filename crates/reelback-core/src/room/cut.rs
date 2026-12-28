//! View-filtered full component records. Lengths count bytes including zero bit padding.
use super::{ConfirmationCutEntry, WIRE_TAG_CONFIRMATION_CUT};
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
const RECORD: usize = 23;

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
        let (_, _, words) = shadow.resolve_for_tick(entity, component, tick, None)?;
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
    visit_entries(bytes, schemas, |_, _, _, schema, _| {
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
        let view = ViewMask::from_bits(reader.read_u8()?).ok_or(DecodeError::ValueOutOfRange)?;
        let len = usize::from(reader.read_u16_le()?);
        let data = reader.read_bytes(len)?;
        let schema = schemas.get(component).ok_or(DecodeError::SchemaMismatch)?;
        visit(entity, component, view, schema, data)?;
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
    visit_entries(bytes, schemas, |entity, component, view, schema, data| {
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
            entity,
            component,
            view,
            words,
        });
        Ok(())
    })?;
    Ok(entries)
}

use alloc::collections::{BTreeMap, BTreeSet};

/// Per-scope structural epoch tracker replacing world-global `required_struct_seq` (ADR-0004).
#[derive(Debug, Default, Clone)]
pub struct ScopeEpochTracker {
    epochs: BTreeMap<ScopeId, u32>,
}

impl ScopeEpochTracker {
    /// Creates an empty per-scope tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            epochs: BTreeMap::new(),
        }
    }

    /// Current structural epoch for `scope` (`0` if untouched).
    #[must_use]
    pub fn epoch(&self, scope: ScopeId) -> u32 {
        self.epochs.get(&scope).copied().unwrap_or(0)
    }

    /// Bumps ONLY `scope`'s structural epoch, never stalling unrelated scopes.
    pub fn bump(&mut self, scope: ScopeId) -> u32 {
        let next = self.epoch(scope).saturating_add(1);
        self.epochs.insert(scope, next);
        next
    }

    /// Advances `scope` monotonically when a Lane 2 structural update is applied on the client.
    pub fn advance_to(&mut self, scope: ScopeId, epoch: u32) {
        let cur = self.epoch(scope);
        if epoch > cur {
            self.epochs.insert(scope, epoch);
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
    /// Minimum Lane 2 structural epoch required for `scope` before materialization.
    pub required_structural_epoch: u32,
    /// Zero-based part index (`0..expected_parts`).
    pub part_index: u8,
    /// Total parts belonging to `(scope, tick)` (`1..=64`).
    pub expected_parts: u8,
}

type CutKey = (ScopeId, CompletedTick);
type Arrival = (Timestamp, u64, CutKey);
const MAX_PENDING_CUT_BYTES: usize = 2 * 1024 * 1024;
const CUT_TTL_US: u64 = 30_000_000;
#[derive(Debug, Clone)]
struct PendingCut {
    arrival: Arrival,
    generation: u32,
    parts: BTreeMap<u8, Vec<ConfirmationCutEntry>>,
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
/// or unrelated scopes on Lane 2 HOL delays, automatically pruning superseded older ticks (ADR-0004).
#[derive(Debug, Default, Clone)]
pub struct ConfirmationCutTracker {
    pending: BTreeMap<CutKey, PendingCut>,
    incomplete: BTreeSet<Arrival>,
    waiting: BTreeSet<Arrival>,
    bytes: usize,
    serial: u64,
    materialized: BTreeMap<ScopeId, CompletedTick>,
}

impl ConfirmationCutTracker {
    /// Creates an empty tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pending: BTreeMap::new(),
            incomplete: BTreeSet::new(),
            waiting: BTreeSet::new(),
            bytes: 0,
            serial: 0,
            materialized: BTreeMap::new(),
        }
    }

    /// Number of currently tracked pending incomplete cuts across all scopes.
    #[inline]
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    fn remove(&mut self, key: CutKey) -> Option<PendingCut> {
        let cut = self.pending.remove(&key)?;
        self.incomplete.remove(&cut.arrival);
        self.waiting.remove(&cut.arrival);
        self.bytes -= cut.bytes;
        Some(cut)
    }

    pub(crate) fn expire(&mut self, now: Timestamp) {
        while let Some(&(at, _, key)) = self.incomplete.first()
            && now.saturating_sub(at) >= CUT_TTL_US
        {
            self.remove(key);
        }
    }

    // A single admission path owns generation, mask, payloads, and all budget debits.
    /// Admit one nonzero generation after validating its byte charge and decoding its entries.
    pub fn receive(
        &mut self,
        part: ConfirmationCutPart,
        generation: u32,
        now: Timestamp,
        epochs: &ScopeEpochTracker,
        measure: impl FnOnce() -> Result<usize, DecodeError>,
        decode: impl FnOnce() -> Result<Vec<ConfirmationCutEntry>, DecodeError>,
    ) -> Result<Option<ConfirmationCut>, DecodeError> {
        if generation == 0
            || !(1..=64).contains(&part.expected_parts)
            || part.part_index >= part.expected_parts
        {
            return Err(DecodeError::ValueOutOfRange);
        }
        let key = (part.scope, part.tick);
        if self
            .materialized_tick(part.scope)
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
        let charge = measure()?.saturating_add(size_of::<(u8, Vec<ConfirmationCutEntry>)>());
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
            let &(_, _, victim) = self
                .incomplete
                .iter()
                .chain(&self.waiting)
                .find(|a| a.2 != key)
                .ok_or(DecodeError::BudgetExceeded)?;
            self.remove(victim);
        }
        if replaced != 0 {
            self.remove(key);
        }
        let cut = self.pending.entry(key).or_insert_with(|| {
            self.serial = self.serial.wrapping_add(1);
            let arrival = (now, self.serial, key);
            self.incomplete.insert(arrival);
            PendingCut {
                generation,
                arrival,
                parts: BTreeMap::new(),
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
        cut.parts.insert(part.part_index, entries);
        cut.bytes += charge;
        self.bytes += charge;
        if !cut.is_parts_complete() {
            return Ok(None);
        }
        self.incomplete.remove(&cut.arrival);
        self.waiting.insert(cut.arrival);
        Ok(self.take_ready(part.scope, epochs))
    }

    /// Re-evaluates complete cuts after a structural epoch update.
    pub fn try_materialize_scope(
        &mut self,
        scope: ScopeId,
        epochs: &ScopeEpochTracker,
    ) -> Option<CompletedTick> {
        self.take_ready(scope, epochs).map(|c| c.tick)
    }
    pub(crate) fn take_ready(
        &mut self,
        scope: ScopeId,
        epochs: &ScopeEpochTracker,
    ) -> Option<ConfirmationCut> {
        let first = (scope, CompletedTick(0));
        let (&key, _) = self
            .pending
            .range(first..=(scope, CompletedTick(u64::MAX)))
            .rev()
            .find(|(_, c)| {
                c.is_parts_complete() && epochs.epoch(scope) >= c.required_structural_epoch
            })?;
        let cut = self.remove(key)?;
        while let Some((&old, _)) = self.pending.range(first..key).next() {
            self.remove(old);
        }
        self.materialized.insert(scope, key.1);
        Some(ConfirmationCut {
            scope,
            tick: key.1,
            required_structural_epoch: cut.required_structural_epoch,
            entries: cut.parts.into_values().flatten().collect(),
        })
    }

    /// Rewinds an external split-batch tracker alongside a restored rollback branch.
    /// Incomplete parts from the discarded suffix must not combine with new arrivals.
    pub fn rewind_to(&mut self, restore_frame: BeforeFrame) {
        self.pending
            .retain(|&(_, tick), _| tick.get() < restore_frame.get());
        self.incomplete.retain(|a| self.pending.contains_key(&a.2));
        self.waiting.retain(|a| self.pending.contains_key(&a.2));
        self.bytes = self.pending.values().map(|c| c.bytes).sum();
        self.materialized.retain(|_, tick| {
            if let Some(previous) = restore_frame.checked_sub(1) {
                *tick = (*tick).min(previous.after_step());
                true
            } else {
                false
            }
        });
    }

    /// Highest materialized tick for `scope`.
    #[must_use]
    pub fn materialized_tick(&self, scope: ScopeId) -> Option<CompletedTick> {
        self.materialized.get(&scope).copied()
    }
}

#[cfg(test)]
mod cut_admission_tests {
    use super::*;

    #[test]
    fn invalid_parts_cannot_evict_scope_or_global_budget_victims() {
        let epochs = ScopeEpochTracker::new();
        let mut tracker = ConfirmationCutTracker::new();
        let part = ConfirmationCutPart {
            scope: ScopeId(1),
            tick: CompletedTick(0),
            part_index: 0,
            expected_parts: 2,
            required_structural_epoch: 0,
        };
        let charge = MAX_PENDING_CUT_BYTES / MAX_PENDING_CUTS_PER_SCOPE
            - size_of::<(u8, Vec<ConfirmationCutEntry>)>();
        for t in 0..32 {
            assert!(
                tracker
                    .receive(
                        ConfirmationCutPart {
                            tick: CompletedTick(t),
                            ..part
                        },
                        1,
                        Timestamp::ZERO,
                        &epochs,
                        || Ok(charge),
                        || Ok(Vec::new())
                    )
                    .is_ok()
            );
        }
        let arrivals = tracker.incomplete.clone();
        for scope in [ScopeId(1), ScopeId(2)] {
            for size in [
                Err(DecodeError::ValueOutOfRange),
                Ok(MAX_PENDING_CUT_BYTES),
                Ok(charge),
            ] {
                let result = tracker.receive(
                    ConfirmationCutPart {
                        scope,
                        tick: CompletedTick(32),
                        ..part
                    },
                    1,
                    Timestamp::ZERO,
                    &epochs,
                    || size,
                    || Err(DecodeError::UnexpectedEof),
                );
                assert!(result.is_err());
                assert_eq!(tracker.incomplete, arrivals);
                assert_eq!(tracker.pending_len(), 32);
                assert_eq!(tracker.bytes, MAX_PENDING_CUT_BYTES);
            }
        }
        assert!(
            tracker
                .receive(
                    ConfirmationCutPart {
                        part_index: 1,
                        ..part
                    },
                    1,
                    Timestamp::ZERO,
                    &epochs,
                    || Ok(0),
                    || Ok(Vec::new())
                )
                .is_ok_and(|cut| cut.is_some_and(|c| c.tick == CompletedTick(0)))
        );
    }
}
