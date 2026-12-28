//! Lazy reliable reassembly. Reservations include every part of the smallest PMTU layout.
use crate::reliable::IncomingChunk;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use reelback_core::{InboundMessage, Lane, SessionId, Timestamp};

pub(crate) const MIN_PMTU_PAYLOAD: usize = 64;
pub(crate) const MAX_FRAGMENT_REFRAGMENTS: u8 = 3;
const MAX_BULK_SLOTS: usize = 64;
// Four ARQ layouts span at most 256 messages. Bound distance from the
// first hole so a live completion can never be evicted by a later one.
const MAX_BULK_WINDOW: u64 = 512;
const SLOT_BYTES: usize = 128;
const PART_BYTES: usize = 64;

#[derive(Debug)]
pub(crate) struct ReassemblyLedger {
    used_bytes: usize,
    max_bytes: usize,
}
impl ReassemblyLedger {
    pub(crate) fn new(max_bytes: usize) -> Self {
        Self {
            used_bytes: 0,
            max_bytes,
        }
    }
    #[cfg(test)]
    pub(crate) fn used(&self) -> usize {
        self.used_bytes
    }
    fn remaining(&self) -> usize {
        self.max_bytes.saturating_sub(self.used_bytes)
    }
    fn fits(&self, bytes: usize) -> bool {
        bytes <= self.remaining()
    }
    fn release(&mut self, bytes: usize) {
        self.used_bytes = self.used_bytes.saturating_sub(bytes);
    }
    pub(crate) fn close(&mut self, global: &mut Self) {
        global.release(core::mem::take(&mut self.used_bytes));
    }
}

/// Session credit spans both lanes. Endpoint credit spans every session.
pub(crate) struct Credits<'a> {
    pub(crate) peer: &'a mut ReassemblyLedger,
    pub(crate) global: &'a mut ReassemblyLedger,
}
impl Credits<'_> {
    fn reserve(&mut self, bytes: usize) -> bool {
        if !self.peer.fits(bytes) || !self.global.fits(bytes) {
            return false;
        }
        self.peer.used_bytes += bytes;
        self.global.used_bytes += bytes;
        true
    }
    fn release(&mut self, bytes: usize) {
        self.peer.release(bytes);
        self.global.release(bytes);
    }
}

fn part_limit(len: usize) -> usize {
    len.div_ceil(MIN_PMTU_PAYLOAD)
        .saturating_add(usize::from(MAX_FRAGMENT_REFRAGMENTS))
        .min(usize::from(u16::MAX))
}
fn bill(len: usize, parts: usize) -> usize {
    len.saturating_add(SLOT_BYTES)
        .saturating_add(parts.saturating_mul(PART_BYTES))
}
// Invert the reservation formula before negotiation. Even with zero fragment
// credit a single minimum-sized chunk can be delivered directly.
pub(crate) fn message_ceiling(budget: reelback_core::ReassemblyBudget) -> usize {
    let cap = budget
        .max_global_reassembly_bytes
        .min(budget.max_per_peer_reassembly_bytes);
    let variable = cap.saturating_sub(bill(0, usize::from(MAX_FRAGMENT_REFRAGMENTS)));
    let group = MIN_PMTU_PAYLOAD + PART_BYTES;
    let bytes =
        (variable / group) * MIN_PMTU_PAYLOAD + (variable % group).saturating_sub(PART_BYTES);
    bytes
        .max(MIN_PMTU_PAYLOAD)
        .min(budget.max_reliable_message_bytes)
}
fn copy_part(data: &[u8]) -> Option<Vec<u8>> {
    let mut part = Vec::new();
    part.try_reserve_exact(data.len()).ok()?;
    part.extend_from_slice(data);
    Some(part)
}

#[derive(Debug)]
struct FragmentSlot {
    declared: usize,
    part_count: u16,
    refragment_count: u8,
    received: usize,
    parts: BTreeMap<u16, Vec<u8>>,
}
impl FragmentSlot {
    fn charge(&self) -> usize {
        bill(self.declared, part_limit(self.declared))
    }

    // None rejects without changing any ACKed state. Some(None) accepts a partial or duplicate.
    fn insert(&mut self, c: IncomingChunk<'_>) -> Option<Option<Vec<u8>>> {
        if self.declared != c.declared_total_bytes as usize || c.part_count < self.part_count {
            return None;
        }
        if c.part_count > self.part_count {
            if self.refragment_count >= MAX_FRAGMENT_REFRAGMENTS {
                return None;
            }
            let part = copy_part(c.data)?;
            self.parts.clear();
            self.parts.insert(c.part_idx, part);
            self.received = c.data.len();
            self.part_count = c.part_count;
            self.refragment_count += 1;
            return Some(None);
        }
        if let Some(old) = self.parts.get(&c.part_idx) {
            return (old == c.data).then_some(None);
        }
        let received = self.received.checked_add(c.data.len())?;
        let remaining = usize::from(self.part_count).checked_sub(self.parts.len() + 1)?;
        if received.checked_add(remaining)? > self.declared {
            return None;
        }
        if remaining != 0 {
            self.parts.insert(c.part_idx, copy_part(c.data)?);
            self.received = received;
            return Some(None);
        }
        if received != self.declared {
            return None;
        }
        // Keep all ACKed parts intact until the final allocation succeeds.
        let mut merged = Vec::new();
        merged.try_reserve_exact(self.declared).ok()?;
        for (_, part) in self.parts.range(..c.part_idx) {
            merged.extend_from_slice(part);
        }
        merged.extend_from_slice(c.data);
        for (_, part) in self.parts.range(c.part_idx..) {
            merged.extend_from_slice(part);
        }
        Some(Some(merged))
    }
}

#[derive(Debug, Default)]
struct Fragments(BTreeMap<u32, FragmentSlot>);
impl Fragments {
    fn receive(
        &mut self,
        c: IncomingChunk<'_>,
        credits: &mut Credits<'_>,
        available: usize,
    ) -> Option<Option<Vec<u8>>> {
        let declared = c.declared_total_bytes as usize;
        if let Some(slot) = self.0.get_mut(&c.msg_id) {
            let payload = slot.insert(c)?;
            if payload.is_some() {
                credits.release(slot.charge());
                self.0.remove(&c.msg_id);
            }
            return Some(payload);
        }
        if c.part_count == 1 {
            return Some(Some(copy_part(c.data)?));
        }
        let charge = bill(declared, part_limit(declared));
        if charge > available || !credits.reserve(charge) {
            return None;
        }
        let Some(first) = copy_part(c.data) else {
            credits.release(charge);
            return None;
        };
        self.0.insert(
            c.msg_id,
            FragmentSlot {
                declared,
                part_count: c.part_count,
                refragment_count: 0,
                received: first.len(),
                parts: BTreeMap::from([(c.part_idx, first)]),
            },
        );
        Some(None)
    }
}

#[derive(Debug)]
pub(crate) struct BulkReceiver {
    next: u64,
    head_reserve: usize,
    fragments: Fragments,
    completed: BTreeSet<u32>,
}
impl BulkReceiver {
    fn receive(
        &mut self,
        c: IncomingChunk<'_>,
        credits: &mut Credits<'_>,
    ) -> Option<Option<Vec<u8>>> {
        let id = u64::from(c.msg_id);
        if id < self.next || self.completed.contains(&c.msg_id) {
            return Some(None);
        }
        if id - self.next >= MAX_BULK_WINDOW {
            return None;
        }
        // Only the first incomplete message may spend the head reserve.
        // A contiguous chunk sequence can still belong to a successor.
        let head = u32::try_from(self.next).ok();
        let is_head = id == self.next;
        let head_slot = head.and_then(|h| self.fragments.0.get(&h));
        let paid = head_slot.map_or(0, FragmentSlot::charge);
        let guard = self.head_reserve.saturating_sub(paid);
        let reserve_slot = usize::from(!is_head && head_slot.is_none());
        let available = if self.fragments.0.len() >= MAX_BULK_SLOTS - reserve_slot {
            0
        } else if is_head {
            usize::MAX
        } else {
            credits
                .peer
                .remaining()
                .min(credits.global.remaining())
                .saturating_sub(guard)
        };
        let payload = self.fragments.receive(c, credits, available)?;
        if payload.is_some() {
            if id == self.next {
                self.next += 1;
                while let Ok(n) = u32::try_from(self.next) {
                    if self.completed.remove(&n) {
                        self.next += 1;
                    } else {
                        break;
                    }
                }
            } else {
                self.completed.insert(c.msg_id);
            }
        }
        Some(payload)
    }
}

#[derive(Debug)]
pub(crate) struct OrderedStreamReceiver {
    next: u64,
    window: u64,
    ahead: ReassemblyLedger,
    head_reserve: usize,
    fragments: Fragments,
    ready: BTreeMap<u32, InboundMessage>,
}
impl OrderedStreamReceiver {
    fn receive(
        &mut self,
        session: SessionId,
        c: IncomingChunk<'_>,
        now: Timestamp,
        credits: &mut Credits<'_>,
        out: &mut Vec<InboundMessage>,
    ) -> Option<()> {
        let id = u64::from(c.msg_id);
        if id < self.next || self.ready.contains_key(&c.msg_id) {
            return Some(());
        }
        if id - self.next >= self.window {
            return None;
        }
        // Only the local out-of-order limit exempts the head. Both hard limits always apply.
        let ahead = id != self.next;
        // Never ACK a successor that would consume the space needed to finish
        // the missing head. A head already in flight has paid its own charge.
        let available = if ahead {
            let paid = u32::try_from(self.next)
                .ok()
                .and_then(|head| self.fragments.0.get(&head))
                .map_or(0, FragmentSlot::charge);
            let guard = self.head_reserve.saturating_sub(paid);
            let available = self.ahead.remaining().min(
                credits
                    .peer
                    .remaining()
                    .min(credits.global.remaining())
                    .saturating_sub(guard),
            );
            if c.part_count == 1 && bill(c.data.len(), 1) > available {
                return None;
            }
            available
        } else {
            usize::MAX
        };
        let before = credits.peer.used_bytes;
        let payload = self.fragments.receive(c, credits, available)?;
        if ahead {
            self.ahead.used_bytes += credits.peer.used_bytes.saturating_sub(before);
            self.ahead
                .release(before.saturating_sub(credits.peer.used_bytes));
        }
        let Some(payload) = payload else {
            return Some(());
        };
        let msg = InboundMessage {
            session,
            lane: Lane::ReliableOrdered,
            received_at: now,
            payload,
        };
        if ahead {
            let compact = bill(msg.payload.len(), 1);
            if !self.ahead.fits(compact) || !credits.reserve(compact) {
                return None;
            }
            self.ahead.used_bytes += compact;
            self.ready.insert(c.msg_id, msg);
        } else {
            out.push(msg);
            self.next += 1;
            while let Ok(next) = u32::try_from(self.next) {
                if let Some(slot) = self.fragments.0.get(&next) {
                    self.ahead.release(slot.charge());
                }
                let Some(msg) = self.ready.remove(&next) else {
                    break;
                };
                let charge = bill(msg.payload.len(), 1);
                self.ahead.release(charge);
                credits.release(charge);
                out.push(msg);
                self.next += 1;
            }
        }
        Some(())
    }
}

#[derive(Debug)]
pub(crate) enum LaneReceiver {
    Bulk(BulkReceiver),
    Ordered(OrderedStreamReceiver),
}
impl LaneReceiver {
    pub(crate) fn new(lane: Lane, window: u32, limit: usize, max_message: usize) -> Self {
        if lane == Lane::ReliableOrdered {
            Self::Ordered(OrderedStreamReceiver {
                next: 1,
                window: u64::from(window.max(1)),
                ahead: ReassemblyLedger::new(limit),
                head_reserve: bill(max_message, part_limit(max_message)),
                fragments: Fragments::default(),
                ready: BTreeMap::new(),
            })
        } else {
            Self::Bulk(BulkReceiver {
                next: 1,
                head_reserve: bill(max_message, part_limit(max_message)),
                fragments: Fragments::default(),
                completed: BTreeSet::new(),
            })
        }
    }
    pub(crate) fn receive(
        &mut self,
        session: SessionId,
        c: IncomingChunk<'_>,
        now: Timestamp,
        credits: &mut Credits<'_>,
        out: &mut Vec<InboundMessage>,
    ) -> Option<()> {
        let len = c.declared_total_bytes as usize;
        let count = usize::from(c.part_count);
        if count == 0
            || c.part_idx >= c.part_count
            || count > part_limit(len)
            || (count == 1 && len != c.data.len())
            || (count > 1 && (c.data.is_empty() || c.data.len().checked_add(count - 1)? > len))
        {
            return None;
        }
        match self {
            Self::Ordered(stream) => stream.receive(session, c, now, credits, out),
            Self::Bulk(pool) => {
                if let Some(payload) = pool.receive(c, credits)? {
                    out.push(InboundMessage {
                        session,
                        lane: Lane::ReliableBulk,
                        received_at: now,
                        payload,
                    });
                }
                Some(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bulk_completion_window_tracks_only_live_holes() -> Result<(), &'static str> {
        let LaneReceiver::Bulk(mut bulk) = LaneReceiver::new(Lane::ReliableBulk, 64, 0, 1) else {
            return Err("expected bulk receiver");
        };
        let mut credits = Credits {
            peer: &mut ReassemblyLedger::new(0),
            global: &mut ReassemblyLedger::new(0),
        };
        let chunk = |msg_id| IncomingChunk {
            chunk_seq: msg_id,
            msg_id,
            part_idx: 0,
            part_count: 1,
            declared_total_bytes: 1,
            data: &[1],
        };
        assert!(
            bulk.receive(chunk(100), &mut credits)
                .ok_or("unexpected rejection")?
                .is_some()
        );
        for id in [513, 514, u32::MAX] {
            assert!(bulk.receive(chunk(id), &mut credits).is_none());
        }
        assert!(
            bulk.receive(chunk(1), &mut credits)
                .ok_or("unexpected rejection")?
                .is_some()
        );
        for k in 1..=260 {
            for id in [2 * k + 1, 2 * k] {
                assert_eq!(
                    bulk.receive(chunk(id), &mut credits)
                        .ok_or("unexpected rejection")?
                        .is_some(),
                    id != 100
                );
                assert!(
                    bulk.receive(chunk(100), &mut credits)
                        .ok_or("unexpected rejection")?
                        .is_none()
                );
            }
            assert_eq!(bulk.completed.len(), usize::from(k < 49));
        }
        assert_eq!(bulk.next, 522);
        // Hold one hole while every other ID in the window completes. The
        // oldest live completion must survive even at maximum occupancy.
        for id in 523..=1033 {
            assert!(
                bulk.receive(chunk(id), &mut credits)
                    .ok_or("unexpected rejection")?
                    .is_some()
            );
        }
        assert!(bulk.receive(chunk(1034), &mut credits).is_none());
        assert!(
            bulk.receive(chunk(523), &mut credits)
                .ok_or("unexpected rejection")?
                .is_none()
        );
        assert!(
            bulk.receive(chunk(522), &mut credits)
                .ok_or("unexpected rejection")?
                .is_some()
        );
        assert_eq!(bulk.next, 1034);
        assert!(bulk.completed.is_empty());
        Ok(())
    }

    #[test]
    fn advertised_ceiling_inverts_layout_reservations() {
        for cap in [0, 512, 577, 1024, 4416, 65535] {
            let max = message_ceiling(reelback_core::ReassemblyBudget {
                max_global_reassembly_bytes: cap,
                ..Default::default()
            });
            assert!(max == MIN_PMTU_PAYLOAD || bill(max, part_limit(max)) <= cap);
            assert!(bill(max + 1, part_limit(max + 1)) > cap);
        }
    }

    #[test]
    fn ordered_successors_leave_credit_for_the_missing_head() {
        let head = bill(128, part_limit(128));
        let mut peer = ReassemblyLedger::new(head);
        let mut global = ReassemblyLedger::new(head);
        let mut credits = Credits {
            peer: &mut peer,
            global: &mut global,
        };
        let mut stream = LaneReceiver::new(Lane::ReliableOrdered, 4, head, 128);
        let mut out = Vec::new();
        let session = SessionId::new(1, 1);
        let mut chunk = IncomingChunk {
            chunk_seq: 3,
            msg_id: 2,
            part_idx: 0,
            part_count: 1,
            declared_total_bytes: 1,
            data: &[9],
        };
        assert!(
            stream
                .receive(session, chunk, Timestamp::ZERO, &mut credits, &mut out)
                .is_none()
        );
        assert_eq!(credits.global.used(), 0);
        chunk = IncomingChunk {
            chunk_seq: 1,
            msg_id: 1,
            part_idx: 0,
            part_count: 2,
            declared_total_bytes: 128,
            data: &[4; 64],
        };
        assert!(
            stream
                .receive(session, chunk, Timestamp::ZERO, &mut credits, &mut out)
                .is_some()
        );
        assert_eq!(credits.global.used(), head);
        chunk.part_idx = 1;
        chunk.chunk_seq = 2;
        assert!(
            stream
                .receive(session, chunk, Timestamp::ZERO, &mut credits, &mut out)
                .is_some()
        );
        assert_eq!(credits.global.used(), 0);
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn bulk_head_guard_admits_out_of_order_head_tail_but_keeps_inductive_reserve() {
        let small_charge = bill(2048, part_limit(2048));
        let large_charge = bill(73_728, part_limit(73_728));
        let cap = large_charge + small_charge;
        let mut peer = ReassemblyLedger::new(cap);
        let mut global = ReassemblyLedger::new(cap);
        let mut credits = Credits {
            peer: &mut peer,
            global: &mut global,
        };
        let mut bulk = LaneReceiver::new(Lane::ReliableBulk, 64, cap, 73_728);
        let mut out = Vec::new();
        let session = SessionId::new(1, 1);

        // Message 1's tail (seq 2, part 1/2) arrives while seq 1 is missing: it IS the
        // head message (`id == next`), so it must be admitted into the reserved head budget.
        let msg1_tail = IncomingChunk {
            chunk_seq: 2,
            msg_id: 1,
            part_idx: 1,
            part_count: 2,
            declared_total_bytes: 2048,
            data: &[1; 901],
        };
        assert!(
            bulk.receive(session, msg1_tail, Timestamp::ZERO, &mut credits, &mut out)
                .is_some()
        );
        assert_eq!(credits.peer.used(), small_charge);

        // Even though msg 1 is in flight, `guard = head_reserve - paid = large_charge - small_charge`.
        // A huge successor (msg 3) must NOT consume the remaining `large_charge` and starve a
        // medium missing msg 2 once msg 1 releases only `small_charge`!
        let msg3_head = IncomingChunk {
            chunk_seq: 5,
            msg_id: 3,
            part_idx: 0,
            part_count: 65,
            declared_total_bytes: 73_728,
            data: &[3; 1147],
        };
        assert!(
            bulk.receive(session, msg3_head, Timestamp::ZERO, &mut credits, &mut out)
                .is_none()
        );
        assert_eq!(credits.peer.used(), small_charge);

        // Completing msg 1 releases `small_charge` and advances `next` to 2.
        let msg1_head = IncomingChunk {
            chunk_seq: 1,
            msg_id: 1,
            part_idx: 0,
            part_count: 2,
            declared_total_bytes: 2048,
            data: &[1; 1147],
        };
        assert!(
            bulk.receive(session, msg1_head, Timestamp::ZERO, &mut credits, &mut out)
                .is_some()
        );
        assert_eq!(credits.peer.used(), 0);
        assert_eq!(out.len(), 1);
    }
}
