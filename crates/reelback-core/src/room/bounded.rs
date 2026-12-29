use crate::{PeerId, SessionId};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
/// A newer tombstone for the same key supersedes older FIFO nodes.
pub(super) struct BoundedTombstoneMap<K, V, const N: usize> {
    entries: BTreeMap<K, (V, u64)>,
    order: VecDeque<(K, u64)>,
    sequence: u64,
}
impl<K, V, const N: usize> Default for BoundedTombstoneMap<K, V, N> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            order: VecDeque::new(),
            sequence: 0,
        }
    }
}
impl<K: Copy + Ord, V, const N: usize> BoundedTombstoneMap<K, V, N> {
    pub fn insert(&mut self, k: K, v: V) {
        self.sequence = self.sequence.wrapping_add(1);
        self.entries.insert(k, (v, self.sequence));
        self.order.push_back((k, self.sequence));
        while self.entries.len() > N
            && let Some((old, seq)) = self.order.pop_front()
        {
            if self.entries.get(&old).is_some_and(|(_, id)| *id == seq) {
                self.entries.remove(&old);
            }
        }
        if self.order.len() > N.saturating_mul(2) {
            self.order
                .retain(|(key, seq)| self.entries.get(key).is_some_and(|(_, id)| id == seq));
        }
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn remove_range(&mut self, range: core::ops::RangeInclusive<K>) {
        self.entries.extract_if(range, |_, _| true).for_each(drop);
    }
    pub fn retain(&mut self, mut f: impl FnMut(&K, &V) -> bool) {
        self.entries.retain(|k, (v, _)| f(k, v));
    }
    pub fn get(&self, k: &K) -> Option<&V> {
        self.entries.get(k).map(|(value, _)| value)
    }
    pub fn remove(&mut self, k: &K) {
        self.entries.remove(k);
    }
    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }
}
#[derive(Default)]
pub(super) struct PeerIdRegistry {
    sessions: Vec<(PeerId, SessionId)>,
    next_peer_id: u32,
}
impl PeerIdRegistry {
    pub(super) fn get(&self, peer: PeerId) -> Option<SessionId> {
        self.sessions
            .binary_search_by_key(&peer, |&(p, _)| p)
            .ok()
            .and_then(|i| self.sessions.get(i))
            .map(|&(_, s)| s)
    }
    pub(super) fn contains(&self, peer: PeerId) -> bool {
        self.sessions
            .binary_search_by_key(&peer, |&(p, _)| p)
            .is_ok()
    }
    pub(super) fn insert(&mut self, peer: PeerId, session: SessionId) {
        match self.sessions.binary_search_by_key(&peer, |&(p, _)| p) {
            Ok(i) => {
                if let Some(slot) = self.sessions.get_mut(i) {
                    slot.1 = session;
                }
            }
            Err(i) => self.sessions.insert(i, (peer, session)),
        }
    }
    pub(super) fn remove(&mut self, peer: PeerId) {
        if let Ok(i) = self.sessions.binary_search_by_key(&peer, |&(p, _)| p) {
            self.sessions.remove(i);
        }
    }
    pub(super) fn allocate(&mut self) -> Option<PeerId> {
        let start = self.next_peer_id.max(1);
        let mut candidate = start;
        loop {
            let pid = PeerId(candidate);
            if !self.contains(pid) {
                self.next_peer_id = candidate.wrapping_add(1).max(1);
                return Some(pid);
            }
            candidate = candidate.wrapping_add(1).max(1);
            if candidate == start {
                return None;
            }
        }
    }
}

#[test]
fn identical_reinsertions_do_not_keep_stale_fifo_nodes() {
    let mut map = BoundedTombstoneMap::<u32, u32, 2>::default();
    for _ in 0..101 {
        map.remove(&1);
        map.insert(1, 7);
        assert!(map.order.len() <= 4);
    }
    map.insert(2, 7);
    map.remove(&1);
    map.insert(1, 7);
    map.insert(3, 7);
    assert_eq!(map.get(&2), None);
    assert_eq!(map.get(&1), Some(&7));
}
