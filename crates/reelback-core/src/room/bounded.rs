use crate::{PeerId, SessionId};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
/// A newer tombstone for the same key supersedes older FIFO nodes.
pub(super) struct BoundedTombstoneMap<K, V, const N: usize> {
    pub entries: BTreeMap<K, V>,
    order: VecDeque<(K, V)>,
}
impl<K, V, const N: usize> Default for BoundedTombstoneMap<K, V, N> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }
}
impl<K: Copy + Ord, V: Copy + Eq, const N: usize> BoundedTombstoneMap<K, V, N> {
    pub fn insert(&mut self, k: K, v: V) {
        self.entries.insert(k, v);
        self.order.push_back((k, v));
        while self.entries.len() > N
            && let Some((old, value)) = self.order.pop_front()
        {
            if self.entries.get(&old) == Some(&value) {
                self.entries.remove(&old);
            }
        }
        if self.order.len() > N * 2 {
            self.order
                .retain(|(key, value)| self.entries.get(key) == Some(value));
        }
    }
    pub fn get(&self, k: &K) -> Option<&V> {
        self.entries.get(k)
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
