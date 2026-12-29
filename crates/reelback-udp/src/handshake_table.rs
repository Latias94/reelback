//! Half-open handshakes, authenticated retries and expiry indexes.
use super::*;
use alloc::collections::BTreeSet;
/// Maximum simultaneous half-open or cached-rejected pending handshakes per remote address so
/// one misbehaving client cannot evict legitimate peers from the global pending table.
const MAX_PENDING_PER_ADDR: usize = 2;
/// Bounded retention TTL for cached rejection packets even when `handshake_timeout_us == 0`.
const DEFAULT_REJECT_CACHE_TTL_US: u64 = 5_000_000;
/// Half-open server handshake awaiting the client's 3-way `HandshakeConfirm` under fresh data keys.
pub(super) struct PendingAccept {
    pub(super) params: UdpTransportParams,
    pub(super) hs_conn_id: u64,
    pub(super) remote_addr: UdpPeerAddr,
    pub(super) client_nonce: [u8; NONCE_ENTROPY_BYTES],
    pub(super) data_keys: SessionKeys,
    pub(super) auth_payload: zeroize::Zeroizing<Vec<u8>>,
    pub(super) accept_packet: Vec<u8>,
    pub(super) created_at: Timestamp,
    pub(super) accept_resends: u32,
}

struct RejectedPending {
    params: UdpTransportParams,
    hs_conn_id: u64,
    remote_addr: UdpPeerAddr,
    data_keys: SessionKeys,
    reject_packet: Vec<u8>,
    created_at: Timestamp,
    expires_at: Timestamp,
}

enum PendingEntry {
    AwaitingConfirm(Box<PendingAccept>),
    /// Brief cached rejection so a lost `AuthReject` UDP packet can be resent verbatim on retried
    /// authenticated `HandshakeConfirm` without re-invoking `AuthHook` or reusing a nonce.
    Rejected(Box<RejectedPending>),
}

impl PendingEntry {
    fn remote_addr(&self) -> UdpPeerAddr {
        match self {
            Self::AwaitingConfirm(p) => p.remote_addr,
            Self::Rejected(r) => r.remote_addr,
        }
    }

    fn created_at(&self) -> Timestamp {
        match self {
            Self::AwaitingConfirm(p) => p.created_at,
            Self::Rejected(r) => r.created_at,
        }
    }

    fn hs_conn_id(&self) -> u64 {
        match self {
            Self::AwaitingConfirm(p) => p.hs_conn_id,
            Self::Rejected(r) => r.hs_conn_id,
        }
    }
}

// Port-independent key, including the IPv6 scope for link-local peers.
pub(super) fn host_key(addr: UdpPeerAddr) -> UdpPeerAddr {
    match addr {
        UdpPeerAddr::V4(ip, _) => UdpPeerAddr::V4(ip, 0),
        UdpPeerAddr::V6(ip, _, scope) => UdpPeerAddr::V6(ip, 0, scope),
        virtual_addr => virtual_addr,
    }
}

fn host(addr: UdpPeerAddr) -> UdpPeerAddr {
    host_key(addr)
}

type AgeIndex = BTreeSet<(Timestamp, u64)>;
// A keyed, load-bounded hash index keeps per-host counts O(1) on average in alloc-only builds.
// Each age index also identifies the oldest entry without scanning unrelated clients.
struct HostIndex {
    seed: zeroize::Zeroizing<[u8; 32]>,
    buckets: Vec<BTreeMap<UdpPeerAddr, AgeIndex>>,
}
impl HostIndex {
    fn bucket(&self, key: UdpPeerAddr) -> usize {
        let mut h = zeroize::Zeroizing::new(blake3::Hasher::new_keyed(&self.seed));
        key.hash_into(&mut h);
        let digest = zeroize::Zeroizing::new(h.finalize());
        let [a, b, c, d, ..] = *digest.as_bytes();
        (u32::from_le_bytes([a, b, c, d]) as usize) % self.buckets.len().max(1)
    }
    fn grow(&mut self, entries: usize) {
        if entries <= self.buckets.len() {
            return;
        }
        let mut old = core::mem::take(&mut self.buckets);
        self.buckets
            .resize_with(entries.saturating_mul(2).max(16), BTreeMap::new);
        for (key, index) in old.drain(..).flatten() {
            let i = self.bucket(key);
            if let Some(bucket) = self.buckets.get_mut(i) {
                bucket.insert(key, index);
            }
        }
    }
    fn get(&self, addr: UdpPeerAddr) -> Option<&AgeIndex> {
        let key = host(addr);
        self.buckets.get(self.bucket(key))?.get(&key)
    }
    fn entries(&mut self, addr: UdpPeerAddr) -> Option<&mut BTreeMap<UdpPeerAddr, AgeIndex>> {
        let i = self.bucket(host(addr));
        self.buckets.get_mut(i)
    }
}

pub(super) struct Confirmed<'a> {
    pub(super) pending: Box<PendingAccept>,
    pub(super) seq: u64,
    pub(super) frames: Vec<InnerFrame<'a>>,
}
pub(super) struct PendingHandshakeTable {
    pending_accepts: BTreeMap<u64, PendingEntry>,
    hs_to_pending: BTreeMap<u64, u64>,
    awaiting_count: usize,
    by_addr: BTreeMap<UdpPeerAddr, AgeIndex>,
    by_host: HostIndex,
    age: AgeIndex,
    /// Entries with finite expiry timestamps (`(expires_at, conn_id)`): `AwaitingConfirm` when
    /// `timeout != 0`, and ALWAYS every `Rejected` entry so rejection caches never pin table slots
    /// indefinitely even when `handshake_timeout_us == 0`.
    expiry: AgeIndex,
    limit: usize,
    per_host: usize,
    timeout: u64,
}
impl PendingHandshakeTable {
    pub(super) fn new(config: &UdpConfig, seed: &[u8; 32]) -> Self {
        let limit = config.max_sessions.max(64);
        let seed = crate::crypto::derive_fields("reelback-udp pending host index", &[seed]);
        Self {
            pending_accepts: BTreeMap::new(),
            hs_to_pending: BTreeMap::new(),
            awaiting_count: 0,
            by_addr: BTreeMap::new(),
            by_host: HostIndex {
                seed,
                buckets: Vec::new(),
            },
            age: AgeIndex::new(),
            expiry: AgeIndex::new(),
            limit,
            per_host: config.max_pending_per_ip.clamp(1, limit),
            timeout: config.handshake_timeout_us,
        }
    }
    fn reject_ttl_us(&self) -> u64 {
        if self.timeout == 0 {
            DEFAULT_REJECT_CACHE_TTL_US
        } else {
            self.timeout.clamp(1_000_000, 15_000_000)
        }
    }
    fn entry_expiry(&self, entry: &PendingEntry) -> Option<Timestamp> {
        match entry {
            PendingEntry::AwaitingConfirm(p) => {
                (self.timeout != 0).then(|| p.created_at.saturating_add_micros(self.timeout))
            }
            PendingEntry::Rejected(r) => Some(r.expires_at),
        }
    }
    pub(super) fn count(&self) -> usize {
        self.awaiting_count
    }
    pub(super) fn host_count(&self, addr: UdpPeerAddr) -> usize {
        self.by_host.get(addr).map_or(0, BTreeSet::len)
    }
    pub(super) const fn per_host_limit(&self) -> usize {
        self.per_host
    }
    pub(super) fn contains(&self, id: u64) -> bool {
        self.pending_accepts.contains_key(&id)
    }
    pub(super) fn next_expiry(&self) -> Option<Timestamp> {
        self.expiry.first().map(|&(at, _)| at)
    }
    pub(super) fn prune(&mut self, now: Timestamp) {
        while let Some(&(at, id)) = self.expiry.first() {
            if now < at {
                break;
            }
            self.remove(id);
        }
    }
    /// Retires all half-open `AwaitingConfirm` handshakes immediately so subsequent delayed
    /// `HandshakeConfirm` packets cannot admit new sessions after driver teardown / unmount.
    pub(super) fn cancel_all_awaiting(&mut self) {
        let ids: Vec<u64> = self
            .pending_accepts
            .iter()
            .filter_map(|(&id, entry)| {
                matches!(entry, PendingEntry::AwaitingConfirm(_)).then_some(id)
            })
            .collect();
        for id in ids {
            let _ = self.remove(id);
        }
    }
    fn remove(&mut self, id: u64) -> Option<PendingEntry> {
        let entry = self.pending_accepts.remove(&id)?;
        if matches!(entry, PendingEntry::AwaitingConfirm(_)) {
            self.awaiting_count = self.awaiting_count.saturating_sub(1);
        }
        self.hs_to_pending.remove(&entry.hs_conn_id());
        let key = (entry.created_at(), id);
        self.age.remove(&key);
        if let Some(exp) = self.entry_expiry(&entry) {
            self.expiry.remove(&(exp, id));
        }
        let addr = entry.remote_addr();
        Self::unindex(&mut self.by_addr, addr, key);
        if let Some(bucket) = self.by_host.entries(addr) {
            Self::unindex(bucket, host(addr), key);
        }
        Some(entry)
    }
    fn unindex(
        map: &mut BTreeMap<UdpPeerAddr, AgeIndex>,
        addr: UdpPeerAddr,
        key: (Timestamp, u64),
    ) {
        if let Some(ids) = map.get_mut(&addr) {
            ids.remove(&key);
            if ids.is_empty() {
                map.remove(&addr);
            }
        }
    }
    fn eviction(&self, addr: UdpPeerAddr) -> Option<u64> {
        self.by_addr
            .get(&addr)
            .filter(|ids| ids.len() >= MAX_PENDING_PER_ADDR)
            .or_else(|| {
                self.by_host
                    .get(addr)
                    .filter(|ids| ids.len() >= self.per_host)
            })?
            .first()
            .map(|&(_, id)| id)
    }
    fn oldest_rejected(&self) -> Option<u64> {
        self.expiry
            .iter()
            .find(|(_, id)| {
                matches!(
                    self.pending_accepts.get(id),
                    Some(PendingEntry::Rejected(_))
                )
            })
            .map(|&(_, id)| id)
    }
    pub(super) fn evict_oldest_rejected_for_host(&mut self, addr: UdpPeerAddr) -> bool {
        let Some(id) = self.by_host.get(addr).and_then(|ids| {
            ids.iter()
                .find(|(_, id)| {
                    matches!(
                        self.pending_accepts.get(id),
                        Some(PendingEntry::Rejected(_))
                    )
                })
                .map(|&(_, id)| id)
        }) else {
            return false;
        };
        self.remove(id).is_some()
    }
    pub(super) fn has_space(&self, addr: UdpPeerAddr) -> bool {
        self.age.len() < self.limit
            || self.eviction(addr).is_some()
            || self.oldest_rejected().is_some()
    }
    fn insert(&mut self, id: u64, entry: PendingEntry) {
        let addr = entry.remote_addr();
        if let Some(old) = self.eviction(addr) {
            self.remove(old);
        }
        if self.age.len() >= self.limit {
            if let Some(old_rej) = self.oldest_rejected() {
                self.remove(old_rej);
            } else {
                return;
            }
        }
        let key = (entry.created_at(), id);
        let exp = self.entry_expiry(&entry);
        self.by_host.grow(self.age.len() + 1);
        if let Some(bucket) = self.by_host.entries(addr) {
            bucket.entry(host(addr)).or_default().insert(key);
        }
        self.by_addr.entry(addr).or_default().insert(key);
        self.age.insert(key);
        if let Some(exp_at) = exp {
            self.expiry.insert((exp_at, id));
        }
        self.hs_to_pending.insert(entry.hs_conn_id(), id);
        if matches!(entry, PendingEntry::AwaitingConfirm(_)) {
            self.awaiting_count = self.awaiting_count.saturating_add(1);
        }
        self.pending_accepts.insert(id, entry);
    }
    pub(super) fn admit(&mut self, pending: PendingAccept) {
        self.insert(
            pending.data_keys.conn_id(),
            PendingEntry::AwaitingConfirm(Box::new(pending)),
        );
    }
    pub(super) fn resend(
        &mut self,
        hs: u64,
        from: UdpPeerAddr,
        nonce: [u8; NONCE_ENTROPY_BYTES],
        out: &mut OutboundDatagrams,
    ) -> bool {
        let Some(&id) = self.hs_to_pending.get(&hs) else {
            return false;
        };
        if let Some(PendingEntry::AwaitingConfirm(p)) = self.pending_accepts.get_mut(&id)
            && p.remote_addr == from
            && p.client_nonce == nonce
        {
            p.accept_resends = p.accept_resends.saturating_add(1);
            out.push_back(UdpDatagram {
                peer: from,
                payload: p.accept_packet.clone(),
            });
        }
        true
    }
    pub(super) fn confirm<'a>(
        &mut self,
        from: UdpPeerAddr,
        data: &[u8],
        config: &UdpConfig,
        scratch: &'a mut zeroize::Zeroizing<Vec<u8>>,
        out: &mut OutboundDatagrams,
    ) -> Option<Confirmed<'a>> {
        if !(DATA_OVERHEAD_BYTES..=config.max_wire_data_bytes()).contains(&data.len()) {
            return None;
        }
        let id = read_u64_le(data, 1).ok()?;
        let seq = read_u64_le(data, 9).ok()?;
        let entry = self.pending_accepts.get(&id)?;
        if seq == 0 || (!config.allow_address_migration && from != entry.remote_addr()) {
            return None;
        }
        let (keys, params) = match entry {
            PendingEntry::AwaitingConfirm(p) => (&p.data_keys, p.params),
            PendingEntry::Rejected(r) => (&r.data_keys, r.params),
        };
        if data.len() > usize::from(params.max_datagram_bytes) {
            return None;
        }
        let end = data.len() - AEAD_TAG_BYTES;
        let tag = read_array::<AEAD_TAG_BYTES>(data, end).ok()?;
        crate::crypto::scrub_vec_preserve_capacity(scratch);
        scratch.extend_from_slice(data.get(DATA_HEADER_BYTES..end)?);
        if keys
            .decrypt_in_place_detached(
                DataDirection::ClientToServer,
                seq,
                data.get(..DATA_HEADER_BYTES)?,
                scratch.as_mut_slice(),
                &tag,
            )
            .is_err()
        {
            crate::crypto::scrub_vec_preserve_capacity(scratch);
            return None;
        }
        let (has_confirm, has_disconnect) = {
            let mut probe_frames = Vec::new();
            if decode_inner_frames_bounded(
                scratch.as_slice(),
                usize::from(params.max_messages_per_packet),
                &mut probe_frames,
            )
            .is_ok()
            {
                (
                    probe_frames
                        .iter()
                        .any(|f| matches!(f, InnerFrame::HandshakeConfirm)),
                    probe_frames
                        .iter()
                        .any(|f| matches!(f, InnerFrame::Disconnect(_))),
                )
            } else {
                (false, false)
            }
        };
        // If an authenticated `Disconnect` arrives out of order ahead of `HandshakeConfirm` while
        // still awaiting confirmation, retire the half-open handshake immediately so a delayed
        // `HandshakeConfirm` can never resurrect the cancelled dial.
        if has_disconnect && matches!(entry, PendingEntry::AwaitingConfirm(_)) {
            let _ = self.remove(id);
            crate::crypto::scrub_vec_preserve_capacity(scratch);
            return None;
        }
        if !has_confirm {
            crate::crypto::scrub_vec_preserve_capacity(scratch);
            return None;
        }
        if let PendingEntry::Rejected(r) = entry {
            if out.has_space() {
                out.push_back(UdpDatagram {
                    peer: from,
                    payload: r.reject_packet.clone(),
                });
            }
            crate::crypto::scrub_vec_preserve_capacity(scratch);
            return None;
        }
        let Some(PendingEntry::AwaitingConfirm(pending)) = self.remove(id) else {
            crate::crypto::scrub_vec_preserve_capacity(scratch);
            return None;
        };
        let mut frames = Vec::new();
        let _ = decode_inner_frames_bounded(
            scratch.as_slice(),
            usize::from(pending.params.max_messages_per_packet),
            &mut frames,
        );
        Some(Confirmed {
            pending,
            seq,
            frames,
        })
    }
    pub(super) fn reject(
        &mut self,
        to: UdpPeerAddr,
        pending: PendingAccept,
        code: u16,
        seq: u64,
        now: Timestamp,
        out: &mut OutboundDatagrams,
    ) {
        let [lo, hi] = code.to_le_bytes();
        let mut pt = [crate::wire::INNER_AUTH_REJECT, lo, hi];
        self.send_cached_reject(to, pending, seq, &mut pt, now, out);
    }

    pub(super) fn reject_full(
        &mut self,
        to: UdpPeerAddr,
        pending: PendingAccept,
        seq: u64,
        now: Timestamp,
        out: &mut OutboundDatagrams,
    ) {
        let mut pt = [crate::wire::INNER_SERVER_FULL];
        self.send_cached_reject(to, pending, seq, &mut pt, now, out);
    }

    pub(super) fn reject_timeout(
        &mut self,
        to: UdpPeerAddr,
        pending: PendingAccept,
        seq: u64,
        now: Timestamp,
        out: &mut OutboundDatagrams,
    ) {
        let mut pt = [crate::wire::INNER_AUTH_TIMEOUT];
        self.send_cached_reject(to, pending, seq, &mut pt, now, out);
    }

    fn send_cached_reject(
        &mut self,
        to: UdpPeerAddr,
        pending: PendingAccept,
        seq: u64,
        pt: &mut [u8],
        now: Timestamp,
        out: &mut OutboundDatagrams,
    ) {
        let data_keys = pending.data_keys;
        let data_conn_id = data_keys.conn_id();
        let expires_at = now.saturating_add_micros(self.reject_ttl_us());
        if let Some(packet) =
            encrypt_small_data_packet(&data_keys, DataDirection::ServerToClient, seq.max(1), pt)
        {
            out.push_back(UdpDatagram {
                peer: to,
                payload: packet.clone(),
            });
            self.insert(
                data_conn_id,
                PendingEntry::Rejected(Box::new(RejectedPending {
                    params: pending.params,
                    hs_conn_id: pending.hs_conn_id,
                    remote_addr: to,
                    data_keys,
                    reject_packet: packet,
                    created_at: now,
                    expires_at,
                })),
            );
        }
    }
}
