//! Deterministic virtual-time network conditioner implementing `reelback-core`'s
//! [`TransportDriver`] (plus raw-datagram [`SimPacketLink`] for UDP/WebRTC harness tests) for
//! reproducible chaos, rollback, and backpressure testing (`#![no_std]` by default, optional
//! `std` feature).
//!
//! # Example
//!
//! ```rust
//! use reelback_core::{
//!     OutboundMessage, PollBudget, Timestamp, TransportDriver, TransportEvent,
//! };
//! use reelback_simnet::{LinkProfile, SimNetwork};
//!
//! let net = SimNetwork::new(42);
//! let mut srv = net.create_endpoint();
//! let mut cli = net.create_endpoint();
//! let (s_sid, _) = net.try_connect_pair(&srv, &cli, LinkProfile::lan(), LinkProfile::lan())?;
//!
//! let mut evs = Vec::new();
//! srv.poll(Timestamp::ZERO, &mut evs, PollBudget::default());
//! cli.poll(Timestamp::ZERO, &mut evs, PollBudget::default());
//!
//! assert!(srv.try_send(s_sid, OutboundMessage::reliable_ordered(b"ping".to_vec()), Timestamp::ZERO).is_ok());
//! srv.flush(Timestamp::from_millis(1));
//!
//! evs.clear();
//! cli.poll(Timestamp::from_millis(20), &mut evs, PollBudget::default());
//! assert!(evs.iter().any(|e| matches!(e, TransportEvent::Message(m) if m.payload == b"ping")));
//! # Ok::<(), reelback_simnet::ConnectError>(())
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![doc(html_logo_url = "https://frankorz.com/reelback/mark.svg")]
#![doc(html_favicon_url = "https://frankorz.com/reelback/mark.svg")]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::indexing_slicing
    )
)]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;
use reelback_core::{PollBudgetDecision, PollBudgetTracker, SessionIdAllocator};

use reelback_core::{
    BulkCapability, DisconnectReason, InboundMessage, Lane, LaneTelemetry, OutboundMessage,
    PayloadLimits, PollBudget, PollOutcome, RejectedMessage, ReliabilityOwner, SendError,
    SessionId, Timestamp, TransportCapabilities, TransportDriver, TransportEvent,
    TransportTelemetry, UnreliableCapability,
};

/// Deterministic `SplitMix64` PRNG producing identical chaos schedules across all platforms and Wasm32.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// Seeds a deterministic generator.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Generates the next 64-bit pseudo-random word.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Returns `true` with probability `ppm / 1_000_000`.
    pub fn chance_ppm(&mut self, ppm: u32) -> bool {
        if ppm == 0 {
            return false;
        }
        if ppm >= 1_000_000 {
            return true;
        }
        (self.next_u64() % 1_000_000) < u64::from(ppm)
    }

    /// Returns a uniform value in `0..=max_inclusive`.
    pub fn range_inclusive(&mut self, max_inclusive: u64) -> u64 {
        if max_inclusive == 0 {
            return 0;
        }
        match max_inclusive.checked_add(1) {
            Some(span) => self.next_u64() % span,
            None => self.next_u64(),
        }
    }
}

/// Network impairment and capability profile for one simulated directional link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkProfile {
    /// Mean one-way propagation latency in microseconds (RTT ≈ `2 * one_way_latency_us`).
    pub one_way_latency_us: u64,
    /// Uniform jitter amplitude in microseconds (`±jitter_us`).
    pub jitter_us: u64,
    /// Baseline independent packet loss in parts-per-million (`10_000` = 1%).
    pub random_loss_ppm: u32,
    /// Gilbert-Elliott probability of entering a burst-loss state per packet (ppm).
    pub burst_enter_ppm: u32,
    /// Gilbert-Elliott probability of leaving a burst-loss state per packet (ppm).
    pub burst_exit_ppm: u32,
    /// Packet loss rate while inside the Gilbert-Elliott bad/burst state (ppm).
    pub burst_loss_ppm: u32,
    /// Probability of delaying a packet out-of-order on unreliable lanes (`UnreliableFast` and
    /// `UnreliableLatest`, ppm).
    pub reorder_ppm: u32,
    /// Extra delay applied to reordered datagrams in microseconds.
    pub reorder_extra_delay_us: u64,
    /// Probability of duplicating a datagram on unreliable lanes (`UnreliableFast` and
    /// `UnreliableLatest`, ppm).
    pub duplicate_ppm: u32,
    /// Optional bytes/second. Zero pauses pending sends and rejects new ones with WouldBlock.
    pub bandwidth_bytes_per_sec: Option<u64>,
    /// Maximum unreliable payload size in bytes (dynamically mutable to test path MTU shrink).
    pub max_unreliable_payload: usize,
    /// Maximum reliable message size in bytes.
    pub max_reliable_message: usize,
    /// Maximum queued outbound bytes before `try_send` triggers backpressure.
    pub max_send_queue_bytes: usize,
    /// When `true`, models `wss://` TCP `ReliableFallback` (strictly ordered stream + selective
    /// snapshot dropping above `ws_backpressure_bytes`).
    pub reliable_fallback_mode: bool,
    /// `bufferedAmount` threshold in bytes above which `ReliableFallback` drops ONLY
    /// `UnreliableLatest` payloads while preserving `UnreliableFast` inputs and all four reliable
    /// lanes.
    pub ws_backpressure_bytes: usize,
}

impl LinkProfile {
    /// Low-latency clean LAN preset (5 ms one-way = 10 ms RTT, 0% loss).
    #[must_use]
    pub const fn lan() -> Self {
        Self {
            one_way_latency_us: 5_000,
            jitter_us: 500,
            random_loss_ppm: 0,
            burst_enter_ppm: 0,
            burst_exit_ppm: 1_000_000,
            burst_loss_ppm: 0,
            reorder_ppm: 0,
            reorder_extra_delay_us: 0,
            duplicate_ppm: 0,
            bandwidth_bytes_per_sec: None,
            max_unreliable_payload: 1200,
            max_reliable_message: 512 * 1024,
            max_send_queue_bytes: 1024 * 1024,
            reliable_fallback_mode: false,
            ws_backpressure_bytes: 32 * 1024,
        }
    }

    /// M1 bad-network chaos preset: ~150 ms RTT, ±15 ms jitter, ~5% burst loss, reorder & dup.
    #[must_use]
    pub const fn bad_wifi_chaos() -> Self {
        Self {
            one_way_latency_us: 75_000,
            jitter_us: 15_000,
            random_loss_ppm: 15_000,
            burst_enter_ppm: 25_000,
            burst_exit_ppm: 350_000,
            burst_loss_ppm: 700_000,
            reorder_ppm: 50_000,
            reorder_extra_delay_us: 25_000,
            duplicate_ppm: 20_000,
            bandwidth_bytes_per_sec: Some(256 * 1024),
            max_unreliable_payload: 1150,
            max_reliable_message: 512 * 1024,
            max_send_queue_bytes: 1024 * 1024,
            reliable_fallback_mode: false,
            ws_backpressure_bytes: 32 * 1024,
        }
    }

    /// `wss://` TCP `ReliableFallback` preset testing auto `input_redundancy == 1` and
    /// selective snapshot dropping under congestion.
    #[must_use]
    pub const fn websocket_fallback() -> Self {
        Self {
            one_way_latency_us: 60_000,
            jitter_us: 10_000,
            random_loss_ppm: 20_000,
            burst_enter_ppm: 10_000,
            burst_exit_ppm: 400_000,
            burst_loss_ppm: 500_000,
            reorder_ppm: 0,
            reorder_extra_delay_us: 0,
            duplicate_ppm: 0,
            bandwidth_bytes_per_sec: Some(64 * 1024),
            max_unreliable_payload: 1200,
            max_reliable_message: 512 * 1024,
            max_send_queue_bytes: 512 * 1024,
            reliable_fallback_mode: true,
            ws_backpressure_bytes: 2048,
        }
    }

    const fn effective_limit(&self, limit: usize) -> usize {
        if limit > self.max_send_queue_bytes {
            self.max_send_queue_bytes
        } else {
            limit
        }
    }

    /// Derives [`TransportCapabilities`] matching this link profile.
    #[must_use]
    pub const fn capabilities(&self) -> TransportCapabilities {
        let unsupported = self.effective_limit(self.max_unreliable_payload) == 0;
        if self.reliable_fallback_mode {
            TransportCapabilities {
                unreliable: if unsupported {
                    UnreliableCapability::Unsupported
                } else {
                    UnreliableCapability::ReliableFallback
                },
                bulk: BulkCapability::ReliableOrdered,
                reliability_owner: TransportCapabilities::native_owners(ReliabilityOwner::Native),
                encrypted: true,
                native_telemetry: true,
            }
        } else {
            TransportCapabilities {
                unreliable: if unsupported {
                    UnreliableCapability::Unsupported
                } else {
                    UnreliableCapability::Datagram
                },
                bulk: BulkCapability::MultiplexedLongStreams,
                reliability_owner: TransportCapabilities::native_owners(ReliabilityOwner::None),
                encrypted: true,
                native_telemetry: true,
            }
        }
    }

    /// Derives initial [`PayloadLimits`] matching this link profile.
    #[must_use]
    pub const fn payload_limits(&self, revision: u32) -> PayloadLimits {
        PayloadLimits {
            max_unreliable_payload: self.effective_limit(self.max_unreliable_payload),
            max_reliable_message: self.effective_limit(self.max_reliable_message),
            preferred_bulk_chunk: self.effective_limit(if self.max_reliable_message < 8192 {
                self.max_reliable_message
            } else {
                8192
            }),
            revision,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EndpointKey {
    index: usize,
    generation: u32,
}

#[derive(Debug, Clone, Copy)]
enum Charge {
    Original(Lane),
    Duplicate,
}

#[derive(Debug, Clone, Copy)]
struct Sender {
    endpoint: EndpointKey,
    session: SessionId,
    charge: Charge,
}

/// Rolling history of the last 128 actual attempts, including native reliable loss.
#[derive(Debug, Clone, Copy, Default)]
struct LossWindow {
    lost: u128,
    samples: u32,
}
impl LossWindow {
    fn record(&mut self, lost: bool) {
        self.lost = (self.lost << 1) | u128::from(lost);
        self.samples = (self.samples + 1).min(128);
    }
    fn ppm(&self) -> Option<u32> {
        (self.lost.count_ones() * 1_000_000).checked_div(self.samples)
    }
}

#[derive(Debug, Clone)]
struct ScheduledEvent {
    deliver_at: Timestamp,
    seq: u64,
    event: TransportEvent,
    payload_bytes: usize,
    sender: Option<Sender>,
}

/// Only an open link or a remote close still in flight can accept sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Open,
    RemoteClosing,
    Closed,
    TerminalDelivered,
}
impl Phase {
    fn connected(self) -> bool {
        matches!(self, Self::Open | Self::RemoteClosing)
    }
    fn accepts(self, event: &TransportEvent) -> bool {
        match self {
            Self::Open | Self::RemoteClosing => true,
            Self::Closed => matches!(event, TransportEvent::Disconnected { .. }),
            Self::TerminalDelivered => false,
        }
    }
}

#[derive(Debug)]
struct LinkState {
    peer_endpoint: EndpointKey,
    peer_session: SessionId,
    profile: LinkProfile,
    limits: PayloadLimits,
    phase: Phase,
    in_burst_loss: bool,
    bandwidth_free_at: Timestamp,
    serialization_remainder: u128,
    loss: LossWindow,
    duplicate_messages: usize,
    duplicate_bytes: usize,
    ordered_tail_at: Timestamp,
    gameplay_tail_at: Timestamp,
    lost_tracker: LostRunTracker,
    tx_bytes: u64,
    rx_bytes: u64,
    acked_window_start: Timestamp,
    acked_window_bytes: u64,
    acked_prev_bps: Option<u64>,
    application_drops: u64,
    in_flight_messages: [usize; Lane::COUNT],
    in_flight_bytes: [usize; Lane::COUNT],
    pending_messages: [usize; Lane::COUNT],
    pending_bytes: [usize; Lane::COUNT],
    pending_outbound: Vec<OutboundMessage>,
}

impl LinkState {
    fn new(
        peer_endpoint: EndpointKey,
        peer_session: SessionId,
        profile: LinkProfile,
        now: Timestamp,
    ) -> Self {
        Self {
            peer_endpoint,
            peer_session,
            profile,
            limits: profile.payload_limits(0),
            phase: Phase::Open,
            in_burst_loss: false,
            bandwidth_free_at: Timestamp::ZERO,
            serialization_remainder: 0,
            loss: LossWindow::default(),
            duplicate_messages: 0,
            duplicate_bytes: 0,
            ordered_tail_at: Timestamp::ZERO,
            gameplay_tail_at: Timestamp::ZERO,
            lost_tracker: LostRunTracker::new(),
            tx_bytes: 0,
            rx_bytes: 0,
            acked_window_start: now,
            acked_window_bytes: 0,
            acked_prev_bps: None,
            application_drops: 0,
            in_flight_messages: [0; Lane::COUNT],
            in_flight_bytes: [0; Lane::COUNT],
            pending_messages: [0; Lane::COUNT],
            pending_bytes: [0; Lane::COUNT],
            pending_outbound: Vec::new(),
        }
    }

    fn record_acked_bytes(&mut self, now: Timestamp, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let elapsed = now.saturating_sub(self.acked_window_start);
        if elapsed >= 1_000_000 {
            if self.acked_window_bytes > 0 {
                if elapsed < 2_000_000 {
                    self.acked_prev_bps = Some(
                        ((u128::from(self.acked_window_bytes) * 8 * 1_000_000)
                            / u128::from(elapsed))
                        .min(u128::from(u64::MAX)) as u64,
                    );
                } else {
                    self.acked_prev_bps = Some(0);
                }
            } else if self.acked_prev_bps.is_some() {
                // Only decay previously active links; cold-start after idle connect leaves
                // `acked_prev_bps = None` so the first real burst is not diluted by a fake 0 bps.
                self.acked_prev_bps = Some(0);
            }
            self.acked_window_start = now;
            self.acked_window_bytes = bytes as u64;
        } else {
            self.acked_window_bytes = self.acked_window_bytes.saturating_add(bytes as u64);
        }
    }

    fn acked_bandwidth_bps(&self, now: Timestamp) -> Option<u64> {
        let elapsed = now.saturating_sub(self.acked_window_start);
        if self.acked_window_bytes == 0 && self.acked_prev_bps.is_none() {
            return None;
        }
        if elapsed >= 2_000_000 {
            return Some(0);
        }
        if self.acked_window_bytes > 0 && elapsed > 0 {
            let cur = ((u128::from(self.acked_window_bytes) * 8 * 1_000_000)
                / u128::from(elapsed.max(100_000)))
            .min(u128::from(u64::MAX)) as u64;
            return Some(self.acked_prev_bps.map_or(cur, |prev| (prev + cur) / 2));
        }
        self.acked_prev_bps
            .or_else(|| Some(self.acked_window_bytes.saturating_mul(8)))
    }

    fn total_queued_bytes(&self) -> usize {
        self.pending_bytes
            .iter()
            .chain(&self.in_flight_bytes)
            .copied()
            .fold(0, usize::saturating_add)
    }
    fn close(&mut self) {
        self.phase = Phase::Closed;
        self.pending_outbound.clear();
        self.pending_messages = [0; Lane::COUNT];
        self.pending_bytes = [0; Lane::COUNT];
    }
    fn drained(&self) -> bool {
        self.phase == Phase::TerminalDelivered
            && self.in_flight_messages == [0; Lane::COUNT]
            && self.duplicate_messages == 0
    }

    fn departure(&mut self, now: Timestamp, bytes: usize) -> Timestamp {
        if self.bandwidth_free_at < now {
            self.bandwidth_free_at = now;
            self.serialization_remainder = 0;
        }
        if let Some(rate) = self
            .profile
            .bandwidth_bytes_per_sec
            .and_then(core::num::NonZeroU64::new)
        {
            let numerator = (bytes as u128) * 1_000_000 + self.serialization_remainder;
            let rate = u128::from(rate.get());
            self.serialization_remainder = numerator % rate;
            let micros = (numerator / rate).min(u128::from(u64::MAX)) as u64;
            self.bandwidth_free_at = self.bandwidth_free_at.saturating_add_micros(micros);
        }
        self.bandwidth_free_at
    }
    fn reserve_duplicate(&mut self, bytes: usize) -> bool {
        if self.duplicate_messages >= MAX_QUEUED_MESSAGES
            || bytes
                > self
                    .profile
                    .max_send_queue_bytes
                    .saturating_sub(self.duplicate_bytes)
        {
            return false;
        }
        self.duplicate_messages += 1;
        self.duplicate_bytes += bytes;
        true
    }

    fn sample_loss(&mut self, rng: &mut SplitMix64) -> bool {
        if self.in_burst_loss {
            if rng.chance_ppm(self.profile.burst_exit_ppm) {
                self.in_burst_loss = false;
            }
        } else if rng.chance_ppm(self.profile.burst_enter_ppm) {
            self.in_burst_loss = true;
        }
        if self.in_burst_loss {
            rng.chance_ppm(self.profile.burst_loss_ppm)
        } else {
            rng.chance_ppm(self.profile.random_loss_ppm)
        }
    }

    fn compute_base_delay_us(&mut self, rng: &mut SplitMix64) -> u64 {
        let base = self.profile.one_way_latency_us;
        let j = self.profile.jitter_us;
        if j == 0 {
            return base;
        }
        let offset = rng.range_inclusive(j.saturating_mul(2));
        base.saturating_add(offset).saturating_sub(j)
    }
}

#[derive(Debug, Default)]
struct EndpointState {
    generation: u32,
    links: BTreeMap<SessionId, LinkState>,
    inbox: Vec<ScheduledEvent>,
    ids: SessionIdAllocator,
    due: Vec<ScheduledEvent>,
}

/// Maximum outstanding sends per direction, including empty messages.
pub const MAX_QUEUED_MESSAGES: usize = 4096;

/// Pair creation failed before either endpoint was modified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectError {
    /// A handle does not belong to this network.
    InvalidEndpoint,
    /// All nonzero slots on an endpoint are occupied.
    SessionsExhausted,
}

#[derive(Debug)]
struct SimWorld {
    rng: SplitMix64,
    now: Timestamp,
    next_seq: u64,
    endpoints: Vec<EndpointState>,
    free: Vec<EndpointKey>,
    scheduled: Vec<(EndpointKey, ScheduledEvent)>,
}

impl SimWorld {
    fn new(seed: u64) -> Self {
        Self {
            rng: SplitMix64::new(seed),
            now: Timestamp::ZERO,
            next_seq: 1,
            endpoints: Vec::new(),
            free: Vec::new(),
            scheduled: Vec::new(),
        }
    }

    fn next_seq(&mut self) -> u64 {
        let s = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        s
    }

    fn endpoint(&self, key: EndpointKey) -> Option<&EndpointState> {
        self.endpoints
            .get(key.index)
            .filter(|ep| ep.generation == key.generation)
    }
    fn endpoint_mut(&mut self, key: EndpointKey) -> Option<&mut EndpointState> {
        self.endpoints
            .get_mut(key.index)
            .filter(|ep| ep.generation == key.generation)
    }
    fn push_event(&mut self, target: EndpointKey, ev: ScheduledEvent) {
        if let Some(ep) = self.endpoint_mut(target) {
            ep.inbox.push(ev);
        } else {
            self.release(&ev, false);
        }
    }
    fn release(&mut self, ev: &ScheduledEvent, delivered: bool) {
        let Some(sender) = ev.sender else {
            return;
        };
        let now = self.now;
        let Some(ep) = self.endpoint_mut(sender.endpoint) else {
            return;
        };
        let Some(link) = ep.links.get_mut(&sender.session) else {
            return;
        };
        match sender.charge {
            Charge::Original(lane) => {
                if let Some(count) = link.in_flight_messages.get_mut(lane.index()) {
                    *count = count.saturating_sub(1);
                }
                if let Some(bytes) = link.in_flight_bytes.get_mut(lane.index()) {
                    *bytes = bytes.saturating_sub(ev.payload_bytes);
                }
                if delivered && ev.payload_bytes > 0 {
                    link.record_acked_bytes(now, ev.payload_bytes);
                }
            }
            Charge::Duplicate => {
                link.duplicate_messages = link.duplicate_messages.saturating_sub(1);
                link.duplicate_bytes = link.duplicate_bytes.saturating_sub(ev.payload_bytes);
            }
        }
        if link.drained() {
            ep.links.remove(&sender.session);
        }
    }
    fn discard_session(&mut self, key: EndpointKey, session: SessionId) {
        let Some(ep) = self.endpoint_mut(key) else {
            return;
        };
        let removed: Vec<_> = ep
            .inbox
            .extract_if(.., |ev| ev.event.session_id() == session)
            .collect();
        for ev in removed {
            self.release(&ev, false);
        }
    }
    fn retire(&mut self, key: EndpointKey) {
        let Some(ep) = self.endpoint_mut(key) else {
            return;
        };
        let old = core::mem::take(ep);
        if let Some(generation) = key.generation.checked_add(1) {
            self.free.push(EndpointKey {
                index: key.index,
                generation,
            });
        }
        for ev in old.inbox {
            self.release(&ev, false);
        }
        // An explicit graceful close owns its remote tail even if the sender is dropped.
        for link in old.links.into_values() {
            let session = link.peer_session;
            let Some(peer) = self.endpoint_mut(link.peer_endpoint) else {
                continue;
            };
            let Some(remote) = peer.links.get_mut(&session) else {
                continue;
            };
            if remote.phase != Phase::Open {
                continue;
            }
            let mut unseen = false;
            peer.inbox.retain(|ev| {
                if ev.event.session_id() != session {
                    return true;
                }
                unseen |= matches!(ev.event, TransportEvent::Connected { .. });
                false
            });
            if unseen {
                peer.links.remove(&session);
            } else {
                remote.close();
            }
            let seq = self.next_seq();
            self.push_event(
                link.peer_endpoint,
                ScheduledEvent {
                    deliver_at: self.now,
                    seq,
                    event: TransportEvent::Disconnected {
                        session,
                        reason: DisconnectReason::TransportFault(
                            reelback_core::TransportFaultKind::IoError,
                        ),
                    },
                    sender: None,
                    payload_bytes: 0,
                },
            );
        }
    }
}

/// Shared deterministic virtual network coordinator supporting arbitrary multi-peer topologies.
#[derive(Debug, Clone)]
pub struct SimNetwork {
    world: Rc<RefCell<SimWorld>>,
}

impl SimNetwork {
    /// Creates a fresh deterministic simulated network seeded by `seed`.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self {
            world: Rc::new(RefCell::new(SimWorld::new(seed))),
        }
    }

    /// Creates a new endpoint implementing [`TransportDriver`].
    #[must_use]
    pub fn create_endpoint(&self) -> SimDriver {
        let mut w = self.world.borrow_mut();
        let id = w.free.pop().unwrap_or_else(|| {
            let index = w.endpoints.len();
            w.endpoints.push(EndpointState::default());
            EndpointKey {
                index,
                generation: 1,
            }
        });
        if let Some(ep) = w.endpoints.get_mut(id.index) {
            ep.generation = id.generation;
            ep.ids = SessionIdAllocator::with_start(1, id.generation);
        }
        SimDriver {
            endpoint_id: id,
            world: self.world.clone(),
            owners: Rc::new(()),
        }
    }

    /// Connects endpoints `a` and `b` immediately with directional impairment profiles,
    /// returning `(session_on_a, session_on_b)` and queuing `TransportEvent::Connected` on both.
    /// Checks ownership and reserves both session slots atomically, including loopback pairs.
    pub fn try_connect_pair(
        &self,
        a: &SimDriver,
        b: &SimDriver,
        profile_a_to_b: LinkProfile,
        profile_b_to_a: LinkProfile,
    ) -> Result<(SessionId, SessionId), ConnectError> {
        if !Rc::ptr_eq(&self.world, &a.world) || !Rc::ptr_eq(&self.world, &b.world) {
            return Err(ConnectError::InvalidEndpoint);
        }
        let mut w = self.world.borrow_mut();
        let now = w.now;
        let ea = w
            .endpoint(a.endpoint_id)
            .ok_or(ConnectError::InvalidEndpoint)?;
        let eb = w
            .endpoint(b.endpoint_id)
            .ok_or(ConnectError::InvalidEndpoint)?;
        let mut ids_a = ea.ids;
        let sess_a = ids_a
            .alloc_unused(|i| ea.links.keys().any(|s| s.index == i))
            .ok_or(ConnectError::SessionsExhausted)?;
        let same = a.endpoint_id == b.endpoint_id;
        let mut ids_b = if same { ids_a } else { eb.ids };
        let sess_b = ids_b
            .alloc_unused(|i| (same && i == sess_a.index) || eb.links.keys().any(|s| s.index == i))
            .ok_or(ConnectError::SessionsExhausted)?;

        let link_a = LinkState::new(b.endpoint_id, sess_b, profile_a_to_b, now);
        let link_b = LinkState::new(a.endpoint_id, sess_a, profile_b_to_a, now);
        let caps_a = profile_a_to_b.capabilities();
        let limits_a = link_a.limits;
        let caps_b = profile_b_to_a.capabilities();
        let limits_b = link_b.limits;

        if let Some(ep) = w.endpoint_mut(a.endpoint_id) {
            ep.ids = ids_a;
            ep.links.insert(sess_a, link_a);
        }
        if let Some(ep) = w.endpoint_mut(b.endpoint_id) {
            ep.ids = ids_b;
            ep.links.insert(sess_b, link_b);
        }

        let seq_a = w.next_seq();
        w.push_event(
            a.endpoint_id,
            ScheduledEvent {
                deliver_at: now,
                seq: seq_a,
                event: TransportEvent::Connected {
                    session: sess_a,
                    peer_id: None,
                    capabilities: caps_a,
                    limits: limits_a,
                },
                payload_bytes: 0,
                sender: None,
            },
        );
        let seq_b = w.next_seq();
        w.push_event(
            b.endpoint_id,
            ScheduledEvent {
                deliver_at: now,
                seq: seq_b,
                event: TransportEvent::Connected {
                    session: sess_b,
                    peer_id: None,
                    capabilities: caps_b,
                    limits: limits_b,
                },
                payload_bytes: 0,
                sender: None,
            },
        );

        Ok((sess_a, sess_b))
    }

    /// Dynamically shrinks or grows `max_unreliable_payload` on `driver`'s `session` mid-session,
    /// queuing `TransportEvent::PayloadLimitsChanged` with an incremented revision.
    pub fn set_max_unreliable_payload(
        &self,
        driver: &SimDriver,
        session: SessionId,
        new_max_payload: usize,
    ) -> Option<PayloadLimits> {
        if !Rc::ptr_eq(&self.world, &driver.world) {
            return None;
        }
        let mut profile = self
            .world
            .borrow()
            .endpoint(driver.endpoint_id)?
            .links
            .get(&session)?
            .profile;
        profile.max_unreliable_payload = new_max_payload;
        if !self.set_link_profile(driver, session, profile) {
            return None;
        }
        driver.payload_limits(session)
    }

    /// Replaces the impairment profile for one directional link mid-session, emitting
    /// `TransportEvent::PayloadLimitsChanged` whenever payload limits changed.
    pub fn set_link_profile(
        &self,
        driver: &SimDriver,
        session: SessionId,
        profile: LinkProfile,
    ) -> bool {
        if !Rc::ptr_eq(&self.world, &driver.world) {
            return false;
        }
        let mut w = self.world.borrow_mut();
        let now = w.now;
        let updated_limits = {
            let Some(ep) = w.endpoint_mut(driver.endpoint_id) else {
                return false;
            };
            let Some(link) = ep.links.get_mut(&session) else {
                return false;
            };
            if !link.phase.connected() {
                return false;
            }
            let limits = profile.payload_limits(link.limits.revision);
            let capabilities_changed = profile.capabilities() != link.profile.capabilities();
            if profile.bandwidth_bytes_per_sec != link.profile.bandwidth_bytes_per_sec {
                link.serialization_remainder = 0;
            }
            if profile.random_loss_ppm != link.profile.random_loss_ppm
                || profile.burst_enter_ppm != link.profile.burst_enter_ppm
                || profile.burst_exit_ppm != link.profile.burst_exit_ppm
                || profile.burst_loss_ppm != link.profile.burst_loss_ppm
            {
                link.in_burst_loss = false;
            }
            // Synchronize both ordered delivery tails whenever switching into or out of
            // `reliable_fallback_mode` so in-flight `ReliableOrderedGameplay` messages can never
            // be overtaken by newer messages on the newly-switched ordering domain.
            if profile.reliable_fallback_mode != link.profile.reliable_fallback_mode {
                let barrier = link.ordered_tail_at.max(link.gameplay_tail_at);
                link.ordered_tail_at = barrier;
                link.gameplay_tail_at = barrier;
            }
            link.profile = profile;
            if capabilities_changed || limits != link.limits {
                link.limits = limits;
                link.limits.revision = link.limits.revision.saturating_add(1);
                Some(link.limits)
            } else {
                None
            }
        };
        if let Some(limits) = updated_limits {
            let seq = w.next_seq();
            w.push_event(
                driver.endpoint_id,
                ScheduledEvent {
                    deliver_at: now,
                    seq,
                    event: TransportEvent::PayloadLimitsChanged { session, limits },
                    payload_bytes: 0,
                    sender: None,
                },
            );
        }
        true
    }
}

/// Endpoint handle implementing `reelback-core`'s Sans-IO [`TransportDriver`].
#[derive(Debug, Clone)]
pub struct SimDriver {
    endpoint_id: EndpointKey,
    // This token is shared only by clones of this driver, never by the network.
    owners: Rc<()>,
    world: Rc<RefCell<SimWorld>>,
}

impl SimDriver {
    /// Returns this endpoint's numeric index within its [`SimNetwork`].
    #[inline]
    #[must_use]
    pub const fn endpoint_id(&self) -> usize {
        self.endpoint_id.index
    }
    /// Generation of this slot, incremented on every reuse.
    pub const fn endpoint_generation(&self) -> u32 {
        self.endpoint_id.generation
    }
}

impl Drop for SimDriver {
    fn drop(&mut self) {
        if Rc::strong_count(&self.owners) == 1
            && let Ok(mut world) = self.world.try_borrow_mut()
        {
            world.retire(self.endpoint_id);
        }
    }
}
impl TransportDriver for SimDriver {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let mut w = self.world.borrow_mut();
        if now > w.now {
            w.now = now;
        }

        let Some(ep) = w.endpoint_mut(self.endpoint_id) else {
            return PollOutcome::default();
        };
        // Partition in place so future packets do not enter the sort on every tick.
        let mut due = core::mem::take(&mut ep.due);
        let mut next_wakeup: Option<Timestamp> = None;
        let mut i = 0;
        while let Some(ev) = ep.inbox.get(i) {
            if ev.deliver_at <= now {
                due.push(ep.inbox.swap_remove(i));
            } else {
                next_wakeup = Some(next_wakeup.map_or(ev.deliver_at, |t| t.min(ev.deliver_at)));
                i += 1;
            }
        }
        due.sort_unstable_by_key(|e| (e.deliver_at, e.seq));
        let mut tracker = PollBudgetTracker::new(budget);
        let mut blocked = BTreeSet::new();
        for ev in due.drain(..) {
            let session = ev.event.session_id();
            let stale = match w
                .endpoint(self.endpoint_id)
                .and_then(|ep| ep.links.get(&session))
            {
                Some(link) => !link.phase.accepts(&ev.event),
                // A retired, unseen link can still own a pre-registered mux route.
                None => !matches!(ev.event, TransportEvent::Disconnected { .. }),
            };
            if !stale
                && (blocked.contains(&session)
                    || tracker.try_consume(ev.payload_bytes) != PollBudgetDecision::Accept)
            {
                blocked.insert(session);
                w.push_event(self.endpoint_id, ev);
                continue;
            }

            w.release(&ev, !stale);
            if stale {
                continue;
            }
            if let Some(ep) = w.endpoint_mut(self.endpoint_id)
                && let Some(link) = ep.links.get_mut(&session)
            {
                match &ev.event {
                    TransportEvent::Message(_) => {
                        link.rx_bytes = link.rx_bytes.saturating_add(ev.payload_bytes as u64)
                    }
                    TransportEvent::Disconnected { .. } => {
                        link.close();
                        link.phase = Phase::TerminalDelivered;
                        if link.drained() {
                            ep.links.remove(&session);
                        }
                    }
                    _ => {}
                }
            }
            events.push(ev.event);
        }

        if let Some(ep) = w.endpoint_mut(self.endpoint_id) {
            ep.due = due;
        }
        PollOutcome {
            next_wakeup,
            has_pending_work: !blocked.is_empty(),
            blocked_event_min_bytes: tracker.blocked_event_min_bytes(),
        }
    }

    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        let mut w = self.world.borrow_mut();
        w.now = w.now.max(now);
        let Some(ep) = w.endpoint_mut(self.endpoint_id) else {
            return Err(RejectedMessage {
                message,
                error: SendError::Closed,
            });
        };
        let Some(link) = ep.links.get_mut(&session) else {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        };
        if !link.phase.connected() {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        }

        if let Err(error) = link.limits.check_outbound(&message) {
            return Err(RejectedMessage { error, message });
        }
        let actual = message.payload.len();
        if message.lane.is_unreliable() && message.is_expired(now) {
            link.application_drops = link.application_drops.saturating_add(1);
            return Ok(());
        }
        let mut queued = link.total_queued_bytes();
        // WebSocket / TCP ReliableFallback backpressure: drop ONLY replaceable snapshots!
        if link.profile.reliable_fallback_mode
            && message.is_replaceable()
            && queued >= link.profile.ws_backpressure_bytes
        {
            link.application_drops = link.application_drops.saturating_add(1);
            return Ok(());
        }

        // Latest-wins shedding under queue saturation: check O(1) headroom first so normal
        // non-saturated sends never scan `pending_outbound`; only when room is needed, verify
        // O(1) per-lane `UnreliableLatest` counters BEFORE evicting so rejected `WouldBlock`
        // sends stay strictly atomic.
        let in_flight_msgs: usize = link.in_flight_messages.iter().sum();
        let total_msgs = link.pending_outbound.len() + in_flight_msgs;
        let needs_room_now = total_msgs >= MAX_QUEUED_MESSAGES
            || actual > link.profile.max_send_queue_bytes.saturating_sub(queued);
        if needs_room_now && link.profile.bandwidth_bytes_per_sec != Some(0) {
            let latest_idx = Lane::UnreliableLatest.index();
            let replaceable_msgs = link.pending_messages.get(latest_idx).copied().unwrap_or(0);
            let replaceable_bytes = link.pending_bytes.get(latest_idx).copied().unwrap_or(0);
            let non_replaceable_msgs = total_msgs.saturating_sub(replaceable_msgs);
            let non_replaceable_bytes = queued.saturating_sub(replaceable_bytes);
            let can_fit_after_eviction = replaceable_msgs > 0
                && non_replaceable_msgs < MAX_QUEUED_MESSAGES
                && actual
                    <= link
                        .profile
                        .max_send_queue_bytes
                        .saturating_sub(non_replaceable_bytes);

            if can_fit_after_eviction {
                let needs_room = |link: &LinkState, queued: usize| {
                    link.pending_outbound.len() + in_flight_msgs >= MAX_QUEUED_MESSAGES
                        || actual > link.profile.max_send_queue_bytes.saturating_sub(queued)
                };
                while needs_room(link, queued) {
                    let Some(pos) = link
                        .pending_outbound
                        .iter()
                        .position(|m| m.is_replaceable())
                    else {
                        break;
                    };
                    let dropped = link.pending_outbound.remove(pos);
                    let dlen = dropped.payload.len();
                    let dlane = dropped.lane.index();
                    if let Some(c) = link.pending_messages.get_mut(dlane) {
                        *c = c.saturating_sub(1);
                    }
                    if let Some(b) = link.pending_bytes.get_mut(dlane) {
                        *b = b.saturating_sub(dlen);
                    }
                    link.application_drops = link.application_drops.saturating_add(1);
                    queued = link.total_queued_bytes();
                }
            }
        }

        if link.profile.bandwidth_bytes_per_sec == Some(0)
            || link.pending_outbound.len() + link.in_flight_messages.iter().sum::<usize>()
                >= MAX_QUEUED_MESSAGES
            || actual > link.profile.max_send_queue_bytes.saturating_sub(queued)
        {
            if message.is_replaceable() && link.profile.bandwidth_bytes_per_sec != Some(0) {
                link.application_drops = link.application_drops.saturating_add(1);
                return Ok(());
            }
            return Err(RejectedMessage {
                message,
                error: SendError::WouldBlock,
            });
        }

        let lane = message.lane.index();
        if let Some(count) = link.pending_messages.get_mut(lane) {
            *count += 1;
        }
        if let Some(bytes) = link.pending_bytes.get_mut(lane) {
            *bytes += actual;
        }
        link.pending_outbound.push(message);
        Ok(())
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        let w = self.world.borrow();
        let ep = w.endpoint(self.endpoint_id)?;
        let link = ep.links.get(&session)?;
        if link.phase.connected() {
            Some(link.profile.capabilities())
        } else {
            None
        }
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        let w = self.world.borrow();
        let ep = w.endpoint(self.endpoint_id)?;
        let link = ep.links.get(&session)?;
        if link.phase.connected() {
            Some(link.limits)
        } else {
            None
        }
    }

    fn telemetry(&self, session: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        let w = self.world.borrow();
        let ep = w.endpoint(self.endpoint_id)?;
        let link = ep.links.get(&session)?;
        if !link.phase.connected() {
            return None;
        }
        let mut lanes = [LaneTelemetry::default(); Lane::COUNT];
        for (idx, lane_t) in lanes.iter_mut().enumerate() {
            let inflight_m = link.in_flight_messages.get(idx).copied().unwrap_or(0);
            let inflight_b = link.in_flight_bytes.get(idx).copied().unwrap_or(0);
            lane_t.queued_messages =
                inflight_m + link.pending_messages.get(idx).copied().unwrap_or(0);
            lane_t.queued_bytes = inflight_b + link.pending_bytes.get(idx).copied().unwrap_or(0);
            lane_t.unacked_bytes = Some(inflight_b);
            // Zero Double-ARQ Gate: smart transports never perform software-layer retransmissions.
            lane_t.software_retransmits = 0;
        }
        Some(TransportTelemetry {
            sampled_at: now,
            smoothed_rtt_us: Some(link.profile.one_way_latency_us.saturating_mul(2)),
            jitter_us: Some(link.profile.jitter_us),
            packet_loss_ppm: link.loss.ppm(),
            max_consecutive_lost_run: link.lost_tracker.max_consecutive_lost_run(),
            tx_bytes: link.tx_bytes,
            rx_bytes: link.rx_bytes,
            application_drops: link.application_drops,
            estimated_bandwidth_bps: link
                .profile
                .bandwidth_bytes_per_sec
                .map(|b| b.saturating_mul(8)),
            acked_bandwidth_bps: link.acked_bandwidth_bps(now),
            queue_delay_us: Some(link.bandwidth_free_at.saturating_sub(now)),
            lanes,
        })
    }

    fn flush(&mut self, now: Timestamp) {
        let mut w = self.world.borrow_mut();
        if now > w.now {
            w.now = now;
        }

        let now = w.now;
        let mut to_deliver = core::mem::take(&mut w.scheduled);
        let mut rng = w.rng;
        let Some(ep) = w.endpoint_mut(self.endpoint_id) else {
            return;
        };
        for (&sess, link) in &mut ep.links {
            if link.profile.bandwidth_bytes_per_sec == Some(0) {
                continue;
            }
            let mut outbound = core::mem::take(&mut link.pending_outbound);
            link.pending_messages = [0; Lane::COUNT];
            link.pending_bytes = [0; Lane::COUNT];
            for msg in outbound.drain(..) {
                // Expire past-deadline UnreliableFast datagrams before sending.
                if msg.lane.is_unreliable() && msg.is_expired(now) {
                    link.application_drops = link.application_drops.saturating_add(1);
                    continue;
                }

                let payload_len = msg.payload.len();
                link.tx_bytes = link.tx_bytes.saturating_add(payload_len as u64);

                let depart = link.departure(now, payload_len);
                let lost = link.sample_loss(&mut rng);
                link.loss.record(lost);
                let mut delay = link.compute_base_delay_us(&mut rng);
                let datagram = !link.profile.reliable_fallback_mode && msg.lane.is_unreliable();
                if datagram {
                    link.lost_tracker.observe(!lost);
                    if lost {
                        continue;
                    }
                    if rng.chance_ppm(link.profile.reorder_ppm) {
                        delay = delay.saturating_add(link.profile.reorder_extra_delay_us);
                    }
                } else if lost {
                    delay = delay.saturating_add(
                        link.profile
                            .one_way_latency_us
                            .saturating_mul(2)
                            .max(10_000),
                    );
                }
                let mut at = depart.saturating_add_micros(delay);
                if link.profile.reliable_fallback_mode || msg.lane == Lane::ReliableOrdered {
                    at = at.max(link.ordered_tail_at);
                    link.ordered_tail_at = at;
                } else if msg.lane == Lane::ReliableOrderedGameplay {
                    at = at.max(link.gameplay_tail_at);
                    link.gameplay_tail_at = at;
                }
                if let Some(count) = link.in_flight_messages.get_mut(msg.lane.index()) {
                    *count += 1;
                }
                if let Some(bytes) = link.in_flight_bytes.get_mut(msg.lane.index()) {
                    *bytes += payload_len;
                }
                let duplicate = (datagram
                    && rng.chance_ppm(link.profile.duplicate_ppm)
                    && link.reserve_duplicate(payload_len))
                .then(|| {
                    (
                        at.saturating_add_micros(1000),
                        msg.payload.clone(),
                        Charge::Duplicate,
                    )
                });
                let original = (at, msg.payload, Charge::Original(msg.lane));
                for (deliver_at, payload, charge) in core::iter::once(original).chain(duplicate) {
                    to_deliver.push((
                        link.peer_endpoint,
                        ScheduledEvent {
                            deliver_at,
                            seq: 0,
                            event: TransportEvent::Message(InboundMessage {
                                session: link.peer_session,
                                lane: msg.lane,
                                received_at: deliver_at,
                                payload,
                            }),
                            payload_bytes: payload_len,
                            sender: Some(Sender {
                                endpoint: self.endpoint_id,
                                session: sess,
                                charge,
                            }),
                        },
                    ));
                }
            }
            link.pending_outbound = outbound;
        }

        w.rng = rng;
        for (target_ep, mut ev) in to_deliver.drain(..) {
            ev.seq = w.next_seq();
            w.push_event(target_ep, ev);
        }
        w.scheduled = to_deliver;
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        self.close(session, reason, false);
    }

    fn close_all_sessions(&mut self, reason: DisconnectReason) {
        let sessions: Vec<SessionId> = {
            let w = self.world.borrow();
            w.endpoint(self.endpoint_id)
                .map(|ep| {
                    ep.links
                        .iter()
                        .filter(|(_, l)| l.phase.connected())
                        .map(|(&sid, _)| sid)
                        .collect()
                })
                .unwrap_or_default()
        };
        for sid in sessions {
            self.close(sid, reason, false);
        }
    }
}
impl SimDriver {
    /// Immediately discard unreceived traffic and close both directions.
    pub fn abort_disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        self.close(session, reason, true);
    }
    fn close(&mut self, session: SessionId, reason: DisconnectReason, abort: bool) {
        let mut w = self.world.borrow_mut();
        let now = w.now;
        let peer_info = {
            let Some(ep) = w.endpoint_mut(self.endpoint_id) else {
                return;
            };
            let Some(link) = ep.links.get_mut(&session) else {
                return;
            };
            if !link.phase.connected() {
                return;
            }
            if link.phase == Phase::RemoteClosing {
                // Replace a remote close still in transit with this immediate local close.
                ep.inbox.retain(|ev| {
                    !matches!(ev.event, TransportEvent::Disconnected { session: s, .. } if s == session)
                });
            }
            link.close();
            (
                link.peer_endpoint,
                link.peer_session,
                if abort {
                    now
                } else {
                    now.saturating_add_micros(link.profile.one_way_latency_us)
                        .max(link.ordered_tail_at)
                        .max(link.gameplay_tail_at)
                },
            )
        };

        if abort {
            w.discard_session(self.endpoint_id, session);
        }
        let seq_local = w.next_seq();
        w.push_event(
            self.endpoint_id,
            ScheduledEvent {
                deliver_at: now,
                seq: seq_local,
                event: TransportEvent::Disconnected { session, reason },
                payload_bytes: 0,
                sender: None,
            },
        );

        let (peer_ep, peer_sess, remote_at) = peer_info;
        // A graceful remote close becomes visible only when the peer polls its terminal event.
        let Some(peer) = w
            .endpoint_mut(peer_ep)
            .and_then(|ep| ep.links.get_mut(&peer_sess))
        else {
            return;
        };
        if peer.phase != Phase::Open {
            return;
        }
        if abort {
            peer.close();
            w.discard_session(peer_ep, peer_sess);
        } else {
            peer.phase = Phase::RemoteClosing;
        }
        let remote_reason = match reason {
            DisconnectReason::LocalClose(code) => DisconnectReason::RemoteClose(code),
            other => other,
        };
        let seq_remote = w.next_seq();
        w.push_event(
            peer_ep,
            ScheduledEvent {
                deliver_at: remote_at,
                seq: seq_remote,
                event: TransportEvent::Disconnected {
                    session: peer_sess,
                    reason: remote_reason,
                },
                payload_bytes: 0,
                sender: None,
            },
        );
    }
}

#[cfg(test)]
#[path = "endpoint_tests.rs"]
mod tests;

/// Compact sliding-window tracker for `Longest Consecutive Lost Packet Run`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LostRunTracker {
    window: u64,
    current_run: u16,
    max_run: u16,
}

impl Default for LostRunTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl LostRunTracker {
    /// Creates an empty tracker covering a 64-packet sliding window.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            window: 0,
            current_run: 0,
            max_run: 0,
        }
    }

    /// Records whether the latest observed packet was delivered (`true`) or lost (`false`).
    pub fn observe(&mut self, delivered: bool) {
        self.window = (self.window << 1) | u64::from(!delivered);
        if delivered {
            self.current_run = 0;
        } else {
            self.current_run = self.current_run.saturating_add(1);
        }
        self.max_run = Self::compute_max_run(self.window);
    }

    /// Longest consecutive lost-packet streak within the recent 64-packet window.
    #[inline]
    #[must_use]
    pub const fn max_consecutive_lost_run(&self) -> u16 {
        self.max_run
    }

    /// Current active consecutive loss streak.
    #[inline]
    #[must_use]
    pub const fn current_lost_run(&self) -> u16 {
        self.current_run
    }

    const fn compute_max_run(mut losses: u64) -> u16 {
        let mut run = 0;
        while losses != 0 {
            losses &= losses << 1;
            run += 1;
        }
        run
    }
}

#[derive(Debug, Clone)]
struct QueuedPacket {
    deliver_at: Timestamp,
    seq: u64,
    payload: Vec<u8>,
}

/// Deterministic `#![no_std]` raw-datagram network conditioner reusing [`LinkProfile`] and
/// [`SplitMix64`].
///
/// Designed for testing Sans-IO raw-datagram transports (`reelback-udp`, `reelback-webrtc`) under
/// reproducible latency, jitter, Gilbert-Elliott burst loss, bandwidth serialization, reordering,
/// duplication, and MTU ceilings.
#[derive(Debug, Clone)]
pub struct SimPacketLink {
    rng: SplitMix64,
    profile: LinkProfile,
    in_burst_loss: bool,
    bandwidth_free_at: Timestamp,
    serialization_remainder: u128,
    next_seq: u64,
    dropped: u64,
    loss: LossWindow,
    in_flight: Vec<QueuedPacket>,
    in_flight_bytes: usize,
}

impl SimPacketLink {
    /// Creates a deterministic raw-datagram link seeded by `seed`.
    #[must_use]
    pub const fn new(seed: u64, profile: LinkProfile) -> Self {
        Self {
            rng: SplitMix64::new(seed),
            profile,
            in_burst_loss: false,
            bandwidth_free_at: Timestamp::ZERO,
            serialization_remainder: 0,
            next_seq: 1,
            dropped: 0,
            loss: LossWindow {
                lost: 0,
                samples: 0,
            },
            in_flight: Vec::new(),
            in_flight_bytes: 0,
        }
    }

    /// Returns the currently active [`LinkProfile`].
    #[inline]
    #[must_use]
    pub const fn profile(&self) -> LinkProfile {
        self.profile
    }

    /// Replaces the active impairment profile mid-simulation.
    pub fn set_profile(&mut self, profile: LinkProfile) {
        if profile.bandwidth_bytes_per_sec != self.profile.bandwidth_bytes_per_sec {
            self.serialization_remainder = 0;
        }
        if profile.random_loss_ppm != self.profile.random_loss_ppm
            || profile.burst_enter_ppm != self.profile.burst_enter_ppm
            || profile.burst_exit_ppm != self.profile.burst_exit_ppm
            || profile.burst_loss_ppm != self.profile.burst_loss_ppm
        {
            self.in_burst_loss = false;
        }
        self.profile = profile;
    }

    /// Submits one raw datagram at `now`, returning `true` if queued for delivery or `false` if
    /// dropped by MTU, zero bandwidth, queue limit, or simulated packet loss.
    pub fn send(&mut self, datagram: Vec<u8>, now: Timestamp) -> bool {
        let len = datagram.len();
        if self.profile.bandwidth_bytes_per_sec == Some(0)
            || self.profile.max_unreliable_payload == 0
            || len > self.profile.max_unreliable_payload
            || self.in_flight.len() >= MAX_QUEUED_MESSAGES
            || len
                > self
                    .profile
                    .max_send_queue_bytes
                    .saturating_sub(self.in_flight_bytes)
        {
            self.dropped = self.dropped.saturating_add(1);
            self.loss.record(true);
            return false;
        }
        if self.bandwidth_free_at < now {
            self.bandwidth_free_at = now;
            self.serialization_remainder = 0;
        }
        if let Some(rate) = self
            .profile
            .bandwidth_bytes_per_sec
            .and_then(core::num::NonZeroU64::new)
        {
            let numerator = (len as u128) * 1_000_000 + self.serialization_remainder;
            let rate_u128 = u128::from(rate.get());
            self.serialization_remainder = numerator % rate_u128;
            let micros = (numerator / rate_u128).min(u128::from(u64::MAX)) as u64;
            self.bandwidth_free_at = self.bandwidth_free_at.saturating_add_micros(micros);
        }
        let depart = self.bandwidth_free_at;

        if self.in_burst_loss {
            if self.rng.chance_ppm(self.profile.burst_exit_ppm) {
                self.in_burst_loss = false;
            }
        } else if self.rng.chance_ppm(self.profile.burst_enter_ppm) {
            self.in_burst_loss = true;
        }
        let lost = if self.in_burst_loss {
            self.rng.chance_ppm(self.profile.burst_loss_ppm)
        } else {
            self.rng.chance_ppm(self.profile.random_loss_ppm)
        };
        self.loss.record(lost);
        if lost {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }

        let j = self.profile.jitter_us;
        let mut delay = if j == 0 {
            self.profile.one_way_latency_us
        } else {
            let offset = self.rng.range_inclusive(j.saturating_mul(2));
            self.profile
                .one_way_latency_us
                .saturating_add(offset)
                .saturating_sub(j)
        };
        if self.rng.chance_ppm(self.profile.reorder_ppm) {
            delay = delay.saturating_add(self.profile.reorder_extra_delay_us);
        }
        let deliver_at = depart.saturating_add_micros(delay);
        let duplicate = self.rng.chance_ppm(self.profile.duplicate_ppm)
            && self.in_flight.len() + 1 < MAX_QUEUED_MESSAGES
            && len.saturating_mul(2)
                <= self
                    .profile
                    .max_send_queue_bytes
                    .saturating_sub(self.in_flight_bytes);
        if duplicate {
            let dup_seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            self.in_flight_bytes = self.in_flight_bytes.saturating_add(len);
            self.in_flight.push(QueuedPacket {
                deliver_at: deliver_at.saturating_add_micros(1_000),
                seq: dup_seq,
                payload: datagram.clone(),
            });
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.in_flight_bytes = self.in_flight_bytes.saturating_add(len);
        self.in_flight.push(QueuedPacket {
            deliver_at,
            seq,
            payload: datagram,
        });
        true
    }

    /// Drains all datagrams whose delivery time is `<= now` in deterministic `(deliver_at, seq)`
    /// order into `out`, returning the number of delivered datagrams.
    pub fn poll_delivered(&mut self, now: Timestamp, out: &mut Vec<Vec<u8>>) -> usize {
        let mut due = Vec::new();
        let mut i = 0;
        while let Some(pkt) = self.in_flight.get(i) {
            if pkt.deliver_at <= now {
                let removed = self.in_flight.swap_remove(i);
                self.in_flight_bytes = self.in_flight_bytes.saturating_sub(removed.payload.len());
                due.push(removed);
            } else {
                i += 1;
            }
        }
        due.sort_unstable_by_key(|p| (p.deliver_at, p.seq));
        let count = due.len();
        out.extend(due.into_iter().map(|p| p.payload));
        count
    }

    /// Earliest scheduled delivery timestamp among currently in-flight datagrams.
    #[must_use]
    pub fn next_delivery_time(&self) -> Option<Timestamp> {
        self.in_flight.iter().map(|p| p.deliver_at).min()
    }

    /// Number of datagrams currently in flight.
    #[inline]
    #[must_use]
    pub fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }

    /// Cumulative datagrams dropped by loss, MTU, or queue bounds.
    #[inline]
    #[must_use]
    pub const fn dropped_count(&self) -> u64 {
        self.dropped
    }

    /// Observed packet loss rate in parts-per-million across the rolling 128-packet window.
    #[inline]
    #[must_use]
    pub fn loss_ppm(&self) -> Option<u32> {
        self.loss.ppm()
    }
}
