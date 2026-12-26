//! Deterministic virtual-time network conditioner implementing `reelback-core`'s
//! [`TransportDriver`] for reproducible chaos, rollback, and backpressure testing.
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
//! let (s_sid, _) = net.connect_pair(&srv, &cli, LinkProfile::lan(), LinkProfile::lan());
//!
//! let mut evs = Vec::new();
//! srv.poll(Timestamp::ZERO, &mut evs, PollBudget::default());
//! cli.poll(Timestamp::ZERO, &mut evs, PollBudget::default());
//!
//! srv.try_send(s_sid, OutboundMessage::reliable_ordered(b"ping".to_vec())).unwrap();
//! srv.flush(Timestamp::from_millis(1));
//!
//! evs.clear();
//! cli.poll(Timestamp::from_millis(20), &mut evs, PollBudget::default());
//! assert!(evs.iter().any(|e| matches!(e, TransportEvent::Message(m) if m.payload == b"ping")));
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
    BulkCapability, DisconnectReason, InboundMessage, Lane, LaneTelemetry, LostRunTracker,
    OutboundMessage, PayloadLimits, PollBudget, PollOutcome, RejectedMessage, ReliabilityOwner,
    SendError, SessionId, Timestamp, TransportCapabilities, TransportDriver, TransportEvent,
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
    /// Probability of delaying a packet out-of-order on `Lane::UnreliableFast` (ppm).
    pub reorder_ppm: u32,
    /// Extra delay applied to reordered datagrams in microseconds.
    pub reorder_extra_delay_us: u64,
    /// Probability of duplicating a datagram on `Lane::UnreliableFast` (ppm).
    pub duplicate_ppm: u32,
    /// Optional bandwidth ceiling in bytes/second (models serialization queuing delay).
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
    /// `is_replaceable_snapshot` payloads while preserving player inputs and Lane 2 updates.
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
                reliability_owner: [
                    ReliabilityOwner::Native,
                    ReliabilityOwner::Native,
                    ReliabilityOwner::Native,
                ],
                max_reliable_message: self.effective_limit(self.max_reliable_message),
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
                reliability_owner: [
                    ReliabilityOwner::None,
                    ReliabilityOwner::Native,
                    ReliabilityOwner::Native,
                ],
                max_reliable_message: self.effective_limit(self.max_reliable_message),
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

#[derive(Debug, Clone)]
struct ScheduledEvent {
    deliver_at: Timestamp,
    seq: u64,
    event: TransportEvent,
    payload_bytes: usize,
    sender_endpoint: Option<usize>,
    sender_session: Option<SessionId>,
    sender_lane: Option<Lane>,
}

#[derive(Debug)]
struct LinkState {
    peer_endpoint: usize,
    peer_session: SessionId,
    profile: LinkProfile,
    limits: PayloadLimits,
    connected: bool,
    in_burst_loss: bool,
    bandwidth_free_at: Timestamp,
    ordered_tail_at: Timestamp,
    lost_tracker: LostRunTracker,
    tx_bytes: u64,
    rx_bytes: u64,
    application_drops: u64,
    in_flight_messages: [usize; 3],
    in_flight_bytes: [usize; 3],
    terminal_scheduled: bool,
    terminal_delivered: bool,
    pending_messages: [usize; 3],
    pending_bytes: [usize; 3],
    pending_outbound: Vec<OutboundMessage>,
}

impl LinkState {
    fn new(peer_endpoint: usize, peer_session: SessionId, profile: LinkProfile) -> Self {
        Self {
            peer_endpoint,
            peer_session,
            profile,
            limits: profile.payload_limits(0),
            connected: true,
            in_burst_loss: false,
            bandwidth_free_at: Timestamp::ZERO,
            ordered_tail_at: Timestamp::ZERO,
            lost_tracker: LostRunTracker::new(),
            tx_bytes: 0,
            rx_bytes: 0,
            application_drops: 0,
            in_flight_messages: [0; 3],
            in_flight_bytes: [0; 3],
            terminal_scheduled: false,
            terminal_delivered: false,
            pending_messages: [0; 3],
            pending_bytes: [0; 3],
            pending_outbound: Vec::new(),
        }
    }

    fn total_queued_bytes(&self) -> usize {
        self.pending_bytes
            .iter()
            .chain(&self.in_flight_bytes)
            .copied()
            .fold(0, usize::saturating_add)
    }
    fn close(&mut self) {
        self.connected = false;
        self.pending_outbound.clear();
        self.pending_messages = [0; 3];
        self.pending_bytes = [0; 3];
    }
    fn drained(&self) -> bool {
        self.terminal_delivered && self.in_flight_messages == [0; 3]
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

fn event_session(event: &TransportEvent) -> SessionId {
    match event {
        TransportEvent::Message(m) => m.session,
        TransportEvent::Connecting { session, .. }
        | TransportEvent::Connected { session, .. }
        | TransportEvent::Disconnected { session, .. }
        | TransportEvent::PayloadLimitsChanged { session, .. } => *session,
    }
}

#[derive(Debug)]
struct SimWorld {
    rng: SplitMix64,
    now: Timestamp,
    next_seq: u64,
    endpoints: Vec<EndpointState>,
    scheduled: Vec<(usize, ScheduledEvent)>,
}

impl SimWorld {
    fn new(seed: u64) -> Self {
        Self {
            rng: SplitMix64::new(seed),
            now: Timestamp::ZERO,
            next_seq: 1,
            endpoints: Vec::new(),
            scheduled: Vec::new(),
        }
    }

    fn next_seq(&mut self) -> u64 {
        let s = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        s
    }

    fn push_event(&mut self, target_ep: usize, ev: ScheduledEvent) {
        if let Some(ep) = self.endpoints.get_mut(target_ep) {
            ep.inbox.push(ev);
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
        let id = w.endpoints.len();
        w.endpoints.push(EndpointState::default());
        SimDriver {
            endpoint_id: id,
            world: Rc::clone(&self.world),
        }
    }

    /// Connects endpoints `a` and `b` immediately with directional impairment profiles,
    /// returning `(session_on_a, session_on_b)` and queuing `TransportEvent::Connected` on both.
    /// Invalid pairs return two reserved zero handles without changing either world.
    pub fn connect_pair(
        &self,
        a: &SimDriver,
        b: &SimDriver,
        ab: LinkProfile,
        ba: LinkProfile,
    ) -> (SessionId, SessionId) {
        self.try_connect_pair(a, b, ab, ba)
            .unwrap_or((SessionId::new(0, 0), SessionId::new(0, 0)))
    }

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
            .endpoints
            .get(a.endpoint_id)
            .ok_or(ConnectError::InvalidEndpoint)?;
        let eb = w
            .endpoints
            .get(b.endpoint_id)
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

        let link_a = LinkState::new(b.endpoint_id, sess_b, profile_a_to_b);
        let link_b = LinkState::new(a.endpoint_id, sess_a, profile_b_to_a);
        let caps_a = profile_a_to_b.capabilities();
        let limits_a = link_a.limits;
        let caps_b = profile_b_to_a.capabilities();
        let limits_b = link_b.limits;

        if let Some(ep) = w.endpoints.get_mut(a.endpoint_id) {
            ep.ids = ids_a;
            ep.links.insert(sess_a, link_a);
        }
        if let Some(ep) = w.endpoints.get_mut(b.endpoint_id) {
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
                sender_endpoint: None,
                sender_session: None,
                sender_lane: None,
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
                sender_endpoint: None,
                sender_session: None,
                sender_lane: None,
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
            .endpoints
            .get(driver.endpoint_id)?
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
            let Some(ep) = w.endpoints.get_mut(driver.endpoint_id) else {
                return false;
            };
            let Some(link) = ep.links.get_mut(&session) else {
                return false;
            };
            if !link.connected {
                return false;
            }
            let limits = profile.payload_limits(link.limits.revision);
            let capabilities_changed = profile.capabilities() != link.profile.capabilities();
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
                    sender_endpoint: None,
                    sender_session: None,
                    sender_lane: None,
                },
            );
        }
        true
    }
}

/// Endpoint handle implementing `reelback-core`'s Sans-IO [`TransportDriver`].
#[derive(Debug, Clone)]
pub struct SimDriver {
    endpoint_id: usize,
    world: Rc<RefCell<SimWorld>>,
}

impl SimDriver {
    /// Returns this endpoint's numeric index within its [`SimNetwork`].
    #[inline]
    #[must_use]
    pub const fn endpoint_id(&self) -> usize {
        self.endpoint_id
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

        let Some(ep) = w.endpoints.get_mut(self.endpoint_id) else {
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
            let session = event_session(&ev.event);
            let stale = matches!(ev.event, TransportEvent::Message(_))
                && !w
                    .endpoints
                    .get(self.endpoint_id)
                    .and_then(|ep| ep.links.get(&session))
                    .is_some_and(|link| link.connected);
            if !stale
                && (blocked.contains(&session)
                    || tracker.try_consume(ev.payload_bytes) != PollBudgetDecision::Accept)
            {
                blocked.insert(session);
                next_wakeup = Some(now);
                w.push_event(self.endpoint_id, ev);
                continue;
            }

            // Always release sender in-flight accounting once an event reaches the receiver.
            if let (Some(src_ep), Some(src_sess), Some(lane)) =
                (ev.sender_endpoint, ev.sender_session, ev.sender_lane)
                && let Some(ep) = w.endpoints.get_mut(src_ep)
                && let Some(link) = ep.links.get_mut(&src_sess)
            {
                let li = lane.index();
                if let Some(cnt) = link.in_flight_messages.get_mut(li) {
                    *cnt = cnt.saturating_sub(1);
                }
                if let Some(b) = link.in_flight_bytes.get_mut(li) {
                    *b = b.saturating_sub(ev.payload_bytes);
                }
                if link.drained() {
                    ep.links.remove(&src_sess);
                }
            }
            if stale {
                continue;
            }
            if let Some(ep) = w.endpoints.get_mut(self.endpoint_id)
                && let Some(link) = ep.links.get_mut(&session)
            {
                match &ev.event {
                    TransportEvent::Message(_) => {
                        link.rx_bytes = link.rx_bytes.saturating_add(ev.payload_bytes as u64)
                    }
                    TransportEvent::Disconnected { .. } => {
                        link.close();
                        link.terminal_delivered = true;
                        if link.drained() {
                            ep.links.remove(&session);
                        }
                    }
                    _ => {}
                }
            }
            events.push(ev.event);
        }

        if let Some(ep) = w.endpoints.get_mut(self.endpoint_id) {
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
    ) -> Result<(), RejectedMessage> {
        let mut w = self.world.borrow_mut();
        let now = w.now;
        let Some(ep) = w.endpoints.get_mut(self.endpoint_id) else {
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
        if !link.connected {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        }

        // Enforce dynamic lane payload limits.
        let max_len = match message.lane {
            Lane::UnreliableFast => {
                if link.limits.max_unreliable_payload == 0 {
                    return Err(RejectedMessage {
                        message,
                        error: SendError::UnsupportedLane,
                    });
                }
                link.limits.max_unreliable_payload
            }
            _ => link.limits.max_reliable_message,
        };
        let actual = message.payload.len();
        if actual > max_len {
            return Err(RejectedMessage {
                message,
                error: SendError::TooLarge {
                    actual,
                    maximum: max_len,
                },
            });
        }

        if message.lane == Lane::UnreliableFast && message.is_expired(now) {
            link.application_drops = link.application_drops.saturating_add(1);
            return Ok(());
        }
        let queued = link.total_queued_bytes();
        // WebSocket / TCP ReliableFallback backpressure: drop ONLY Lane 0 replaceable snapshots!
        if link.profile.reliable_fallback_mode
            && message.lane == Lane::UnreliableFast
            && message.is_replaceable_snapshot
            && queued >= link.profile.ws_backpressure_bytes
        {
            link.application_drops = link.application_drops.saturating_add(1);
            return Ok(());
        }

        if link.pending_outbound.len() + link.in_flight_messages.iter().sum::<usize>()
            >= MAX_QUEUED_MESSAGES
            || actual > link.profile.max_send_queue_bytes.saturating_sub(queued)
        {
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
        let ep = w.endpoints.get(self.endpoint_id)?;
        let link = ep.links.get(&session)?;
        if link.connected {
            Some(link.profile.capabilities())
        } else {
            None
        }
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        let w = self.world.borrow();
        let ep = w.endpoints.get(self.endpoint_id)?;
        let link = ep.links.get(&session)?;
        if link.connected {
            Some(link.limits)
        } else {
            None
        }
    }

    fn telemetry(&self, session: SessionId) -> Option<TransportTelemetry> {
        let w = self.world.borrow();
        let ep = w.endpoints.get(self.endpoint_id)?;
        let link = ep.links.get(&session)?;
        let mut lanes = [LaneTelemetry::default(); 3];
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
            sampled_at: w.now,
            smoothed_rtt_us: Some(link.profile.one_way_latency_us.saturating_mul(2)),
            jitter_us: Some(link.profile.jitter_us),
            packet_loss_ppm: Some(link.profile.random_loss_ppm),
            max_consecutive_lost_run: link.lost_tracker.max_consecutive_lost_run(),
            tx_bytes: link.tx_bytes,
            rx_bytes: link.rx_bytes,
            application_drops: link.application_drops,
            lanes,
            ..TransportTelemetry::default()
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
        let Some(ep) = w.endpoints.get_mut(self.endpoint_id) else {
            return;
        };
        for (&sess, link) in &mut ep.links {
            let mut outbound = core::mem::take(&mut link.pending_outbound);
            link.pending_messages = [0; 3];
            link.pending_bytes = [0; 3];
            for msg in outbound.drain(..) {
                // Expire past-deadline UnreliableFast datagrams before sending.
                if msg.lane == Lane::UnreliableFast && msg.is_expired(now) {
                    link.application_drops = link.application_drops.saturating_add(1);
                    continue;
                }

                let payload_len = msg.payload.len();
                link.tx_bytes = link.tx_bytes.saturating_add(payload_len as u64);

                // Bandwidth serialization pacing.
                let mut depart = if link.bandwidth_free_at > now {
                    link.bandwidth_free_at
                } else {
                    now
                };
                if let Some(bps) = link.profile.bandwidth_bytes_per_sec
                    && bps > 0
                {
                    let ser_us = (payload_len as u64).saturating_mul(1_000_000) / bps;
                    depart = depart.saturating_add_micros(ser_us);
                    link.bandwidth_free_at = depart;
                }

                let lost = link.sample_loss(&mut rng);
                let mut delay_us = link.compute_base_delay_us(&mut rng);

                let is_reliable_stream = link.profile.reliable_fallback_mode
                    || matches!(msg.lane, Lane::ReliableBulk | Lane::ReliableOrdered);
                let is_strictly_ordered =
                    link.profile.reliable_fallback_mode || msg.lane == Lane::ReliableOrdered;

                if !is_reliable_stream {
                    // Lane::UnreliableFast datagram semantics.
                    link.lost_tracker.observe(!lost);
                    if lost {
                        continue;
                    }
                    if rng.chance_ppm(link.profile.reorder_ppm) {
                        delay_us = delay_us.saturating_add(link.profile.reorder_extra_delay_us);
                    }
                    let deliver_at = depart.saturating_add_micros(delay_us);
                    let li = msg.lane.index();

                    // Optional datagram duplication.
                    let duplicate = rng
                        .chance_ppm(link.profile.duplicate_ppm)
                        .then(|| (deliver_at.saturating_add_micros(1000), msg.payload.clone()));
                    for (copy_at, payload) in
                        core::iter::once((deliver_at, msg.payload)).chain(duplicate)
                    {
                        if let Some(cnt) = link.in_flight_messages.get_mut(li) {
                            *cnt = cnt.saturating_add(1);
                        }
                        if let Some(b) = link.in_flight_bytes.get_mut(li) {
                            *b = b.saturating_add(payload_len);
                        }
                        to_deliver.push((
                            link.peer_endpoint,
                            ScheduledEvent {
                                deliver_at: copy_at,
                                seq: 0,
                                event: TransportEvent::Message(InboundMessage {
                                    session: link.peer_session,
                                    lane: msg.lane,
                                    received_at: copy_at,
                                    payload,
                                }),
                                payload_bytes: payload_len,
                                sender_endpoint: Some(self.endpoint_id),
                                sender_session: Some(sess),
                                sender_lane: Some(msg.lane),
                            },
                        ));
                    }
                } else {
                    // Native-reliable delivery (QUIC stream / SCTP / TCP): simulated packet loss
                    // adds native protocol RTT retransmit delay (zero drops, zero software ARQ).
                    if lost {
                        let rtt_penalty = link
                            .profile
                            .one_way_latency_us
                            .saturating_mul(2)
                            .max(10_000);
                        delay_us = delay_us.saturating_add(rtt_penalty);
                    }
                    let mut deliver_at = depart.saturating_add_micros(delay_us);
                    if is_strictly_ordered {
                        if deliver_at < link.ordered_tail_at {
                            deliver_at = link.ordered_tail_at;
                        }
                        link.ordered_tail_at = deliver_at;
                    }
                    let li = msg.lane.index();
                    if let Some(cnt) = link.in_flight_messages.get_mut(li) {
                        *cnt = cnt.saturating_add(1);
                    }
                    if let Some(b) = link.in_flight_bytes.get_mut(li) {
                        *b = b.saturating_add(payload_len);
                    }
                    to_deliver.push((
                        link.peer_endpoint,
                        ScheduledEvent {
                            deliver_at,
                            seq: 0,
                            event: TransportEvent::Message(InboundMessage {
                                session: link.peer_session,
                                lane: msg.lane,
                                received_at: deliver_at,
                                payload: msg.payload,
                            }),
                            payload_bytes: payload_len,
                            sender_endpoint: Some(self.endpoint_id),
                            sender_session: Some(sess),
                            sender_lane: Some(msg.lane),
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
        let mut w = self.world.borrow_mut();
        let now = w.now;
        let peer_info = {
            let Some(ep) = w.endpoints.get_mut(self.endpoint_id) else {
                return;
            };
            let Some(link) = ep.links.get_mut(&session) else {
                return;
            };
            if !link.connected {
                return;
            }
            link.close();
            if link.terminal_scheduled {
                // Replace a remote close still in transit with this immediate local close.
                ep.inbox.retain(|ev| {
                    !matches!(ev.event, TransportEvent::Disconnected { session: s, .. } if s == session)
                });
            }
            link.terminal_scheduled = true;
            (
                link.peer_endpoint,
                link.peer_session,
                link.profile.one_way_latency_us,
            )
        };

        let seq_local = w.next_seq();
        w.push_event(
            self.endpoint_id,
            ScheduledEvent {
                deliver_at: now,
                seq: seq_local,
                event: TransportEvent::Disconnected { session, reason },
                payload_bytes: 0,
                sender_endpoint: None,
                sender_session: None,
                sender_lane: None,
            },
        );

        let (peer_ep, peer_sess, latency) = peer_info;
        // Preserve virtual-time causality: do NOT flip `peer_link.connected = false` early;
        // `SimDriver::poll` applies remote disconnect strictly when `Disconnected` arrives at `now + latency`!
        let Some(peer) = w
            .endpoints
            .get_mut(peer_ep)
            .and_then(|ep| ep.links.get_mut(&peer_sess))
        else {
            return;
        };
        if peer.terminal_scheduled {
            return;
        }
        peer.terminal_scheduled = true;
        let remote_reason = match reason {
            DisconnectReason::LocalClose(code) => DisconnectReason::RemoteClose(code),
            other => other,
        };
        let seq_remote = w.next_seq();
        w.push_event(
            peer_ep,
            ScheduledEvent {
                deliver_at: now.saturating_add_micros(latency),
                seq: seq_remote,
                event: TransportEvent::Disconnected {
                    session: peer_sess,
                    reason: remote_reason,
                },
                payload_bytes: 0,
                sender_endpoint: None,
                sender_session: None,
                sender_lane: None,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wrapping_ids_skip_live_slots_and_churn_reclaims_both_sides() {
        let net = SimNetwork::new(9);
        let mut a = net.create_endpoint();
        let mut b = net.create_endpoint();
        let p = LinkProfile::lan();
        let first = net.connect_pair(&a, &b, p, p);
        net.world.borrow_mut().endpoints[0].ids = SessionIdAllocator::with_start(u32::MAX, 7);
        let last = net.connect_pair(&a, &b, p, p);
        let wrapped = net.connect_pair(&a, &b, p, p);
        assert_eq!(last.0, SessionId::new(u32::MAX, 7));
        assert_eq!(wrapped.0, SessionId::new(2, 8));
        let mut events = Vec::new();
        for (sa, sb) in [first, last, wrapped] {
            a.try_send(sa, OutboundMessage::reliable_ordered(alloc::vec![1]))
                .unwrap();
            a.flush(Timestamp::ZERO);
            a.disconnect(sa, DisconnectReason::LocalClose(1));
            b.disconnect(sb, DisconnectReason::LocalClose(2));
        }
        for driver in [&mut a, &mut b] {
            let _ = driver.poll(
                Timestamp::from_millis(100),
                &mut events,
                PollBudget {
                    max_events: 20,
                    max_bytes: 0,
                },
            );
        }
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, TransportEvent::Disconnected { .. }))
                .count(),
            6
        );
        assert!(
            net.world
                .borrow()
                .endpoints
                .iter()
                .all(|ep| ep.links.is_empty() && ep.inbox.is_empty())
        );
    }

    #[test]
    fn zero_mtu_rejects_empty_fast_message_with_unsupported_lane() {
        let net = SimNetwork::new(42);
        let mut a = net.create_endpoint();
        let b = net.create_endpoint();
        let mut p = LinkProfile::lan();
        p.max_unreliable_payload = 0;
        let (sa, _sb) = net.connect_pair(&a, &b, p, p);
        let err = a
            .try_send(sa, OutboundMessage::fast_input(alloc::vec![], None))
            .unwrap_err();
        assert_eq!(err.error, SendError::UnsupportedLane);
    }
}
