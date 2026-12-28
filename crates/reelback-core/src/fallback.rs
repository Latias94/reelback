//! Ordered client transport selection and reconnect driven entirely by host time.
//! ```
//! use reelback_core::{
//!     CandidateSpec, DisconnectReason, FallbackStopReason,
//!     FallbackTransportDriver, PollBudget, ReconnectPolicy, Timestamp, TransportDriver,
//! };
//!
//! let candidates = vec![CandidateSpec::new("WebTransport", 1500), CandidateSpec::new("WebSocket", 3000)];
//! let mut attempts = Vec::new();
//! let mut driver = FallbackTransportDriver::new(candidates, ReconnectPolicy::default(), |index| {
//!     attempts.push(index);
//!     // Simulate the two dial results without opening sockets.
//!     match index {
//!         0 => Err(DisconnectReason::TimedOut),
//!         _ => Err(DisconnectReason::AuthRejected(409)),
//!     }
//! })?;
//! let mut events = Vec::new();
//! let _ = driver.poll(Timestamp::ZERO, &mut events, PollBudget::default());
//! assert_eq!(driver.stop_reason(),Some(FallbackStopReason::AuthRejected(409)));
//! assert_eq!(attempts, [0, 1]);
//! # Ok::<(), reelback_core::FallbackConfigError>(())
//! ```

use alloc::{boxed::Box, vec::Vec};
use core::fmt;

use crate::{
    DisconnectReason, OutboundMessage, PayloadLimits, PollBudget, PollOutcome, RejectedMessage,
    SendError, SessionId, SessionIdAllocator, Timestamp, TransportCapabilities, TransportDriver,
    TransportEvent, TransportTelemetry,
};

/// A candidate's position in the list is its priority and dial factory index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CandidateSpec {
    /// Host-provided transport name.
    pub label: &'static str,
    /// Maximum time allowed for one handshake in microseconds.
    pub connect_timeout_us: u64,
}

impl CandidateSpec {
    /// Create a candidate with a timeout in milliseconds.
    pub const fn new(label: &'static str, connect_timeout_ms: u64) -> Self {
        Self {
            label,
            connect_timeout_us: connect_timeout_ms.saturating_mul(1000),
        }
    }
}

/// Retry timing in microseconds. Each cycle begins at the first candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectPolicy {
    /// Base delay before the first retry.
    pub initial_backoff_us: u64,
    /// Hard cap including jitter.
    pub max_backoff_us: u64,
    /// Additional cycles after cycle zero. Some(0) still tries every candidate once,
    /// Some(5) permits six cycles in total, and None retries indefinitely.
    pub max_cycles: Option<u32>,
    /// Symmetric jitter amplitude in thousandths, validated in 0..=500.
    pub jitter_permille: u16,
    /// Deterministic initial state for SplitMix64.
    pub jitter_seed: u64,
    /// A connection lasting at least this long restores the entire retry budget.
    pub reset_cycle_after_connected_us: u64,
    /// Retry clean peer closes after connection establishment.
    pub retry_on_remote_close: bool,
}

impl ReconnectPolicy {
    /// Try the candidate list once, with no subsequent cycles.
    pub const fn no_reconnect() -> Self {
        Self {
            initial_backoff_us: 500_000,
            max_backoff_us: 15_000_000,
            max_cycles: Some(0),
            jitter_permille: 200,
            jitter_seed: 0x5245_454C_4241_434B,
            reset_cycle_after_connected_us: 10_000_000,
            retry_on_remote_close: false,
        }
    }
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            max_cycles: Some(5),
            ..Self::no_reconnect()
        }
    }
}

/// Invalid candidate list or retry policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackConfigError {
    /// At least one candidate is required.
    EmptyCandidates,
    /// A handshake needs a positive timeout.
    ZeroConnectTimeout {
        /// Zero-based index in the original candidate list.
        candidate_index: usize,
    },
    /// The base delay must be positive and at most the cap.
    InvalidBackoffBounds,
    /// Jitter exceeds 50 percent.
    InvalidJitterPermille,
}

impl fmt::Display for FallbackConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCandidates => f.write_str("at least one transport candidate is required"),
            Self::ZeroConnectTimeout { candidate_index } => {
                write!(f, "candidate {candidate_index} has zero connect timeout")
            }
            Self::InvalidBackoffBounds => f.write_str("backoff requires 0 < initial <= maximum"),
            Self::InvalidJitterPermille => f.write_str("jitter must be in 0..=500 per mille"),
        }
    }
}
impl core::error::Error for FallbackConfigError {}

/// Terminal outcome of a connection run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackStopReason {
    /// The host requested shutdown.
    LocalCancelled,
    /// Authentication failed with the given code. Never retry automatically.
    AuthRejected(u16),
    /// The peer closed an established connection and retries are disabled.
    RemoteClosed(u16),
    /// No further attempt is available.
    Exhausted,
}

enum FallbackState {
    Idle {
        index: usize,
    },
    Connecting {
        index: usize,
        deadline: Timestamp,
        expired_probes_left: usize,
        driver: Box<dyn TransportDriver>,
    },
    Connected {
        index: usize,
        since: Timestamp,
        inner: SessionId,
        external: SessionId,
        driver: Box<dyn TransportDriver>,
    },
    Backoff {
        until: Timestamp,
    },
    Stopped(FallbackStopReason),
}
use FallbackState::*;
/// Ordered client dialer. Dropping a child also retires its entire event stream.
pub struct FallbackTransportDriver<F> {
    candidates: Vec<CandidateSpec>,
    policy: ReconnectPolicy,
    dial: F,
    state: FallbackState,
    cycle: u32,
    rng: u64,
    session_ids: SessionIdAllocator,
    pending_lifecycle: Option<TransportEvent>,
    last_failure: Option<DisconnectReason>,
    scratch: Vec<TransportEvent>,
}
impl<F: FnMut(usize) -> Result<Box<dyn TransportDriver>, DisconnectReason>>
    FallbackTransportDriver<F>
{
    /// Validate the policy. Dialing starts on the first poll.
    pub fn new(
        candidates: Vec<CandidateSpec>,
        policy: ReconnectPolicy,
        dial: F,
    ) -> Result<Self, FallbackConfigError> {
        if candidates.is_empty() {
            return Err(FallbackConfigError::EmptyCandidates);
        }
        if let Some(candidate_index) = candidates.iter().position(|c| c.connect_timeout_us == 0) {
            return Err(FallbackConfigError::ZeroConnectTimeout { candidate_index });
        }
        if policy.max_cycles != Some(0)
            && (policy.initial_backoff_us == 0 || policy.max_backoff_us < policy.initial_backoff_us)
        {
            return Err(FallbackConfigError::InvalidBackoffBounds);
        }
        if policy.jitter_permille > 500 {
            return Err(FallbackConfigError::InvalidJitterPermille);
        }
        Ok(Self {
            candidates,
            policy,
            dial,
            state: Idle { index: 0 },
            cycle: 0,
            rng: policy.jitter_seed,
            session_ids: SessionIdAllocator::new(),
            pending_lifecycle: None,
            last_failure: None,
            scratch: Vec::new(),
        })
    }
    /// SplitMix64. Scale a signed per-mille offset in wide integers before applying the cap.
    fn delay(&mut self) -> u64 {
        self.rng = self.rng.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let spread = u64::from(self.policy.jitter_permille);
        let factor = 1000 - spread + z % (spread * 2 + 1);
        let cap = self.policy.max_backoff_us;
        let base = if self.cycle >= u64::BITS {
            cap
        } else {
            self.policy
                .initial_backoff_us
                .saturating_mul(1_u64 << self.cycle)
                .min(cap)
        };
        let jittered = u128::from(base) * u128::from(factor) / 1000;
        jittered.clamp(1, u128::from(cap)) as u64
    }
    /// Current child index and label, if dialing or connected.
    pub fn active_candidate(&self) -> Option<(usize, &'static str)> {
        let index = match self.state {
            Connecting { index, .. } | Connected { index, .. } => index,
            _ => return None,
        };
        Some((index, self.candidates.get(index)?.label))
    }
    /// Terminal policy decision, including failures before a child acquired a session.
    pub fn stop_reason(&self) -> Option<FallbackStopReason> {
        if let Stopped(reason) = self.state {
            Some(reason)
        } else {
            None
        }
    }

    /// Most recent failed attempt, including synchronous dial failures without a session ID.
    pub fn last_failure(&self) -> Option<DisconnectReason> {
        self.last_failure
    }
    /// Idempotently abort an idle, pending or active connection.
    pub fn cancel(&mut self) {
        self.close(DisconnectReason::LocalClose(0));
    }
    fn close(&mut self, reason: DisconnectReason) {
        if matches!(self.state, Stopped(_)) {
            return;
        }
        if let Connected {
            inner,
            external,
            driver,
            ..
        } = &mut self.state
        {
            driver.disconnect(*inner, reason);
            self.pending_lifecycle = Some(TransportEvent::Disconnected {
                session: *external,
                reason,
            });
        }
        self.state = Stopped(FallbackStopReason::LocalCancelled);
    }
    fn fail(
        &mut self,
        index: usize,
        reason: DisconnectReason,
        now: Timestamp,
        child: Option<SessionId>,
    ) {
        self.last_failure = Some(reason);
        let established = if let Connected {
            external, since, ..
        } = self.state
        {
            if now.saturating_sub(since) >= self.policy.reset_cycle_after_connected_us {
                self.cycle = 0;
            }
            self.pending_lifecycle = Some(TransportEvent::Disconnected {
                session: external,
                reason,
            });
            true
        } else {
            false
        };
        self.state = match reason {
            DisconnectReason::AuthRejected(code) => Stopped(FallbackStopReason::AuthRejected(code)),
            DisconnectReason::LocalClose(_) => Stopped(FallbackStopReason::LocalCancelled),
            DisconnectReason::RemoteClose(code)
                if established && !self.policy.retry_on_remote_close =>
            {
                Stopped(FallbackStopReason::RemoteClosed(code))
            }
            _ if !established && index + 1 < self.candidates.len() => Idle { index: index + 1 },
            _ if self.policy.max_cycles.is_some_and(|max| self.cycle >= max) => {
                Stopped(FallbackStopReason::Exhausted)
            }
            _ => {
                let until = now.saturating_add_micros(self.delay());
                self.cycle = self.cycle.saturating_add(1);
                if until <= now {
                    Stopped(FallbackStopReason::Exhausted)
                } else {
                    Backoff { until }
                }
            }
        };
        // Only forward a pre-handshake close when the child actually provided a handle.
        if !established && matches!(self.state, Stopped(_)) && child.is_some() {
            let session = self.session_ids.alloc();
            self.pending_lifecycle = Some(TransportEvent::Disconnected { session, reason });
        }
    }
    fn route(&self, id: SessionId) -> Option<(&dyn TransportDriver, SessionId)> {
        if let Connected {
            driver,
            inner,
            external,
            ..
        } = &self.state
            && *external == id
        {
            Some((driver.as_ref(), *inner))
        } else {
            None
        }
    }
    fn handle(
        &mut self,
        mut event: TransportEvent,
        now: Timestamp,
        out: &mut Vec<TransportEvent>,
    ) -> bool {
        if let TransportEvent::Disconnected { session, reason } = event {
            let index = match self.state {
                Connecting { index, .. } => index,
                Connected { inner, index, .. } if inner == session => index,
                _ => return false,
            };
            self.fail(index, reason, now, Some(session));
            return true;
        }
        match (&self.state, &mut event) {
            (Connecting { deadline, .. }, TransportEvent::Connected { session, .. })
                if now < *deadline =>
            {
                let Connecting { index, driver, .. } =
                    core::mem::replace(&mut self.state, Idle { index: 0 })
                else {
                    return false;
                };
                let external = self.session_ids.alloc();
                self.state = Connected {
                    index,
                    driver,
                    external,
                    inner: *session,
                    since: now,
                };
                *session = external;
            }
            (
                Connected {
                    inner, external, ..
                },
                TransportEvent::Message(m),
            ) if *inner == m.session => m.session = *external,
            (
                Connected {
                    inner, external, ..
                },
                TransportEvent::PayloadLimitsChanged { session, .. },
            ) if inner == session => *session = *external,
            _ => return false,
        }
        out.push(event);
        false
    }
}
impl<F: FnMut(usize) -> Result<Box<dyn TransportDriver>, DisconnectReason>> TransportDriver
    for FallbackTransportDriver<F>
{
    fn poll(
        &mut self,
        now: Timestamp,
        out: &mut Vec<TransportEvent>,
        mut remaining: PollBudget,
    ) -> PollOutcome {
        let original_max_bytes = remaining.max_bytes;
        loop {
            if self.pending_lifecycle.is_some() {
                if remaining.max_events == 0 {
                    return PollOutcome {
                        has_pending_work: true,
                        ..Default::default()
                    };
                }
                if let Some(event) = self.pending_lifecycle.take() {
                    out.push(event);
                    remaining.max_events -= 1;
                }
            }
            let (driver, probe) = match &mut self.state {
                Stopped(_) => return PollOutcome::default(),
                Backoff { until } if now < *until => {
                    return PollOutcome {
                        next_wakeup: Some(*until),
                        ..Default::default()
                    };
                }
                Backoff { .. } => {
                    self.state = Idle { index: 0 };
                    continue;
                }
                Idle { index } => {
                    let index = *index;
                    let Some(candidate) = self.candidates.get(index) else {
                        return PollOutcome::default();
                    };
                    match (self.dial)(index) {
                        Ok(driver) => {
                            self.state = Connecting {
                                index,
                                driver,
                                deadline: now.saturating_add_micros(candidate.connect_timeout_us),
                                expired_probes_left: 64,
                            }
                        }
                        Err(reason) => self.fail(index, reason, now, None),
                    }
                    continue;
                }
                Connecting {
                    driver,
                    deadline,
                    expired_probes_left,
                    ..
                } => (driver, (now >= *deadline).then_some(expired_probes_left)),
                Connected { driver, .. } => (driver, None),
            };
            // A queued rejection can follow a late handshake and arbitrary payloads.
            let budget = if let Some(&left) = probe.as_deref() {
                PollBudget {
                    max_events: left,
                    max_bytes: usize::MAX,
                }
            } else {
                remaining
            };
            let mut scratch = core::mem::take(&mut self.scratch);
            let mut outcome = driver.poll(now, &mut scratch, budget);
            // Probe once per poll. Pending I/O alone cannot extend the deadline.
            if let Some(left) = probe {
                *left = left.saturating_sub(scratch.len());
            }
            let made_progress = !scratch.is_empty();
            let mut retired = false;
            for event in scratch.drain(..) {
                let bytes = event.budget_bytes();
                let before = out.len();
                if self.handle(event, now, out) {
                    retired = true;
                    break;
                }
                if out.len() > before {
                    remaining.max_events = remaining.max_events.saturating_sub(1);
                    remaining.max_bytes = remaining.max_bytes.saturating_sub(bytes);
                }
            }
            self.scratch = scratch;
            if retired {
                continue;
            }
            if let Connecting {
                index,
                deadline,
                expired_probes_left,
                ..
            } = self.state
            {
                if now >= deadline {
                    if made_progress && outcome.has_pending_work && expired_probes_left > 0 {
                        return PollOutcome {
                            has_pending_work: true,
                            ..Default::default()
                        };
                    }
                    self.fail(index, DisconnectReason::TimedOut, now, None);
                    continue;
                }
                outcome.next_wakeup = Some(
                    outcome
                        .next_wakeup
                        .map_or(deadline, |wake| wake.min(deadline)),
                );
            }
            outcome.blocked_event_min_bytes = outcome
                .blocked_event_min_bytes
                .filter(|&n| n > original_max_bytes);
            return outcome;
        }
    }
    fn try_send(
        &mut self,
        id: SessionId,
        msg: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        if let Connected {
            driver,
            inner,
            external,
            ..
        } = &mut self.state
            && id == *external
        {
            return driver.try_send(*inner, msg, now);
        }
        Err(RejectedMessage {
            message: msg,
            error: SendError::NotConnected,
        })
    }
    fn capabilities(&self, id: SessionId) -> Option<TransportCapabilities> {
        let (d, s) = self.route(id)?;
        d.capabilities(s)
    }
    fn payload_limits(&self, id: SessionId) -> Option<PayloadLimits> {
        let (d, s) = self.route(id)?;
        d.payload_limits(s)
    }
    fn telemetry(&self, id: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        let (d, s) = self.route(id)?;
        d.telemetry(s, now)
    }
    fn flush(&mut self, now: Timestamp) {
        if let Connecting { driver, .. } | Connected { driver, .. } = &mut self.state {
            driver.flush(now);
        }
    }
    fn disconnect(&mut self, id: SessionId, reason: DisconnectReason) {
        if self.route(id).is_some() {
            self.close(reason);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ClientRoom, ClientRoomConfig, ClientRoomEvent, InMemoryConfig, InMemoryServerDriver,
        PeerStage, SequentialAuthHook, ServerRoom, ServerRoomConfig, wire::SchemaTable,
    };
    use alloc::vec;
    use core::cell::Cell;

    const FAULT: DisconnectReason = DisconnectReason::TransportFault(99);
    const UDP: CandidateSpec = CandidateSpec::new("udp", 2000);
    const WT: CandidateSpec = CandidateSpec::new("wt", 2000);
    const WS: CandidateSpec = CandidateSpec::new("ws", 3000);

    #[test]
    fn validates_candidates_and_enabled_policy() {
        let default = ReconnectPolicy::default();
        let check = |list, policy| FallbackTransportDriver::new(list, policy, |_| Err(FAULT)).err();
        assert_eq!(
            check(vec![], default),
            Some(FallbackConfigError::EmptyCandidates)
        );
        assert_eq!(
            check(vec![UDP, CandidateSpec::new("bad", 0)], default),
            Some(FallbackConfigError::ZeroConnectTimeout { candidate_index: 1 })
        );
        for initial_backoff_us in [0, default.max_backoff_us + 1] {
            assert_eq!(
                check(
                    vec![UDP],
                    ReconnectPolicy {
                        initial_backoff_us,
                        ..default
                    }
                ),
                Some(FallbackConfigError::InvalidBackoffBounds)
            );
        }
        assert_eq!(
            check(
                vec![UDP],
                ReconnectPolicy {
                    initial_backoff_us: 0,
                    ..ReconnectPolicy::no_reconnect()
                }
            ),
            None
        );
        assert_eq!(
            check(
                vec![UDP],
                ReconnectPolicy {
                    jitter_permille: 501,
                    ..default
                }
            ),
            Some(FallbackConfigError::InvalidJitterPermille)
        );
    }

    #[test]
    fn room_receives_handshake_rejection_without_trying_the_open_route()
    -> Result<(), FallbackConfigError> {
        struct Reject;
        impl crate::AuthHook for Reject {
            fn authenticate(&mut self, _: &[u8]) -> Result<crate::PeerId, u16> {
                Err(401)
            }
        }
        let mut rejected = InMemoryServerDriver::new(InMemoryConfig::default(), Reject);
        let conn = rejected.connector();
        let open =
            InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
        let dials = Cell::new(0);
        let driver =
            FallbackTransportDriver::new(vec![WT, WS], ReconnectPolicy::default(), |index| {
                dials.set(dials.get() + 1);
                let server = if index == 0 {
                    conn.clone()
                } else {
                    open.connector()
                };
                Ok(Box::new(server.connect_local_client(vec![])))
            })?;
        let mut room = ClientRoom::new(driver, SchemaTable::new(), ClientRoomConfig::default());
        let mut events = Vec::new();
        let _ = room.poll(Timestamp::ZERO, PollBudget::default(), &mut events);
        let _ = rejected.poll(Timestamp::ZERO, &mut Vec::new(), PollBudget::default());
        for now in [Timestamp::ZERO, Timestamp(u64::MAX)] {
            assert_eq!(
                room.poll(now, PollBudget::default(), &mut events),
                PollOutcome::default()
            );
            assert_eq!(
                room.driver().stop_reason(),
                Some(FallbackStopReason::AuthRejected(401))
            );
        }
        assert_eq!(
            events,
            vec![ClientRoomEvent::Disconnected {
                reason: DisconnectReason::AuthRejected(401)
            }]
        );
        assert_eq!(dials.get(), 1);
        Ok(())
    }

    #[test]
    fn room_reenters_game_across_two_identical_inner_session_ids()
    -> Result<(), Box<dyn core::error::Error>> {
        let first =
            InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
        let second =
            InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
        let (a, b) = (first.connector(), second.connector());
        let mut server = ServerRoom::new(SchemaTable::new(), ServerRoomConfig::default());
        server.mount_driver(first);
        server.mount_driver(second);
        let count = Cell::new(0);
        let policy = ReconnectPolicy {
            jitter_permille: 0,
            initial_backoff_us: 100,
            ..ReconnectPolicy::default()
        };
        let d = FallbackTransportDriver::new(vec![WT, WS], policy, |idx| {
            count.set(count.get() + 1);
            let client = match (count.get(), idx) {
                (1, 0) => a.connect_local_client(vec![]),
                (3, 1) => b.connect_local_client(vec![]),
                _ => return Err(FAULT),
            };
            assert_eq!(client.session_id(), SessionId::new(1, 1));
            Ok(Box::new(client))
        })?;
        let mut client = ClientRoom::new(d, SchemaTable::new(), ClientRoomConfig::default());
        let (mut se, mut ce) = (Vec::new(), Vec::new());
        let budget = PollBudget::default();
        for (start, index) in [(0, 1), (110, 2)] {
            let now = Timestamp(start);
            ce.clear();
            let _ = client.poll(now, budget, &mut ce);
            assert!(ce.is_empty());
            let _ = server.poll(now, budget, &mut se);
            let _ = client.poll(now, budget, &mut ce);
            assert!(matches!(ce.as_slice(), [ClientRoomEvent::Connected { .. }]));
            let sid = SessionId::new(index, 1);
            assert_eq!(client.session_id(), Some(sid));
            assert_eq!(client.stage(), PeerStage::Loading);
            client.signal_in_game()?;
            let _ = server.poll(now, budget, &mut se);
            let _ = client.poll(now, budget, &mut ce);
            assert!(ce.contains(&ClientRoomEvent::InGameConfirmed));
            assert_eq!(client.stage(), PeerStage::InGame);
            let (peer, _) = server.in_game_peers().next().ok_or("missing peer")?;
            if index == 1 {
                assert!(server.disconnect_peer(peer, FAULT));
                ce.clear();
                let out = client.poll(Timestamp(10), budget, &mut ce);
                assert_eq!(out.next_wakeup, Some(Timestamp(110)));
                assert_eq!(ce, vec![ClientRoomEvent::Disconnected { reason: FAULT }]);
                assert_eq!(client.stage(), PeerStage::Loading);
                assert_eq!(client.session_id(), None);
            } else {
                let old = SessionId::new(1, 1);
                let driver = client.driver_mut();
                assert!(driver.capabilities(old).is_none());
                assert!(driver.payload_limits(sid).is_some());
                assert!(driver.telemetry(sid, now).is_some());
                driver.disconnect(old, DisconnectReason::LocalClose(1));
                assert!(driver.capabilities(sid).is_some());
                assert!(
                    driver
                        .try_send(old, OutboundMessage::reliable_ordered(vec![1]), now)
                        .is_err()
                );
                server.send_app_message(peer, crate::Lane::ReliableOrdered, b"new")?;
                ce.clear();
                let out = client.poll(
                    now,
                    PollBudget {
                        max_events: 1,
                        max_bytes: 1,
                    },
                    &mut ce,
                );
                assert!(out.blocked_event_min_bytes.is_some());
                assert!(ce.is_empty());
                let _ = client.poll(now, budget, &mut ce);
                assert!(
                    matches!(ce.last(),Some(ClientRoomEvent::AppMessageReceived{payload,..}) if payload==b"new")
                );
                client
                    .driver_mut()
                    .disconnect(sid, DisconnectReason::LocalClose(7));
                client.driver_mut().cancel();
                ce.clear();
                for _ in 0..2 {
                    let out = client.poll(Timestamp(u64::MAX), budget, &mut ce);
                    assert_eq!(out.next_wakeup, None);
                }
                assert_eq!(
                    ce,
                    vec![ClientRoomEvent::Disconnected {
                        reason: DisconnectReason::LocalClose(7)
                    }]
                );
            }
        }
        assert_eq!(count.get(), 3);
        Ok(())
    }

    #[test]
    fn queued_auth_rejection_beats_handshake_timeout_and_zero_budget()
    -> Result<(), FallbackConfigError> {
        struct RejectAuth;
        impl crate::AuthHook for RejectAuth {
            fn authenticate(&mut self, _: &[u8]) -> Result<crate::PeerId, u16> {
                Err(401)
            }
        }
        let srv = InMemoryServerDriver::new(InMemoryConfig::default(), RejectAuth);
        let conn = srv.connector();
        let dials = Cell::new(0);
        let mut drv = FallbackTransportDriver::new(
            vec![CandidateSpec::new("auth-fail", 100), WS],
            ReconnectPolicy::default(),
            |_| {
                dials.set(dials.get() + 1);
                Ok(Box::new(conn.connect_local_client(vec![])))
            },
        )?;
        let mut evs = Vec::new();
        // The first poll starts the dial without delivering any events.
        let out0 = drv.poll(
            Timestamp(0),
            &mut evs,
            PollBudget {
                max_events: 0,
                max_bytes: 0,
            },
        );
        assert!(evs.is_empty());
        assert!(out0.has_pending_work || out0.next_wakeup.is_some());
        // Server processes handshake and queues `AuthRejected(401)` to client.
        let mut srv_owned = srv;
        let _ = srv_owned.poll(Timestamp(0), &mut Vec::new(), PollBudget::default());

        // Next poll occurs AT/PAST the 100ms connect deadline: `AuthRejected(401)` MUST win over
        // timeout failover and candidate 1 MUST NEVER be dialed (`P1 #1`).
        let now = Timestamp::from_millis(200);
        for _ in 0..2 {
            let outcome = drv.poll(
                now,
                &mut evs,
                PollBudget {
                    max_events: 0,
                    max_bytes: 0,
                },
            );
            assert!(outcome.has_pending_work);
            assert!(evs.is_empty());
            assert_eq!(
                drv.stop_reason(),
                Some(FallbackStopReason::AuthRejected(401))
            );
            assert_eq!(dials.get(), 1);
        }
        let _ = drv.poll(now, &mut evs, PollBudget::default());
        let _ = drv.poll(now, &mut evs, PollBudget::default());
        assert_eq!(dials.get(), 1);
        assert_eq!(
            drv.stop_reason(),
            Some(FallbackStopReason::AuthRejected(401))
        );
        assert!(matches!(
            evs.as_slice(),
            [TransportEvent::Disconnected {
                reason: DisconnectReason::AuthRejected(401),
                ..
            }]
        ));
        Ok(())
    }

    #[test]
    fn stale_session_disconnect_never_cancels_idle_backoff_or_connecting()
    -> Result<(), FallbackConfigError> {
        let a = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
        let b = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
        let (a_conn, b_conn) = (a.connector(), b.connector());
        let mut server = ServerRoom::new(SchemaTable::new(), ServerRoomConfig::default());
        server.mount_driver(a);
        server.mount_driver(b);
        let dials = Cell::new(0);
        let policy = ReconnectPolicy {
            initial_backoff_us: 100,
            max_backoff_us: 100,
            jitter_permille: 0,
            ..ReconnectPolicy::default()
        };
        let mut drv = FallbackTransportDriver::new(vec![UDP], policy, |_| {
            let n = dials.get() + 1;
            dials.set(n);
            Ok(Box::new(if n == 1 {
                a_conn.connect_local_client(vec![])
            } else {
                b_conn.connect_local_client(vec![])
            }))
        })?;
        let stale = SessionId::new(99, 1);
        // Idle phase ignores stale disconnect.
        drv.disconnect(stale, DisconnectReason::LocalClose(0));
        assert_eq!(drv.stop_reason(), None);

        let mut evs = Vec::new();
        let _ = drv.poll(Timestamp(0), &mut evs, PollBudget::default());
        let _ = server.poll(Timestamp(0), PollBudget::default(), &mut vec![]);
        let _ = drv.poll(Timestamp(0), &mut evs, PollBudget::default());
        let first_sid = match evs.as_slice() {
            [TransportEvent::Connected { session, .. }] => *session,
            _ => return Err(FallbackConfigError::EmptyCandidates),
        };
        let _ = server.poll(Timestamp(0), PollBudget::default(), &mut Vec::new());
        server.disconnect_peer(SessionId::new(1, 1), FAULT);
        evs.clear();
        let _ = drv.poll(Timestamp(10), &mut evs, PollBudget::default());
        assert!(matches!(drv.state, Backoff { .. }));

        // WaitingBackoff ignores stale `first_sid` disconnect (`P1 #3`)!
        drv.disconnect(first_sid, DisconnectReason::LocalClose(0));
        assert!(matches!(drv.state, Backoff { .. }));

        // Backoff elapses -> dials replacement and connects cleanly!
        evs.clear();
        let _ = drv.poll(Timestamp(110), &mut evs, PollBudget::default());
        let _ = server.poll(Timestamp(110), PollBudget::default(), &mut vec![]);
        let _ = drv.poll(Timestamp(110), &mut evs, PollBudget::default());
        assert!(matches!(
            evs.as_slice(),
            [TransportEvent::Connected { session, .. }] if *session != first_sid
        ));
        Ok(())
    }
}
