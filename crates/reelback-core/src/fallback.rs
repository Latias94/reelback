//! Ordered client transport selection and reconnect driven entirely by host time.
//! Process commands in order and tag every callback with its original attempt ID.
//!
//! [`FallbackTransportDriver`] runs [`FallbackConnector`] on each poll. Here the first dial
//! times out and the second returns [`DisconnectReason::AuthRejected`]. Even with reconnects
//! enabled, the connector stops until the host explicitly starts a new run.
//!
//! ```
//! use reelback_core::{
//!     CandidateSpec, DisconnectReason, FallbackPhase, FallbackStopReason,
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
//! assert_eq!(driver.phase(), FallbackPhase::Stopped {
//!     reason: FallbackStopReason::AuthRejected(409),
//! });
//! assert_eq!(attempts, [0, 1]);
//! # Ok::<(), reelback_core::FallbackConfigError>(())
//! ```

use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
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

/// Current state and the timer or attempt it owns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackPhase {
    /// Waiting for an explicit start.
    Idle,
    /// Waiting for the transport handshake.
    Connecting {
        /// Zero-based index in the original candidate list.
        candidate_index: usize,
        /// Monotonic token fencing callbacks from retired drivers.
        attempt_id: u64,
        /// Absolute handshake deadline.
        deadline: Timestamp,
    },
    /// An established session owns the attempt.
    Connected {
        /// Zero-based index in the original candidate list.
        candidate_index: usize,
        /// Monotonic token fencing callbacks from retired drivers.
        attempt_id: u64,
        /// Timestamp of handshake completion.
        connected_at: Timestamp,
    },
    /// No candidate is active until the next cycle.
    WaitingBackoff {
        /// Cycle to begin after the delay.
        next_cycle: u32,
        /// Absolute time to restart dialing.
        resume_at: Timestamp,
    },
    /// The run has ended.
    Stopped {
        /// Cause of the transition.
        reason: FallbackStopReason,
    },
}

/// Action for the host to execute in emission order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackCommand {
    /// Create a fresh driver and start connecting.
    Dial {
        /// Zero-based index in the original candidate list.
        candidate_index: usize,
        /// Monotonic token fencing callbacks from retired drivers.
        attempt_id: u64,
    },
    /// Retire the driver and discard its subsequent callbacks.
    AbortAttempt {
        /// Zero-based index in the original candidate list.
        candidate_index: usize,
        /// Monotonic token fencing callbacks from retired drivers.
        attempt_id: u64,
    },
}

/// Observable transition in the candidate or retry state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackEvent {
    /// A new dial has been requested.
    Attempting {
        /// Zero-based index in the original candidate list.
        candidate_index: usize,
        /// Host-provided transport name.
        label: &'static str,
        /// Zero-based cycle number.
        cycle: u32,
        /// Monotonic token fencing callbacks from retired drivers.
        attempt_id: u64,
    },
    /// An established session owns the attempt.
    Connected {
        /// Zero-based index in the original candidate list.
        candidate_index: usize,
        /// Host-provided transport name.
        label: &'static str,
        /// Monotonic token fencing callbacks from retired drivers.
        attempt_id: u64,
    },
    /// A handshake failed with another candidate available.
    FailedOver {
        /// Failed candidate.
        from_index: usize,
        /// Next candidate.
        to_index: usize,
        /// Cause of the transition.
        reason: DisconnectReason,
    },
    /// The next cycle will restart at candidate zero.
    ReconnectScheduled {
        /// Zero-based cycle number.
        cycle: u32,
        /// Absolute time to restart dialing.
        resume_at: Timestamp,
        /// Failure that triggered the retry.
        last_reason: DisconnectReason,
    },
    /// The run has ended.
    Stopped {
        /// Cause of the transition.
        reason: FallbackStopReason,
    },
}

/// Sans-IO state machine. Only an explicit reset can leave a stopped state.
#[derive(Debug)]
pub struct FallbackConnector {
    candidates: Vec<CandidateSpec>,
    policy: ReconnectPolicy,
    phase: FallbackPhase,
    last_attempt: u64,
    cycle: u32,
    rng: u64,
}

impl FallbackConnector {
    /// Validate the policy and create an idle connector.
    pub fn new(
        candidates: Vec<CandidateSpec>,
        policy: ReconnectPolicy,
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
            phase: FallbackPhase::Idle,
            last_attempt: 0,
            cycle: 0,
            rng: policy.jitter_seed,
        })
    }

    /// Snapshot of the current connector state.
    pub fn phase(&self) -> FallbackPhase {
        self.phase
    }
    /// Candidates in dial order.
    pub fn candidates(&self) -> &[CandidateSpec] {
        &self.candidates
    }
    /// Index and label while connecting or connected.
    pub fn active_candidate(&self) -> Option<(usize, &'static str)> {
        let (index, _) = self.active()?;
        Some((index, self.candidates.get(index)?.label))
    }

    fn active(&self) -> Option<(usize, u64)> {
        match self.phase {
            FallbackPhase::Connecting {
                candidate_index,
                attempt_id,
                ..
            }
            | FallbackPhase::Connected {
                candidate_index,
                attempt_id,
                ..
            } => Some((candidate_index, attempt_id)),
            _ => None,
        }
    }

    fn wakeup(&self) -> Option<Timestamp> {
        match self.phase {
            FallbackPhase::Connecting { deadline, .. } => Some(deadline),
            FallbackPhase::WaitingBackoff { resume_at, .. } => Some(resume_at),
            _ => None,
        }
    }

    /// Start the initial cycle exactly once.
    pub fn start(
        &mut self,
        now: Timestamp,
        out_cmds: &mut Vec<FallbackCommand>,
        out_events: &mut Vec<FallbackEvent>,
    ) -> bool {
        if self.phase != FallbackPhase::Idle {
            return false;
        }
        self.dial(0, now, out_cmds, out_events);
        true
    }

    /// Reset policy state without recycling attempt IDs. Cancel any live I/O first.
    pub fn reset(&mut self) {
        self.phase = FallbackPhase::Idle;
        self.cycle = 0;
        self.rng = self.policy.jitter_seed;
    }

    fn dial(
        &mut self,
        candidate_index: usize,
        now: Timestamp,
        cmds: &mut Vec<FallbackCommand>,
        events: &mut Vec<FallbackEvent>,
    ) {
        let (Some(spec), Some(attempt_id)) = (
            self.candidates.get(candidate_index),
            self.last_attempt.checked_add(1),
        ) else {
            self.stop(FallbackStopReason::Exhausted, events);
            return;
        };
        self.last_attempt = attempt_id;
        self.phase = FallbackPhase::Connecting {
            candidate_index,
            attempt_id,
            deadline: now.saturating_add_micros(spec.connect_timeout_us),
        };
        cmds.push(FallbackCommand::Dial {
            candidate_index,
            attempt_id,
        });
        events.push(FallbackEvent::Attempting {
            candidate_index,
            label: spec.label,
            cycle: self.cycle,
            attempt_id,
        });
    }

    fn stop(&mut self, reason: FallbackStopReason, events: &mut Vec<FallbackEvent>) {
        self.phase = FallbackPhase::Stopped { reason };
        events.push(FallbackEvent::Stopped { reason });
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

    /// Advance at most one timer edge and return the current deadline.
    pub fn poll(
        &mut self,
        now: Timestamp,
        out_cmds: &mut Vec<FallbackCommand>,
        out_events: &mut Vec<FallbackEvent>,
    ) -> Option<Timestamp> {
        match self.phase {
            FallbackPhase::Connecting {
                candidate_index,
                attempt_id,
                deadline,
            } if now >= deadline => {
                out_cmds.push(FallbackCommand::AbortAttempt {
                    candidate_index,
                    attempt_id,
                });
                self.on_disconnected(
                    attempt_id,
                    DisconnectReason::TimedOut,
                    now,
                    out_cmds,
                    out_events,
                );
            }
            FallbackPhase::WaitingBackoff {
                next_cycle,
                resume_at,
            } if now >= resume_at => {
                self.cycle = next_cycle;
                self.dial(0, now, out_cmds, out_events);
            }
            _ => {}
        }
        self.wakeup()
    }

    /// Accept a handshake only for the current outstanding dial before its deadline.
    pub fn on_connected(
        &mut self,
        attempt_id: u64,
        now: Timestamp,
        out_events: &mut Vec<FallbackEvent>,
    ) -> bool {
        let FallbackPhase::Connecting {
            candidate_index,
            attempt_id: current,
            deadline,
        } = self.phase
        else {
            return false;
        };
        let Some(spec) = self.candidates.get(candidate_index) else {
            return false;
        };
        if attempt_id != current || now >= deadline {
            return false;
        }
        self.phase = FallbackPhase::Connected {
            candidate_index,
            attempt_id,
            connected_at: now,
        };
        out_events.push(FallbackEvent::Connected {
            candidate_index,
            label: spec.label,
            attempt_id,
        });
        true
    }

    /// Apply a failure or close, returning false for stale callbacks.
    pub fn on_disconnected(
        &mut self,
        attempt_id: u64,
        reason: DisconnectReason,
        now: Timestamp,
        out_cmds: &mut Vec<FallbackCommand>,
        out_events: &mut Vec<FallbackEvent>,
    ) -> bool {
        let Some((index, current)) = self.active() else {
            return false;
        };
        if attempt_id != current {
            return false;
        }
        match (reason, self.phase) {
            (DisconnectReason::AuthRejected(code), _) => {
                self.stop(FallbackStopReason::AuthRejected(code), out_events)
            }
            (DisconnectReason::LocalClose(_), _) => {
                self.stop(FallbackStopReason::LocalCancelled, out_events)
            }
            (DisconnectReason::RemoteClose(code), FallbackPhase::Connected { .. })
                if !self.policy.retry_on_remote_close =>
            {
                self.stop(FallbackStopReason::RemoteClosed(code), out_events)
            }
            (_, FallbackPhase::Connecting { .. }) if index + 1 < self.candidates.len() => {
                out_events.push(FallbackEvent::FailedOver {
                    from_index: index,
                    to_index: index + 1,
                    reason,
                });
                self.dial(index + 1, now, out_cmds, out_events);
            }
            _ => {
                if let FallbackPhase::Connected { connected_at, .. } = self.phase
                    && now.saturating_sub(connected_at)
                        >= self.policy.reset_cycle_after_connected_us
                {
                    self.cycle = 0;
                }
                if self.policy.max_cycles.is_some_and(|max| self.cycle >= max) {
                    self.stop(FallbackStopReason::Exhausted, out_events);
                } else {
                    let next_cycle = self.cycle.saturating_add(1);
                    let resume_at = now.saturating_add_micros(self.delay());
                    if resume_at <= now {
                        self.stop(FallbackStopReason::Exhausted, out_events);
                    } else {
                        self.phase = FallbackPhase::WaitingBackoff {
                            next_cycle,
                            resume_at,
                        };
                        out_events.push(FallbackEvent::ReconnectScheduled {
                            cycle: next_cycle,
                            resume_at,
                            last_reason: reason,
                        });
                    }
                }
            }
        }
        true
    }

    /// Abort the active attempt and stop. Repeated cancellation is idempotent.
    pub fn cancel(
        &mut self,
        out_cmds: &mut Vec<FallbackCommand>,
        out_events: &mut Vec<FallbackEvent>,
    ) {
        if let Some((candidate_index, attempt_id)) = self.active() {
            out_cmds.push(FallbackCommand::AbortAttempt {
                candidate_index,
                attempt_id,
            });
        }
        if !matches!(self.phase, FallbackPhase::Stopped { .. }) {
            self.stop(FallbackStopReason::LocalCancelled, out_events);
        }
    }
}

struct ActiveAttempt {
    attempt_id: u64,
    candidate_index: usize,
    driver: Box<dyn TransportDriver>,
    // Install the two identities atomically, only after accepting Connected.
    sessions: Option<(SessionId, SessionId)>,
}

impl ActiveAttempt {
    fn inner(&self, session: SessionId) -> Option<SessionId> {
        let (inner, external) = self.sessions?;
        (external == session).then_some(inner)
    }
}

/// Client-side adapter. The factory creates a fresh, single-session driver for each dial.
/// Retiring that driver also retires its event stream, even if the next one reuses its IDs.
pub struct FallbackTransportDriver<F> {
    connector: FallbackConnector,
    dial: F,
    active: Option<ActiveAttempt>,
    session_ids: SessionIdAllocator,
    commands: Vec<FallbackCommand>,
    observations: Vec<FallbackEvent>,
    history: VecDeque<FallbackEvent>,
    scratch: Vec<TransportEvent>,
    pending_outbound: VecDeque<TransportEvent>,
}

impl<F: FnMut(usize) -> Result<Box<dyn TransportDriver>, DisconnectReason>>
    FallbackTransportDriver<F>
{
    /// Create a driver that starts dialing on its first poll.
    pub fn new(
        candidates: Vec<CandidateSpec>,
        policy: ReconnectPolicy,
        dial: F,
    ) -> Result<Self, FallbackConfigError> {
        Ok(Self {
            connector: FallbackConnector::new(candidates, policy)?,
            dial,
            active: None,
            session_ids: SessionIdAllocator::new(),
            commands: Vec::new(),
            observations: Vec::new(),
            history: VecDeque::new(),
            scratch: Vec::new(),
            pending_outbound: VecDeque::new(),
        })
    }

    /// Snapshot of the current connector state.
    pub fn phase(&self) -> FallbackPhase {
        self.connector.phase()
    }
    /// Index and label while connecting or connected.
    pub fn active_candidate(&self) -> Option<(usize, &'static str)> {
        self.connector.active_candidate()
    }

    /// Append the most recent 256 observations in chronological order.
    pub fn drain_fallback_events(&mut self, out: &mut Vec<FallbackEvent>) {
        out.extend(self.history.drain(..));
    }

    fn record(&mut self) {
        for event in self.observations.drain(..) {
            if self.history.len() == 256 {
                self.history.pop_front();
            }
            self.history.push_back(event);
        }
    }

    /// Permanently stop dialing. A live external session receives one local close on poll.
    pub fn cancel(&mut self) {
        self.close(DisconnectReason::LocalClose(0));
    }

    fn close(&mut self, reason: DisconnectReason) {
        self.connector
            .cancel(&mut self.commands, &mut self.observations);
        self.execute(Timestamp::ZERO, reason);
    }

    fn disconnected(
        &mut self,
        attempt_id: u64,
        external: Option<SessionId>,
        reason: DisconnectReason,
        now: Timestamp,
    ) {
        if !self.connector.on_disconnected(
            attempt_id,
            reason,
            now,
            &mut self.commands,
            &mut self.observations,
        ) {
            return;
        }
        self.notify_disconnect(external, reason);
    }

    // Retire every exposed session, but hide failed handshakes while retries remain.
    fn notify_disconnect(&mut self, external: Option<SessionId>, reason: DisconnectReason) {
        let session = match external {
            Some(sid) => sid,
            None if matches!(self.phase(), FallbackPhase::Stopped { .. }) => {
                self.session_ids.alloc()
            }
            None => return,
        };
        if self.pending_outbound.len() < 4 {
            self.pending_outbound
                .push_back(TransportEvent::Disconnected { session, reason });
        }
    }

    fn drain_pending_outbound(
        &mut self,
        events: &mut Vec<TransportEvent>,
        remaining: &mut PollBudget,
    ) {
        while remaining.max_events > 0 {
            let Some(event) = self.pending_outbound.pop_front() else {
                break;
            };
            events.push(event);
            remaining.max_events -= 1;
        }
    }

    /// Drain the connecting FIFO before a deadline. A late Connected cannot publish a
    /// session, but its payloads must not fence a queued authentication rejection.
    fn probe_connecting_control(&mut self, now: Timestamp) -> PollOutcome {
        let mut combined = PollOutcome::default();
        let mut bytes_left = 8 * 1024 * 1024;
        for _ in 0..256 {
            if !matches!(self.phase(), FallbackPhase::Connecting { .. }) {
                return combined;
            }
            let Some(active) = self.active.as_mut() else {
                return combined;
            };
            let id = active.attempt_id;
            let mut failure = None;

            self.scratch.clear();
            let outcome = active.driver.poll(
                now,
                &mut self.scratch,
                PollBudget {
                    max_events: 1,
                    max_bytes: bytes_left,
                },
            );
            combined.merge(outcome);
            if self.scratch.is_empty() {
                if outcome.blocked_event_min_bytes.is_some() {
                    self.close(DisconnectReason::TransportFault(413));
                }
                return combined;
            }
            for event in self.scratch.drain(..) {
                bytes_left = bytes_left.saturating_sub(event.budget_bytes());
                match event {
                    TransportEvent::Connected {
                        session,
                        peer_id,
                        capabilities,
                        limits,
                    } => {
                        if self.connector.on_connected(id, now, &mut self.observations) {
                            let external = self.session_ids.alloc();
                            active.sessions = Some((session, external));
                            if self.pending_outbound.len() < 4 {
                                self.pending_outbound.push_back(TransportEvent::Connected {
                                    session: external,
                                    peer_id,
                                    capabilities,
                                    limits,
                                });
                            }
                        }
                    }
                    TransportEvent::Disconnected { session, reason } => {
                        if active.sessions.is_some_and(|(inner, _)| inner != session) {
                            continue;
                        }
                        failure = Some(reason);
                        break;
                    }

                    _ => {}
                }
            }
            if let Some(reason) = failure {
                let external = active.sessions.map(|(_, sid)| sid);
                self.active = None;
                self.disconnected(id, external, reason, now);
                self.execute(now, DisconnectReason::TimedOut);
                combined.has_pending_work |= self.active.is_some();
                return combined;
            }
            self.record();
        }
        if matches!(self.phase(), FallbackPhase::Connecting { .. }) {
            self.close(DisconnectReason::TransportFault(413));
        }
        combined
    }

    fn execute(&mut self, now: Timestamp, abort_reason: DisconnectReason) {
        // A synchronous failure queues at most one dial, strictly later in the same list.
        // Starting a new cycle always requires a separate timer poll.
        self.commands.reverse();
        while let Some(cmd) = self.commands.pop() {
            match cmd {
                FallbackCommand::AbortAttempt {
                    candidate_index,
                    attempt_id,
                } => {
                    if let Some(mut active) = self.active.take_if(|a| {
                        a.attempt_id == attempt_id && a.candidate_index == candidate_index
                    }) {
                        if let Some((inner, session)) = active.sessions {
                            active.driver.disconnect(inner, abort_reason);
                            self.notify_disconnect(Some(session), abort_reason);
                        } else if abort_reason == DisconnectReason::TimedOut {
                            self.notify_disconnect(None, abort_reason);
                        }
                    }
                }
                FallbackCommand::Dial {
                    candidate_index,
                    attempt_id,
                } => match (self.dial)(candidate_index) {
                    Ok(driver) => {
                        self.active = Some(ActiveAttempt {
                            attempt_id,
                            candidate_index,
                            driver,
                            sessions: None,
                        })
                    }
                    Err(reason) => self.disconnected(attempt_id, None, reason, now),
                },
            }
            self.record();
        }
        self.record();
    }

    fn route(&self, session: SessionId) -> Option<(&dyn TransportDriver, SessionId)> {
        let active = self.active.as_ref()?;
        Some((active.driver.as_ref(), active.inner(session)?))
    }

    fn poll_active(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let Some(active) = self.active.as_mut() else {
            return PollOutcome::default();
        };
        let id = active.attempt_id;
        let mut failure = None;
        let outcome = active.driver.poll(now, &mut self.scratch, budget);
        // Each child event yields at most one event of identical byte cost. Never poll a
        // replacement in this batch, or let the retired driver's trailing events cross over.
        for event in self.scratch.drain(..) {
            match event {
                TransportEvent::Connected {
                    session,
                    peer_id,
                    capabilities,
                    limits,
                } => {
                    if self.connector.on_connected(id, now, &mut self.observations) {
                        let external = self.session_ids.alloc();
                        active.sessions = Some((session, external));
                        events.push(TransportEvent::Connected {
                            session: external,
                            peer_id,
                            capabilities,
                            limits,
                        });
                    }
                }
                TransportEvent::Message(mut msg) => {
                    if let Some((inner, external)) = active.sessions
                        && inner == msg.session
                    {
                        msg.session = external;
                        events.push(TransportEvent::Message(msg));
                    }
                }
                TransportEvent::PayloadLimitsChanged { session, limits } => {
                    if let Some((inner, external)) = active.sessions
                        && inner == session
                    {
                        events.push(TransportEvent::PayloadLimitsChanged {
                            session: external,
                            limits,
                        });
                    }
                }
                TransportEvent::Disconnected { session, reason } => {
                    if active.sessions.is_some_and(|(inner, _)| inner != session) {
                        continue;
                    }
                    failure = Some(reason);
                    break;
                }
                TransportEvent::Connecting { .. } => {}
            }
        }
        if let Some(reason) = failure {
            let external = active.sessions.map(|(_, sid)| sid);
            self.active = None;
            self.disconnected(id, external, reason, now);
            self.execute(now, DisconnectReason::TimedOut);
            return PollOutcome {
                has_pending_work: self.active.is_some(),
                ..PollOutcome::default()
            };
        }
        self.record();
        outcome
    }
}

impl<F: FnMut(usize) -> Result<Box<dyn TransportDriver>, DisconnectReason>> TransportDriver
    for FallbackTransportDriver<F>
{
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let mut remaining = budget;
        // 1. Drain any previously staged control events first so `Disconnected(old)` ALWAYS
        //    precedes `Connected(new)` regardless of tight `PollBudget::max_events`.
        self.drain_pending_outbound(events, &mut remaining);

        let mut outcome = PollOutcome::default();
        // 2. If a connecting driver is at/past deadline or caller passed zero event budget,
        //    probe its queued control result BEFORE letting `connector.poll` time it out so
        //    an already-arrived `AuthRejected` always terminates fail-closed (`P1 #1`).
        let probed_connecting = matches!(
            self.phase(),
            FallbackPhase::Connecting { deadline, .. }
                if now >= deadline || remaining.max_events == 0
        ) && self.active.is_some();
        let probed_id = self.active.as_ref().map(|a| a.attempt_id);
        if probed_connecting {
            outcome.merge(self.probe_connecting_control(now));
            self.drain_pending_outbound(events, &mut remaining);
        }

        // 3. Advance the Sans-IO fallback/reconnect state machine and execute dial/abort cmds.
        if self.phase() == FallbackPhase::Idle {
            self.connector
                .start(now, &mut self.commands, &mut self.observations);
        } else {
            self.connector
                .poll(now, &mut self.commands, &mut self.observations);
        }
        self.execute(now, DisconnectReason::TimedOut);
        self.drain_pending_outbound(events, &mut remaining);

        // 4. Poll the active child driver:
        //    - When `pending_outbound` still holds an undelivered event (e.g. `max_events == 0`),
        //      still pass a zero-event budget to the child so its socket/timers advance (`P2 #1`)
        //      without emitting events out of order!
        //    - Skip re-polling the exact same connecting driver that was just probed with 0 budget.
        let child_budget = if self.pending_outbound.is_empty() {
            remaining
        } else {
            PollBudget {
                max_events: 0,
                max_bytes: 0,
            }
        };
        let skip_reprobe = probed_connecting
            && self.active.as_ref().map(|a| a.attempt_id) == probed_id
            && matches!(self.phase(), FallbackPhase::Connecting { .. })
            && child_budget.max_events == 0;
        if !skip_reprobe {
            let emitted_before = events.len();
            outcome.merge(self.poll_active(now, events, child_budget));
            let emitted = events.len().saturating_sub(emitted_before);
            remaining.max_events = remaining.max_events.saturating_sub(emitted);
        }

        self.drain_pending_outbound(events, &mut remaining);
        outcome.merge(PollOutcome {
            next_wakeup: self.connector.wakeup(),
            has_pending_work: !self.pending_outbound.is_empty(),
            blocked_event_min_bytes: None,
        });
        outcome
    }

    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
    ) -> Result<(), RejectedMessage> {
        if let Some(active) = &mut self.active
            && let Some(inner) = active.inner(session)
        {
            active.driver.try_send(inner, message)
        } else {
            Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            })
        }
    }
    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        let (driver, inner) = self.route(session)?;
        driver.capabilities(inner)
    }
    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        let (driver, inner) = self.route(session)?;
        driver.payload_limits(inner)
    }
    fn telemetry(&self, session: SessionId) -> Option<TransportTelemetry> {
        let (driver, inner) = self.route(session)?;
        driver.telemetry(inner)
    }
    fn flush(&mut self, now: Timestamp) {
        if let Some(active) = &mut self.active {
            active.driver.flush(now);
        }
    }
    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        // Strictly scope `disconnect` to the currently live external `SessionId` so a stale
        // session handle can never cancel an unrelated `Idle`/`WaitingBackoff`/`Connecting` run.
        // Use `cancel()` for session-less global termination.
        if self.route(session).is_some() {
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
        let check = |list, policy| FallbackConnector::new(list, policy).err();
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
    fn timeouts_abort_before_dial_and_fence_stale_callbacks() -> Result<(), FallbackConfigError> {
        let mut c = FallbackConnector::new(vec![UDP, WT, WS], ReconnectPolicy::no_reconnect())?;
        let (mut cmds, mut events) = (Vec::new(), Vec::new());
        assert!(c.start(Timestamp::ZERO, &mut cmds, &mut events));
        assert!(!c.start(Timestamp::ZERO, &mut cmds, &mut events));
        assert_eq!(
            c.poll(Timestamp(1), &mut cmds, &mut events),
            Some(Timestamp(2_000_000))
        );
        for (index, deadline) in [4_000_000, 7_000_000].into_iter().enumerate() {
            let id = index as u64 + 1;
            let now = Timestamp(id * 2_000_000);
            cmds.clear();
            events.clear();
            assert_eq!(
                c.poll(now, &mut cmds, &mut events),
                Some(Timestamp(deadline))
            );
            assert_eq!(
                cmds,
                vec![
                    FallbackCommand::AbortAttempt {
                        candidate_index: index,
                        attempt_id: id
                    },
                    FallbackCommand::Dial {
                        candidate_index: index + 1,
                        attempt_id: id + 1
                    }
                ]
            );
            assert_eq!(
                events.first(),
                Some(&FallbackEvent::FailedOver {
                    from_index: index,
                    to_index: index + 1,
                    reason: DisconnectReason::TimedOut
                })
            );
            assert!(!c.on_connected(id, now, &mut events));
            assert!(!c.on_disconnected(
                id,
                DisconnectReason::AuthRejected(401),
                now,
                &mut cmds,
                &mut events
            ));
            assert_eq!((cmds.len(), events.len()), (2, 2));
        }
        assert!(c.on_connected(3, Timestamp(4_000_001), &mut events));
        assert_eq!(c.active_candidate(), Some((2, "ws")));
        assert_eq!(c.poll(Timestamp(u64::MAX), &mut cmds, &mut events), None);
        c.cancel(&mut cmds, &mut events);
        assert_eq!(
            cmds.last(),
            Some(&FallbackCommand::AbortAttempt {
                candidate_index: 2,
                attempt_id: 3
            })
        );
        assert!(!c.start(Timestamp::ZERO, &mut cmds, &mut events));
        assert_eq!(c.poll(Timestamp(u64::MAX), &mut cmds, &mut events), None);
        c.reset();
        assert!(c.start(Timestamp::ZERO, &mut cmds, &mut events));
        assert!(!c.on_connected(1, Timestamp::ZERO, &mut events));
        assert!(c.on_connected(4, Timestamp::ZERO, &mut events));
        Ok(())
    }

    #[test]
    fn rapid_drops_escalate_and_stable_sessions_reset_cycle_budget()
    -> Result<(), FallbackConfigError> {
        let policy = ReconnectPolicy {
            initial_backoff_us: 100,
            max_backoff_us: 250,
            max_cycles: Some(3),
            jitter_permille: 0,
            reset_cycle_after_connected_us: 500,
            ..ReconnectPolicy::default()
        };
        let mut c = FallbackConnector::new(vec![WT, WS], policy)?;
        let (mut cmds, mut events) = (Vec::new(), Vec::new());
        let mut now = Timestamp::ZERO;
        c.start(now, &mut cmds, &mut events);
        for (id, cycle, delay) in [
            (1, 1, 100),
            (2, 2, 200),
            (3, 3, 250),
            (4, 1, 100),
            (5, 2, 200),
            (6, 3, 250),
        ] {
            assert!(c.on_connected(id, now, &mut events));
            now = now.saturating_add_micros(if id == 4 { 500 } else { 1 });
            assert!(c.on_disconnected(id, FAULT, now, &mut cmds, &mut events));
            let resume_at = now.saturating_add_micros(delay);
            assert_eq!(
                c.phase(),
                FallbackPhase::WaitingBackoff {
                    next_cycle: cycle,
                    resume_at
                }
            );
            assert_eq!(c.poll(now, &mut cmds, &mut events), Some(resume_at));
            now = resume_at;
            assert_eq!(
                c.poll(now, &mut cmds, &mut events),
                Some(now.saturating_add_micros(WT.connect_timeout_us))
            );
            assert_eq!(c.active_candidate(), Some((0, "wt")));
        }
        assert!(c.on_connected(7, now, &mut events));
        assert!(c.on_disconnected(7, FAULT, now, &mut cmds, &mut events));
        assert_eq!(
            c.phase(),
            FallbackPhase::Stopped {
                reason: FallbackStopReason::Exhausted
            }
        );
        Ok(())
    }

    #[test]
    fn seeded_jitter_is_deterministic_and_capped() -> Result<(), FallbackConfigError> {
        let sample = |seed| -> Result<Vec<u64>, FallbackConfigError> {
            let mut driver = FallbackTransportDriver::new(
                vec![UDP],
                ReconnectPolicy {
                    max_cycles: None,
                    jitter_seed: seed,
                    ..ReconnectPolicy::default()
                },
                |_| Err(FAULT),
            )?;
            let mut now = Timestamp::ZERO;
            let mut delays = Vec::new();
            let mut events = Vec::new();
            for cycle in 0..20 {
                let outcome = driver.poll(now, &mut events, PollBudget::default());
                let base = (500_000u64 << cycle).min(15_000_000);
                if let Some(next) = outcome.next_wakeup {
                    let delay = next.saturating_sub(now);
                    assert!((base * 8 / 10..=(base * 12 / 10).min(15_000_000)).contains(&delay));
                    delays.push(delay);
                    now = next;
                }
            }
            assert!(events.is_empty());
            assert_eq!(delays.len(), 20);
            Ok(delays)
        };
        assert_eq!(sample(7)?, sample(7)?);
        assert_ne!(sample(7)?, sample(8)?);
        Ok(())
    }

    #[test]
    fn auth_stops_before_fallback_even_with_zero_event_budget() -> Result<(), FallbackConfigError> {
        let dials = Cell::new(0);
        let mut d = FallbackTransportDriver::new(vec![WT, WS], ReconnectPolicy::default(), |_| {
            dials.set(dials.get() + 1);
            Err(DisconnectReason::AuthRejected(401))
        })?;
        let mut events = Vec::new();
        assert!(
            d.poll(
                Timestamp::ZERO,
                &mut events,
                PollBudget {
                    max_events: 0,
                    max_bytes: 0
                }
            )
            .has_pending_work
        );
        assert!(events.is_empty());
        assert_eq!(
            d.phase(),
            FallbackPhase::Stopped {
                reason: FallbackStopReason::AuthRejected(401)
            }
        );
        for _ in 0..2 {
            assert_eq!(
                d.poll(Timestamp(u64::MAX), &mut events, PollBudget::default()),
                PollOutcome::default()
            );
        }
        assert!(matches!(
            events.as_slice(),
            [TransportEvent::Disconnected {
                reason: DisconnectReason::AuthRejected(401),
                ..
            }]
        ));
        assert_eq!(dials.get(), 1);
        Ok(())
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
        let rejected = InMemoryServerDriver::new(InMemoryConfig::default(), Reject);
        let open =
            InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
        let dials = Cell::new(0);
        let driver =
            FallbackTransportDriver::new(vec![WT, WS], ReconnectPolicy::default(), |index| {
                dials.set(dials.get() + 1);
                let server = if index == 0 { &rejected } else { &open };
                Ok(Box::new(server.connect_local_client(vec![])))
            })?;
        let mut room = ClientRoom::new(driver, SchemaTable::new(), ClientRoomConfig::default());
        let mut events = Vec::new();
        for now in [Timestamp::ZERO, Timestamp(u64::MAX)] {
            assert_eq!(
                room.poll(now, PollBudget::default(), &mut events),
                PollOutcome::default()
            );
            assert_eq!(
                room.driver().phase(),
                FallbackPhase::Stopped {
                    reason: FallbackStopReason::AuthRejected(401)
                }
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
    fn cancellation_fences_idle_pending_and_backoff_drivers() -> Result<(), FallbackConfigError> {
        let server =
            InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
        for state in [
            FallbackPhase::Idle,
            FallbackPhase::Connecting {
                candidate_index: 0,
                attempt_id: 1,
                deadline: Timestamp(2_000_000),
            },
            FallbackPhase::WaitingBackoff {
                next_cycle: 1,
                resume_at: Timestamp(500_000),
            },
        ] {
            let dials = Cell::new(0);
            let mut driver = FallbackTransportDriver::new(
                vec![WT],
                ReconnectPolicy {
                    jitter_permille: 0,
                    ..ReconnectPolicy::default()
                },
                |_| {
                    dials.set(dials.get() + 1);
                    if matches!(state, FallbackPhase::WaitingBackoff { .. }) {
                        return Err(FAULT);
                    }
                    Ok(Box::new(server.connect_local_client(vec![])))
                },
            )?;
            let mut events = Vec::new();
            if state != FallbackPhase::Idle {
                let _ = driver.poll(
                    Timestamp::ZERO,
                    &mut events,
                    PollBudget {
                        max_events: 0,
                        max_bytes: 0,
                    },
                );
            }
            assert_eq!(driver.phase(), state);
            driver.cancel();
            driver.cancel();
            assert_eq!(
                driver.poll(Timestamp(u64::MAX), &mut events, PollBudget::default()),
                PollOutcome::default()
            );
            assert_eq!(
                driver.phase(),
                FallbackPhase::Stopped {
                    reason: FallbackStopReason::LocalCancelled
                }
            );
            assert!(events.is_empty());
            assert_eq!(dials.get(), usize::from(state != FallbackPhase::Idle));
        }
        Ok(())
    }

    #[test]
    fn synchronous_failures_are_bounded_and_report_only_the_last_fault()
    -> Result<(), FallbackConfigError> {
        let count = Cell::new(0);
        let mut d =
            FallbackTransportDriver::new(vec![UDP; 300], ReconnectPolicy::no_reconnect(), |i| {
                assert_eq!(i, count.get());
                count.set(i + 1);
                Err(DisconnectReason::TransportFault(i as u16))
            })?;
        let mut events = Vec::new();
        assert_eq!(
            d.poll(Timestamp::ZERO, &mut events, PollBudget::default()),
            PollOutcome::default()
        );
        assert_eq!(count.get(), 300);
        assert!(matches!(
            events.as_slice(),
            [TransportEvent::Disconnected {
                reason: DisconnectReason::TransportFault(299),
                ..
            }]
        ));
        let mut history = Vec::new();
        d.drain_fallback_events(&mut history);
        assert_eq!(history.len(), 256);
        assert_eq!(
            history.last(),
            Some(&FallbackEvent::Stopped {
                reason: FallbackStopReason::Exhausted
            })
        );
        Ok(())
    }

    #[test]
    fn preconnect_fault_is_hidden_and_last_timeout_is_delivered_once()
    -> Result<(), FallbackConfigError> {
        // Keep only the connector so the retired hub reports a pre-handshake fault.
        let first =
            InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default())
                .connector();
        let second =
            InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
        let mut d =
            FallbackTransportDriver::new(vec![WT, WS], ReconnectPolicy::no_reconnect(), |i| {
                let client = if i == 0 {
                    first.connect_local_client(vec![])
                } else {
                    second.connect_local_client(vec![])
                };
                Ok(Box::new(client))
            })?;
        let mut events = Vec::new();
        let out = d.poll(Timestamp::ZERO, &mut events, PollBudget::default());
        assert!(events.is_empty());
        assert!(out.has_pending_work);
        assert_eq!(out.next_wakeup, Some(Timestamp(3_000_000)));
        assert_eq!(d.active_candidate(), Some((1, "ws")));
        let _ = d.poll(Timestamp(3_000_000), &mut events, PollBudget::default());
        let _ = d.poll(Timestamp(6_000_000), &mut events, PollBudget::default());
        assert!(matches!(
            events.as_slice(),
            [TransportEvent::Disconnected {
                reason: DisconnectReason::TimedOut,
                ..
            }]
        ));
        Ok(())
    }

    #[test]
    fn clean_remote_close_and_post_connect_auth_are_terminal() -> Result<(), FallbackConfigError> {
        for (reason, stop) in [
            (
                DisconnectReason::RemoteClose(42),
                FallbackStopReason::RemoteClosed(42),
            ),
            (
                DisconnectReason::AuthRejected(401),
                FallbackStopReason::AuthRejected(401),
            ),
            (
                DisconnectReason::LocalClose(1),
                FallbackStopReason::LocalCancelled,
            ),
        ] {
            let mut c = FallbackConnector::new(vec![WT, WS], ReconnectPolicy::default())?;
            let (mut cmds, mut events) = (Vec::new(), Vec::new());
            c.start(Timestamp::ZERO, &mut cmds, &mut events);
            assert!(c.on_connected(1, Timestamp(1), &mut events));
            assert!(c.on_disconnected(1, reason, Timestamp(2), &mut cmds, &mut events));
            assert_eq!(c.phase(), FallbackPhase::Stopped { reason: stop });
            assert_eq!(cmds.len(), 1);
        }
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
        server.add_driver(Box::new(first));
        server.add_driver(Box::new(second));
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
            assert!(matches!(ce.as_slice(), [ClientRoomEvent::Connected { .. }]));
            let _ = server.poll(now, budget, &mut se);
            let _ = client.poll(now, budget, &mut ce);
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
                assert!(driver.telemetry(sid).is_some());
                driver.disconnect(old, DisconnectReason::LocalClose(1));
                assert!(driver.capabilities(sid).is_some());
                assert!(
                    driver
                        .try_send(old, OutboundMessage::reliable_ordered(vec![1]))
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
    fn deferred_disconnect_always_precedes_next_connected_under_tight_budget()
    -> Result<(), FallbackConfigError> {
        let a = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
        let b = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
        let mut server = ServerRoom::new(SchemaTable::new(), ServerRoomConfig::default());
        let (a_conn, b_conn) = (a.connector(), b.connector());
        server.add_driver(Box::new(a));
        server.add_driver(Box::new(b));
        let count = Cell::new(0);
        let policy = ReconnectPolicy {
            initial_backoff_us: 50,
            max_backoff_us: 50,
            jitter_permille: 0,
            ..ReconnectPolicy::default()
        };
        let mut drv =
            FallbackTransportDriver::new(vec![CandidateSpec::new("mem", 1000)], policy, |_| {
                let n = count.get() + 1;
                count.set(n);
                Ok(Box::new(if n == 1 {
                    a_conn.connect_local_client(vec![])
                } else {
                    b_conn.connect_local_client(vec![])
                }))
            })?;
        let mut evs = Vec::new();
        let _ = drv.poll(Timestamp(0), &mut evs, PollBudget::default());
        let first_sid = match evs.as_slice() {
            [TransportEvent::Connected { session, .. }] => *session,
            other => panic!("expected initial Connected, got {other:?}"),
        };
        let _ = server.poll(Timestamp(0), PollBudget::default(), &mut Vec::new());

        // Queue one message + disconnect on server, then poll with `max_events = 1` AFTER backoff
        // so `pending_disconnect` is staged before the replacement driver connects.
        let (srv_sid, _) = server
            .mux()
            .telemetry(SessionId::new(1, 1))
            .map(|_| (SessionId::new(1, 1), ()))
            .unwrap_or((SessionId::new(1, 1), ()));
        server.disconnect_peer(srv_sid, FAULT);
        evs.clear();
        // Queue a deferred disconnect as if tight budget prevented emission in the prior poll.
        drv.pending_outbound
            .push_back(TransportEvent::Disconnected {
                session: first_sid,
                reason: FAULT,
            });
        let _ = drv.connector.on_disconnected(
            1,
            FAULT,
            Timestamp(10),
            &mut drv.commands,
            &mut drv.observations,
        );
        drv.active = None;
        drv.record();

        // Advance past backoff (`10 + 50 = 60`): replacement dials & connects immediately,
        // yet `Disconnected(first_sid)` MUST appear strictly before `Connected(second_sid)`!
        evs.clear();
        let _ = drv.poll(Timestamp(60), &mut evs, PollBudget::default());
        assert!(
            matches!(
                evs.as_slice(),
                [
                    TransportEvent::Disconnected { session: s1, reason: FAULT },
                    TransportEvent::Connected { session: s2, .. }
                ] if *s1 == first_sid && *s2 != first_sid
            ),
            "unexpected ordering: {evs:?}"
        );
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
        // First poll starts dial at t=0 with zero event budget (`AuthRejected` queued inside child).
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
        let _ = drv.poll(Timestamp::from_millis(200), &mut evs, PollBudget::default());
        assert_eq!(dials.get(), 1);
        assert_eq!(
            drv.phase(),
            FallbackPhase::Stopped {
                reason: FallbackStopReason::AuthRejected(401)
            }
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
        server.add_driver(Box::new(a));
        server.add_driver(Box::new(b));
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
        assert_eq!(drv.phase(), FallbackPhase::Idle);

        let mut evs = Vec::new();
        let _ = drv.poll(Timestamp(0), &mut evs, PollBudget::default());
        let first_sid = match evs.as_slice() {
            [TransportEvent::Connected { session, .. }] => *session,
            other => panic!("expected Connected, got {other:?}"),
        };
        let _ = server.poll(Timestamp(0), PollBudget::default(), &mut Vec::new());
        server.disconnect_peer(SessionId::new(1, 1), FAULT);
        evs.clear();
        let _ = drv.poll(Timestamp(10), &mut evs, PollBudget::default());
        assert!(matches!(drv.phase(), FallbackPhase::WaitingBackoff { .. }));

        // WaitingBackoff ignores stale `first_sid` disconnect (`P1 #3`)!
        drv.disconnect(first_sid, DisconnectReason::LocalClose(0));
        assert!(matches!(drv.phase(), FallbackPhase::WaitingBackoff { .. }));

        // Backoff elapses -> dials replacement and connects cleanly!
        evs.clear();
        let _ = drv.poll(Timestamp(110), &mut evs, PollBudget::default());
        assert!(matches!(
            evs.as_slice(),
            [TransportEvent::Connected { session, .. }] if *session != first_sid
        ));
        Ok(())
    }

    #[test]
    fn late_on_connected_and_timestamp_max_backoff_terminate_cleanly()
    -> Result<(), FallbackConfigError> {
        let mut c = FallbackConnector::new(vec![UDP], ReconnectPolicy::no_reconnect())?;
        let (mut cmds, mut evs) = (Vec::new(), Vec::new());
        assert!(c.start(Timestamp(100), &mut cmds, &mut evs));
        // P2 #2: `on_connected` at/past deadline MUST be rejected so `poll` expires uniformly.
        let deadline = Timestamp(100).saturating_add_micros(UDP.connect_timeout_us);
        assert!(!c.on_connected(1, deadline, &mut evs));
        assert!(matches!(c.phase(), FallbackPhase::Connecting { .. }));
        assert_eq!(c.poll(deadline, &mut cmds, &mut evs), None);
        assert_eq!(
            c.phase(),
            FallbackPhase::Stopped {
                reason: FallbackStopReason::Exhausted
            }
        );

        // P2 #3: Infinite cycles at `Timestamp(u64::MAX)` MUST NOT hot-spin on saturated `resume_at`.
        let inf = ReconnectPolicy {
            max_cycles: None,
            ..ReconnectPolicy::default()
        };
        let mut c2 = FallbackConnector::new(vec![UDP], inf)?;
        cmds.clear();
        evs.clear();
        assert!(c2.start(Timestamp(u64::MAX), &mut cmds, &mut evs));
        assert!(c2.on_disconnected(1, FAULT, Timestamp(u64::MAX), &mut cmds, &mut evs));
        assert_eq!(
            c2.phase(),
            FallbackPhase::Stopped {
                reason: FallbackStopReason::Exhausted
            }
        );
        assert_eq!(c2.poll(Timestamp(u64::MAX), &mut cmds, &mut evs), None);
        Ok(())
    }

    #[test]
    fn deadline_drains_late_connected_and_only_skips_the_same_attempt()
    -> Result<(), FallbackConfigError> {
        use alloc::rc::Rc;
        struct Child {
            client: crate::InMemoryClientDriver,
            polls: Rc<Cell<usize>>,
            reject: bool,
        }
        impl TransportDriver for Child {
            fn poll(
                &mut self,
                _now: Timestamp,
                events: &mut Vec<TransportEvent>,
                budget: PollBudget,
            ) -> PollOutcome {
                let n = self.polls.get();
                self.polls.set(n + 1);
                if self.reject && budget.max_events > 0 {
                    let session = self.client.session_id();
                    if n == 1 {
                        events.push(TransportEvent::Connected {
                            session,
                            peer_id: None,
                            capabilities: self.client.capabilities(session).unwrap(),
                            limits: PayloadLimits::default(),
                        });
                    } else if n == 2 {
                        if budget.max_bytes < 3 {
                            self.polls.set(n);
                            return PollOutcome {
                                blocked_event_min_bytes: Some(3),
                                ..Default::default()
                            };
                        }
                        events.push(TransportEvent::Message(crate::InboundMessage {
                            session,
                            lane: crate::Lane::UnreliableFast,
                            received_at: _now,
                            payload: vec![1, 2, 3],
                        }));
                    } else if n < 10 {
                        events.push(TransportEvent::PayloadLimitsChanged {
                            session,
                            limits: PayloadLimits::default(),
                        });
                    } else if n == 10 {
                        events.push(TransportEvent::Disconnected {
                            session,
                            reason: DisconnectReason::AuthRejected(403),
                        });
                    }
                }

                PollOutcome::default()
            }
            fn try_send(
                &mut self,
                s: SessionId,
                m: OutboundMessage,
            ) -> Result<(), RejectedMessage> {
                self.client.try_send(s, m)
            }
            fn capabilities(&self, s: SessionId) -> Option<TransportCapabilities> {
                self.client.capabilities(s)
            }
            fn payload_limits(&self, s: SessionId) -> Option<PayloadLimits> {
                self.client.payload_limits(s)
            }
            fn telemetry(&self, s: SessionId) -> Option<TransportTelemetry> {
                self.client.telemetry(s)
            }
            fn flush(&mut self, now: Timestamp) {
                self.client.flush(now);
            }
            fn disconnect(&mut self, s: SessionId, r: DisconnectReason) {
                self.client.disconnect(s, r);
            }
        }
        for reject in [true, false] {
            let server =
                InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
            let first = Rc::new(Cell::new(0));
            let second = Rc::new(Cell::new(0));
            let dials = Cell::new(0);
            let mut d = FallbackTransportDriver::new(
                vec![UDP, WS],
                ReconnectPolicy::no_reconnect(),
                |i| {
                    dials.set(dials.get() + 1);
                    Ok(Box::new(Child {
                        client: server.connect_local_client(vec![]),
                        polls: if i == 0 {
                            first.clone()
                        } else {
                            second.clone()
                        },
                        reject,
                    }))
                },
            )?;
            let zero = PollBudget {
                max_events: 0,
                max_bytes: 0,
            };
            let _ = d.poll(Timestamp::ZERO, &mut vec![], zero);
            let _ = d.poll(Timestamp(2_000_000), &mut vec![], zero);
            if reject {
                assert_eq!(dials.get(), 1);
                assert_eq!(
                    d.phase(),
                    FallbackPhase::Stopped {
                        reason: FallbackStopReason::AuthRejected(403)
                    }
                );
            } else {
                assert_eq!(d.active_candidate(), Some((1, "ws")));
                assert_eq!(second.get(), 1);
            }
        }
        Ok(())
    }
}
