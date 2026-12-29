//! Ordered client transport selection, RFC 8305 Happy Eyeballs staggered racing, and reconnect
//! driven entirely by host time.
//!
//! Implement [`TransportFactory`] on a concrete struct to store
//! `ClientRoom<FallbackTransportDriver<MyFactory>>` in host structs without boxing closures, or
//! pass a closure directly for quick setups. Because children are [`ClientTransport`]s, browser
//! visibility changes (`notify_visibility`) and foreground resync requests (`take_resync_needed`)
//! flow cleanly through the fallback driver without type erasure.
//!
//! ```
//! use reelback_core::{
//!     AuthRejectReason, CandidateSpec, ClientTransport, DisconnectReason, FallbackStopReason,
//!     FallbackTransportDriver, PollBudget, ReconnectPolicy, Timestamp,
//! };
//!
//! let candidates = vec![
//!     CandidateSpec::new("WebTransport", 1500),
//!     CandidateSpec::new("WebSocket", 3000),
//! ];
//! let mut attempts = Vec::new();
//! let mut driver = FallbackTransportDriver::boxed(candidates, ReconnectPolicy::default(), |index| {
//!     attempts.push(index);
//!     // Simulate the two dial results without opening sockets.
//!     match index {
//!         0 => Err(DisconnectReason::TimedOut),
//!         _ => Err(DisconnectReason::AuthRejected(AuthRejectReason::DuplicatePeer)),
//!     }
//! })?;
//! let mut events = Vec::new();
//! let _ = driver.poll_client(Timestamp::ZERO, &mut events, PollBudget::default());
//! assert_eq!(
//!     driver.stop_reason(),
//!     Some(FallbackStopReason::AuthRejected(AuthRejectReason::DuplicatePeer))
//! );
//! assert_eq!(attempts, [0, 1]);
//! # Ok::<(), reelback_core::FallbackConfigError>(())
//! ```

use alloc::{boxed::Box, collections::VecDeque, vec, vec::Vec};
use core::fmt;

use crate::{
    AuthRejectReason, ClientTransport, ClientTransportEvent, DisconnectReason, OutboundMessage,
    PayloadLimits, PollBudget, PollOutcome, RejectedMessage, SendError, Timestamp,
    TransportCapabilities, TransportFaultKind, TransportTelemetry,
};

/// Default RFC 8305 Happy Eyeballs stagger delay before racing the next candidate (250 ms).
pub const DEFAULT_STAGGER_DELAY_US: u64 = 250_000;

/// Nameable client dial factory for [`FallbackTransportDriver`].
///
/// Implement this trait on a concrete struct to name `FallbackTransportDriver<MyFactory>` inside
/// host structs. Set `type Transport` to a concrete enum/struct implementing [`ClientTransport`]
/// for zero-allocation static dispatch, or to `Box<dyn ClientTransport>` for heterogeneous
/// candidates without defining a wrapper enum. Closures returning `Result<T, DisconnectReason>`
/// (for any `T: ClientTransport`) implement it automatically.
pub trait TransportFactory {
    /// Client transport produced by each dial attempt.
    type Transport: ClientTransport;

    /// Initiates a dial attempt for `candidate_index` (`0..candidates.len()`).
    fn dial(&mut self, candidate_index: usize) -> Result<Self::Transport, DisconnectReason>;
}

impl<F, T> TransportFactory for F
where
    F: FnMut(usize) -> Result<T, DisconnectReason>,
    T: ClientTransport,
{
    type Transport = T;

    fn dial(&mut self, candidate_index: usize) -> Result<T, DisconnectReason> {
        self(candidate_index)
    }
}

/// Closure adapter pinning the dial return type to `Box<dyn ClientTransport>` so heterogeneous
/// candidate arms (e.g., WebTransport + WebSocket) coerce automatically without explicit casts.
pub struct BoxedTransportFactory<F>(F);

impl<F> TransportFactory for BoxedTransportFactory<F>
where
    F: FnMut(usize) -> Result<Box<dyn ClientTransport>, DisconnectReason>,
{
    type Transport = Box<dyn ClientTransport>;

    fn dial(&mut self, candidate_index: usize) -> Result<Self::Transport, DisconnectReason> {
        (self.0)(candidate_index)
    }
}

/// A candidate's position in the list is its priority and dial factory index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CandidateSpec {
    /// Host-provided transport name.
    pub label: &'static str,
    /// Maximum time allowed for one handshake in microseconds.
    pub connect_timeout_us: u64,
}

impl CandidateSpec {
    /// Creates a candidate with a timeout in milliseconds.
    #[must_use]
    pub const fn new(label: &'static str, connect_timeout_ms: u64) -> Self {
        Self {
            label,
            connect_timeout_us: connect_timeout_ms.saturating_mul(1000),
        }
    }
}

/// Retry and Happy Eyeballs stagger timing in microseconds. Each cycle begins at candidate 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectPolicy {
    /// Base delay before the first retry.
    pub initial_backoff_us: u64,
    /// Hard cap including jitter.
    pub max_backoff_us: u64,
    /// Additional cycles after cycle zero. `Some(0)` tries every candidate once,
    /// `Some(5)` permits six cycles in total, and `None` retries indefinitely.
    ///
    /// Exception: when parallel Happy Eyeballs racing causes a transient rival
    /// [`crate::DUPLICATE_PEER_DISCONNECT_CODE`] (`409`) collision, [`FallbackTransportDriver`]
    /// performs at most one bounded sequential recovery cycle (respecting [`Self::max_backoff_us`])
    /// without consuming a retry cycle.
    pub max_cycles: Option<u32>,
    /// Symmetric jitter amplitude in thousandths, validated in `0..=500`.
    pub jitter_permille: u16,
    /// Deterministic initial state for SplitMix64.
    pub jitter_seed: u64,
    /// A connection lasting at least this long restores the entire retry budget.
    pub reset_cycle_after_connected_us: u64,
    /// Retry clean peer closes after connection establishment.
    pub retry_on_remote_close: bool,
    /// RFC 8305 Happy Eyeballs stagger delay in microseconds before starting the next candidate
    /// in parallel while earlier candidates are still handshaking.
    ///
    /// `Some(250_000)` (default) races the next candidate after 250 ms and immediately cancels
    /// every losing handshake once any candidate connects. `None` dials candidates strictly
    /// sequentially. `Some(0)` is rejected during config validation.
    pub stagger_delay_us: Option<u64>,
}

impl ReconnectPolicy {
    /// Tries the candidate list once with Happy Eyeballs racing and no subsequent retry cycles
    /// (aside from at most one bounded sequential recovery pass if a Happy Eyeballs rival race
    /// collides with [`crate::DUPLICATE_PEER_DISCONNECT_CODE`]).
    #[must_use]
    pub const fn no_reconnect() -> Self {
        Self {
            initial_backoff_us: 500_000,
            max_backoff_us: 15_000_000,
            max_cycles: Some(0),
            jitter_permille: 200,
            jitter_seed: 0x5245_454C_4241_434B,
            reset_cycle_after_connected_us: 10_000_000,
            retry_on_remote_close: false,
            stagger_delay_us: Some(DEFAULT_STAGGER_DELAY_US),
        }
    }

    /// Strict sequential fallback without overlapping Happy Eyeballs dials.
    #[must_use]
    pub const fn sequential() -> Self {
        Self {
            stagger_delay_us: None,
            ..Self::default_const()
        }
    }

    const fn default_const() -> Self {
        Self {
            max_cycles: Some(5),
            ..Self::no_reconnect()
        }
    }
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self::default_const()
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
    /// Happy Eyeballs stagger delay must be `None` (sequential) or `Some(us > 0)`.
    InvalidStaggerDelay,
    /// `reset_cycle_after_connected_us` must be positive when reconnect cycles are enabled.
    ZeroResetAfterConnected,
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
            Self::InvalidStaggerDelay => {
                f.write_str("stagger delay must be None or a positive duration")
            }
            Self::ZeroResetAfterConnected => {
                f.write_str("reset_cycle_after_connected_us must be positive")
            }
        }
    }
}
impl core::error::Error for FallbackConfigError {}

/// Terminal outcome of a connection run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackStopReason {
    /// The host requested shutdown.
    LocalCancelled,
    /// Authentication failed with the given typed reason. Never retry automatically.
    AuthRejected(AuthRejectReason),
    /// Incompatible room or transport protocol version. Never retry automatically.
    ProtocolMismatch,
    /// The peer closed an established connection and retries are disabled.
    RemoteClosed(u16),
    /// No further attempt is available.
    Exhausted,
}

struct RacingAttempt<T> {
    index: usize,
    deadline: Timestamp,
    expired_probes_left: usize,
    driver: T,
}

enum FallbackState<T> {
    Idle {
        next_index: usize,
    },
    Racing {
        attempts: Vec<RacingAttempt<T>>,
        next_index: usize,
        next_stagger_at: Option<Timestamp>,
        /// True if more than one candidate overlapped at any point during this race, even if an
        /// earlier rival already exited before a later rival observed `DUPLICATE_PEER (409)`.
        raced_multiple: bool,
    },
    Connected {
        index: usize,
        since: Timestamp,
        had_cancelled_rivals: bool,
        connected_published: bool,
        driver: T,
    },
    Backoff {
        until: Timestamp,
    },
    Stopped(FallbackStopReason),
}
use FallbackState::*;

/// Client dialer with priority ordering, RFC 8305 Happy Eyeballs staggered racing, reconnect
/// backoff, and browser visibility pass-through.
///
/// Implements [`ClientTransport`] directly for [`crate::ClientRoom`] and `RelayClient`. To mount
/// inside a multi-session [`crate::TransportMux`], wrap with [`crate::ClientAsDriver`] (or call
/// [`crate::TransportMux::mount_client`]).
pub struct FallbackTransportDriver<F: TransportFactory> {
    candidates: Vec<CandidateSpec>,
    policy: ReconnectPolicy,
    dial: F,
    state: FallbackState<F::Transport>,
    cycle: u32,
    rng: u64,
    pending_events: VecDeque<ClientTransportEvent>,
    force_sequential_cycle: bool,
    last_failure: Option<DisconnectReason>,
    last_visibility: Option<bool>,
    pending_resync: bool,
    scratch: Vec<ClientTransportEvent>,
}

impl<F> FallbackTransportDriver<BoxedTransportFactory<F>>
where
    F: FnMut(usize) -> Result<Box<dyn ClientTransport>, DisconnectReason>,
{
    /// Convenience constructor for closures returning heterogeneous boxed [`ClientTransport`]s
    /// (such as WebTransport on candidate 0 and WebSocket on candidate 1) with automatic unsized
    /// return coercion.
    pub fn boxed(
        candidates: Vec<CandidateSpec>,
        policy: ReconnectPolicy,
        dial: F,
    ) -> Result<Self, FallbackConfigError> {
        Self::new(candidates, policy, BoxedTransportFactory(dial))
    }
}

impl<F: TransportFactory> FallbackTransportDriver<F> {
    /// Validates the candidate list and reconnect policy. Dialing starts on the first poll.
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
        if policy.stagger_delay_us == Some(0) {
            return Err(FallbackConfigError::InvalidStaggerDelay);
        }
        if policy.max_cycles != Some(0) && policy.reset_cycle_after_connected_us == 0 {
            return Err(FallbackConfigError::ZeroResetAfterConnected);
        }
        Ok(Self {
            candidates,
            policy,
            dial,
            state: Idle { next_index: 0 },
            cycle: 0,
            rng: policy.jitter_seed,
            pending_events: VecDeque::new(),
            force_sequential_cycle: false,
            last_failure: None,
            last_visibility: None,
            pending_resync: false,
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

    /// Highest-priority currently connected or racing candidate `(index, label)`.
    #[must_use]
    pub fn active_candidate(&self) -> Option<(usize, &'static str)> {
        let index = match &self.state {
            Connected { index, .. } => *index,
            Racing { attempts, .. } => attempts.first()?.index,
            _ => return None,
        };
        Some((index, self.candidates.get(index)?.label))
    }

    /// Number of simultaneously handshaking Happy Eyeballs candidates (`0` when connected/idle).
    #[must_use]
    pub fn racing_count(&self) -> usize {
        match &self.state {
            Racing { attempts, .. } => attempts.len(),
            _ => 0,
        }
    }

    /// Terminal policy decision, including failures before a child acquired a session.
    #[must_use]
    pub fn stop_reason(&self) -> Option<FallbackStopReason> {
        if let Stopped(reason) = self.state {
            Some(reason)
        } else {
            None
        }
    }

    /// Most recent failed attempt, including synchronous dial failures without a session.
    #[must_use]
    pub fn last_failure(&self) -> Option<DisconnectReason> {
        self.last_failure
    }

    /// Idempotently abort an idle, racing, backoff, or active connection.
    pub fn cancel(&mut self) {
        self.close(DisconnectReason::LocalClose(0));
    }

    fn close(&mut self, reason: DisconnectReason) {
        if matches!(self.state, Stopped(_)) {
            return;
        }
        self.pending_resync = false;
        self.force_sequential_cycle = false;
        let mut clear_unpublished = false;
        match &mut self.state {
            Connected {
                driver,
                connected_published,
                ..
            } => {
                clear_unpublished = !*connected_published;
                driver.disconnect(reason);
            }
            Racing { attempts, .. } => {
                for attempt in attempts.iter_mut() {
                    attempt.driver.disconnect(reason);
                }
            }
            _ => {}
        }
        if clear_unpublished {
            self.pending_events.clear();
        }
        self.pending_events
            .push_back(ClientTransportEvent::Disconnected { reason });
        let stop = match reason {
            DisconnectReason::TransportFault(TransportFaultKind::ProtocolMismatch) => {
                FallbackStopReason::ProtocolMismatch
            }
            DisconnectReason::AuthRejected(auth) => FallbackStopReason::AuthRejected(auth),
            _ => FallbackStopReason::LocalCancelled,
        };
        self.state = Stopped(stop);
    }

    fn enter_rival_409_recovery(&mut self, now: Timestamp) {
        let max = self.policy.max_backoff_us;
        let low = 50_000u64.min(max);
        let high = DEFAULT_STAGGER_DELAY_US.min(max);
        let delay = self.policy.initial_backoff_us.clamp(low, high);
        self.force_sequential_cycle = true;
        self.state = Backoff {
            until: now.saturating_add_micros(delay),
        };
    }

    fn enter_backoff_or_stop(&mut self, now: Timestamp, emit_terminal: bool) {
        // Sequential recovery only governs the single recovery cycle after a Happy Eyeballs 409.
        self.force_sequential_cycle = false;
        if self.policy.max_cycles.is_some_and(|max| self.cycle >= max) {
            self.stop_terminal(
                FallbackStopReason::Exhausted,
                self.last_failure.unwrap_or(DisconnectReason::TimedOut),
                emit_terminal,
            );
            return;
        }
        let until = now.saturating_add_micros(self.delay());
        self.cycle = self.cycle.saturating_add(1);
        if until <= now {
            self.stop_terminal(
                FallbackStopReason::Exhausted,
                self.last_failure.unwrap_or(DisconnectReason::TimedOut),
                emit_terminal,
            );
        } else {
            self.state = Backoff { until };
        }
    }

    const fn stop_reason_for_non_retryable(reason: DisconnectReason) -> FallbackStopReason {
        match reason {
            DisconnectReason::AuthRejected(auth) => FallbackStopReason::AuthRejected(auth),
            DisconnectReason::TransportFault(TransportFaultKind::ProtocolMismatch) => {
                FallbackStopReason::ProtocolMismatch
            }
            DisconnectReason::LocalClose(_) => FallbackStopReason::LocalCancelled,
            DisconnectReason::RemoteClose(code) => FallbackStopReason::RemoteClosed(code),
            _ => FallbackStopReason::Exhausted,
        }
    }

    fn stop_terminal(
        &mut self,
        stop: FallbackStopReason,
        reason: DisconnectReason,
        emit_disconnect: bool,
    ) {
        self.pending_resync = false;
        self.force_sequential_cycle = false;
        if let Racing { attempts, .. } = &mut self.state {
            for attempt in attempts.iter_mut() {
                attempt.driver.disconnect(DisconnectReason::LocalClose(0));
            }
        }
        self.state = Stopped(stop);
        if emit_disconnect {
            self.pending_events
                .push_back(ClientTransportEvent::Disconnected { reason });
        }
    }

    fn handle_established_disconnect(&mut self, reason: DisconnectReason, now: Timestamp) {
        self.last_failure = Some(reason);
        self.pending_resync = false;
        let Connected {
            since,
            had_cancelled_rivals,
            ..
        } = self.state
        else {
            return;
        };
        if self.policy.reset_cycle_after_connected_us > 0
            && now.saturating_sub(since) >= self.policy.reset_cycle_after_connected_us
        {
            self.cycle = 0;
        }
        self.pending_events
            .push_back(ClientTransportEvent::Disconnected { reason });
        // If parallel Happy Eyeballs cancelled a rival that had momentarily claimed `PeerId` on
        // the server, the winning candidate can receive a transient `DUPLICATE_PEER (409)` right
        // after promotion. Recover once cleanly after a brief backoff (giving the server time to
        // process the cancelled rival's teardown) via a sequential retry without spending a cycle.
        if had_cancelled_rivals
            && reason == DisconnectReason::AuthRejected(AuthRejectReason::DuplicatePeer)
            && now.saturating_sub(since) < 5_000_000
        {
            self.enter_rival_409_recovery(now);
            return;
        }
        match reason {
            DisconnectReason::AuthRejected(auth) => {
                self.state = Stopped(FallbackStopReason::AuthRejected(auth));
            }
            DisconnectReason::TransportFault(TransportFaultKind::ProtocolMismatch) => {
                self.state = Stopped(FallbackStopReason::ProtocolMismatch);
            }
            DisconnectReason::LocalClose(_) => {
                self.state = Stopped(FallbackStopReason::LocalCancelled);
            }
            DisconnectReason::RemoteClose(code) if !self.policy.retry_on_remote_close => {
                self.state = Stopped(FallbackStopReason::RemoteClosed(code));
            }
            _ => self.enter_backoff_or_stop(now, false),
        }
    }

    fn compute_stagger_at(&self, next_index: usize, now: Timestamp) -> Option<Timestamp> {
        if self.force_sequential_cycle || next_index >= self.candidates.len() {
            return None;
        }
        self.policy
            .stagger_delay_us
            .map(|delay| now.saturating_add_micros(delay))
    }

    fn dial_attempt(
        &mut self,
        index: usize,
        now: Timestamp,
    ) -> Result<RacingAttempt<F::Transport>, DisconnectReason> {
        let candidate = self
            .candidates
            .get(index)
            .ok_or(DisconnectReason::TransportFault(
                TransportFaultKind::Custom(0),
            ))?;
        let mut driver = self.dial.dial(index)?;
        if let Some(visible) = self.last_visibility {
            driver.notify_visibility(visible, now);
        }
        Ok(RacingAttempt {
            index,
            deadline: now.saturating_add_micros(candidate.connect_timeout_us),
            expired_probes_left: 64,
            driver,
        })
    }

    fn drain_pending_events(
        &mut self,
        remaining: &mut PollBudget,
        original_max_bytes: usize,
        events: &mut Vec<ClientTransportEvent>,
    ) -> PollOutcome {
        let mut out = PollOutcome::default();
        while let Some(front) = self.pending_events.front() {
            if remaining.max_events == 0 {
                out.has_pending_work = true;
                break;
            }
            let bytes = front.budget_bytes();
            if bytes > 0 && bytes > remaining.max_bytes {
                out.has_pending_work = true;
                if bytes > original_max_bytes {
                    out.blocked_event_min_bytes = Some(bytes);
                }
                break;
            }
            if let Some(ev) = self.pending_events.pop_front() {
                if matches!(ev, ClientTransportEvent::Connected { .. })
                    && let Connected {
                        connected_published,
                        ..
                    } = &mut self.state
                {
                    *connected_published = true;
                }
                remaining.max_events -= 1;
                remaining.max_bytes = remaining.max_bytes.saturating_sub(bytes);
                events.push(ev);
            }
        }
        out
    }

    fn poll_inner(
        &mut self,
        now: Timestamp,
        mut remaining: PollBudget,
        events: &mut Vec<ClientTransportEvent>,
    ) -> PollOutcome {
        let original_max_bytes = remaining.max_bytes;
        let mut pending_out = PollOutcome::default();
        loop {
            if !self.pending_events.is_empty() {
                pending_out.merge(self.drain_pending_events(
                    &mut remaining,
                    original_max_bytes,
                    events,
                ));
                if !self.pending_events.is_empty() {
                    // Advance inner connection timers without pulling new events while the host
                    // drains buffered events under a tight budget.
                    if let Connected { driver, .. } = &mut self.state {
                        let mut empty = Vec::new();
                        let timer_out = driver.poll_client(
                            now,
                            &mut empty,
                            PollBudget {
                                max_events: 0,
                                max_bytes: 0,
                            },
                        );
                        pending_out.next_wakeup =
                            match (pending_out.next_wakeup, timer_out.next_wakeup) {
                                (Some(a), Some(b)) => Some(a.min(b)),
                                (a, b) => a.or(b),
                            };
                    }
                    return pending_out;
                }
            }

            match &self.state {
                Stopped(_) => return pending_out,
                Backoff { until } if now < *until => {
                    pending_out.merge(PollOutcome {
                        next_wakeup: Some(*until),
                        ..Default::default()
                    });
                    return pending_out;
                }
                Backoff { .. } => {
                    self.state = Idle { next_index: 0 };
                    continue;
                }
                Idle { next_index } => {
                    let index = *next_index;
                    if index >= self.candidates.len() {
                        self.enter_backoff_or_stop(now, true);
                        continue;
                    }
                    match self.dial_attempt(index, now) {
                        Ok(attempt) => {
                            let next_idx = index + 1;
                            let next_stagger_at = self.compute_stagger_at(next_idx, now);
                            self.state = Racing {
                                attempts: vec![attempt],
                                next_index: next_idx,
                                next_stagger_at,
                                raced_multiple: false,
                            };
                        }
                        Err(reason) => {
                            self.last_failure = Some(reason);
                            if !reason.is_retryable() {
                                self.stop_terminal(
                                    Self::stop_reason_for_non_retryable(reason),
                                    reason,
                                    true,
                                );
                            } else if index + 1 < self.candidates.len() {
                                self.state = Idle {
                                    next_index: index + 1,
                                };
                            } else {
                                self.enter_backoff_or_stop(now, true);
                            }
                        }
                    }
                    continue;
                }
                Racing { .. } => {
                    if let Some(mut outcome) =
                        self.poll_racing(now, &mut remaining, original_max_bytes, events)
                    {
                        outcome.merge(pending_out);
                        return outcome;
                    }
                    continue;
                }
                Connected { .. } => {
                    if let Some(mut outcome) =
                        self.poll_connected(now, &mut remaining, original_max_bytes, events)
                    {
                        outcome.merge(pending_out);
                        return outcome;
                    }
                    continue;
                }
            }
        }
    }

    fn poll_racing(
        &mut self,
        now: Timestamp,
        remaining: &mut PollBudget,
        original_max_bytes: usize,
        events: &mut Vec<ClientTransportEvent>,
    ) -> Option<PollOutcome> {
        let Racing {
            mut attempts,
            mut next_index,
            mut next_stagger_at,
            mut raced_multiple,
        } = core::mem::replace(&mut self.state, Idle { next_index: 0 })
        else {
            return Some(PollOutcome::default());
        };
        if attempts.len() > 1 {
            raced_multiple = true;
        }

        let mut combined = PollOutcome::default();
        let mut scratch = core::mem::take(&mut self.scratch);
        let mut i = 0;
        let mut launched_stagger = false;
        loop {
            let stagger_due = next_stagger_at.is_some_and(|stagger_at| now >= stagger_at)
                && next_index < self.candidates.len();
            while i < attempts.len() {
                let has_rivals = raced_multiple || attempts.len() > 1;
                let Some(attempt) = attempts.get_mut(i) else {
                    break;
                };
                let expired = now >= attempt.deadline;
                // When a candidate has expired or a Happy Eyeballs stagger dial is due, probe
                // with a bounded internal lifecycle budget so `max_events == 0` never hides a
                // queued `Connected`/`AuthRejected` or triggers spurious parallel dials.
                let budget = if expired {
                    PollBudget {
                        max_events: attempt.expired_probes_left,
                        max_bytes: usize::MAX,
                    }
                } else if stagger_due && remaining.max_events == 0 {
                    PollBudget {
                        max_events: 8,
                        max_bytes: usize::MAX,
                    }
                } else {
                    *remaining
                };
                scratch.clear();
                let mut outcome = attempt.driver.poll_client(now, &mut scratch, budget);
                if expired {
                    attempt.expired_probes_left =
                        attempt.expired_probes_left.saturating_sub(scratch.len());
                }
                let made_progress = !scratch.is_empty();

                let mut winner_connected: Option<ClientTransportEvent> = None;
                let mut terminal_reason: Option<DisconnectReason> = None;
                let mut failed_reason: Option<DisconnectReason> = None;
                let mut trailing_events: Vec<ClientTransportEvent> = Vec::new();
                let mut same_batch_rival_failure: Option<DisconnectReason> = None;

                for ev in scratch.drain(..) {
                    if winner_connected.is_some() {
                        // When a sibling Happy Eyeballs candidate is still racing and ZERO
                        // application messages arrived on this candidate, absorb any same-batch
                        // retryable failure (or rival `DUPLICATE_PEER (409)`) without promoting
                        // this dead candidate and cancelling the healthy rival. Once any business
                        // message arrives (or on non-retryable closes), commit identically
                        // regardless of PollBudget batching!
                        if has_rivals
                            && trailing_events
                                .iter()
                                .all(|e| !matches!(e, ClientTransportEvent::Message { .. }))
                            && let ClientTransportEvent::Disconnected { reason } = ev
                            && ((reason.is_retryable()
                                && (!matches!(reason, DisconnectReason::RemoteClose(_))
                                    || self.policy.retry_on_remote_close))
                                || reason
                                    == DisconnectReason::AuthRejected(
                                        AuthRejectReason::DuplicatePeer,
                                    ))
                        {
                            same_batch_rival_failure = Some(reason);
                            break;
                        }
                        trailing_events.push(ev);
                        continue;
                    }
                    match ev {
                        ClientTransportEvent::Disconnected { reason } => {
                            self.last_failure = Some(reason);
                            let is_rival_dup = has_rivals
                                && reason
                                    == DisconnectReason::AuthRejected(
                                        AuthRejectReason::DuplicatePeer,
                                    );
                            if !reason.is_retryable() && !is_rival_dup {
                                terminal_reason = Some(reason);
                            } else {
                                failed_reason = Some(reason);
                            }
                            break;
                        }
                        ClientTransportEvent::Connected { .. } if now < attempt.deadline => {
                            winner_connected = Some(ev);
                        }
                        _ => {}
                    }
                }

                if let Some(reason) = same_batch_rival_failure {
                    winner_connected = None;
                    trailing_events.clear();
                    self.last_failure = Some(reason);
                    failed_reason = Some(reason);
                }

                if let Some(reason) = terminal_reason {
                    self.scratch = scratch;
                    for mut a in attempts {
                        a.driver.disconnect(DisconnectReason::LocalClose(0));
                    }
                    self.stop_terminal(Self::stop_reason_for_non_retryable(reason), reason, true);
                    return None;
                }

                if let Some(conn_ev) = winner_connected {
                    let had_cancelled_rivals = has_rivals;
                    let mut winner = attempts.remove(i);
                    for mut loser in attempts {
                        loser.driver.disconnect(DisconnectReason::LocalClose(0));
                    }
                    // Preserve any HardResync already accumulated on THIS winning connection
                    // (e.g. a background-tab pause while Racing before outer poll promoted it).
                    self.pending_resync = winner.driver.take_resync_needed();
                    self.force_sequential_cycle = false;
                    self.state = Connected {
                        index: winner.index,
                        since: now,
                        had_cancelled_rivals,
                        connected_published: false,
                        driver: winner.driver,
                    };
                    self.pending_events.push_back(conn_ev);
                    let mut retired = false;
                    for ev in trailing_events {
                        match ev {
                            ClientTransportEvent::Disconnected { reason } => {
                                self.handle_established_disconnect(reason, now);
                                retired = true;
                                break;
                            }
                            other => self.pending_events.push_back(other),
                        }
                    }
                    self.scratch = scratch;
                    if retired {
                        return None;
                    }
                    let drained = self.drain_pending_events(remaining, original_max_bytes, events);
                    outcome.blocked_event_min_bytes = outcome
                        .blocked_event_min_bytes
                        .filter(|&n| n > original_max_bytes);
                    outcome.merge(drained);
                    return Some(outcome);
                }

                if failed_reason.is_some() {
                    let mut failed = attempts.remove(i);
                    failed.driver.disconnect(DisconnectReason::LocalClose(0));
                    // RFC 8305 §5: on candidate failure, launch the next candidate immediately
                    // instead of waiting out the remaining stagger timer.
                    if next_index < self.candidates.len()
                        && self.policy.stagger_delay_us.is_some()
                        && !self.force_sequential_cycle
                    {
                        next_stagger_at = Some(now);
                        launched_stagger = false;
                    }
                    continue;
                }

                if expired {
                    if made_progress && outcome.has_pending_work && attempt.expired_probes_left > 0
                    {
                        combined.has_pending_work = true;
                        i += 1;
                        continue;
                    }
                    self.last_failure = Some(DisconnectReason::TimedOut);
                    let mut timed_out = attempts.remove(i);
                    timed_out.driver.disconnect(DisconnectReason::TimedOut);
                    if next_index < self.candidates.len()
                        && self.policy.stagger_delay_us.is_some()
                        && !self.force_sequential_cycle
                    {
                        next_stagger_at = Some(now);
                        launched_stagger = false;
                    }
                    continue;
                }

                outcome.next_wakeup = Some(
                    outcome
                        .next_wakeup
                        .map_or(attempt.deadline, |wake| wake.min(attempt.deadline)),
                );
                outcome.blocked_event_min_bytes = outcome
                    .blocked_event_min_bytes
                    .filter(|&n| n > original_max_bytes);
                combined.merge(outcome);
                i += 1;
            }

            // Only launch staggered Happy Eyeballs candidates AFTER polling existing attempts so a
            // queued AuthRejected or early connect on a higher-priority route never dials extras.
            if launched_stagger {
                break;
            }
            launched_stagger = true;
            let mut spawned_any = false;
            while let Some(stagger_at) = next_stagger_at
                && now >= stagger_at
                && next_index < self.candidates.len()
            {
                let idx = next_index;
                next_index += 1;
                match self.dial_attempt(idx, now) {
                    Ok(attempt) => {
                        next_stagger_at = self.compute_stagger_at(next_index, now);
                        attempts.push(attempt);
                        if attempts.len() > 1 {
                            raced_multiple = true;
                        }
                        spawned_any = true;
                    }
                    Err(reason) => {
                        self.last_failure = Some(reason);
                        let is_rival_dup = (raced_multiple || !attempts.is_empty())
                            && reason
                                == DisconnectReason::AuthRejected(AuthRejectReason::DuplicatePeer);
                        if !reason.is_retryable() && !is_rival_dup {
                            self.scratch = scratch;
                            for mut a in attempts {
                                a.driver.disconnect(DisconnectReason::LocalClose(0));
                            }
                            self.stop_terminal(
                                Self::stop_reason_for_non_retryable(reason),
                                reason,
                                true,
                            );
                            return None;
                        }
                        // RFC 8305 §5: synchronous candidate failure must immediately try the next
                        // candidate without waiting another stagger delay.
                        if next_index >= self.candidates.len() {
                            next_stagger_at = None;
                        }
                    }
                }
            }
            if !spawned_any {
                break;
            }
        }
        self.scratch = scratch;

        if attempts.is_empty() {
            if next_index < self.candidates.len() {
                self.state = Idle { next_index };
            } else if raced_multiple
                && !self.force_sequential_cycle
                && self.last_failure
                    == Some(DisconnectReason::AuthRejected(
                        AuthRejectReason::DuplicatePeer,
                    ))
            {
                self.enter_rival_409_recovery(now);
            } else {
                self.enter_backoff_or_stop(now, true);
            }
            return None;
        }

        if let Some(stagger_at) = next_stagger_at {
            combined.merge(PollOutcome {
                next_wakeup: Some(stagger_at),
                ..Default::default()
            });
        }
        self.state = Racing {
            attempts,
            next_index,
            next_stagger_at,
            raced_multiple,
        };
        Some(combined)
    }

    fn poll_connected(
        &mut self,
        now: Timestamp,
        remaining: &mut PollBudget,
        original_max_bytes: usize,
        events: &mut Vec<ClientTransportEvent>,
    ) -> Option<PollOutcome> {
        let Connected { driver, .. } = &mut self.state else {
            return Some(PollOutcome::default());
        };
        let mut scratch = core::mem::take(&mut self.scratch);
        scratch.clear();
        let mut outcome = driver.poll_client(now, &mut scratch, *remaining);
        self.pending_resync |= driver.take_resync_needed();
        let mut retired = false;
        for ev in scratch.drain(..) {
            let bytes = ev.budget_bytes();
            match ev {
                ClientTransportEvent::Disconnected { reason } => {
                    self.handle_established_disconnect(reason, now);
                    retired = true;
                    break;
                }
                ClientTransportEvent::Connected { .. } => {}
                other => {
                    events.push(other);
                    remaining.max_events = remaining.max_events.saturating_sub(1);
                    remaining.max_bytes = remaining.max_bytes.saturating_sub(bytes);
                }
            }
        }
        self.scratch = scratch;
        if retired {
            return None;
        }
        outcome.blocked_event_min_bytes = outcome
            .blocked_event_min_bytes
            .filter(|&n| n > original_max_bytes);
        Some(outcome)
    }
}

impl<F: TransportFactory> ClientTransport for FallbackTransportDriver<F> {
    fn poll_client(
        &mut self,
        now: Timestamp,
        events: &mut Vec<ClientTransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        self.poll_inner(now, budget, events)
    }

    fn try_send(
        &mut self,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        match &mut self.state {
            Connected { driver, .. } => driver.try_send(message, now),
            Stopped(_) => Err(RejectedMessage {
                message,
                error: SendError::Closed,
            }),
            _ => Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            }),
        }
    }

    fn capabilities(&self) -> Option<TransportCapabilities> {
        if let Connected { driver, .. } = &self.state {
            driver.capabilities()
        } else {
            None
        }
    }

    fn payload_limits(&self) -> Option<PayloadLimits> {
        if let Connected { driver, .. } = &self.state {
            driver.payload_limits()
        } else {
            None
        }
    }

    fn telemetry(&self, now: Timestamp) -> Option<TransportTelemetry> {
        if let Connected { driver, .. } = &self.state {
            driver.telemetry(now)
        } else {
            None
        }
    }

    fn flush(&mut self, now: Timestamp) {
        match &mut self.state {
            Connected { driver, .. } => driver.flush(now),
            Racing { attempts, .. } => {
                for attempt in attempts.iter_mut() {
                    attempt.driver.flush(now);
                }
            }
            _ => {}
        }
    }

    fn disconnect(&mut self, reason: DisconnectReason) {
        self.close(reason);
    }

    fn notify_visibility(&mut self, visible: bool, now: Timestamp) {
        self.last_visibility = Some(visible);
        match &mut self.state {
            Connected { driver, .. } => driver.notify_visibility(visible, now),
            Racing { attempts, .. } => {
                for attempt in attempts.iter_mut() {
                    attempt.driver.notify_visibility(visible, now);
                }
            }
            _ => {}
        }
    }

    fn take_resync_needed(&mut self) -> bool {
        if let Connected { driver, .. } = &mut self.state {
            self.pending_resync |= driver.take_resync_needed();
        }
        core::mem::take(&mut self.pending_resync)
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

    const FAULT: DisconnectReason =
        DisconnectReason::TransportFault(TransportFaultKind::Custom(99));
    const UDP: CandidateSpec = CandidateSpec::new("udp", 2000);
    const WT: CandidateSpec = CandidateSpec::new("wt", 2000);
    const WS: CandidateSpec = CandidateSpec::new("ws", 3000);

    #[test]
    fn validates_candidates_and_enabled_policy() {
        let default = ReconnectPolicy::default();
        let check =
            |list, policy| FallbackTransportDriver::boxed(list, policy, |_| Err(FAULT)).err();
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
        assert_eq!(
            check(
                vec![UDP],
                ReconnectPolicy {
                    stagger_delay_us: Some(0),
                    ..default
                }
            ),
            Some(FallbackConfigError::InvalidStaggerDelay)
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
        let _ = crate::TransportDriver::poll(
            &mut rejected,
            Timestamp::ZERO,
            &mut Vec::new(),
            PollBudget::default(),
        );
        for now in [Timestamp::ZERO, Timestamp(u64::MAX)] {
            assert_eq!(
                room.poll(now, PollBudget::default(), &mut events),
                PollOutcome::default()
            );
            assert_eq!(
                room.driver().stop_reason(),
                Some(FallbackStopReason::AuthRejected(AuthRejectReason::Custom(
                    401
                )))
            );
        }
        assert_eq!(
            events,
            vec![ClientRoomEvent::Disconnected {
                reason: DisconnectReason::AuthRejected(AuthRejectReason::Custom(401))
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
            assert_eq!(client.session_id(), crate::SessionId::new(1, 1));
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
            assert!(client.is_connected());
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
                assert!(!client.is_connected());
            } else {
                let driver = client.driver_mut();
                assert!(driver.payload_limits().is_some());
                assert!(driver.telemetry(now).is_some());
                assert!(driver.capabilities().is_some());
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
                    matches!(ce.last(), Some(ClientRoomEvent::AppMessageReceived { payload, .. }) if payload == b"new")
                );
                client
                    .driver_mut()
                    .disconnect(DisconnectReason::LocalClose(7));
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
        let out0 = drv.poll_client(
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
        let _ = crate::TransportDriver::poll(
            &mut srv_owned,
            Timestamp(0),
            &mut Vec::new(),
            PollBudget::default(),
        );

        // Next poll occurs AT/PAST the 100ms connect deadline: `AuthRejected(401)` MUST win over
        // timeout failover and candidate 1 MUST NEVER be dialed!
        let now = Timestamp::from_millis(200);
        for _ in 0..2 {
            let outcome = drv.poll_client(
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
                Some(FallbackStopReason::AuthRejected(AuthRejectReason::Custom(
                    401
                )))
            );
            assert_eq!(dials.get(), 1);
        }
        let _ = drv.poll_client(now, &mut evs, PollBudget::default());
        let _ = drv.poll_client(now, &mut evs, PollBudget::default());
        assert_eq!(dials.get(), 1);
        assert_eq!(
            drv.stop_reason(),
            Some(FallbackStopReason::AuthRejected(AuthRejectReason::Custom(
                401
            )))
        );
        assert!(matches!(
            evs.as_slice(),
            [ClientTransportEvent::Disconnected {
                reason: DisconnectReason::AuthRejected(AuthRejectReason::Custom(401)),
            }]
        ));
        Ok(())
    }

    #[test]
    fn stale_session_disconnect_never_cancels_idle_backoff_or_connecting()
    -> Result<(), FallbackConfigError> {
        use crate::{ClientAsDriver, SessionId, TransportDriver, TransportEvent};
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
        let mut drv = ClientAsDriver::new(FallbackTransportDriver::new(vec![UDP], policy, |_| {
            let n = dials.get() + 1;
            dials.set(n);
            Ok(Box::new(if n == 1 {
                a_conn.connect_local_client(vec![])
            } else {
                b_conn.connect_local_client(vec![])
            }))
        })?);
        let stale = SessionId::new(99, 1);
        drv.disconnect(stale, DisconnectReason::LocalClose(0));
        assert_eq!(drv.inner().stop_reason(), None);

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
        assert!(matches!(drv.inner().state, Backoff { .. }));

        drv.disconnect(first_sid, DisconnectReason::LocalClose(0));
        assert!(matches!(drv.inner().state, Backoff { .. }));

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

    #[test]
    fn happy_eyeballs_races_after_250ms_and_cancels_blackholed_loser()
    -> Result<(), FallbackConfigError> {
        use alloc::rc::Rc;
        struct MockClient {
            connect_at: Option<Timestamp>,
            connected: bool,
            disconnected: Rc<Cell<bool>>,
            visible_events: Rc<core::cell::RefCell<Vec<bool>>>,
            resync_flag: Rc<Cell<bool>>,
        }
        impl ClientTransport for MockClient {
            fn poll_client(
                &mut self,
                now: Timestamp,
                events: &mut Vec<ClientTransportEvent>,
                budget: PollBudget,
            ) -> PollOutcome {
                if !self.connected
                    && budget.max_events > 0
                    && let Some(at) = self.connect_at
                    && now >= at
                {
                    self.connected = true;
                    events.push(ClientTransportEvent::Connected {
                        capabilities: TransportCapabilities {
                            unreliable: crate::UnreliableCapability::Datagram,
                            bulk: crate::BulkCapability::IndependentStreams,
                            reliability_owner: TransportCapabilities::native_owners(
                                crate::ReliabilityOwner::None,
                            ),
                            encrypted: true,
                            native_telemetry: true,
                        },
                        limits: PayloadLimits::default(),
                    });
                }
                PollOutcome::default()
            }
            fn try_send(
                &mut self,
                message: OutboundMessage,
                _: Timestamp,
            ) -> Result<(), RejectedMessage> {
                Err(RejectedMessage {
                    message,
                    error: SendError::NotConnected,
                })
            }
            fn capabilities(&self) -> Option<TransportCapabilities> {
                None
            }
            fn payload_limits(&self) -> Option<PayloadLimits> {
                None
            }
            fn telemetry(&self, _: Timestamp) -> Option<TransportTelemetry> {
                None
            }
            fn flush(&mut self, _: Timestamp) {}
            fn disconnect(&mut self, _: DisconnectReason) {
                self.disconnected.set(true);
            }
            fn notify_visibility(&mut self, visible: bool, _now: Timestamp) {
                self.visible_events.borrow_mut().push(visible);
                if visible {
                    self.resync_flag.set(true);
                }
            }
            fn take_resync_needed(&mut self) -> bool {
                self.resync_flag.replace(false)
            }
        }

        // Nameable concrete TransportFactory struct!
        struct NamedFactory {
            dials: Rc<core::cell::RefCell<Vec<usize>>>,
            loser_disconnected: Rc<Cell<bool>>,
            winner_vis: Rc<core::cell::RefCell<Vec<bool>>>,
            winner_resync: Rc<Cell<bool>>,
        }
        impl TransportFactory for NamedFactory {
            type Transport = Box<dyn ClientTransport>;

            fn dial(
                &mut self,
                candidate_index: usize,
            ) -> Result<Self::Transport, DisconnectReason> {
                self.dials.borrow_mut().push(candidate_index);
                if candidate_index == 0 {
                    // Blackholed UDP/WT: never connects within its 2000ms timeout!
                    Ok(Box::new(MockClient {
                        connect_at: None,
                        connected: false,
                        disconnected: self.loser_disconnected.clone(),
                        visible_events: Rc::new(core::cell::RefCell::new(Vec::new())),
                        resync_flag: Rc::new(Cell::new(false)),
                    }))
                } else {
                    // Fallback WS connects 50ms after its 250ms staggered launch (at t=300ms).
                    Ok(Box::new(MockClient {
                        connect_at: Some(Timestamp::from_millis(300)),
                        connected: false,
                        disconnected: Rc::new(Cell::new(false)),
                        visible_events: self.winner_vis.clone(),
                        resync_flag: self.winner_resync.clone(),
                    }))
                }
            }
        }

        let dials = Rc::new(core::cell::RefCell::new(Vec::new()));
        let loser_disconnected = Rc::new(Cell::new(false));
        let winner_vis = Rc::new(core::cell::RefCell::new(Vec::new()));
        let winner_resync = Rc::new(Cell::new(false));
        let factory = NamedFactory {
            dials: dials.clone(),
            loser_disconnected: loser_disconnected.clone(),
            winner_vis: winner_vis.clone(),
            winner_resync: winner_resync.clone(),
        };
        let mut drv: FallbackTransportDriver<NamedFactory> =
            FallbackTransportDriver::new(vec![WT, WS], ReconnectPolicy::default(), factory)?;

        // Tab goes hidden before WS is even dialed!
        drv.notify_visibility(false, Timestamp(0));
        let mut evs = Vec::new();
        let out0 = drv.poll_client(Timestamp(0), &mut evs, PollBudget::default());
        assert_eq!(*dials.borrow(), vec![0]);
        assert_eq!(drv.racing_count(), 1);
        // Next wakeup MUST honor the 250ms Happy Eyeballs stagger!
        assert_eq!(out0.next_wakeup, Some(Timestamp::from_millis(250)));

        // At 250ms, candidate 1 launches in parallel AND inherits hidden visibility!
        let _ = drv.poll_client(Timestamp::from_millis(250), &mut evs, PollBudget::default());
        assert_eq!(*dials.borrow(), vec![0, 1]);
        assert_eq!(drv.racing_count(), 2);
        assert_eq!(*winner_vis.borrow(), vec![false]);

        // At 300ms (1.7s faster than candidate 0's 2000ms timeout!), candidate 1 wins and cancels loser!
        let _ = drv.poll_client(Timestamp::from_millis(300), &mut evs, PollBudget::default());
        assert!(matches!(
            evs.as_slice(),
            [ClientTransportEvent::Connected { .. }]
        ));
        assert_eq!(drv.active_candidate(), Some((1, "ws")));
        assert_eq!(drv.racing_count(), 0);
        assert!(loser_disconnected.get());

        // Foreground return propagates through FallbackTransportDriver and surfaces take_resync_needed()!
        drv.notify_visibility(true, Timestamp::from_millis(300));
        assert_eq!(*winner_vis.borrow(), vec![false, true]);
        assert!(drv.take_resync_needed());
        assert!(!drv.take_resync_needed());
        Ok(())
    }

    #[test]
    fn racing_auth_rejection_immediately_aborts_sibling_candidates()
    -> Result<(), FallbackConfigError> {
        use alloc::rc::Rc;
        struct RejectAt {
            reject_at: Option<Timestamp>,
            disconnected: Rc<Cell<bool>>,
        }
        impl ClientTransport for RejectAt {
            fn poll_client(
                &mut self,
                now: Timestamp,
                events: &mut Vec<ClientTransportEvent>,
                budget: PollBudget,
            ) -> PollOutcome {
                if budget.max_events > 0
                    && let Some(at) = self.reject_at
                    && now >= at
                {
                    self.reject_at = None;
                    events.push(ClientTransportEvent::Disconnected {
                        reason: DisconnectReason::AuthRejected(AuthRejectReason::Custom(403)),
                    });
                }
                PollOutcome::default()
            }
            fn try_send(
                &mut self,
                message: OutboundMessage,
                _: Timestamp,
            ) -> Result<(), RejectedMessage> {
                Err(RejectedMessage {
                    message,
                    error: SendError::NotConnected,
                })
            }
            fn capabilities(&self) -> Option<TransportCapabilities> {
                None
            }
            fn payload_limits(&self) -> Option<PayloadLimits> {
                None
            }
            fn telemetry(&self, _: Timestamp) -> Option<TransportTelemetry> {
                None
            }
            fn flush(&mut self, _: Timestamp) {}
            fn disconnect(&mut self, _: DisconnectReason) {
                self.disconnected.set(true);
            }
        }
        let c0_disc = Rc::new(Cell::new(false));
        let c1_disc = Rc::new(Cell::new(false));
        let (d0, d1) = (c0_disc.clone(), c1_disc.clone());
        let mut drv =
            FallbackTransportDriver::new(vec![WT, WS], ReconnectPolicy::default(), move |idx| {
                Ok(RejectAt {
                    reject_at: if idx == 1 {
                        Some(Timestamp::from_millis(260))
                    } else {
                        None
                    },
                    disconnected: if idx == 0 { d0.clone() } else { d1.clone() },
                })
            })?;
        let mut evs = Vec::new();
        let _ = drv.poll_client(Timestamp(0), &mut evs, PollBudget::default());
        let _ = drv.poll_client(Timestamp::from_millis(250), &mut evs, PollBudget::default());
        assert_eq!(drv.racing_count(), 2);
        // Candidate 1 rejects auth at 260ms -> candidate 0 is immediately cancelled & driver stops.
        let _ = drv.poll_client(Timestamp::from_millis(260), &mut evs, PollBudget::default());
        assert_eq!(
            drv.stop_reason(),
            Some(FallbackStopReason::AuthRejected(AuthRejectReason::Custom(
                403
            )))
        );
        assert!(c0_disc.get());
        assert_eq!(
            evs,
            vec![ClientTransportEvent::Disconnected {
                reason: DisconnectReason::AuthRejected(AuthRejectReason::Custom(403))
            }]
        );
        Ok(())
    }
}
