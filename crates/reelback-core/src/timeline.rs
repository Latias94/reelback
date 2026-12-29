//! Strongly typed frame phases, verification frontiers, and three-loop anti-oscillation
//! clock/delay control (ADR-0004).

/// State immediately *before* executing simulation input for frame `F` (`INV-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct BeforeFrame(pub u64);

impl BeforeFrame {
    /// Initial frame `0`.
    pub const ZERO: Self = Self(0);

    /// Returns the raw frame number.
    #[inline]
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Returns the `CompletedTick` reached immediately after stepping `self`.
    #[inline]
    #[must_use]
    pub const fn after_step(self) -> CompletedTick {
        CompletedTick(self.0)
    }

    /// Advances by `delta` frames with overflow protection.
    #[inline]
    #[must_use]
    pub const fn checked_add(self, delta: u64) -> Option<Self> {
        match self.0.checked_add(delta) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Rewinds by `delta` frames with underflow protection.
    #[inline]
    #[must_use]
    pub const fn checked_sub(self, delta: u64) -> Option<Self> {
        match self.0.checked_sub(delta) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
}

/// State immediately *after* completing simulation step `T`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct CompletedTick(pub u64);

impl CompletedTick {
    /// Returns the raw completed tick number.
    #[inline]
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Returns the next `BeforeFrame` (`T + 1`) following this completed tick.
    #[inline]
    #[must_use]
    pub const fn next_before(self) -> Option<BeforeFrame> {
        match self.0.checked_add(1) {
            Some(v) => Some(BeforeFrame(v)),
            None => None,
        }
    }
}

/// External injected monotonic timestamp in microseconds (zero wall-clock calls inside core).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Timestamp(pub u64);

impl Timestamp {
    /// Timestamp origin (`0 us`).
    pub const ZERO: Self = Self(0);

    /// Creates a timestamp from microseconds.
    #[inline]
    #[must_use]
    pub const fn from_micros(us: u64) -> Self {
        Self(us)
    }

    /// Creates a timestamp from milliseconds.
    #[inline]
    #[must_use]
    pub const fn from_millis(ms: u64) -> Self {
        Self(ms.saturating_mul(1000))
    }

    /// Raw microseconds.
    #[inline]
    #[must_use]
    pub const fn as_micros(self) -> u64 {
        self.0
    }

    /// Advances by `delta_us` microseconds.
    #[inline]
    #[must_use]
    pub const fn saturating_add_micros(self, delta_us: u64) -> Self {
        Self(self.0.saturating_add(delta_us))
    }

    /// Elapsed microseconds since `earlier`, saturating at `0`.
    #[inline]
    #[must_use]
    pub const fn saturating_sub(self, earlier: Self) -> u64 {
        self.0.saturating_sub(earlier.0)
    }
}

/// Four-stage confirmation frontier separating receipt, materialization, reconciliation, and commit.
///
/// Invariant: `committed <= reconciled <= materialized <= received` (when present).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VerificationFrontier {
    /// Latest tick for which raw authoritative data was received.
    received: Option<CompletedTick>,
    /// Latest tick whose dependencies and baseline deltas materialized completely.
    materialized: Option<CompletedTick>,
    /// Latest tick reconciled against local simulation state.
    reconciled: Option<CompletedTick>,
    /// Irreversible committed tick safe for external side effects and quarantine reclaim.
    committed: Option<CompletedTick>,
}

impl VerificationFrontier {
    /// Highest tick received.
    pub const fn received(&self) -> Option<CompletedTick> {
        self.received
    }
    /// Highest tick reconciled.
    pub const fn reconciled(&self) -> Option<CompletedTick> {
        self.reconciled
    }
    /// Highest tick fully materialized.
    pub const fn materialized(&self) -> Option<CompletedTick> {
        self.materialized
    }
    /// Irreversible tick safe for external effects.
    pub const fn committed(&self) -> Option<CompletedTick> {
        self.committed
    }
    /// Monotonically advances `received`.
    pub fn mark_received(&mut self, tick: CompletedTick) {
        if self.received.is_none_or(|cur| tick > cur) {
            self.received = Some(tick);
        }
    }

    /// Monotonically advances `materialized` (clamped by `received`).
    pub fn mark_materialized(&mut self, tick: CompletedTick) {
        self.mark_received(tick);
        if self.materialized.is_none_or(|cur| tick > cur) {
            self.materialized = Some(tick);
        }
    }

    /// Monotonically advances `reconciled` only up to `materialized`.
    pub fn mark_reconciled(&mut self, tick: CompletedTick) -> bool {
        let Some(mat) = self.materialized else {
            return false;
        };
        if tick > mat {
            return false;
        }
        if self.reconciled.is_none_or(|cur| tick > cur) {
            self.reconciled = Some(tick);
        }
        true
    }

    /// Monotonically advances `committed` only up to `reconciled`.
    pub fn mark_committed(&mut self, tick: CompletedTick) -> bool {
        let Some(rec) = self.reconciled else {
            return false;
        };
        if tick > rec {
            return false;
        }
        if self.committed.is_none_or(|cur| tick > cur) {
            self.committed = Some(tick);
        }
        true
    }
}

/// Loop 1 — Deterministic integer-microsecond RTT & jitter estimator (RFC 6298 EWMA).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RttEstimator {
    initialized: bool,
    srtt_us: u64,
    rttvar_us: u64,
    samples: u32,
}

impl RttEstimator {
    /// Records one valid RTT sample in microseconds.
    pub fn observe(&mut self, rtt_us: u64) {
        if !self.initialized {
            self.initialized = true;
            self.srtt_us = rtt_us;
            self.rttvar_us = rtt_us / 2;
        } else {
            let abs_err = self.srtt_us.abs_diff(rtt_us);
            // Compute EWMA in u128 so arbitrarily large timestamps never overflow.
            // rttvar = 3/4 * rttvar + 1/4 * |srtt - rtt|
            self.rttvar_us = ((u128::from(self.rttvar_us) * 3 + u128::from(abs_err)) / 4) as u64;
            // srtt = 7/8 * srtt + 1/8 * rtt
            self.srtt_us = ((u128::from(self.srtt_us) * 7 + u128::from(rtt_us)) / 8) as u64;
        }
        self.samples = self.samples.saturating_add(1);
    }

    /// Smoothed RTT in microseconds, if at least one sample arrived.
    #[inline]
    #[must_use]
    pub const fn srtt_us(&self) -> Option<u64> {
        if self.initialized {
            Some(self.srtt_us)
        } else {
            None
        }
    }

    /// Estimated jitter / RTT variance in microseconds.
    #[inline]
    #[must_use]
    pub const fn jitter_us(&self) -> Option<u64> {
        if self.initialized {
            Some(self.rttvar_us)
        } else {
            None
        }
    }

    /// Total valid samples observed.
    #[inline]
    #[must_use]
    pub const fn sample_count(&self) -> u32 {
        self.samples
    }
}

/// Loop 2 — Bounded, slew-rate-limited clock dilation controller with sign-flip streak reset.
///
/// Prevents alternating jitter noise from triggering speedup/slowdown oscillation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockDilationConfig {
    /// Minimum speed in per-mille (default `980` = `0.98x`).
    pub min_speed_permille: u16,
    /// Maximum speed in per-mille (default `1020` = `1.02x`).
    pub max_speed_permille: u16,
    /// Maximum change in per-mille per control step (slew-rate limit, default `2`).
    pub max_slew_per_step: u16,
    /// Deadband in milli-ticks (`1000` = 1 tick) inside which speed returns smoothly to `1000`.
    pub deadband_milli_ticks: i32,
    /// Consecutive same-sign samples required before accelerating/decelerating.
    pub required_streak: u8,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Live speed, direction and hysteresis for the fast clock loop.
pub struct ClockDilationController {
    config: ClockDilationConfig,
    current_speed_permille: u16,
    last_sign: i8,
    same_sign_streak: u8,
}

impl Default for ClockDilationConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl ClockDilationConfig {
    /// Creates a clock dilation controller with recommended anti-oscillation defaults (`±2%`, streak `3`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            min_speed_permille: 980,
            max_speed_permille: 1020,
            max_slew_per_step: 2,
            deadband_milli_ticks: 250,
            required_streak: 3,
        }
    }
    /// Check the speed range, deadband and slew constraints.
    pub fn validate(&self) -> Result<(), crate::SessionConfigError> {
        if self.min_speed_permille == 0
            || self.min_speed_permille > 1000
            || self.max_speed_permille < 1000
            || self.max_slew_per_step == 0
            || self.deadband_milli_ticks < 0
            || self.required_streak == 0
        {
            return Err(crate::SessionConfigError::InvalidPresetConstraint);
        }
        Ok(())
    }
}
impl Default for ClockDilationController {
    fn default() -> Self {
        Self {
            config: ClockDilationConfig::default(),
            current_speed_permille: 1000,
            last_sign: 0,
            same_sign_streak: 0,
        }
    }
}
impl ClockDilationController {
    /// Validated settings driving this clock.
    pub const fn config(&self) -> ClockDilationConfig {
        self.config
    }
    /// Start at normal speed with a validated configuration.
    pub fn new(config: ClockDilationConfig) -> Result<Self, crate::SessionConfigError> {
        config.validate()?;
        Ok(Self {
            config,
            current_speed_permille: 1000,
            last_sign: 0,
            same_sign_streak: 0,
        })
    }

    /// Current speed multiplier in per-mille (`1000` = `1.000x`).
    #[inline]
    #[must_use]
    pub const fn speed_permille(&self) -> u16 {
        self.current_speed_permille
    }

    /// Updates clock dilation from signed `tick_error_milli` (`> 0` means client is behind target).
    ///
    /// Alternating error signs immediately reset the streak and prevent oscillation.
    pub fn update(&mut self, tick_error_milli: i32) -> u16 {
        let deadband = self.config.deadband_milli_ticks.saturating_abs();
        let sign = if tick_error_milli > deadband {
            1
        } else if tick_error_milli < deadband.saturating_neg() {
            -1
        } else {
            0
        };

        if sign == 0 {
            self.last_sign = 0;
            self.same_sign_streak = 0;
            self.slew_toward(1000);
            return self.current_speed_permille;
        }

        let changed = sign != self.last_sign;
        self.last_sign = sign;
        self.same_sign_streak = if changed {
            1
        } else {
            self.same_sign_streak.saturating_add(1)
        };
        if self.same_sign_streak < self.config.required_streak {
            if changed {
                self.slew_toward(1000);
            }
            return self.current_speed_permille;
        }

        let (lo_speed, hi_speed) = (
            self.config.min_speed_permille,
            self.config.max_speed_permille,
        );
        // Proportional target clamped to [lo_speed, hi_speed] (1000 milli-ticks => ±10 permille).
        let delta =
            (tick_error_milli / 100).clamp(i32::from(lo_speed) - 1000, i32::from(hi_speed) - 1000);
        let target = (1000 + delta).clamp(i32::from(lo_speed), i32::from(hi_speed)) as u16;
        self.slew_toward(target);
        self.current_speed_permille
    }

    fn slew_toward(&mut self, target: u16) {
        let cur = self.current_speed_permille;
        let step = self.config.max_slew_per_step.max(1);
        self.current_speed_permille = if target > cur {
            cur.saturating_add(step).min(target)
        } else {
            cur.saturating_sub(step).max(target)
        };
    }
}

/// Loop 3 — Slow, hysteresis-gated discrete input-delay controller decoupled from fast RTT jitter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputDelayConfig {
    /// Minimum permitted discrete input delay in ticks.
    pub min_delay: u8,
    /// Maximum permitted discrete input delay in ticks.
    pub max_delay: u8,
    /// Sustained windows above pressure threshold required to increase delay.
    pub up_hysteresis_windows: u8,
    /// Sustained calm windows required to recommend decreasing delay.
    pub down_hysteresis_windows: u8,
    /// Delay at the beginning of a match.
    pub initial_delay: u8,
    /// Late input rate in per mille triggering pressure.
    pub pressure_late_permille: u16,
    /// Consecutive losses triggering pressure.
    pub pressure_loss_run: u16,
    /// Highest late rate permitting a delay reduction.
    pub calm_late_permille: u16,
    /// Largest loss run permitting a delay reduction.
    pub calm_loss_run: u16,
}
impl Default for InputDelayConfig {
    fn default() -> Self {
        Self::new(0, 4, 1)
    }
}
impl InputDelayConfig {
    /// Configure delay bounds with the default pressure and hysteresis thresholds.
    pub const fn new(min_delay: u8, max_delay: u8, initial_delay: u8) -> Self {
        Self {
            min_delay,
            max_delay,
            initial_delay,
            up_hysteresis_windows: 3,
            down_hysteresis_windows: 12,
            pressure_late_permille: 50,
            pressure_loss_run: 3,
            calm_late_permille: 5,
            calm_loss_run: 1,
        }
    }
    /// Check delay bounds and separation of pressure and calm thresholds.
    pub fn validate(&self) -> Result<(), crate::SessionConfigError> {
        if !(self.min_delay..=self.max_delay).contains(&self.initial_delay)
            || self.up_hysteresis_windows == 0
            || self.down_hysteresis_windows == 0
            || self.pressure_late_permille > 1000
            || self.calm_late_permille >= self.pressure_late_permille
            || self.calm_loss_run >= self.pressure_loss_run
        {
            return Err(crate::SessionConfigError::InvalidPresetConstraint);
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Live delay and hysteresis counters for the slow control loop.
pub struct InputDelayController {
    config: InputDelayConfig,
    current_delay: u8,
    high_pressure_streak: u8,
    calm_streak: u8,
}
impl InputDelayController {
    /// Initialize the delay and clear pressure history.
    pub fn new(config: InputDelayConfig) -> Result<Self, crate::SessionConfigError> {
        config.validate()?;
        Ok(Self::from_validated(config, config.initial_delay))
    }
    pub(crate) fn from_validated(config: InputDelayConfig, current_delay: u8) -> Self {
        Self {
            config,
            current_delay,
            high_pressure_streak: 0,
            calm_streak: 0,
        }
    }
    /// Validated settings driving this delay controller.
    pub const fn config(&self) -> InputDelayConfig {
        self.config
    }
    /// Match the live session after a reset or a host-driven increase.
    pub(crate) fn synchronize(&mut self, delay: u8) {
        self.current_delay = delay;
        self.high_pressure_streak = 0;
        self.calm_streak = 0;
    }
    /// Currently active input delay in ticks.
    #[inline]
    #[must_use]
    pub const fn current_delay(&self) -> u8 {
        self.current_delay
    }

    /// Evaluates one slow control window and returns `Some(new_delay)` only when hysteresis clears.
    ///
    /// `allow_decrease` should be `false` in Mode A sessions where mid-session delay decreases are
    /// forbidden without a coordinated switch frame.
    pub fn evaluate(
        &mut self,
        late_input_permille: u16,
        max_consecutive_lost_run: u16,
        allow_decrease: bool,
    ) -> Option<u8> {
        let under_pressure = late_input_permille >= self.config.pressure_late_permille
            || max_consecutive_lost_run >= self.config.pressure_loss_run;
        let very_calm = late_input_permille <= self.config.calm_late_permille
            && max_consecutive_lost_run <= self.config.calm_loss_run;

        if under_pressure {
            self.calm_streak = 0;
            self.high_pressure_streak = self.high_pressure_streak.saturating_add(1);
            if self.high_pressure_streak >= self.config.up_hysteresis_windows
                && self.current_delay < self.config.max_delay
            {
                self.current_delay += 1;
                self.high_pressure_streak = 0;
                return Some(self.current_delay);
            }
        } else if very_calm && allow_decrease {
            self.high_pressure_streak = 0;
            self.calm_streak = self.calm_streak.saturating_add(1);
            if self.calm_streak >= self.config.down_hysteresis_windows
                && self.current_delay > self.config.min_delay
            {
                self.current_delay -= 1;
                self.calm_streak = 0;
                return Some(self.current_delay);
            }
        } else {
            self.high_pressure_streak = 0;
            self.calm_streak = 0;
        }
        None
    }
}
