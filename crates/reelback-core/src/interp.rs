//! Remote entity `SnapshotInterpolationBuffer` with configurable `SmoothingAction`,
//! bounded extrapolation, `teleport_epoch`, and `MaxSmoothingDistance` anti-rubberband cut
//! (M4.2, ADR-0004).
//!
//! Strictly isolated in presentation space (never mutates simulation state) and uses double-precision
//! `f64` world positions so 100 km open-world remote interpolation stays jitter-free.

use crate::math::{inv_sqrt_f32, sqrt_f64};
use alloc::collections::BTreeMap;
use alloc::collections::VecDeque;

use crate::identity::EntityKey;
use crate::timeline::CompletedTick;

/// Interpolation policy applied when sampling remote non-predicted entities (Unity DOTS Netcode
/// `SmoothingAction` equivalent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmoothingAction {
    /// Discrete snap to the latest sample at or behind target render time (no blending).
    Clamp,
    /// Smooth linear position + shortest-path quaternion NLERP strictly within `[from, to]`.
    Interpolate,
    /// Smooth interpolation within `[from, to]`, plus bounded linear extrapolation up to
    /// `max_extrapolation_ticks` (clamped internally to `<= 8`) when packets arrive late.
    InterpolateAndExtrapolate {
        /// Maximum ticks allowed to extrapolate beyond the newest received sample (`0..=8`).
        max_extrapolation_ticks: u8,
    },
}

/// Configuration governing [`EntityInterpTrack`] and [`SnapshotInterpolationBuffer`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct InterpConfig {
    /// Target render delay behind authoritative head tick (typically `2..=3` ticks).
    pub interpolation_delay_ticks: u16,
    /// Blending / bounded extrapolation policy.
    pub smoothing_action: SmoothingAction,
    /// Maximum spatial displacement (meters) between two consecutive samples before automatically
    /// cutting interpolation and snapping directly (prevents teleport rubberbanding across maps).
    pub max_smoothing_distance_m: f64,
    /// Fixed sample ring capacity per entity (`>= 2`, default `16`).
    pub ring_capacity: usize,
}

impl Default for InterpConfig {
    fn default() -> Self {
        Self {
            interpolation_delay_ticks: 2,
            smoothing_action: SmoothingAction::InterpolateAndExtrapolate {
                max_extrapolation_ticks: 2,
            },
            max_smoothing_distance_m: 4.0,
            ring_capacity: 16,
        }
    }
}

/// One authoritative remote transform snapshot stored in an interpolation track.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct InterpTransformSample {
    /// Authoritative simulation tick of this sample.
    pub tick: CompletedTick,
    /// High-precision 64-bit world position `[x, y, z]` (100 km jitter-free).
    pub position_f64: [f64; 3],
    /// Unit quaternion `[x, y, z, w]`.
    pub rotation_quat: [f32; 4],
    /// Authoritative linear velocity `[vx, vy, vz]` in meters/second (used only when extrapolating).
    pub linear_velocity: [f32; 3],
    /// Monotonic teleport/respawn counter: any epoch mismatch between bracketing samples forces
    /// an immediate snap even when distance is smaller than `max_smoothing_distance_m`.
    pub teleport_epoch: u32,
}

impl Default for InterpTransformSample {
    fn default() -> Self {
        Self {
            tick: CompletedTick(0),
            position_f64: [0.0; 3],
            rotation_quat: [0.0, 0.0, 0.0, 1.0],
            linear_velocity: [0.0; 3],
            teleport_epoch: 0,
        }
    }
}

/// Evaluated presentation-space transform returned by [`SnapshotInterpolationBuffer::sample`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct InterpOutput {
    /// Interpolated or snapped world position `[x, y, z]` in double precision.
    pub position_f64: [f64; 3],
    /// Interpolated or snapped unit quaternion `[x, y, z, w]`.
    pub rotation_quat: [f32; 4],
    /// True if interpolation was cut and snapped (`Clamp`, `teleport_epoch` bump, or distance
    /// exceeded `max_smoothing_distance_m`).
    pub snapped: bool,
    /// True if the render cursor ran past the newest sample and applied bounded extrapolation.
    pub extrapolating: bool,
}

/// Fixed-capacity sorted ring track storing historical snapshots for one remote entity.
///
/// Handles out-of-order and duplicate packet arrivals deterministically with zero heap allocations
/// once constructed.
#[derive(Debug, Clone)]
pub struct EntityInterpTrack {
    samples: VecDeque<InterpTransformSample>,
    capacity: usize,
}

impl EntityInterpTrack {
    /// Creates an empty track pre-allocated to `capacity` (`>= 2`).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(2);
        Self {
            samples: VecDeque::with_capacity(cap),
            capacity: cap,
        }
    }

    /// Number of retained samples.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    /// Returns `true` if no samples have been pushed.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// Latest authoritative tick received for this entity, if any.
    #[inline]
    #[must_use]
    pub fn latest_tick(&self) -> Option<CompletedTick> {
        self.samples.back().map(|s| s.tick)
    }

    /// Inserts a snapshot sample in canonical ascending `tick` order, evicting the oldest entry
    /// when full. Rejects non-finite coordinates/quaternions fail-closed (`false`).
    pub fn push(&mut self, sample: InterpTransformSample) -> bool {
        if !is_sample_finite(&sample) {
            return false;
        }
        let sanitized = InterpTransformSample {
            rotation_quat: normalize_quat_or_identity(sample.rotation_quat),
            ..sample
        };

        // Fast path: strictly newer than current tail (99% of steady-state packets).
        if let Some(last) = self.samples.back() {
            if sanitized.tick > last.tick {
                if self.samples.len() >= self.capacity {
                    self.samples.pop_front();
                }
                self.samples.push_back(sanitized);
                return true;
            }
            if sanitized.tick == last.tick {
                if let Some(slot) = self.samples.back_mut() {
                    *slot = sanitized;
                }
                return true;
            }
        } else {
            self.samples.push_back(sanitized);
            return true;
        }

        // Out-of-order packet: insert or replace by tick; drop if older than full window.
        match self
            .samples
            .binary_search_by_key(&sanitized.tick, |s| s.tick)
        {
            Ok(idx) => {
                if let Some(slot) = self.samples.get_mut(idx) {
                    *slot = sanitized;
                }
                true
            }
            Err(0) if self.samples.len() >= self.capacity => false,
            Err(insert_at) => {
                if self.samples.len() >= self.capacity {
                    self.samples.pop_front();
                    let shifted = insert_at.saturating_sub(1);
                    self.samples.insert(shifted, sanitized);
                } else {
                    self.samples.insert(insert_at, sanitized);
                }
                true
            }
        }
    }

    /// Evaluates presentation transform at fractional authoritative render tick
    /// `(render_tick_whole + render_tick_frac)` with `dt_secs` tick duration.
    #[must_use]
    pub fn sample(
        &self,
        time: RenderTime,
        dt_secs: f32,
        config: &InterpConfig,
    ) -> Option<InterpOutput> {
        let render_tick_whole = time.whole.get();
        let render_tick_frac = time.fraction;
        let first = self.samples.front()?;
        let last = self.samples.back()?;

        let frac = if render_tick_frac.is_finite() {
            render_tick_frac.clamp(0.0, 0.999_999)
        } else {
            0.0
        };
        let delay = u64::from(config.interpolation_delay_ticks);
        let target_whole = render_tick_whole.saturating_sub(delay);
        let target_frac = if render_tick_whole < delay { 0.0 } else { frac };
        let target_frac_f64 = f64::from(target_frac);

        // Clamp mode: always snap to newest sample at or behind target (or oldest if behind all).
        if matches!(config.smoothing_action, SmoothingAction::Clamp) {
            let idx = self
                .samples
                .partition_point(|s| s.tick.get() <= target_whole);
            let chosen = idx
                .checked_sub(1)
                .and_then(|i| self.samples.get(i))
                .unwrap_or(first);
            return Some(InterpOutput {
                position_f64: chosen.position_f64,
                rotation_quat: chosen.rotation_quat,
                snapped: true,
                extrapolating: false,
            });
        }

        // Exact u64 comparison avoids f64 mantissa loss on large absolute ticks (>= 2^52).
        // Before or at earliest retained sample -> hold earliest.
        if target_whole < first.tick.get()
            || (target_whole == first.tick.get() && target_frac_f64 <= 0.0)
        {
            return Some(InterpOutput {
                position_f64: first.position_f64,
                rotation_quat: first.rotation_quat,
                snapped: true,
                extrapolating: false,
            });
        }

        // At or past newest retained sample -> clamp or bounded linear extrapolation.
        if target_whole >= last.tick.get() {
            let max_extrap_ticks = match config.smoothing_action {
                SmoothingAction::InterpolateAndExtrapolate {
                    max_extrapolation_ticks,
                } => max_extrapolation_ticks.min(8),
                SmoothingAction::Interpolate | SmoothingAction::Clamp => 0,
            };
            let ahead_whole = target_whole - last.tick.get();
            let cap_f64 = f64::from(max_extrap_ticks);
            let ahead_ticks = if ahead_whole > u64::from(max_extrap_ticks) {
                cap_f64
            } else {
                let raw = (ahead_whole as f64) + target_frac_f64;
                if raw > cap_f64 { cap_f64 } else { raw }
            };
            if max_extrap_ticks == 0
                || ahead_ticks <= 1e-6
                || !dt_secs.is_finite()
                || dt_secs <= 0.0
            {
                return Some(InterpOutput {
                    position_f64: last.position_f64,
                    rotation_quat: last.rotation_quat,
                    snapped: false,
                    extrapolating: false,
                });
            }
            let mut dt_total = ahead_ticks * f64::from(dt_secs);
            let velocity = last.linear_velocity.map(f64::from);
            let speed = sqrt_f64(velocity.iter().map(|v| v * v).sum());
            let limit = config.max_smoothing_distance_m;
            if limit.is_finite() && limit >= 0. && speed * dt_total > limit {
                dt_total = limit / speed;
            }
            let mut pos = last.position_f64;
            for (component, v) in pos.iter_mut().zip(velocity) {
                *component += dt_total * v;
            }
            return Some(InterpOutput {
                position_f64: pos,
                rotation_quat: last.rotation_quat,
                snapped: false,
                extrapolating: true,
            });
        }

        // Normal interpolation: locate bracketing pair `from.tick <= target_whole < to.tick` in u64.
        let upper_idx = self
            .samples
            .partition_point(|s| s.tick.get() <= target_whole);
        let to = self.samples.get(upper_idx)?;
        let from = upper_idx.checked_sub(1).and_then(|i| self.samples.get(i))?;

        // Exact hit on `from.tick` -> return `from` without teleporting 1 tick early.
        if target_whole == from.tick.get() && target_frac_f64 <= 0.0 {
            return Some(InterpOutput {
                position_f64: from.position_f64,
                rotation_quat: from.rotation_quat,
                snapped: false,
                extrapolating: false,
            });
        }

        // Teleport cut: explicit teleport_epoch change OR displacement > max_smoothing_distance_m.
        let dist_sq = dist_sq_f64(from.position_f64, to.position_f64);
        let exceeds_max_dist = config.max_smoothing_distance_m.is_finite()
            && config.max_smoothing_distance_m >= 0.0
            && dist_sq > config.max_smoothing_distance_m * config.max_smoothing_distance_m;
        if from.teleport_epoch != to.teleport_epoch || exceeds_max_dist {
            return Some(InterpOutput {
                position_f64: to.position_f64,
                rotation_quat: to.rotation_quat,
                snapped: true,
                extrapolating: false,
            });
        }

        let span = to.tick.get().saturating_sub(from.tick.get());
        let rel_whole = target_whole.saturating_sub(from.tick.get());
        let alpha = if span == 0 {
            1.0
        } else {
            (((rel_whole as f64) + target_frac_f64) / (span as f64)).clamp(0.0, 1.0)
        };
        let pos = [
            from.position_f64[0] + (to.position_f64[0] - from.position_f64[0]) * alpha,
            from.position_f64[1] + (to.position_f64[1] - from.position_f64[1]) * alpha,
            from.position_f64[2] + (to.position_f64[2] - from.position_f64[2]) * alpha,
        ];
        let rot = nlerp_shortest_path(from.rotation_quat, to.rotation_quat, alpha as f32);
        Some(InterpOutput {
            position_f64: pos,
            rotation_quat: rot,
            snapped: false,
            extrapolating: false,
        })
    }
}

/// Multi-entity remote snapshot interpolation manager (M4.2).
///
/// # Example
///
/// ```rust
/// use reelback_core::{
///     CompletedTick, EntityKey, InterpConfig, InterpTransformSample, NetworkEntityId,
///     SnapshotInterpolationBuffer,
/// };
///
/// let mut interp = SnapshotInterpolationBuffer::new(InterpConfig::default());
/// let e = EntityKey::new(NetworkEntityId::new(1).unwrap(), 0);
/// interp.push_sample(e, InterpTransformSample {
///     tick: CompletedTick(10),
///     position_f64: [100_000.0, 0.0, 0.0],
///     ..Default::default()
/// });
/// interp.push_sample(e, InterpTransformSample {
///     tick: CompletedTick(12),
///     position_f64: [100_002.0, 0.0, 0.0],
///     ..Default::default()
/// });
/// let mid = interp.sample(e, reelback_core::RenderTime{whole:CompletedTick(13),fraction:0.0}, 1.0 / 60.0).unwrap();
/// assert!((mid.position_f64[0] - 100_001.0).abs() < 1e-9);
/// ```
#[derive(Debug, Default, Clone)]
pub struct SnapshotInterpolationBuffer {
    config: InterpConfig,
    tracks: BTreeMap<EntityKey, EntityInterpTrack>,
}

impl SnapshotInterpolationBuffer {
    /// Creates an interpolation buffer governed by `config`.
    #[must_use]
    pub const fn new(config: InterpConfig) -> Self {
        Self {
            config,
            tracks: BTreeMap::new(),
        }
    }

    /// Active interpolation configuration.
    #[inline]
    #[must_use]
    pub const fn config(&self) -> &InterpConfig {
        &self.config
    }

    /// Mutable access to interpolation configuration (e.g., dynamically adapting delay to jitter).
    #[inline]
    pub fn config_mut(&mut self) -> &mut InterpConfig {
        &mut self.config
    }

    /// Number of remote entities currently tracked.
    #[inline]
    #[must_use]
    pub fn entity_count(&self) -> usize {
        self.tracks.len()
    }

    /// Pushes one authoritative snapshot sample for `entity` (zero allocations once entity track
    /// is created and warmed).
    pub fn push_sample(&mut self, entity: EntityKey, sample: InterpTransformSample) -> bool {
        if let Some(track) = self.tracks.get_mut(&entity) {
            track.push(sample)
        } else {
            let mut track = EntityInterpTrack::new(self.config.ring_capacity);
            let ok = track.push(sample);
            if ok {
                self.tracks.insert(entity, track);
            }
            ok
        }
    }

    /// Removes all retained samples for `entity` on despawn or AOI exit.
    pub fn remove_entity(&mut self, entity: EntityKey) -> bool {
        self.tracks.remove(&entity).is_some()
    }

    /// Clears every tracked entity (e.g. on room reset or full checkpoint load).
    pub fn clear(&mut self) {
        self.tracks.clear();
    }
}

#[inline]
fn is_sample_finite(s: &InterpTransformSample) -> bool {
    s.position_f64[0].is_finite()
        && s.position_f64[1].is_finite()
        && s.position_f64[2].is_finite()
        && s.rotation_quat[0].is_finite()
        && s.rotation_quat[1].is_finite()
        && s.rotation_quat[2].is_finite()
        && s.rotation_quat[3].is_finite()
        && s.linear_velocity[0].is_finite()
        && s.linear_velocity[1].is_finite()
        && s.linear_velocity[2].is_finite()
}

#[inline]
fn dist_sq_f64(a: [f64; 3], b: [f64; 3]) -> f64 {
    let dx = b[0] - a[0];
    let dy = b[1] - a[1];
    let dz = b[2] - a[2];
    dx * dx + dy * dy + dz * dz
}

#[inline]
pub(crate) fn normalize_quat_or_identity(q: [f32; 4]) -> [f32; 4] {
    let len_sq = q[0] * q[0] + q[1] * q[1] + q[2] * q[2] + q[3] * q[3];
    if !len_sq.is_finite() || len_sq <= 1e-12 {
        return [0.0, 0.0, 0.0, 1.0];
    }
    let inv_len = inv_sqrt_f32(len_sq);
    [
        q[0] * inv_len,
        q[1] * inv_len,
        q[2] * inv_len,
        q[3] * inv_len,
    ]
}

#[inline]
pub(crate) fn nlerp_shortest_path(a: [f32; 4], b: [f32; 4], alpha: f32) -> [f32; 4] {
    let dot = a[0] * b[0] + a[1] * b[1] + a[2] * b[2] + a[3] * b[3];
    let sign = if dot < 0.0 { -1.0f32 } else { 1.0f32 };
    let t = alpha.clamp(0.0, 1.0);
    let omt = 1.0 - t;
    let raw = [
        a[0] * omt + b[0] * sign * t,
        a[1] * omt + b[1] * sign * t,
        a[2] * omt + b[2] * sign * t,
        a[3] * omt + b[3] * sign * t,
    ];
    normalize_quat_or_identity(raw)
}

/// Fractional simulation time with an exact integer tick.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RenderTime {
    /// Last whole tick.
    pub whole: CompletedTick,
    /// Progress toward the next tick in [0, 1).
    pub fraction: f32,
}
/// Anchors render time to an authoritative server tick and a monotonic host timestamp.
#[derive(Debug, Clone, Copy, Default)]
pub struct InterpolationClock {
    last: Option<crate::Timestamp>,
    // Carry sub-Q64 division residue across steps at the same rate so split ticks add up.
    division_remainder: Option<(core::num::NonZeroU64, u64)>,
    phase: TickPhase,
    target: TickPhase,
    observed: Option<(CompletedTick, crate::Timestamp)>,
    pending_observation: bool,
}
// Store both clocks in ticks. Only newly elapsed time depends on the tick duration.
#[derive(Debug, Clone, Copy, Default)]
struct TickPhase {
    whole: u64,
    frac_q64: u64,
}
impl TickPhase {
    const MAX: Self = Self {
        whole: u64::MAX,
        frac_q64: u64::MAX,
    };

    fn as_q64(self) -> u128 {
        (u128::from(self.whole) << 64) | u128::from(self.frac_q64)
    }
    fn from_q64(ticks: u128) -> Self {
        Self {
            whole: (ticks >> 64) as u64,
            frac_q64: ticks as u64,
        }
    }
    fn saturating_advance(self, delta: u128) -> Self {
        self.as_q64()
            .checked_add(delta)
            .map_or(Self::MAX, Self::from_q64)
    }
}
impl InterpolationClock {
    /// Creates a clock awaiting its first observation.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    /// Advances the observed head without rewinding the presentation cursor.
    pub fn observe(&mut self, tick: CompletedTick, now: crate::Timestamp) {
        if self.observed.is_none() {
            self.reset(tick, now);
        } else if self
            .observed
            .is_none_or(|(old, stamp)| tick > old && now >= stamp)
        {
            self.observed = Some((tick, now));
            self.pending_observation = true;
        }
    }
    /// Replaces the anchor on a new timeline. The sample buffer applies its own delay.
    pub fn reset(&mut self, tick: CompletedTick, now: crate::Timestamp) {
        self.division_remainder = None;
        self.phase = TickPhase {
            whole: tick.get(),
            ..Default::default()
        };
        self.target = self.phase;
        self.observed = Some((tick, now));
        self.pending_observation = false;
        self.last = Some(now);
    }
    /// Converts elapsed microseconds with integer arithmetic, ignoring backward time jumps.
    pub fn advance_render_time(
        &mut self,
        now: crate::Timestamp,
        tick_duration_us: core::num::NonZeroU64,
    ) -> Option<RenderTime> {
        let (head, arrival) = self.observed?;
        let last = self.last?;
        let now = now.max(last).max(arrival);
        let dt = u128::from(tick_duration_us.get());
        let carry = self
            .division_remainder
            .filter(|&(rate, _)| rate == tick_duration_us)
            .map_or(0, |(_, remainder)| u128::from(remainder));
        let scaled = (u128::from(now.saturating_sub(last)) << 64) + carry;
        let delta = scaled / dt;
        let target = if self.pending_observation {
            TickPhase {
                whole: head.get(),
                frac_q64: 0,
            }
            .saturating_advance((u128::from(now.saturating_sub(arrival)) << 64) / dt)
        } else {
            self.target.saturating_advance(delta)
        };
        if delta != 0 {
            let nominal = self.phase.as_q64().checked_add(delta)?;
            // Apply one eighth of the error, capped at 5% of the positive step.
            // This keeps the phase monotonic even when the target falls behind.
            let slew = (target.as_q64().abs_diff(nominal) / 8).min(delta / 20);
            self.phase = TickPhase::from_q64(if target.as_q64() > nominal {
                nominal + slew
            } else {
                nominal - slew
            });
            self.division_remainder = Some((tick_duration_us, (scaled % dt) as u64));
        }
        self.target = target;
        self.pending_observation = false;
        self.last = Some(now);
        let fraction = self.phase.frac_q64 as f32 / (1_u128 << 64) as f32;
        Some(RenderTime {
            whole: CompletedTick(self.phase.whole),
            fraction: if fraction < 1.0 {
                fraction
            } else {
                1.0 - f32::EPSILON / 2.0
            },
        })
    }
}
impl SnapshotInterpolationBuffer {
    /// Samples a remote entity at an exact tick and fractional offset.
    #[must_use]
    pub fn sample(
        &self,
        entity: EntityKey,
        time: RenderTime,
        tick_dt_secs: f32,
    ) -> Option<InterpOutput> {
        self.tracks
            .get(&entity)?
            .sample(time, tick_dt_secs, &self.config)
    }
}

/// A presentation value with host-defined blending and optional extrapolation.
pub trait Interpolatable: Clone {
    /// Blend the older value toward the newer one.
    fn interpolate(&self, other: &Self, alpha: f32) -> Self;
    /// Extend the last interval by a fraction of its duration.
    fn extrapolate(&self, next: &Self, overshoot: f32) -> Self {
        self.interpolate(next, 1.0 + overshoot)
    }
}
impl Interpolatable for f32 {
    fn interpolate(&self, other: &Self, alpha: f32) -> Self {
        if alpha <= 0.0 {
            return *self;
        }
        if alpha >= 1.0 {
            return *other;
        }
        let a = f64::from(alpha);
        ((1.0 - a) * f64::from(*self) + a * f64::from(*other)) as f32
    }

    fn extrapolate(&self, next: &Self, overshoot: f32) -> Self {
        let o = f64::from(overshoot);
        let diff = f64::from(*next) - f64::from(*self);
        (f64::from(*next) + diff * o).clamp(f64::from(f32::MIN), f64::from(f32::MAX)) as f32
    }
}
impl Interpolatable for f64 {
    fn interpolate(&self, other: &Self, alpha: f32) -> Self {
        if alpha <= 0.0 {
            return *self;
        }
        if alpha >= 1.0 {
            return *other;
        }
        let a = f64::from(alpha);
        (1.0 - a) * (*self) + a * (*other)
    }

    fn extrapolate(&self, next: &Self, overshoot: f32) -> Self {
        let o = f64::from(overshoot);
        let diff = *next - *self;
        if diff.is_finite() {
            (*next + diff * o).clamp(f64::MIN, f64::MAX)
        } else {
            let half_diff = (*next * 0.5) - (*self * 0.5);
            (*next + half_diff * (2.0 * o)).clamp(f64::MIN, f64::MAX)
        }
    }
}
impl<T: Interpolatable, const N: usize> Interpolatable for [T; N] {
    fn interpolate(&self, other: &Self, alpha: f32) -> Self {
        let mut out = self.clone();
        for (v, b) in out.iter_mut().zip(other) {
            *v = v.interpolate(b, alpha);
        }
        out
    }

    fn extrapolate(&self, next: &Self, overshoot: f32) -> Self {
        let mut out = self.clone();
        for (v, b) in out.iter_mut().zip(next) {
            *v = v.extrapolate(b, overshoot);
        }
        out
    }
}
impl Interpolatable for InterpTransformSample {
    fn interpolate(&self, other: &Self, alpha: f32) -> Self {
        Self {
            position_f64: self.position_f64.interpolate(&other.position_f64, alpha),
            rotation_quat: nlerp_shortest_path(self.rotation_quat, other.rotation_quat, alpha),
            linear_velocity: self
                .linear_velocity
                .interpolate(&other.linear_velocity, alpha),
            ..if alpha < 1.0 { *self } else { *other }
        }
    }
}
/// Behavior between samples with different teleport epochs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiscontinuityPolicy {
    /// Select the newer sample immediately after the earlier tick.
    #[default]
    Snap,
    /// Hold the older value until the newer tick.
    ClampToPrevious,
    /// Ignore epochs.
    LinearBlend,
}
/// Bounded, tick-sorted presentation history. Render time already includes any desired delay.
#[derive(Debug, Clone)]
pub struct SampleHistory<T> {
    samples: VecDeque<(CompletedTick, u32, T)>,
    capacity: usize,
}
impl<T> SampleHistory<T> {
    /// Retain the newest capacity ticks. Zero disables storage.
    pub fn new(capacity: usize) -> Self {
        Self {
            samples: VecDeque::new(),
            capacity,
        }
    }
    /// Insert out of order or replace a duplicate. Returns false outside the retained window.
    pub fn push(&mut self, tick: CompletedTick, epoch: u32, value: T) -> bool {
        let mut i = self.samples.partition_point(|s| s.0 < tick);
        if let Some(slot) = self.samples.get_mut(i)
            && slot.0 == tick
        {
            *slot = (tick, epoch, value);
            return true;
        }
        if self.samples.len() == self.capacity {
            if i == 0 {
                return false;
            }
            self.samples.pop_front();
            i -= 1;
        }
        self.samples.insert(i, (tick, epoch, value));
        true
    }
    /// Discard all samples.
    pub fn clear(&mut self) {
        self.samples.clear();
    }
    /// Retained count.
    pub fn len(&self) -> usize {
        self.samples.len()
    }
    /// Whether no samples are retained.
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }
}
impl<T: Interpolatable> SampleHistory<T> {
    /// Sample using relative tick distances so large absolute ticks stay exact.
    pub fn sample(
        &self,
        time: RenderTime,
        action: SmoothingAction,
        policy: DiscontinuityPolicy,
    ) -> Option<T> {
        let i = self.samples.partition_point(|s| s.0 <= time.whole);
        let Some(idx) = i.checked_sub(1) else {
            return Some(self.samples.front()?.2.clone());
        };
        let (tick, epoch, a) = self.samples.get(idx)?;
        let fraction = if time.fraction.is_finite() {
            time.fraction.clamp(0., 1.)
        } else {
            0.
        };
        let elapsed = (time.whole.get() - tick.get()) as f32 + fraction;
        if elapsed == 0. || action == SmoothingAction::Clamp {
            return Some(a.clone());
        }
        if let Some((end, next_epoch, b)) = self.samples.get(i) {
            if epoch != next_epoch {
                match policy {
                    DiscontinuityPolicy::Snap => return Some(b.clone()),
                    DiscontinuityPolicy::ClampToPrevious => return Some(a.clone()),
                    DiscontinuityPolicy::LinearBlend => {}
                }
            }
            return Some(a.interpolate(b, elapsed / (end.get() - tick.get()) as f32));
        }
        if let SmoothingAction::InterpolateAndExtrapolate {
            max_extrapolation_ticks,
        } = action
            && max_extrapolation_ticks > 0
            && let Some((start, previous_epoch, previous)) =
                idx.checked_sub(1).and_then(|k| self.samples.get(k))
            && (epoch == previous_epoch || policy == DiscontinuityPolicy::LinearBlend)
        {
            let ahead = elapsed.clamp(0., f32::from(max_extrapolation_ticks.min(8)));
            return Some(previous.extrapolate(a, ahead / (tick.get() - start.get()) as f32));
        }
        Some(a.clone())
    }
}

/// Optional client-side render state. Feed events directly inside `ClientRoom::poll` or `poll_with`.
///
/// ```rust
/// use reelback_core::{ClientPresentation, CompletedTick, InterpConfig};
/// let mut view = ClientPresentation::new(InterpConfig::default());
/// let time = view.advance_render_time(0, CompletedTick(42), 16_667);
/// assert_eq!(time.whole, CompletedTick(42));
/// ```
#[derive(Default)]
pub struct ClientPresentation {
    interpolation: SnapshotInterpolationBuffer,
    render_clock: InterpolationClock,
    smoothers: BTreeMap<EntityKey, crate::PresentationSmoother>,
}
impl ClientPresentation {
    /// Start with no observed server clock or entities.
    pub fn new(interp: InterpConfig) -> Self {
        Self {
            interpolation: SnapshotInterpolationBuffer::new(interp),
            render_clock: InterpolationClock::new(),
            smoothers: BTreeMap::new(),
        }
    }
    /// Remote entity presentation-space [`SnapshotInterpolationBuffer`].
    #[inline]
    #[must_use]
    pub const fn interpolation(&self) -> &SnapshotInterpolationBuffer {
        &self.interpolation
    }

    /// Mutable access to [`SnapshotInterpolationBuffer`].
    #[inline]
    pub fn interpolation_mut(&mut self) -> &mut SnapshotInterpolationBuffer {
        &mut self.interpolation
    }

    /// Samples available tracks in input order at `time`, reusing the caller's output allocation.
    pub fn sample_interpolated_batch(
        &self,
        entities: &[EntityKey],
        time: RenderTime,
        dt_secs: f32,
        out: &mut alloc::vec::Vec<(EntityKey, InterpOutput)>,
    ) {
        out.clear();
        for &entity in entities {
            if let Some(sample) = self.interpolation.sample(entity, time, dt_secs) {
                out.push((entity, sample));
            }
        }
    }

    /// Recommends a remote interpolation delay in ticks (`>= 2`) to absorb network jitter
    /// without pushing the render cursor ahead of received snapshots.
    #[inline]
    #[must_use]
    pub const fn recommended_interpolation_delay_ticks(
        jitter_us: u64,
        tick_duration_us: u64,
    ) -> u16 {
        let dt = if tick_duration_us == 0 {
            1
        } else {
            tick_duration_us
        };
        let jitter_ticks = jitter_us.saturating_mul(2).div_ceil(dt);
        let delay = 2u64.saturating_add(jitter_ticks);
        if delay > 16 { 16 } else { delay as u16 }
    }

    /// Read the fractional render clock.
    pub fn render_clock(&self) -> &InterpolationClock {
        &self.render_clock
    }
    /// Adjust the clock or reset it to a fresh observation.
    pub fn render_clock_mut(&mut self) -> &mut InterpolationClock {
        &mut self.render_clock
    }
    /// Read an existing predicted entity correction.
    pub fn smoother(&self, key: EntityKey) -> Option<&crate::PresentationSmoother> {
        self.smoothers.get(&key)
    }
    /// Create or edit a predicted entity correction.
    pub fn smoother_mut(&mut self, key: EntityKey) -> &mut crate::PresentationSmoother {
        self.smoothers.entry(key).or_default()
    }
    /// Advance the remote interpolation clock anchored to the room's latest received authoritative
    /// snapshot tick (never projecting `+RTT/2` ahead of received samples).
    pub fn advance_from_room<D: crate::ClientTransport>(
        &mut self,
        room: &crate::ClientRoom<D>,
        dt_us: u64,
        tick_duration_us: u64,
    ) -> Option<RenderTime> {
        Some(self.advance_render_time(dt_us, room.last_server_tick()?, tick_duration_us))
    }
    /// Advance the fractional render clock anchored to the received authoritative `server_tick`.
    /// [`SnapshotInterpolationBuffer::sample`] subtracts [`InterpConfig::interpolation_delay_ticks`]
    /// from the returned [`RenderTime`] so WAN links interpolate cleanly between received snapshots.
    /// Zero tick duration is clamped to one microsecond.
    pub fn advance_render_time(
        &mut self,
        dt_us: u64,
        server_tick: CompletedTick,
        tick_duration_us: u64,
    ) -> RenderTime {
        let dt = core::num::NonZeroU64::new(tick_duration_us).unwrap_or(core::num::NonZeroU64::MIN);
        let now = crate::Timestamp(
            self.render_clock
                .last
                .unwrap_or_default()
                .0
                .saturating_add(dt_us),
        );
        self.render_clock.observe(server_tick, now);
        self.render_clock
            .advance_render_time(now, dt)
            .unwrap_or(RenderTime {
                whole: CompletedTick(u64::MAX),
                fraction: 1. - f32::EPSILON,
            })
    }
    /// Release presentation state when a scope or connection ends (accepts both borrowed
    /// [`crate::ClientEventRef`] and owned [`crate::ClientRoomEvent`]).
    pub fn on_client_event<W, B>(&mut self, event: &crate::ClientEvent<W, B>) {
        match event {
            crate::ClientEvent::EntityDespawned { entity, .. } => {
                self.interpolation.remove_entity(*entity);
                self.smoothers.remove(entity);
            }
            crate::ClientEvent::Disconnected { .. } => self.clear(),
            _ => {}
        }
    }
    /// Reset all tracks, correction offsets and clock observations.
    pub fn clear(&mut self) {
        self.interpolation.clear();
        self.smoothers.clear();
        self.render_clock = InterpolationClock::new();
    }
}
