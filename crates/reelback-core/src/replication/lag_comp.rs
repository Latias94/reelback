//! Mode B three-zone reconciliation, presentation smoothing, and swept lag-compensation traits.

use crate::identity::{EntityKey, PeerId};
use crate::timeline::CompletedTick;

/// Mode B three-zone reconciliation thresholds (ADR-0004).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReconcileThresholds {
    /// Position deadband in meters (zero physics writes below this threshold).
    pub deadband_pos_m: f32,
    /// Rotation deadband in radians.
    pub deadband_rot_rad: f32,
    /// Linear velocity deadband in m/s.
    pub deadband_vel_mps: f32,
    /// Angular velocity deadband in radians per second.
    pub deadband_ang_vel_rad_s: f32,
    /// Position threshold above which soft reconcile escalates to hard rollback.
    pub hard_rollback_pos_m: f32,
    /// Rotation threshold above which soft reconcile escalates to hard rollback.
    pub hard_rollback_rot_rad: f32,
    /// Whether the backend supports Tier-3 [`crate::rollback::NonDestructiveReconcile`].
    pub supports_non_destructive: bool,
}

impl Default for ReconcileThresholds {
    fn default() -> Self {
        Self {
            deadband_pos_m: 0.005,
            deadband_rot_rad: 0.01,
            deadband_vel_mps: 0.02,
            deadband_ang_vel_rad_s: 0.02,
            hard_rollback_pos_m: 0.1,
            hard_rollback_rot_rad: 0.1,
            supports_non_destructive: true,
        }
    }
}

/// Mode B 3-zone reconciliation action (ADR-0004).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileZone {
    /// Within deadband (or resting stack match): zero physics writes, zero island wakes.
    SkipNoOp,
    /// Medium divergence on owned/coupled entity: apply Tier-3 non-destructive reconcile.
    SoftReconcile,
    /// Severe divergence on owned entity (or Tier-2 backend without soft reconcile): full rollback.
    HardRollback,
    /// Awake non-owned prop/actor: smoothly interpolate presentation without physics rollback.
    PredictiveInterpolate,
}

/// Ownership, sleep flags and error magnitudes for one entity at one tick.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReconcileSample {
    /// Whether the local host predicts this entity as its own.
    pub is_locally_owned: bool,
    /// Sleep flag on the predicted body.
    pub local_sleeping: bool,
    /// Sleep flag on the authoritative body.
    pub authoritative_sleeping: bool,
    /// Position error in meters.
    pub pos_err_m: f32,
    /// Orientation error in radians.
    pub rot_err_rad: f32,
    /// Linear velocity error in meters per second.
    pub lin_vel_err_mps: f32,
    /// Angular velocity error in radians per second.
    pub ang_vel_err_rad_s: f32,
}

/// Classifies a Mode B divergence. Only finite non-negative errors and matching sleep flags can
/// skip writes.
#[must_use]
pub fn classify_reconcile_zone(
    sample: &ReconcileSample,
    thresholds: &ReconcileThresholds,
) -> ReconcileZone {
    let valid_pose = sample.pos_err_m.is_finite()
        && sample.pos_err_m >= 0.0
        && sample.rot_err_rad.is_finite()
        && sample.rot_err_rad >= 0.0;
    let valid_vel = sample.lin_vel_err_mps.is_finite()
        && sample.lin_vel_err_mps >= 0.0
        && sample.ang_vel_err_rad_s.is_finite()
        && sample.ang_vel_err_rad_s >= 0.0;
    if sample.local_sleeping == sample.authoritative_sleeping
        && valid_pose
        && valid_vel
        && sample.pos_err_m <= thresholds.deadband_pos_m
        && sample.rot_err_rad <= thresholds.deadband_rot_rad
        && sample.lin_vel_err_mps <= thresholds.deadband_vel_mps
        && sample.ang_vel_err_rad_s <= thresholds.deadband_ang_vel_rad_s
    {
        ReconcileZone::SkipNoOp
    } else if !sample.is_locally_owned && !sample.local_sleeping {
        ReconcileZone::PredictiveInterpolate
    } else if thresholds.supports_non_destructive
        && valid_pose
        && valid_vel
        && sample.pos_err_m <= thresholds.hard_rollback_pos_m
        && sample.rot_err_rad <= thresholds.hard_rollback_rot_rad
    {
        ReconcileZone::SoftReconcile
    } else {
        ReconcileZone::HardRollback
    }
}

/// Presentation-layer visual correction smoother strictly isolated from simulation state (ADR-0004).
///
/// Implements `DirectionalDecayMultiplier` and velocity-scaled snap cut using pure deterministic
/// arithmetic with fail-safe non-finite reset (zero `NaN` latching).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PresentationSmoother {
    /// Remaining visual offset `[dx, dy, dz]` applied purely to render transforms.
    pub visual_offset: [f32; 3],
    /// Base decay rate per second (`1/s`).
    pub base_decay_rate: f32,
    /// Extra multiplier applied along the entity's velocity direction (`>= 1.0`).
    pub directional_decay_multiplier: f32,
    /// Minimum offset magnitude (m) below which visual error snaps cleanly to zero.
    pub snap_floor_m: f32,
    /// Maximum offset magnitude (m) above which visual error teleports cleanly instead of rubberbanding.
    pub teleport_snap_m: f32,
}

impl Default for PresentationSmoother {
    fn default() -> Self {
        Self {
            visual_offset: [0.0; 3],
            base_decay_rate: 12.0,
            directional_decay_multiplier: 1.75,
            snap_floor_m: 0.002,
            teleport_snap_m: 3.0,
        }
    }
}

impl PresentationSmoother {
    /// Accumulates a simulation correction delta (`old_sim_pos - new_sim_pos`) into render space.
    pub fn on_simulation_correction(&mut self, correction_delta: [f32; 3]) {
        if !correction_delta[0].is_finite()
            || !correction_delta[1].is_finite()
            || !correction_delta[2].is_finite()
        {
            self.visual_offset = [0.0; 3];
            return;
        }
        self.visual_offset[0] += correction_delta[0];
        self.visual_offset[1] += correction_delta[1];
        self.visual_offset[2] += correction_delta[2];
        let sq = dot3(self.visual_offset, self.visual_offset);
        if !sq.is_finite() || sq > self.teleport_snap_m * self.teleport_snap_m {
            self.visual_offset = [0.0; 3];
        }
    }

    /// Advances visual offset decay by `dt_secs` given current entity velocity `vel`.
    pub fn step_visual(&mut self, dt_secs: f32, vel: [f32; 3]) {
        if !dt_secs.is_finite() || dt_secs <= 0.0 {
            return;
        }
        let err_sq = dot3(self.visual_offset, self.visual_offset);
        if !err_sq.is_finite() || err_sq <= self.snap_floor_m * self.snap_floor_m {
            self.visual_offset = [0.0; 3];
            return;
        }

        let speed_sq = dot3(vel, vel);
        if speed_sq.is_finite() && speed_sq > 1e-6 {
            let proj = dot3(self.visual_offset, vel) / speed_sq;
            let par = [vel[0] * proj, vel[1] * proj, vel[2] * proj];
            let perp = [
                self.visual_offset[0] - par[0],
                self.visual_offset[1] - par[1],
                self.visual_offset[2] - par[2],
            ];
            let par_rate = self.base_decay_rate * self.directional_decay_multiplier;
            let par_factor = 1.0 / (1.0 + par_rate * dt_secs);
            let perp_factor = 1.0 / (1.0 + self.base_decay_rate * dt_secs);
            self.visual_offset = [
                par[0] * par_factor + perp[0] * perp_factor,
                par[1] * par_factor + perp[1] * perp_factor,
                par[2] * par_factor + perp[2] * perp_factor,
            ];
        } else {
            let factor = 1.0 / (1.0 + self.base_decay_rate * dt_secs);
            self.visual_offset = [
                self.visual_offset[0] * factor,
                self.visual_offset[1] * factor,
                self.visual_offset[2] * factor,
            ];
        }

        let clamped_speed_sq = if speed_sq.is_finite() { speed_sq } else { 0.0 };
        let snap_cut = self.snap_floor_m + clamped_speed_sq * 0.0005;
        let clamped_snap = if snap_cut < 0.05 { snap_cut } else { 0.05 };
        let post_sq = dot3(self.visual_offset, self.visual_offset);
        if !post_sq.is_finite() || post_sq <= clamped_snap * clamped_snap {
            self.visual_offset = [0.0; 3];
        }
    }
}

/// Mode B input decay helper attenuating missing remote analog axes smoothly toward zero
/// to prevent runaway coasting when packets drop (never used in Mode A).
#[must_use]
pub fn decay_analog_input_mode_b(
    axis: f32,
    missing_ticks: u8,
    decay_per_tick_permille: u16,
) -> f32 {
    if !axis.is_finite() {
        return 0.0;
    }
    if missing_ticks == 0 {
        return axis;
    }
    let factor = f32::from(decay_per_tick_permille.min(1000)) * 0.001;
    let mut out = axis;
    for _ in 0..missing_ticks.min(32) {
        out *= factor;
    }
    if out > -1e-4 && out < 1e-4 { 0.0 } else { out }
}

#[inline]
fn dot3(a: [f32; 3], b: [f32; 3]) -> f32 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}

/// High-precision `f64` lag-compensation ray supporting 100 km open worlds without `f32` loss (ADR-0005).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LagCompRay {
    /// World-space ray origin in double precision.
    pub origin_f64: [f64; 3],
    /// Unit ray direction in double precision.
    pub dir_f64: [f64; 3],
    /// Maximum ray distance in meters.
    pub max_distance: f64,
}

/// Parameters for one side-effect-free historical swept `[T, T+1]` lag-compensation query.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LagCompQuery {
    /// Shooting peer.
    pub shooter: PeerId,
    /// Requested historical base tick `T` (interpolated across `[T, T+1]` by `alpha_permille`).
    pub target_tick: CompletedTick,
    /// Sub-tick interpolation fraction in `[0..=1000]`.
    pub alpha_permille: u16,
    /// Client-claimed rewind window in milliseconds.
    pub claimed_rewind_ms: u16,
    /// Server-verified RTT-derived maximum permissible rewind in milliseconds.
    pub verified_rtt_ms: u16,
    /// Hard room cap on rewind window (recommended `140..=250 ms`).
    pub max_rewind_ms: u16,
    /// High-precision world-space ray.
    pub ray: LagCompRay,
}

impl LagCompQuery {
    /// Returns the effective rewind window clamped by both server-verified RTT and `max_rewind_ms`.
    #[inline]
    #[must_use]
    pub const fn clamped_rewind_ms(&self) -> u16 {
        let mut r = self.claimed_rewind_ms;
        if r > self.verified_rtt_ms {
            r = self.verified_rtt_ms;
        }
        if r > self.max_rewind_ms {
            r = self.max_rewind_ms;
        }
        r
    }
}

/// Result of a side-effect-free lag-compensation ray query.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LagCompHit {
    /// Entity struck by the ray (hitbox or dynamic occluder).
    pub entity: EntityKey,
    /// Hit distance along the ray in meters.
    pub distance: f64,
    /// True if a dynamic occluder (door/vehicle/platform) blocked line of sight before any target.
    pub is_occluder: bool,
    /// Historical tick evaluated.
    pub rewind_tick: CompletedTick,
    /// Sub-tick fraction evaluated.
    pub alpha_permille: u16,
}

/// Decision returned by [`LagCompVetoPolicy`] (Favor-the-Shooter vs Favor-the-Defender).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LagCompVetoDecision {
    /// Accept the historical hit.
    Allow,
    /// Reject the hit (e.g. target activated dash/shield/invulnerability on live timeline).
    Veto {
        /// Game-specific veto reason code for telemetry.
        reason_code: u16,
    },
}

/// Extension slot for Favor-the-Defender or anti-cheat hit veto rules (ADR-0005).
pub trait LagCompVetoPolicy {
    /// Evaluates whether a detected historical `hit` should be accepted or vetoed.
    fn evaluate_hit(&self, query: &LagCompQuery, hit: &LagCompHit) -> LagCompVetoDecision;
}

/// Default permissive policy accepting every non-occluded historical hit.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultAllowVetoPolicy;

impl LagCompVetoPolicy for DefaultAllowVetoPolicy {
    #[inline]
    fn evaluate_hit(&self, _query: &LagCompQuery, _hit: &LagCompHit) -> LagCompVetoDecision {
        LagCompVetoDecision::Allow
    }
}

/// Side-effect-free historical swept hitbox/occluder query backend decoupled from live physics (ADR-0005).
pub trait LagCompBackend {
    /// Evaluates `query` over historical swept `[T, T+1]` hitboxes and dynamic occluders without
    /// mutating the live physics world.
    fn query_swept_ray(&mut self, query: &LagCompQuery) -> Option<LagCompHit>;
}
