//! Mode B prediction, reconciliation and presentation.
use crate::{CompletedTick, SessionConfigError, math::sqrt_f64};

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

impl ReconcileThresholds {
    /// Checks ordering and rejects negative or non-finite thresholds.
    pub fn validate(&self) -> Result<(), SessionConfigError> {
        let r = self;
        if !r.deadband_pos_m.is_finite()
            || r.deadband_pos_m < 0.0
            || !r.deadband_rot_rad.is_finite()
            || r.deadband_rot_rad < 0.0
            || !r.deadband_vel_mps.is_finite()
            || r.deadband_vel_mps < 0.0
            || !r.deadband_ang_vel_rad_s.is_finite()
            || r.deadband_ang_vel_rad_s < 0.0
            || !r.hard_rollback_pos_m.is_finite()
            || r.hard_rollback_pos_m < r.deadband_pos_m
            || !r.hard_rollback_rot_rad.is_finite()
            || r.hard_rollback_rot_rad < r.deadband_rot_rad
        {
            return Err(SessionConfigError::InvalidPresetConstraint);
        }
        Ok(())
    }
}

/// Simulation pose at a single completed tick.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PredictedPose {
    /// World position in meters.
    pub position_m: [f64; 3],
    /// Orientation as an XYZW quaternion.
    pub rotation_xyzw: [f32; 4],
    /// Linear velocity in meters per second.
    pub linear_velocity_mps: [f32; 3],
    /// Angular velocity in radians per second for host simulation.
    pub angular_velocity_rps: [f32; 3],
    /// Whether the physics body is sleeping at this pose.
    pub sleeping: bool,
}

/// Reconciliation decision and the remaining render-space translation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PredictedCorrectionResult {
    /// Action selected by the reconciliation thresholds.
    pub zone: ReconcileZone,
    /// Whether the host should roll back the simulation.
    pub should_hard_rollback: bool,
    /// Translation to add to the corrected simulation pose, in meters.
    pub visual_offset_m: [f32; 3],
}

/// Pure correction decision, safe to discard on a failed host transaction.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CorrectionPlan {
    /// Selected simulation action.
    pub zone: ReconcileZone,
    delta: [f32; 3],
}
/// Result of committing a classified correction.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CorrectionOutcome {
    /// First commit for this tick.
    Applied(PredictedCorrectionResult),
    /// Tick already applied.
    Duplicate,
    /// Tick precedes the last commit.
    Stale,
}
/// Per-entity reconciliation policy and presentation state. The host owns simulation writes.
#[derive(Debug, Clone)]
pub struct PredictedEntityController {
    thresholds: ReconcileThresholds,
    smoother: PresentationSmoother,
    last_authoritative_tick: Option<CompletedTick>,
}

impl PredictedEntityController {
    /// Configures the nominal decay half-life and the teleport cutoff in meters.
    #[must_use]
    pub fn new(
        thresholds: ReconcileThresholds,
        half_life_s: f32,
        max_snap_distance_m: f32,
    ) -> Self {
        let mut smoother = PresentationSmoother::default();
        if half_life_s.is_finite() && half_life_s > 0.0 {
            smoother.base_decay_rate = core::f32::consts::LN_2 / half_life_s;
        }
        if max_snap_distance_m.is_finite() && max_snap_distance_m >= 0.0 {
            smoother.teleport_snap_m = max_snap_distance_m;
        }
        Self {
            thresholds,
            smoother,
            last_authoritative_tick: None,
        }
    }

    /// Classifies and commits one authoritative pose for `auth_tick` in a single step.
    ///
    /// Returns [`CorrectionOutcome::Duplicate`] or [`CorrectionOutcome::Stale`] without mutating
    /// presentation state if `auth_tick` is not strictly newer than [`Self::last_authoritative_tick`].
    #[must_use]
    pub fn evaluate(
        &mut self,
        auth_tick: CompletedTick,
        predicted: &PredictedPose,
        authoritative: &PredictedPose,
    ) -> CorrectionOutcome {
        let plan = self.classify(predicted, authoritative);
        self.commit_correction(auth_tick, plan)
    }

    /// Evaluates a correction without changing presentation state.
    pub fn classify(
        &self,
        predicted: &PredictedPose,
        authoritative: &PredictedPose,
    ) -> CorrectionPlan {
        let delta = difference(predicted.position_m, authoritative.position_m);
        let velocity = difference(
            predicted.linear_velocity_mps.map(f64::from),
            authoritative.linear_velocity_mps.map(f64::from),
        );
        let angular_velocity = difference(
            predicted.angular_velocity_rps.map(f64::from),
            authoritative.angular_velocity_rps.map(f64::from),
        );
        let sample = ReconcileSample {
            is_locally_owned: true,
            local_sleeping: predicted.sleeping,
            authoritative_sleeping: authoritative.sleeping,
            pos_err_m: length(delta) as f32,
            rot_err_rad: rotation_distance(predicted.rotation_xyzw, authoritative.rotation_xyzw),
            lin_vel_err_mps: length(velocity) as f32,
            ang_vel_err_rad_s: length(angular_velocity) as f32,
        };
        let zone = classify_reconcile_zone(&sample, &self.thresholds);
        CorrectionPlan {
            zone,
            delta: delta.map(|x| x as f32),
        }
    }
    /// Advances presentation state at most once per monotonically increasing tick.
    pub fn commit_correction(
        &mut self,
        tick: CompletedTick,
        plan: CorrectionPlan,
    ) -> CorrectionOutcome {
        if let Some(last) = self.last_authoritative_tick
            && tick <= last
        {
            return if tick == last {
                CorrectionOutcome::Duplicate
            } else {
                CorrectionOutcome::Stale
            };
        }
        self.last_authoritative_tick = Some(tick);
        let CorrectionPlan { zone, delta } = plan;
        if matches!(
            zone,
            ReconcileZone::SoftReconcile | ReconcileZone::HardRollback
        ) {
            self.smoother.on_simulation_correction(delta);
        }
        CorrectionOutcome::Applied(PredictedCorrectionResult {
            zone,
            should_hard_rollback: zone == ReconcileZone::HardRollback,
            visual_offset_m: self.visual_offset_m(),
        })
    }

    /// Returns the tick of the most recently evaluated authoritative pose.
    #[must_use]
    pub const fn last_authoritative_tick(&self) -> Option<CompletedTick> {
        self.last_authoritative_tick
    }

    /// Advances presentation decay by one render frame and returns its remaining offset.
    pub fn step_visual_offset(&mut self, render_dt_s: f32, velocity_mps: [f32; 3]) -> [f32; 3] {
        self.smoother.step_visual(render_dt_s, velocity_mps);
        self.visual_offset_m()
    }

    /// Current translation applied only to the render transform.
    #[must_use]
    pub const fn visual_offset_m(&self) -> [f32; 3] {
        self.smoother.visual_offset
    }

    /// Reads the underlying presentation state.
    #[must_use]
    pub const fn smoother(&self) -> &PresentationSmoother {
        &self.smoother
    }

    /// Adjusts presentation policy or resets accumulated visual error.
    pub fn smoother_mut(&mut self) -> &mut PresentationSmoother {
        &mut self.smoother
    }
}

fn difference([x, y, z]: [f64; 3], [a, b, c]: [f64; 3]) -> [f64; 3] {
    [x - a, y - b, z - c]
}

fn length<const N: usize>(v: [f64; N]) -> f64 {
    sqrt_f64(v.iter().map(|x| x * x).sum())
}

fn rotation_distance(a: [f32; 4], b: [f32; 4]) -> f32 {
    let a = a.map(f64::from);
    let b = b.map(f64::from);
    let norm = length(a) * length(b);
    if norm == 0.0 || !norm.is_finite() {
        return f32::INFINITY;
    }
    // q and -q are the same orientation. Reduce acos(|dot|) twice so the
    // atan series runs on [0, tan(pi/8)] with error below f32 precision.
    let dot: f64 = a.iter().zip(b).map(|(x, y)| x * y).sum();
    let cos_half = (dot.abs() / norm).clamp(0.0, 1.0);
    let t = sqrt_f64((1.0 - cos_half) / (1.0 + cos_half));
    let x = t / (1.0 + sqrt_f64(1.0 + t * t));
    let mut atan = 0.0;
    for i in (0..10).rev() {
        atan = 1.0 / f64::from(2 * i + 1) - x * x * atan;
    }
    (8.0 * x * atan) as f32
}
