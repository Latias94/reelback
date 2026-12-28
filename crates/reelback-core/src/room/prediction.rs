//! Host-side prediction decisions and render-only correction state.

use crate::{
    CompletedTick, PresentationSmoother, ReconcileSample, ReconcileThresholds, ReconcileZone,
    classify_reconcile_zone,
};

/// Host policy for synchronizing an entity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncTier {
    /// Simulate locally and reconcile against authoritative poses.
    Predicted,
    /// Render from remote snapshots.
    Interpolated,
    /// Simulate deterministically after receiving the initial spawn.
    DeterministicSpawnOnly,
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

    /// Compares locally predicted and authoritative poses for the same simulation tick.
    /// Call once per correction. A deadband match preserves any previous visual offset.
    #[must_use]
    pub fn evaluate_authoritative(
        &mut self,
        auth_tick: CompletedTick,
        predicted: &PredictedPose,
        authoritative: &PredictedPose,
    ) -> PredictedCorrectionResult {
        self.evaluate_authoritative_with_sleep(auth_tick, predicted, authoritative, false, false)
    }
    /// Compares poses and sleep transitions for a completed tick.
    #[must_use]
    pub fn evaluate_authoritative_with_sleep(
        &mut self,
        auth_tick: CompletedTick,
        predicted: &PredictedPose,
        authoritative: &PredictedPose,
        local_sleeping: bool,
        authoritative_sleeping: bool,
    ) -> PredictedCorrectionResult {
        let plan = self.classify(
            predicted,
            authoritative,
            local_sleeping,
            authoritative_sleeping,
        );
        match self.commit_correction(auth_tick, plan) {
            CorrectionOutcome::Applied(r) => r,
            _ => PredictedCorrectionResult {
                zone: ReconcileZone::SkipNoOp,
                should_hard_rollback: false,
                visual_offset_m: self.visual_offset_m(),
            },
        }
    }
    /// Evaluates a correction without changing the presentation state.
    pub fn classify(
        &self,
        predicted: &PredictedPose,
        authoritative: &PredictedPose,
        local_sleeping: bool,
        authoritative_sleeping: bool,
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
            local_sleeping,
            authoritative_sleeping,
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
    sqrt(v.iter().map(|x| x * x).sum())
}

// Newton iteration from the halved binary exponent, without platform math dependencies.
fn sqrt(x: f64) -> f64 {
    if x == 0.0 || !x.is_finite() {
        return x;
    }
    let mut y = f64::from_bits((x.to_bits() >> 1) + 0x1ff8_0000_0000_0000);
    for _ in 0..5 {
        y = 0.5 * (y + x / y);
    }
    y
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
    let t = sqrt((1.0 - cos_half) / (1.0 + cos_half));
    let x = t / (1.0 + sqrt(1.0 + t * t));
    let mut atan = 0.0;
    for i in (0..10).rev() {
        atan = 1.0 / f64::from(2 * i + 1) - x * x * atan;
    }
    (8.0 * x * atan) as f32
}
