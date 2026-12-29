use crate::identity::{EntityKey, PeerId};
use crate::timeline::CompletedTick;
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
    /// Caller-assigned sub-volume identifier (e.g., headshot vs torso hitbox).
    pub volume_id: u32,
    /// Hit distance along the ray in meters.
    pub distance: f64,
    /// World-space double-precision impact point (`ray.origin + ray.dir * distance`).
    pub hit_position: [f64; 3],
    /// Outward unit surface normal at the impact point (zeroed if degenerate).
    pub hit_normal: [f32; 3],
    /// True if a dynamic occluder (door/vehicle/platform) blocked line of sight before any target.
    pub is_occluder: bool,
    /// Historical tick evaluated.
    pub rewind_tick: CompletedTick,
    /// Sub-tick fraction evaluated.
    pub alpha_permille: u16,
}

/// Side-effect-free historical swept hitbox/occluder query backend decoupled from live physics (ADR-0005).
pub trait LagCompBackend {
    /// Evaluates `query` over historical swept `[T, T+1]` hitboxes and dynamic occluders without
    /// mutating the live physics world.
    fn query_swept_ray(&mut self, query: &LagCompQuery) -> Option<LagCompHit>;
}
