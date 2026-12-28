//! Side-effect-free historical swept `[T, T+1]` `Bvh4Tree3d` lag compensation with `f64`
//! ray-origin rebasing, wide-span `f64` fallback, multi-part `volume_id` pairing, and
//! RTT-clamped rewind enforcement (ADR-0005).
//!
//! Completely decoupled from live `World3d` state: never mutates live BVH trees or borrows
//! vehicle/ragdoll extension pointers, rewinds hitboxes and dynamic occluders (doors/platforms/
//! vehicles) onto the exact same timeline, and preserves millimeter accuracy at 100 km coordinates.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use baryx_foundation::bvh::{Bvh4BuildScratch3d, Bvh4Leaf3d, Bvh4Tree3d, CollisionFilter, Ray3d};
use baryx_foundation::math::{Aabb3, Vec3};
use baryx_foundation::simd::SimdMode;
use reelback_core::{CompletedTick, EntityKey, LagCompBackend, LagCompHit, LagCompQuery};

/// Safe single-precision rebasing radius (`16 km`) around `rebase_origin_f64`.
///
/// Queries or intervals spanning beyond this radius seamlessly bypass `f32` BVH narrowing and
/// evaluate exact double-precision slab intersections directly so 100 km worlds never lose
/// sub-millimeter hit accuracy even when distant volumes coexist with origin-anchored volumes.
const SAFE_F32_REBASE_SPAN_M: f64 = 16_384.0;

/// Repeated identity in a single lag compensation frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DuplicateVolume(pub EntityKey, pub u32);

/// One historical hitbox or dynamic occluder bounding volume recorded at a server tick.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LagCompVolume3d {
    /// Global entity identity.
    pub entity: EntityKey,
    /// Per-entity sub-volume identifier (e.g. head=0, torso=1, limb=2) so multi-part hitboxes
    /// pair accurately across `[T, T+1]` instead of overwriting each other.
    pub volume_id: u32,
    /// World-space center in double precision (supports 100 km open worlds).
    pub center_f64: [f64; 3],
    /// Conservative non-negative half-extents `[hx, hy, hz]` in meters.
    pub half_extents: [f32; 3],
    /// True if this volume is a dynamic occluder (door, moving platform, vehicle hull) rather than a damage hitbox.
    pub is_occluder: bool,
}

impl LagCompVolume3d {
    fn is_valid(&self) -> bool {
        self.center_f64.iter().all(|v| v.is_finite())
            && self.half_extents.iter().all(|&h| h.is_finite() && h >= 0.0)
    }
}

#[derive(Debug, Clone)]
struct LagCompFrame3d {
    tick: CompletedTick,
    volumes: Vec<LagCompVolume3d>,
}

#[derive(Debug, Clone)]
struct CachedIntervalBvh {
    base_tick: CompletedTick,
    rebase_origin_f64: [f64; 3],
    exceeds_f32_span: bool,
    tree: Bvh4Tree3d,
    /// Per-leaf swept volume pairs for exact `f64` sub-tick center + half-extent refinement.
    pairs: Vec<SweptVolumePair>,
}

#[derive(Debug, Clone, Copy)]
struct SweptVolumePair {
    entity: EntityKey,
    volume_id: u32,
    p0: [f64; 3],
    p1: [f64; 3],
    h0: [f32; 3],
    h1: [f32; 3],
    is_occluder: bool,
}

/// Bounded ring of historical hitboxes and dynamic occluders implementing [`LagCompBackend`].
///
/// Builds per-interval swept `[T, T+1]` `Bvh4Tree3d` structures lazily on query (avoiding 100–1000x
/// whole-window temporal union AABB inflation), invalidates stale interval caches whenever a new
/// consecutive tick arrives, enforces `query.clamped_rewind_ms()`, and rebases leaf bounds in `f64`
/// (with exact `f64` scan fallback for >16 km world spans).
pub struct LagCompRing3d {
    max_frames: usize,
    tick_num_ms: u32,
    tick_den: u32,
    frames: Vec<LagCompFrame3d>,
    interval_cache: BTreeMap<CompletedTick, CachedIntervalBvh>,
    build_scratch: Bvh4BuildScratch3d,
}

impl LagCompRing3d {
    /// Creates a lag-compensation ring retaining up to `max_frames` historical server ticks
    /// (typically 16–20 ticks for 250 ms at 60 Hz; defaults to `16 ms` per tick).
    #[must_use]
    pub fn new(max_frames: usize) -> Self {
        Self {
            max_frames: max_frames.max(2),
            tick_num_ms: 16,
            tick_den: 1,
            frames: Vec::new(),
            interval_cache: BTreeMap::new(),
            build_scratch: Bvh4BuildScratch3d::default(),
        }
    }

    /// Configures fixed server tick duration in integer milliseconds used to enforce `clamped_rewind_ms`.
    #[must_use]
    pub const fn with_tick_duration_ms(mut self, tick_duration_ms: u16) -> Self {
        self.tick_num_ms = if tick_duration_ms == 0 {
            1
        } else {
            tick_duration_ms as u32
        };
        self.tick_den = 1;
        self
    }

    /// Configures exact rational tick duration `1000 / hz` ms (e.g. `60 Hz` = `1000/60 ms` with
    /// zero truncation error when enforcing `clamped_rewind_ms`).
    #[must_use]
    pub const fn with_tick_rate_hz(mut self, hz: u32) -> Self {
        self.tick_num_ms = 1000;
        self.tick_den = if hz == 0 { 1 } else { hz };
        self
    }

    /// Records one completed server tick's dynamic hitboxes and occluders.
    ///
    /// Filters out non-finite or negative-extent volumes and invalidates any cached interval
    /// anchored at the preceding tick so newly arriving `T+1` frames are immediately reflected.
    /// Rejects duplicate keys before changing history or the interval cache.
    pub fn try_push_frame(
        &mut self,
        tick: CompletedTick,
        mut volumes: Vec<LagCompVolume3d>,
    ) -> Result<(), DuplicateVolume> {
        volumes.sort_unstable_by_key(|v| (v.entity, v.volume_id));
        for [left, right] in volumes.array_windows() {
            if (left.entity, left.volume_id) == (right.entity, right.volume_id) {
                return Err(DuplicateVolume(left.entity, left.volume_id));
            }
        }
        if let Some(last) = self.frames.last() {
            if tick <= last.tick {
                return Ok(());
            }
            let prev_tick = last.tick;
            self.interval_cache.remove(&prev_tick);
        }
        volumes.retain(LagCompVolume3d::is_valid);
        self.frames.push(LagCompFrame3d { tick, volumes });
        while self.frames.len() > self.max_frames {
            let removed = self.frames.remove(0);
            self.interval_cache.remove(&removed.tick);
        }
        Ok(())
    }

    /// Number of retained historical ticks.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.frames.len()
    }

    /// Returns true if no ticks have been recorded.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    fn ensure_interval_bvh(&mut self, target_tick: CompletedTick) -> Option<&CachedIntervalBvh> {
        if !self.interval_cache.contains_key(&target_tick) {
            let idx0 = self
                .frames
                .binary_search_by_key(&target_tick, |f| f.tick)
                .ok()?;
            let f0 = self.frames.get(idx0)?;
            // Require exact consecutive tick `T + 1` before building/caching a swept `[T, T+1]` BVH!
            let next_tick = CompletedTick(target_tick.get().checked_add(1)?);
            let f1 = self.frames.get(idx0 + 1)?;
            if f1.tick != next_tick {
                return None;
            }

            let rebase_origin_f64 = f0.volumes.first().map_or([0.0; 3], |v| v.center_f64);

            // Both frames are sorted and unique. Merge without a second lookup table.
            let mut next = f1.volumes.iter().copied().peekable();
            let mut pairs = Vec::with_capacity(f0.volumes.len());
            let mut leaves = Vec::with_capacity(f0.volumes.len());
            let mut exceeds_f32_span = false;

            for &v0 in &f0.volumes {
                let key = (v0.entity, v0.volume_id);
                while next.peek().is_some_and(|v| (v.entity, v.volume_id) < key) {
                    next.next();
                }
                let v1 = next
                    .next_if(|v| (v.entity, v.volume_id) == key)
                    .unwrap_or(v0);
                let leaf_idx = pairs.len() as u32;
                let max_h = [
                    max_f32(v0.half_extents[0], v1.half_extents[0]),
                    max_f32(v0.half_extents[1], v1.half_extents[1]),
                    max_f32(v0.half_extents[2], v1.half_extents[2]),
                ];
                pairs.push(SweptVolumePair {
                    entity: v0.entity,
                    volume_id: v0.volume_id,
                    p0: v0.center_f64,
                    p1: v1.center_f64,
                    h0: v0.half_extents,
                    h1: v1.half_extents,
                    is_occluder: v0.is_occluder || v1.is_occluder,
                });

                let min_x = min_f64(v0.center_f64[0], v1.center_f64[0])
                    - f64::from(max_h[0])
                    - rebase_origin_f64[0];
                let min_y = min_f64(v0.center_f64[1], v1.center_f64[1])
                    - f64::from(max_h[1])
                    - rebase_origin_f64[1];
                let min_z = min_f64(v0.center_f64[2], v1.center_f64[2])
                    - f64::from(max_h[2])
                    - rebase_origin_f64[2];
                let max_x = max_f64(v0.center_f64[0], v1.center_f64[0]) + f64::from(max_h[0])
                    - rebase_origin_f64[0];
                let max_y = max_f64(v0.center_f64[1], v1.center_f64[1]) + f64::from(max_h[1])
                    - rebase_origin_f64[1];
                let max_z = max_f64(v0.center_f64[2], v1.center_f64[2]) + f64::from(max_h[2])
                    - rebase_origin_f64[2];

                if abs_f64(min_x) > SAFE_F32_REBASE_SPAN_M
                    || abs_f64(min_y) > SAFE_F32_REBASE_SPAN_M
                    || abs_f64(min_z) > SAFE_F32_REBASE_SPAN_M
                    || abs_f64(max_x) > SAFE_F32_REBASE_SPAN_M
                    || abs_f64(max_y) > SAFE_F32_REBASE_SPAN_M
                    || abs_f64(max_z) > SAFE_F32_REBASE_SPAN_M
                {
                    exceeds_f32_span = true;
                }

                let lo_x = verim::math::narrow_down_f32(min_x) - 1e-3;
                let lo_y = verim::math::narrow_down_f32(min_y) - 1e-3;
                let lo_z = verim::math::narrow_down_f32(min_z) - 1e-3;
                let hi_x = verim::math::narrow_up_f32(max_x) + 1e-3;
                let hi_y = verim::math::narrow_up_f32(max_y) + 1e-3;
                let hi_z = verim::math::narrow_up_f32(max_z) + 1e-3;
                let bounds = Aabb3::new(Vec3::new(lo_x, lo_y, lo_z), Vec3::new(hi_x, hi_y, hi_z));
                leaves.push(Bvh4Leaf3d {
                    bounds,
                    leaf_id: leaf_idx,
                    tie_key: v0.entity.network_id.get(),
                    filter: CollisionFilter::ALL,
                });
            }

            let mut tree = Bvh4Tree3d::default();
            if !exceeds_f32_span {
                tree.rebuild_sah_with_scratch(&leaves, &mut self.build_scratch);
            }
            self.interval_cache.insert(
                target_tick,
                CachedIntervalBvh {
                    base_tick: target_tick,
                    rebase_origin_f64,
                    exceeds_f32_span,
                    tree,
                    pairs,
                },
            );
        }
        self.interval_cache.get(&target_tick)
    }

    fn eval_pair_f64(
        origin_f64: [f64; 3],
        norm_dir: [f64; 3],
        max_distance: f64,
        alpha: f64,
        pair: SweptVolumePair,
    ) -> Option<f64> {
        let center = [
            pair.p0[0] + (pair.p1[0] - pair.p0[0]) * alpha,
            pair.p0[1] + (pair.p1[1] - pair.p0[1]) * alpha,
            pair.p0[2] + (pair.p1[2] - pair.p0[2]) * alpha,
        ];
        let half_extents = [
            f64::from(pair.h0[0]) + (f64::from(pair.h1[0]) - f64::from(pair.h0[0])) * alpha,
            f64::from(pair.h0[1]) + (f64::from(pair.h1[1]) - f64::from(pair.h0[1])) * alpha,
            f64::from(pair.h0[2]) + (f64::from(pair.h1[2]) - f64::from(pair.h0[2])) * alpha,
        ];
        ray_aabb_intersect_f64(origin_f64, norm_dir, max_distance, center, half_extents)
    }
}

impl LagCompBackend for LagCompRing3d {
    fn query_swept_ray(&mut self, query: &LagCompQuery) -> Option<LagCompHit> {
        if !query.ray.origin_f64.iter().all(|v| v.is_finite())
            || !query.ray.dir_f64.iter().all(|v| v.is_finite())
            || !query.ray.max_distance.is_finite()
            || query.ray.max_distance < 0.0
        {
            return None;
        }
        let dir = query.ray.dir_f64;
        let dir_len_sq = dir[0] * dir[0] + dir[1] * dir[1] + dir[2] * dir[2];
        if !dir_len_sq.is_finite() || dir_len_sq <= 1e-24 {
            return None;
        }
        let dir_len = verim::math::sqrt_f64(dir_len_sq);
        if !dir_len.is_finite() || dir_len <= 1e-12 {
            return None;
        }
        let norm_dir = [dir[0] / dir_len, dir[1] / dir_len, dir[2] / dir_len];

        // Normalize integer endpoint `(T, 1000)` -> `(T + 1, 0)` so `(T, 1000)` and `(T + 1, 0)`
        // evaluate the exact same historical tick, entity set, and occluder attributes!
        let raw_alpha = query.alpha_permille.min(1000);
        let (norm_tick, norm_alpha) = if raw_alpha == 1000 {
            let next = query.target_tick.get().checked_add(1)?;
            (CompletedTick(next), 0u16)
        } else {
            (query.target_tick, raw_alpha)
        };

        // Enforce exact (zero-truncation) server-verified RTT + room rewind cap!
        let latest_tick = self.frames.last()?.tick;
        if norm_tick > latest_tick {
            return None;
        }
        let rewind_ticks = latest_tick.get().saturating_sub(norm_tick.get());
        let rewind_milli_ticks = rewind_ticks
            .saturating_mul(1000)
            .saturating_sub(u64::from(norm_alpha));
        let requested_scaled = u128::from(rewind_milli_ticks) * u128::from(self.tick_num_ms);
        let allowed_scaled =
            u128::from(query.clamped_rewind_ms()) * u128::from(self.tick_den) * 1000u128;
        if requested_scaled > allowed_scaled {
            return None;
        }

        // Exact integer tick endpoint (`norm_alpha == 0`): evaluate that exact frame directly in
        // `f64` using its own complete volume set & `is_occluder` flags (zero bleed from `T+1`!).
        if norm_alpha == 0 {
            let idx0 = self
                .frames
                .binary_search_by_key(&norm_tick, |f| f.tick)
                .ok()?;
            let f0 = self.frames.get(idx0)?;
            let mut best: Option<(f64, SweptVolumePair)> = None;
            for &v in &f0.volumes {
                let pair = SweptVolumePair {
                    entity: v.entity,
                    volume_id: v.volume_id,
                    p0: v.center_f64,
                    p1: v.center_f64,
                    h0: v.half_extents,
                    h1: v.half_extents,
                    is_occluder: v.is_occluder,
                };
                if let Some(t_hit) = Self::eval_pair_f64(
                    query.ray.origin_f64,
                    norm_dir,
                    query.ray.max_distance,
                    0.0,
                    pair,
                ) && is_better_hit(t_hit, pair, best)
                {
                    best = Some((t_hit, pair));
                }
            }
            return best.map(|(distance, pair)| LagCompHit {
                entity: pair.entity,
                distance,
                is_occluder: pair.is_occluder,
                rewind_tick: norm_tick,
                alpha_permille: 0,
            });
        }

        // Strictly interior sub-tick `0 < norm_alpha < 1000`: requires consecutive `[T, T+1]`!
        let alpha = f64::from(norm_alpha) * 0.001;
        let cached = self.ensure_interval_bvh(norm_tick)?;

        let local_origin = [
            query.ray.origin_f64[0] - cached.rebase_origin_f64[0],
            query.ray.origin_f64[1] - cached.rebase_origin_f64[1],
            query.ray.origin_f64[2] - cached.rebase_origin_f64[2],
        ];
        let use_exact_f64_fallback = cached.exceeds_f32_span
            || abs_f64(local_origin[0]) > SAFE_F32_REBASE_SPAN_M
            || abs_f64(local_origin[1]) > SAFE_F32_REBASE_SPAN_M
            || abs_f64(local_origin[2]) > SAFE_F32_REBASE_SPAN_M
            || query.ray.max_distance > SAFE_F32_REBASE_SPAN_M;

        let mut best_f64: Option<(f64, SweptVolumePair)> = None;
        if use_exact_f64_fallback {
            for &pair in &cached.pairs {
                if let Some(t_hit) = Self::eval_pair_f64(
                    query.ray.origin_f64,
                    norm_dir,
                    query.ray.max_distance,
                    alpha,
                    pair,
                ) && is_better_hit(t_hit, pair, best_f64)
                {
                    best_f64 = Some((t_hit, pair));
                }
            }
        } else {
            let max_t32_raw = verim::math::narrow_up_f32(query.ray.max_distance);
            let max_t32 = if max_t32_raw.is_finite() {
                max_t32_raw
            } else {
                f32::MAX
            };
            let ray32 = Ray3d {
                origin: Vec3::new(
                    local_origin[0] as f32,
                    local_origin[1] as f32,
                    local_origin[2] as f32,
                ),
                dir: Vec3::new(norm_dir[0] as f32, norm_dir[1] as f32, norm_dir[2] as f32),
                max_t: max_t32,
            };

            let _ = cached.tree.cast_ray(
                ray32,
                CollisionFilter::ALL,
                SimdMode::Auto,
                |leaf, _aabb_t, _max_t| {
                    let pair = *cached.pairs.get(leaf.leaf_id as usize)?;
                    let t_hit = Self::eval_pair_f64(
                        query.ray.origin_f64,
                        norm_dir,
                        query.ray.max_distance,
                        alpha,
                        pair,
                    )?;
                    if is_better_hit(t_hit, pair, best_f64) {
                        best_f64 = Some((t_hit, pair));
                    }
                    let tight = verim::math::narrow_up_f32(t_hit);
                    Some(if tight.is_finite() { tight } else { f32::MAX })
                },
            );
        }

        best_f64.map(|(distance, pair)| LagCompHit {
            entity: pair.entity,
            distance,
            is_occluder: pair.is_occluder,
            rewind_tick: cached.base_tick,
            alpha_permille: norm_alpha,
        })
    }
}

/// Deterministic hit tie-breaker: nearest distance wins; on exact ties, dynamic occluders win
/// before damage hitboxes, followed by canonical `(EntityKey, volume_id)` order.
#[inline]
fn is_better_hit(
    t_hit: f64,
    pair: SweptVolumePair,
    current_best: Option<(f64, SweptVolumePair)>,
) -> bool {
    let Some((bt, bp)) = current_best else {
        return true;
    };
    if t_hit < bt {
        return true;
    }
    if t_hit > bt {
        return false;
    }
    (!pair.is_occluder, pair.entity, pair.volume_id) < (!bp.is_occluder, bp.entity, bp.volume_id)
}

fn ray_aabb_intersect_f64(
    origin: [f64; 3],
    dir: [f64; 3],
    max_t: f64,
    center: [f64; 3],
    half_extents: [f64; 3],
) -> Option<f64> {
    let mut t_min = 0.0f64;
    let mut t_max = max_t;
    for (o, d, c, h) in [
        (origin[0], dir[0], center[0], half_extents[0]),
        (origin[1], dir[1], center[1], half_extents[1]),
        (origin[2], dir[2], center[2], half_extents[2]),
    ] {
        if !o.is_finite() || !d.is_finite() || !c.is_finite() || !h.is_finite() || h < 0.0 {
            return None;
        }
        let lo = c - h;
        let hi = c + h;
        if abs_f64(d) <= 1e-20 {
            if o < lo || o > hi {
                return None;
            }
        } else {
            let inv = 1.0 / d;
            let mut t0 = (lo - o) * inv;
            let mut t1 = (hi - o) * inv;
            if t0 > t1 {
                core::mem::swap(&mut t0, &mut t1);
            }
            if t0 > t_min {
                t_min = t0;
            }
            if t1 < t_max {
                t_max = t1;
            }
            if t_min > t_max {
                return None;
            }
        }
    }
    if t_min.is_finite() && t_min >= 0.0 && t_min <= max_t {
        Some(t_min)
    } else {
        None
    }
}

#[inline]
const fn abs_f64(x: f64) -> f64 {
    if x < 0.0 { -x } else { x }
}

#[inline]
const fn min_f64(a: f64, b: f64) -> f64 {
    if a < b { a } else { b }
}

#[inline]
const fn max_f64(a: f64, b: f64) -> f64 {
    if a > b { a } else { b }
}

#[inline]
const fn max_f32(a: f32, b: f32) -> f32 {
    if a > b { a } else { b }
}
