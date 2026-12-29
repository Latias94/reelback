//! Side-effect-free historical swept `[T, T+1]` `Bvh4Tree3d` lag compensation with `f64`
//! ray-origin rebasing, `f64` overflow volumes, multi-part `volume_id` pairing, and
//! RTT-clamped rewind enforcement (ADR-0005).
//!
//! Completely decoupled from live `World3d` state: never mutates live BVH trees or borrows
//! vehicle/ragdoll extension pointers, rewinds hitboxes and dynamic occluders (doors/platforms/
//! vehicles) onto the exact same timeline, and preserves millimeter accuracy at 100 km coordinates.

use alloc::vec::Vec;
use alloc::{boxed::Box, collections::VecDeque};

use baryx_foundation::bvh::{Bvh4BuildScratch3d, Bvh4Leaf3d, Bvh4Tree3d, CollisionFilter, Ray3d};
use baryx_foundation::math::{Aabb3, Vec3};
use baryx_foundation::simd::SimdMode;
use reelback_core::{CompletedTick, EntityKey, LagCompBackend, LagCompHit, LagCompQuery, PeerId};

/// Safe single-precision rebasing radius (`16 km`) around `rebase_origin_f64`.
///
/// Only volumes outside this cube need a direct `f64` scan. Rays are clipped
/// to its entry point in double precision before local BVH traversal.
const SAFE_F32_REBASE_SPAN_M: f64 = 16_384.0;

/// Repeated identity in a single lag compensation frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DuplicateVolume(pub EntityKey, pub u32);

/// Exact shape fitted inside a part's interpolated historical bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LagCompShape {
    /// Full axis-aligned box, used by default.
    Aabb,
    /// Inscribed sphere (circle for planar queries).
    Sphere,
    /// Vertical capsule with the largest radius that fits the bounds.
    CapsuleY,
}

/// One historical hitbox or dynamic occluder bounding volume recorded at a server tick.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LagCompVolume3d {
    /// Global entity identity.
    pub entity: EntityKey,
    /// Owning peer, excluded from its own shots.
    pub owner: Option<PeerId>,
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
    exact: Option<Box<CachedBvh>>,
    swept: Option<Box<CachedBvh>>,
}

#[derive(Debug, Clone)]
struct CachedBvh {
    rebase_origin_f64: [f64; 3],
    overflow: Vec<SweptVolumePair>,
    #[cfg(test)]
    visited: core::cell::Cell<usize>,
    tree: Bvh4Tree3d,
    /// Per-leaf swept volume pairs for exact `f64` sub-tick center + half-extent refinement.
    pairs: Vec<SweptVolumePair>,
}

#[derive(Debug, Clone, Copy)]
struct SweptVolumePair {
    entity: EntityKey,
    owner: Option<PeerId>,
    volume_id: u32,
    p0: [f64; 3],
    p1: [f64; 3],
    h0: [f32; 3],
    h1: [f32; 3],
    is_occluder: bool,
}

/// Bounded ring of historical hitboxes and dynamic occluders implementing [`LagCompBackend`].
///
/// Each immutable frame lazily caches its own exact-tick tree and, once the next
/// consecutive frame exists, its swept tree. Both expire with the base frame.
pub struct LagCompRing3d {
    max_frames: usize,
    tick_num_ms: u32,
    tick_den: u32,
    frames: VecDeque<LagCompFrame3d>,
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
            frames: VecDeque::new(),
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
    /// Filters out non-finite or negative-extent volumes.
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
        if self.frames.back().is_some_and(|last| tick <= last.tick) {
            return Ok(());
        }
        volumes.retain(LagCompVolume3d::is_valid);
        if self.frames.len() == self.max_frames {
            self.frames.pop_front();
        }
        self.frames.push_back(LagCompFrame3d {
            tick,
            volumes,
            exact: None,
            swept: None,
        });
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

    /// Drop all history and cached trees, retaining the tick configuration.
    pub fn clear(&mut self) {
        self.frames.clear();
    }
    /// Earliest retained server tick.
    pub fn oldest_tick(&self) -> Option<CompletedTick> {
        self.frames.front().map(|f| f.tick)
    }
    /// Most recent retained server tick.
    pub fn latest_tick(&self) -> Option<CompletedTick> {
        self.frames.back().map(|f| f.tick)
    }

    fn ensure_bvh(&mut self, tick: CompletedTick, swept: bool) -> Option<&CachedBvh> {
        let idx = self.frames.binary_search_by_key(&tick, |f| f.tick).ok()?;
        let frame = self.frames.get(idx)?;
        let cached = if swept { &frame.swept } else { &frame.exact };
        if cached.is_none() {
            // An exact tick uses only its own identities, extents and occlusion flags.
            let next = if swept {
                let next = self.frames.get(idx + 1)?;
                if next.tick.get() != tick.get().checked_add(1)? {
                    return None;
                }
                next.volumes.as_slice()
            } else {
                &[]
            };
            let tree = Box::new(Self::build_bvh(
                &frame.volumes,
                next,
                &mut self.build_scratch,
            ));
            let frame = self.frames.get_mut(idx)?;
            if swept {
                frame.swept = Some(tree);
            } else {
                frame.exact = Some(tree);
            }
        }
        let frame = self.frames.get(idx)?;
        if swept {
            frame.swept.as_deref()
        } else {
            frame.exact.as_deref()
        }
    }

    fn build_bvh(
        volumes: &[LagCompVolume3d],
        following: &[LagCompVolume3d],
        scratch: &mut Bvh4BuildScratch3d,
    ) -> CachedBvh {
        // A coordinate-wise median keeps the dense cluster local even when
        // the first entity in canonical key order is a distant outlier.
        let mut rebase_origin_f64 = [0.; 3];
        if !volumes.is_empty() {
            let mut coords = Vec::with_capacity(volumes.len());
            let mut median = |axis: fn([f64; 3]) -> f64| {
                coords.clear();
                coords.extend(volumes.iter().map(|v| axis(v.center_f64)));
                *coords
                    .select_nth_unstable_by(volumes.len() / 2, f64::total_cmp)
                    .1
            };
            rebase_origin_f64 = [
                median(|[x, _, _]| x),
                median(|[_, y, _]| y),
                median(|[_, _, z]| z),
            ];
        }
        // Both frames are sorted and unique. Merge without a second lookup table.
        let mut next = following.iter().copied().peekable();
        let mut pairs = Vec::with_capacity(volumes.len());
        let mut leaves = Vec::with_capacity(volumes.len());
        let mut overflow = Vec::new();

        for &v0 in volumes {
            let key = (v0.entity, v0.volume_id);
            while next.peek().is_some_and(|v| (v.entity, v.volume_id) < key) {
                next.next();
            }
            let v1 = next
                .next_if(|v| (v.entity, v.volume_id) == key)
                .unwrap_or(v0);
            let pair = SweptVolumePair {
                entity: v0.entity,
                owner: v0.owner,
                volume_id: v0.volume_id,
                p0: v0.center_f64,
                p1: v1.center_f64,
                h0: v0.half_extents,
                h1: v1.half_extents,
                is_occluder: v0.is_occluder || v1.is_occluder,
            };
            let Some(bounds) = pair.bounds(rebase_origin_f64) else {
                overflow.push(pair);
                continue;
            };
            let Ok(leaf_idx) = u32::try_from(pairs.len()) else {
                overflow.push(pair);
                continue;
            };
            pairs.push(pair);
            leaves.push(Bvh4Leaf3d {
                bounds,
                leaf_id: leaf_idx,
                tie_key: v0.entity.network_id.get(),
                filter: CollisionFilter::ALL,
            });
        }

        let mut tree = Bvh4Tree3d::default();
        tree.rebuild_sah_with_scratch(&leaves, scratch);
        CachedBvh {
            #[cfg(test)]
            visited: core::cell::Cell::new(0),
            rebase_origin_f64,
            tree,
            pairs,
            overflow,
        }
    }

    fn eval_pair_f64(
        origin_f64: [f64; 3],
        norm_dir: [f64; 3],
        max_distance: f64,
        alpha: f64,
        pair: SweptVolumePair,
        shape: LagCompShape,
        planar: bool,
    ) -> Option<(f64, [f32; 3])> {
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
        if shape == LagCompShape::Aabb {
            return ray_aabb_intersect_f64(
                origin_f64,
                norm_dir,
                max_distance,
                center,
                half_extents,
            );
        }
        let [hx, hy, hz] = half_extents;
        let xy = if hx < hy { hx } else { hy };
        let radius = if !planar && hz < xy { hz } else { xy };
        let segment = if shape == LagCompShape::CapsuleY {
            hy - radius
        } else {
            0.
        };
        ray_capsule_y(origin_f64, norm_dir, max_distance, center, radius, segment)
    }
}

impl LagCompBackend for LagCompRing3d {
    fn query_swept_ray(&mut self, query: &LagCompQuery) -> Option<LagCompHit> {
        self.query_ray_filtered(query, |_, _, _| true)
    }
}
impl LagCompRing3d {
    /// Filter candidates by entity, volume ID and occlusion flag after excluding the shooter.
    /// Ownership is sampled at the base tick. Predicates should be independent of visit order.
    pub fn query_ray_filtered(
        &mut self,
        query: &LagCompQuery,
        mut predicate: impl FnMut(EntityKey, u32, bool) -> bool,
    ) -> Option<LagCompHit> {
        self.query_ray_with_shapes(query, |key, id, wall| {
            predicate(key, id, wall).then_some(LagCompShape::Aabb)
        })
    }

    /// Select exact geometry per part. Return None to exclude the part.
    /// The selection uses the same shooter filter, rewind cap and cached swept bounds.
    pub fn query_ray_with_shapes(
        &mut self,
        query: &LagCompQuery,
        select: impl FnMut(EntityKey, u32, bool) -> Option<LagCompShape>,
    ) -> Option<LagCompHit> {
        self.query(query, false, select)
    }

    fn query(
        &mut self,
        query: &LagCompQuery,
        planar: bool,
        mut select: impl FnMut(EntityKey, u32, bool) -> Option<LagCompShape>,
    ) -> Option<LagCompHit> {
        if !query.ray.origin_f64.iter().all(|v| v.is_finite())
            || !query.ray.dir_f64.iter().all(|v| v.is_finite())
            || !query.ray.max_distance.is_finite()
            || query.ray.max_distance < 0.0
        {
            return None;
        }
        let mut dir = query.ray.dir_f64;
        let squared = |[x, y, z]: [f64; 3]| x * x + y * y + z * z;
        let mut norm_sq = squared(dir);
        // Rescale only if squaring overflowed or lost precision to underflow.
        // A nonzero direction still defines a ray regardless of its magnitude.
        if !norm_sq.is_normal() {
            let scale = dir
                .into_iter()
                .map(f64::abs)
                .fold(0., |a, b| if a > b { a } else { b });
            if scale == 0. {
                return None;
            }
            dir = dir.map(|v| v / scale);
            norm_sq = squared(dir);
        }
        let length = verim::math::sqrt_f64(norm_sq);
        let norm_dir = dir.map(|v| v / length);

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
        let latest_tick = self.frames.back()?.tick;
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

        let alpha = f64::from(norm_alpha) * 0.001;
        let cached = self.ensure_bvh(norm_tick, norm_alpha != 0)?;
        // Approximate equality is not transitive. Take an exact minimum in
        // each class, then compare the two winners just once.
        let mut cover = None;
        let mut hurtbox = None;
        let mut evaluate = |pair: SweptVolumePair| {
            if pair.owner == Some(query.shooter) {
                return None;
            }
            let shape = select(pair.entity, pair.volume_id, pair.is_occluder)?;
            let (t, face) = Self::eval_pair_f64(
                query.ray.origin_f64,
                norm_dir,
                query.ray.max_distance,
                alpha,
                pair,
                shape,
                planar,
            )?;
            let best = if pair.is_occluder {
                &mut cover
            } else {
                &mut hurtbox
            };
            let candidate = RayHit {
                distance: t,
                pair,
                normal: face,
            };
            if best.is_none_or(|previous| candidate.precedes(previous)) {
                *best = Some(candidate);
            }
            // Leave room for a slightly more distant wall during BVH pruning.
            Some(t + tie_tolerance(t))
        };
        for &pair in &cached.overflow {
            evaluate(pair);
        }
        if !cached.pairs.is_empty()
            && let Some((ray, entry)) = cached.local_ray(query, norm_dir)
        {
            let _ =
                cached
                    .tree
                    .cast_ray(ray, CollisionFilter::ALL, SimdMode::Auto, |leaf, _, _| {
                        #[cfg(test)]
                        cached.visited.set(cached.visited.get() + 1);
                        let t = evaluate(*cached.pairs.get(leaf.leaf_id as usize)?)?;
                        Some(verim::math::narrow_up_f32(if t > entry {
                            t - entry
                        } else {
                            0.
                        }))
                    });
        }

        let best = match (cover, hurtbox) {
            (Some(wall), Some(body))
                if wall.distance - body.distance <= tie_tolerance(wall.distance) =>
            {
                Some(wall)
            }
            _ => hurtbox.or(cover),
        };
        best.map(
            |RayHit {
                 distance,
                 pair,
                 normal,
             }| LagCompHit {
                entity: pair.entity,
                volume_id: pair.volume_id,
                distance,
                hit_position: [
                    query.ray.origin_f64[0] + norm_dir[0] * distance,
                    query.ray.origin_f64[1] + norm_dir[1] * distance,
                    query.ray.origin_f64[2] + norm_dir[2] * distance,
                ],
                hit_normal: normal,
                is_occluder: pair.is_occluder,
                rewind_tick: norm_tick,
                alpha_permille: norm_alpha,
            },
        )
    }
}

fn tie_tolerance(distance: f64) -> f64 {
    1e-12 * if distance > 1. { distance } else { 1. }
}

#[derive(Clone, Copy)]
struct RayHit {
    distance: f64,
    pair: SweptVolumePair,
    normal: [f32; 3],
}

impl RayHit {
    fn precedes(self, other: Self) -> bool {
        (self.distance, self.pair.entity, self.pair.volume_id)
            < (other.distance, other.pair.entity, other.pair.volume_id)
    }
}

// Solve in the part's local frame. Projecting onto the ray avoids subtracting
// two squared world distances when a long shot grazes a small target.
fn ray_capsule_y(
    [ox, oy, oz]: [f64; 3],
    [dx, dy, dz]: [f64; 3],
    max_t: f64,
    [cx, cy, cz]: [f64; 3],
    radius: f64,
    segment: f64,
) -> Option<(f64, [f32; 3])> {
    if radius <= 0. || !segment.is_finite() || segment < 0. {
        return None;
    }
    let (x, y, z) = (ox - cx, oy - cy, oz - cz);
    let radial_y = |h: f64| h - h.clamp(-segment, segment);
    let length_sq = |a: f64, b: f64, c: f64| a * a + b * b + c * c;
    let r2 = radius * radius;
    let start_sq = length_sq(x, radial_y(y), z);
    if start_sq == r2 {
        return Some((0., [x, radial_y(y), z].map(|v| (v / radius) as f32)));
    }
    if start_sq < r2 {
        return Some((0., [0.; 3]));
    }
    let mut best = None;
    // The lateral surface is an infinite cylinder clipped to the segment.
    // Both end spheres are contained in the capsule, so the first entry wins.
    let mut consider = |offset_y: f64, velocity_y: f64, side: bool| {
        let speed_sq = length_sq(dx, velocity_y, dz);
        if speed_sq == 0. {
            return;
        }
        let closest = -(x * dx + offset_y * velocity_y + z * dz) / speed_sq;
        let mut gap = r2
            - length_sq(
                x + closest * dx,
                offset_y + closest * velocity_y,
                z + closest * dz,
            );
        // The projection and subtraction lose absolute precision proportional
        // to the offset. Near tangency, independently test |offset x dir|²
        // against r² |dir|². The bound selects the test, never widens the shape.
        let scale = x.abs() + offset_y.abs() + z.abs() + radius;
        let error = 16. * f64::EPSILON * scale;
        if gap.abs() <= error * (2. * radius + error) {
            let cross_sq = length_sq(
                offset_y * dz - z * velocity_y,
                z * dx - x * dz,
                x * velocity_y - offset_y * dx,
            );
            gap = (r2 * speed_sq - cross_sq) / speed_sq;
        }
        if gap < 0. || !gap.is_finite() {
            return;
        }
        let mut t = closest - verim::math::sqrt_f64(gap / speed_sq);
        // A rounded root beyond the closed interval is admissible only when
        // the actual segment endpoint belongs to this sphere or cylinder.
        if t > max_t
            && t.is_finite()
            && length_sq(
                x + max_t * dx,
                offset_y + max_t * velocity_y,
                z + max_t * dz,
            ) <= r2
        {
            t = max_t;
        }
        if t.is_finite()
            && t >= 0.
            && t <= max_t
            && (!side || (y + t * dy).abs() <= segment)
            && best.is_none_or(|old| t < old)
        {
            best = Some(t);
        }
    };
    consider(y - segment, dy, false);
    if segment > 0. {
        consider(y + segment, dy, false);
        consider(0., 0., true);
    }
    let t = best?;
    let (a, b, c) = (x + t * dx, radial_y(y + t * dy), z + t * dz);
    let len = verim::math::sqrt_f64(length_sq(a, b, c));
    if !len.is_finite() || len == 0. {
        return None;
    }
    Some((t, [a, b, c].map(|v| (v / len) as f32)))
}

fn ray_aabb_intersect_f64(
    origin: [f64; 3],
    dir: [f64; 3],
    max_t: f64,
    center: [f64; 3],
    half_extents: [f64; 3],
) -> Option<(f64, [f32; 3])> {
    let mut t_min = 0.0f64;
    let mut t_max = max_t;
    // Inside hits retain distance zero and have no unique entry face.
    let mut normal = [0.; 3];
    let mut boundary = [0.; 3];
    for ((o, d, c, h), axis) in [
        (origin[0], dir[0], center[0], half_extents[0]),
        (origin[1], dir[1], center[1], half_extents[1]),
        (origin[2], dir[2], center[2], half_extents[2]),
    ]
    .into_iter()
    .zip([[1., 0., 0.], [0., 1., 0.], [0., 0., 1.]])
    {
        if !o.is_finite() || !d.is_finite() || !c.is_finite() || !h.is_finite() || h < 0.0 {
            return None;
        }
        let lo = c - h;
        let hi = c + h;
        if h > 0. && boundary == [0.; 3] {
            if o == lo {
                boundary = axis.map(|v| -v);
            } else if o == hi {
                boundary = axis;
            }
        }
        if d == 0. {
            if o < lo || o > hi {
                return None;
            }
        } else {
            let mut t0 = (lo - o) / d;
            let mut t1 = (hi - o) / d;
            if t0 > t1 {
                core::mem::swap(&mut t0, &mut t1);
            }
            if t0 > t_min || (t0 == t_min && normal == [0.; 3]) {
                normal = if d > 0. { axis.map(|v| -v) } else { axis };
                t_min = t0;
            }
            if t1 < t_max {
                t_max = t1;
            }
        }
    }
    if t_min > t_max {
        // Verify a rounded endpoint or corner against every slab. Testing
        // containment prevents an epsilon from admitting a real near miss.
        if !t_min.is_finite() || t_max < 0. || t_min - t_max > 8. * f64::EPSILON * t_min {
            return None;
        }
        let contains = |t: f64| {
            origin
                .into_iter()
                .zip(dir)
                .zip(center)
                .zip(half_extents)
                .all(|(((o, d), c), h)| {
                    let p = o + d * t;
                    p >= c - h && p <= c + h
                })
        };
        if contains(t_max) {
            t_min = t_max;
        } else if t_min > max_t || !contains(t_min) {
            return None;
        }
    }
    if t_min.is_finite() && t_min >= 0.0 && t_min <= max_t {
        Some((t_min, if normal == [0.; 3] { boundary } else { normal }))
    } else {
        None
    }
}

// Cover f32 origin, direction and slab rounding over at most one cube diagonal.
// Padding only widens the broad phase. Final distances are always computed in f64.
const BVH_PAD: f32 = 0.03125;
impl SweptVolumePair {
    fn bounds(&self, [ox, oy, oz]: [f64; 3]) -> Option<Aabb3> {
        let axis = |a: f64, b: f64, h: f32, k: f32, o: f64| {
            let half = f64::from(if h > k { h } else { k });
            let (lo, hi) = if a < b { (a, b) } else { (b, a) };
            let lo = (lo - o) - half;
            let hi = (hi - o) + half;
            if lo < -SAFE_F32_REBASE_SPAN_M || hi > SAFE_F32_REBASE_SPAN_M {
                return None;
            }
            Some((
                verim::math::narrow_down_f32(lo) - BVH_PAD,
                verim::math::narrow_up_f32(hi) + BVH_PAD,
            ))
        };
        let [ax, ay, az] = self.p0;
        let [bx, by, bz] = self.p1;
        let [hx, hy, hz] = self.h0;
        let [kx, ky, kz] = self.h1;
        let (x0, x1) = axis(ax, bx, hx, kx, ox)?;
        let (y0, y1) = axis(ay, by, hy, ky, oy)?;
        let (z0, z1) = axis(az, bz, hz, kz, oz)?;
        Some(Aabb3::new(Vec3::new(x0, y0, z0), Vec3::new(x1, y1, z1)))
    }
}
impl CachedBvh {
    fn local_ray(&self, query: &LagCompQuery, dir: [f64; 3]) -> Option<(Ray3d, f64)> {
        let [ox, oy, oz] = query.ray.origin_f64;
        let [cx, cy, cz] = self.rebase_origin_f64;
        let local = [ox - cx, oy - cy, oz - cz];
        let max = query.ray.max_distance;
        // Subtracting the rebase origin can round an exact global endpoint outside
        // the local cube. Clip against the same padded envelope as its leaves.
        let span = SAFE_F32_REBASE_SPAN_M + f64::from(BVH_PAD);
        let (entry, _) = ray_aabb_intersect_f64(local, dir, max, [0.; 3], [span; 3])?;
        let [x, y, z] = local;
        let [dx, dy, dz] = dir;
        let remaining = max - entry;
        let cap = 4. * SAFE_F32_REBASE_SPAN_M;
        let ray = Ray3d {
            origin: Vec3::new(
                (x + dx * entry) as f32,
                (y + dy * entry) as f32,
                (z + dz * entry) as f32,
            ),
            dir: Vec3::new(dx as f32, dy as f32, dz as f32),
            max_t: verim::math::narrow_up_f32(if remaining < cap { remaining } else { cap }),
        };
        Some((ray, entry))
    }
}

#[cfg(test)]
#[path = "../tests/support/lag_comp.rs"]
mod tests;

#[cfg(feature = "2d")]
/// One historical hitbox or dynamic occluder bounding volume recorded at a server tick.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LagCompVolume2d {
    /// Global entity identity.
    pub entity: EntityKey,
    /// Owning peer, excluded from its own shots.
    pub owner: Option<PeerId>,
    /// Per-entity sub-volume identifier (e.g. head=0, torso=1, limb=2) so multi-part hitboxes
    /// pair accurately across `[T, T+1]` instead of overwriting each other.
    pub volume_id: u32,
    /// World-space center in double precision (supports 100 km open worlds).
    pub center_f64: [f64; 2],
    /// Conservative non-negative half-extents `[hx, hy]` in meters.
    pub half_extents: [f32; 2],
    /// True if this volume is a dynamic occluder (door, moving platform, vehicle hull) rather than a damage hitbox.
    pub is_occluder: bool,
}

/// Planar history using zero-thickness boxes in the same BVH and exact f64 refinement.
/// Rays must lie in the XY plane with zero Z origin and direction.
#[cfg(feature = "2d")]
pub struct LagCompRing2d(LagCompRing3d);
#[cfg(feature = "2d")]
impl LagCompRing2d {
    /// Retain at least two ticks at a default interval of 16 ms.
    #[must_use]
    pub fn new(max_frames: usize) -> Self {
        Self(LagCompRing3d::new(max_frames))
    }
    /// Set the server tick duration in milliseconds.
    #[must_use]
    pub fn with_tick_duration_ms(self, ms: u16) -> Self {
        Self(self.0.with_tick_duration_ms(ms))
    }
    /// Set the exact server tick rate without rounding to whole milliseconds.
    #[must_use]
    pub fn with_tick_rate_hz(self, hz: u32) -> Self {
        Self(self.0.with_tick_rate_hz(hz))
    }
    /// Record a tick, rejecting duplicate identities before changing history.
    pub fn try_push_frame(
        &mut self,
        tick: CompletedTick,
        volumes: Vec<LagCompVolume2d>,
    ) -> Result<(), DuplicateVolume> {
        self.0.try_push_frame(
            tick,
            volumes
                .into_iter()
                .map(|v| {
                    let [x, y] = v.center_f64;
                    let [hx, hy] = v.half_extents;
                    LagCompVolume3d {
                        entity: v.entity,
                        owner: v.owner,
                        volume_id: v.volume_id,
                        center_f64: [x, y, 0.],
                        half_extents: [hx, hy, 0.],
                        is_occluder: v.is_occluder,
                    }
                })
                .collect(),
        )
    }
    /// Number of retained ticks.
    pub fn len(&self) -> usize {
        self.0.len()
    }
    /// True if no ticks are retained.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// Drop all history and cached trees.
    pub fn clear(&mut self) {
        self.0.clear()
    }
    /// Earliest retained tick.
    pub fn oldest_tick(&self) -> Option<CompletedTick> {
        self.0.oldest_tick()
    }
    /// Most recent retained tick.
    pub fn latest_tick(&self) -> Option<CompletedTick> {
        self.0.latest_tick()
    }
    /// Apply a per-part filter after excluding the shooter.
    pub fn query_ray_filtered(
        &mut self,
        query: &LagCompQuery,
        mut predicate: impl FnMut(EntityKey, u32, bool) -> bool,
    ) -> Option<LagCompHit> {
        self.query_ray_with_shapes(query, |key, id, wall| {
            predicate(key, id, wall).then_some(LagCompShape::Aabb)
        })
    }
    /// Select a rectangle, circle or vertical capsule per part. Return None to exclude it.
    pub fn query_ray_with_shapes(
        &mut self,
        query: &LagCompQuery,
        select: impl FnMut(EntityKey, u32, bool) -> Option<LagCompShape>,
    ) -> Option<LagCompHit> {
        if query.ray.origin_f64[2] != 0. || query.ray.dir_f64[2] != 0. {
            return None;
        }
        self.0.query(query, true, select)
    }
}
#[cfg(feature = "2d")]
impl LagCompBackend for LagCompRing2d {
    fn query_swept_ray(&mut self, query: &LagCompQuery) -> Option<LagCompHit> {
        self.query_ray_filtered(query, |_, _, _| true)
    }
}
