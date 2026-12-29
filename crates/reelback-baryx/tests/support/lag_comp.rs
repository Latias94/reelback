use super::*;
use crate::{LagCompRay, NetworkEntityId};
use alloc::vec;
use reelback_core::PeerId;

#[test]
fn exact_and_swept_trees_prune_with_a_distant_first_entity() {
    let key = |n| EntityKey::new(NetworkEntityId::new(n).unwrap(), 0);
    let volumes: Vec<_> = (1..=65)
        .map(|i| LagCompVolume3d {
            entity: key(i),
            volume_id: 0,
            center_f64: if i == 1 {
                [100_000., 0., 0.]
            } else {
                [10., (i as f64 - 2.) * 5., 0.]
            },
            half_extents: [0.25; 3],
            owner: None,
            is_occluder: i == 1,
        })
        .collect();
    let mut ring = LagCompRing3d::new(2);
    let mut query = LagCompQuery {
        shooter: PeerId(1),
        target_tick: CompletedTick(10),
        alpha_permille: 0,
        claimed_rewind_ms: 80,
        verified_rtt_ms: 100,
        max_rewind_ms: 200,
        ray: LagCompRay {
            origin_f64: [0.; 3],
            dir_f64: [1., 0., 0.],
            max_distance: 110_000.,
        },
    };
    ring.try_push_frame(CompletedTick(10), volumes.clone())
        .unwrap();
    assert_eq!(ring.query_swept_ray(&query).unwrap().entity, key(2));
    ring.try_push_frame(CompletedTick(11), volumes.clone())
        .unwrap();
    for alpha in [0, 500, 1000] {
        query.alpha_permille = alpha;
        let hit = ring.query_swept_ray(&query).unwrap();
        assert_eq!((hit.entity, hit.distance), (key(2), 9.75));
        let tree = ring.ensure_bvh(hit.rewind_tick, alpha == 500).unwrap();
        assert_eq!(tree.tree.leaf_count(), 64);
        assert_eq!(tree.overflow.len(), 1);
        assert_eq!(tree.visited.get(), if alpha == 0 { 2 } else { 1 });
        query.ray.origin_f64 = [99_990., 0., 0.];
        let far = ring.query_swept_ray(&query).unwrap();
        assert_eq!(
            (far.entity, far.distance, far.is_occluder),
            (key(1), 9.75, true)
        );
        query.ray.origin_f64 = [-99_990., 0., 0.];
        let long = ring.query_swept_ray(&query).unwrap();
        assert_eq!((long.entity, long.distance), (key(2), 99_999.75));
        query.ray.origin_f64 = [0.; 3];
    }
    ring.try_push_frame(CompletedTick(12), volumes).unwrap();
    assert!(ring.ensure_bvh(CompletedTick(10), false).is_none());
    assert!(ring.ensure_bvh(CompletedTick(10), true).is_none());
}

#[test]
fn relocated_clip_preserves_the_exact_global_ray_endpoint() {
    let key = |n| EntityKey::new(NetworkEntityId::new(n).unwrap(), 0);
    let mut ring = LagCompRing3d::new(2);
    let volumes = [(1, 0.5), (2, 16384.)]
        .into_iter()
        .map(|(id, x)| LagCompVolume3d {
            entity: key(id),
            volume_id: 0,
            center_f64: [x, 0., 0.],
            half_extents: [0.5; 3],
            owner: None,
            is_occluder: false,
        })
        .collect();
    ring.try_push_frame(CompletedTick(10), volumes).unwrap();
    let mut query = LagCompQuery {
        shooter: PeerId(1),
        target_tick: CompletedTick(10),
        alpha_permille: 0,
        claimed_rewind_ms: 0,
        verified_rtt_ms: 0,
        max_rewind_ms: 200,
        ray: LagCompRay {
            origin_f64: [-2.2, 0., 0.],
            dir_f64: [1., 0., 0.],
            max_distance: 2.2,
        },
    };
    let hit = ring.query_swept_ray(&query).unwrap();
    assert_eq!((hit.entity, hit.distance), (key(1), 2.2));
    query.ray.max_distance = 2.2_f64.next_down();
    assert!(ring.query_swept_ray(&query).is_none());
}

fn shot() -> LagCompQuery {
    LagCompQuery {
        shooter: PeerId(7),
        target_tick: CompletedTick(20),
        alpha_permille: 500,
        claimed_rewind_ms: 10,
        verified_rtt_ms: 10,
        max_rewind_ms: 10,
        ray: LagCompRay {
            origin_f64: [100_000., 0., 0.],
            dir_f64: [2., 0., 0.],
            max_distance: 20.,
        },
    }
}

#[cfg(feature = "3d")]
#[test]
fn head_and_torso_hits_report_the_selected_face_and_ignore_the_shooter() {
    let entity = EntityKey::new(NetworkEntityId::new(2).unwrap(), 1);
    let mut ring = LagCompRing3d::new(2).with_tick_rate_hz(50);
    let mut q = shot();
    for (tick, y) in [(20, -1.), (21, 1.)] {
        let volume = |id, x, owner| LagCompVolume3d {
            entity,
            owner,
            volume_id: id,
            center_f64: [100_000. + x, y, 0.],
            half_extents: [0.25, 0.5, 0.5],
            is_occluder: false,
        };
        ring.try_push_frame(
            CompletedTick(tick),
            vec![
                volume(2, 6., None),
                volume(1, 4., None),
                volume(0, 1., Some(q.shooter)),
            ],
        )
        .unwrap();
    }
    assert_eq!(ring.oldest_tick(), Some(CompletedTick(20)));
    assert_eq!(ring.latest_tick(), Some(CompletedTick(21)));
    let head = ring.query_swept_ray(&q).unwrap();
    assert_eq!(
        (head.entity, head.volume_id, head.distance),
        (entity, 1, 3.75)
    );
    assert_eq!(head.hit_position, [100_003.75, 0., 0.]);
    assert_eq!(head.hit_normal, [-1., 0., 0.]);
    let torso = ring
        .query_ray_filtered(&q, |key, id, wall| {
            assert_ne!(id, 0);
            key == entity && id == 2 && !wall
        })
        .unwrap();
    assert_eq!(
        (torso.volume_id, torso.hit_position),
        (2, [100_005.75, 0., 0.])
    );
    q.ray.origin_f64 = [100_004., 0., 2.];
    q.ray.dir_f64 = [0., 0., -1.];
    let top = ring.query_swept_ray(&q).unwrap();
    assert_eq!(top.hit_normal, [0., 0., 1.]);
    assert_eq!(top.hit_position, [100_004., 0., 0.5]);
    ring.clear();
    assert_eq!((ring.oldest_tick(), ring.latest_tick()), (None, None));
    assert!(ring.query_swept_ray(&q).is_none());
}

#[cfg(feature = "2d")]
#[test]
fn swept_planar_cover_wins_ties_and_rewind_is_bounded_in_milliseconds() {
    let mut q = shot();
    let key = |n| EntityKey::new(NetworkEntityId::new(n).unwrap(), 0);
    let mut ring = LagCompRing2d::new(2).with_tick_duration_ms(20);
    for (tick, y) in [(20, -2.), (21, 2.)] {
        let target = LagCompVolume2d {
            entity: key(1),
            volume_id: 42,
            owner: None,
            center_f64: [100_003.001, y],
            half_extents: [0.25, 0.5],
            is_occluder: false,
        };
        let wall = LagCompVolume2d {
            entity: key(2),
            is_occluder: true,
            center_f64: [100_003.001, -y],
            ..target
        };
        let own = LagCompVolume2d {
            entity: key(3),
            owner: Some(q.shooter),
            center_f64: [100_001., 0.],
            ..target
        };
        ring.try_push_frame(CompletedTick(tick), vec![own, wall, target])
            .unwrap();
    }
    assert_eq!(ring.oldest_tick(), Some(CompletedTick(20)));
    assert_eq!(ring.latest_tick(), Some(CompletedTick(21)));
    let wall = ring.query_swept_ray(&q).unwrap();
    assert!(wall.is_occluder);
    assert_eq!(wall.entity, key(2));
    let hit = ring.query_ray_filtered(&q, |_, _, wall| !wall).unwrap();
    assert_eq!((hit.entity, hit.volume_id), (key(1), 42));
    assert!((hit.distance - 2.751).abs() < 1e-10);
    assert_eq!(hit.hit_position, [100_002.751, 0., 0.]);
    assert_eq!(hit.hit_normal, [-1., 0., 0.]);
    assert!(
        ring.query_swept_ray(&LagCompQuery {
            verified_rtt_ms: 9,
            ..q
        })
        .is_none()
    );
    assert!(
        ring.query_swept_ray(&LagCompQuery {
            max_rewind_ms: 9,
            ..q
        })
        .is_none()
    );
    assert!(
        ring.query_swept_ray(&LagCompQuery {
            alpha_permille: 1000,
            ..q
        })
        .is_none()
    );
    q.ray.dir_f64 = [1., 0., 1.];
    assert!(ring.query_swept_ray(&q).is_none());
    ring.clear();
    assert!(ring.is_empty());
    assert_eq!((ring.oldest_tick(), ring.latest_tick()), (None, None));
}

#[cfg(feature = "3d")]
#[test]
fn curved_surfaces_use_radial_normals_instead_of_the_broad_phase_face() {
    let mut q = shot();
    q.alpha_permille = 0;
    let mut ring = LagCompRing3d::new(2);
    ring.try_push_frame(
        q.target_tick,
        vec![LagCompVolume3d {
            entity: EntityKey::new(NetworkEntityId::new(1).unwrap(), 0),
            owner: None,
            volume_id: 5,
            center_f64: [100_005., 0., 0.],
            half_extents: [1., 2., 1.],
            is_occluder: false,
        }],
    )
    .unwrap();
    for (shape, y, z, normal) in [
        (LagCompShape::Sphere, 0.6, 0., [-0.8, 0.6, 0.]),
        (LagCompShape::CapsuleY, 1.6, 0., [-0.8, 0.6, 0.]),
        (LagCompShape::CapsuleY, -0.4, 0.6, [-0.8, 0., 0.6]),
    ] {
        q.ray.origin_f64 = [100_000., y, z];
        let hit = ring
            .query_ray_with_shapes(&q, |_, id, _| (id == 5).then_some(shape))
            .unwrap();
        assert!((hit.distance - 4.2).abs() < 1e-10);
        assert_eq!(hit.hit_normal, normal);
    }
    q.ray.origin_f64 = [100_000., 1.9, 0.9];
    assert!(ring.query_swept_ray(&q).is_some());
    assert!(
        ring.query_ray_with_shapes(&q, |_, _, _| Some(LagCompShape::CapsuleY))
            .is_none()
    );
}

macro_rules! numeric_contracts {
    ($module:ident, $ring:ident, $volume:ident, $project:expr, $inner:expr) => {
        mod $module {
            use super::*;

            fn part(id: u32, center: [f64; 3], half: [f32; 3]) -> $volume {
                $volume {
                    entity: EntityKey::new(NetworkEntityId::new(1).unwrap(), 0),
                    volume_id: id,
                    owner: None,
                    is_occluder: id == 2,
                    center_f64: ($project)(center),
                    half_extents: ($project)(half),
                }
            }

            fn ray(dir: [f64; 3], max: f64) -> LagCompQuery {
                let mut q = shot();
                q.alpha_permille = 0;
                q.ray = LagCompRay {
                    origin_f64: [0.; 3],
                    dir_f64: dir,
                    max_distance: max,
                };
                q
            }

            fn hit(q: &LagCompQuery, shape: LagCompShape, v: $volume) -> Option<f64> {
                let mut ring = $ring::new(1);
                ring.try_push_frame(q.target_tick, vec![v]).unwrap();
                ring.query_ray_with_shapes(q, |_, _, _| Some(shape))
                    .map(|h| h.distance)
            }

            #[test]
            fn enclosing_box_wins_rounded_sphere_tie_in_both_orders_and_traversals() {
                let q = ray([0.6, 0.8, 0.], 10.);
                for overflow in [false, true] {
                    for reverse in [false, true] {
                        let mut parts = vec![
                            part(1, [4., 4., 0.], [1.; 3]),
                            part(2, [4., 4., 0.], [1.; 3]),
                        ];
                        if overflow {
                            // Force the coordinate median away from the two actual candidates.
                            parts.extend((3..6).map(|id| part(id, [100_000., 0., 0.], [1.; 3])));
                        }
                        if reverse {
                            parts.reverse();
                        }
                        let mut ring = $ring::new(1);
                        ring.try_push_frame(q.target_tick, parts).unwrap();
                        let inner: &mut LagCompRing3d = ($inner)(&mut ring);
                        assert_eq!(
                            inner
                                .ensure_bvh(q.target_tick, false)
                                .unwrap()
                                .overflow
                                .len(),
                            if overflow { 2 } else { 0 }
                        );
                        let result = ring
                            .query_ray_with_shapes(&q, |_, _, wall| {
                                Some(if wall {
                                    LagCompShape::Aabb
                                } else {
                                    LagCompShape::Sphere
                                })
                            })
                            .unwrap();
                        assert_eq!(
                            (result.volume_id, result.is_occluder, result.distance),
                            (2, true, 5.)
                        );
                    }
                }
            }

            #[test]
            fn tangent_and_closed_endpoint_for_spheres_and_capsules() {
                for (shape, segment) in [
                    (LagCompShape::Sphere, 0.),
                    (LagCompShape::CapsuleY, 0.),
                    (LagCompShape::CapsuleY, 1.),
                ] {
                    let half = [1., 1. + segment as f32, 1.];
                    let tangent = ray([0.6, 0.8, 0.], 50.);
                    let circle = |y| part(1, [25., y + segment, 0.], half);
                    assert_eq!(hit(&tangent, shape, circle(35.)), Some(43.));
                    assert_eq!(hit(&tangent, shape, circle(35. + 1e-12)), None);
                    let dir = [20. / 29., 21. / 29., 0.];
                    let v = part(1, [700., 735. + segment, 0.], half);
                    assert_eq!(hit(&ray(dir, 1014.), shape, v), Some(1014.));
                    assert_eq!(hit(&ray(dir, 1014. - 1e-9), shape, v), None);
                }
            }

            #[test]
            fn closed_slab_endpoint_and_tiny_nonzero_component() {
                let dir = [0.28, 0.96, 0.];
                let v = part(1, [35., 121., 0.], [1.; 3]);
                assert_eq!(hit(&ray(dir, 125.), LagCompShape::Aabb, v), Some(125.));
                assert_eq!(
                    hit(&ray(dir, 125_f64.next_down()), LagCompShape::Aabb, v),
                    None
                );
                let unit = part(1, [2., 0., 0.], [1.; 3]);
                for scale in [1e-200, 1e-21, 1e200] {
                    assert_eq!(
                        hit(&ray([scale, 0., 0.], 1.), LagCompShape::Aabb, unit),
                        Some(1.)
                    );
                }
                let thin = part(1, [1e-21, 1., 0.], [0., 0.5, 1.]);
                assert_eq!(
                    hit(&ray([1e-21, 1., 0.], 2.), LagCompShape::Aabb, thin),
                    Some(1.)
                );
                assert_eq!(hit(&ray([0., 1., 0.], 2.), LagCompShape::Aabb, thin), None);
            }
        }
    };
}

#[cfg(feature = "3d")]
numeric_contracts!(
    spatial,
    LagCompRing3d,
    LagCompVolume3d,
    core::convert::identity,
    core::convert::identity
);
#[cfg(feature = "2d")]
fn xy<T>([x, y, _]: [T; 3]) -> [T; 2] {
    [x, y]
}
#[cfg(feature = "2d")]
fn planar_inner(ring: &mut LagCompRing2d) -> &mut LagCompRing3d {
    &mut ring.0
}
#[cfg(feature = "2d")]
numeric_contracts!(planar, LagCompRing2d, LagCompVolume2d, xy, planar_inner);
