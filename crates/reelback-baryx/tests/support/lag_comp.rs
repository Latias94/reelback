use super::*;
use crate::{LagCompRay, NetworkEntityId};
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
