//! Presentation and causal prediction contracts.
use reelback_core::*;

#[test]
fn histories_keep_exact_ticks_replace_duplicates_and_cut_warps() {
    let start = 1_u64 << 58;
    let at = |delta| RenderTime {
        whole: CompletedTick(start + delta),
        fraction: 0.,
    };
    fn exercise<T: Interpolatable + PartialEq + std::fmt::Debug>(start: u64, a: T, b: T, mid: T) {
        let mut h = SampleHistory::new(2);
        let t = |delta| CompletedTick(start + delta);
        assert!(h.push(t(2), 1, b.clone()));
        assert!(h.push(t(0), 0, b.clone()));
        assert!(h.push(t(0), 0, a.clone()));
        assert_eq!(h.len(), 2);
        assert!(!h.push(CompletedTick(0), 0, a.clone()));
        let sample = |delta, policy| {
            h.sample(
                RenderTime {
                    whole: t(delta),
                    fraction: 0.,
                },
                SmoothingAction::Interpolate,
                policy,
            )
            .unwrap()
        };
        assert_eq!(sample(0, Default::default()), a);
        assert_eq!(sample(1, DiscontinuityPolicy::Snap), b);
        assert_eq!(sample(1, DiscontinuityPolicy::ClampToPrevious), a);
        assert_eq!(sample(1, DiscontinuityPolicy::LinearBlend), mid);
        assert_eq!(sample(2, DiscontinuityPolicy::ClampToPrevious), b);
        h.clear();
        assert!(h.is_empty());
    }
    exercise(start, 0f32, 4., 2.);
    exercise(start, [0f64, 1.], [4., 5.], [2., 3.]);
    let pose = |x| InterpTransformSample {
        position_f64: [x; 3],
        ..Default::default()
    };
    exercise(start, pose(0.), pose(4.), pose(2.));
    let mut h = SampleHistory::new(2);
    h.push(at(0).whole, 1, 0f32);
    h.push(at(2).whole, 1, 4.);
    let action = SmoothingAction::InterpolateAndExtrapolate {
        max_extrapolation_ticks: 2,
    };
    assert_eq!(h.sample(at(20), action, Default::default()), Some(8.));
    h.push(at(4).whole, 2, 100.);
    assert_eq!(h.sample(at(20), action, Default::default()), Some(100.));
}

const ID: [f32; 4] = [0., 0., 0., 1.];
const TURN: [f32; 4] = [0., 0., 0.087155744, -0.9961947]; // 350 degrees
#[test]
fn shortest_turn_preserves_rendered_pose_and_decays() {
    let mut s = PresentationSmoother {
        half_life_s: 0.1,
        ..Default::default()
    };
    s.on_post_replay_jump([1.; 3], ID, [0.; 3], TURN);
    let (pos, q) = s.apply_to_pose([0.; 3], TURN);
    assert_eq!(pos, [1.; 3]);
    assert!(q[3].abs() > 0.99999);
    assert!(s.visual_rot_offset[3] > 0.996 && s.visual_rot_offset[2] > 0.08);
    s.advance(0.1);
    assert_eq!(s.visual_offset, [0.5; 3]);
    assert!((s.visual_rot_offset[2] - 0.04361939).abs() < 1e-6);
    let old = s.apply_to_pose([0.; 3], TURN);
    s.on_post_replay_jump([0.; 3], TURN, [0.25; 3], ID);
    let new = s.apply_to_pose([0.25; 3], ID);
    assert_eq!(old.0, new.0);
    assert!(
        old.1
            .iter()
            .zip(new.1)
            .map(|(a, b)| a * b)
            .sum::<f32>()
            .abs()
            > 0.99999
    );
    for _ in 0..60 {
        s.advance(0.1);
    }
    assert_eq!(s.visual_offset, [0.; 3]);
    assert_eq!(s.visual_rot_offset, ID);
    s.on_post_replay_jump([10.; 3], [1., 0., 0., 0.], [0.; 3], ID);
    assert_eq!(s.visual_offset, [0.; 3]);
    assert_eq!(s.visual_rot_offset, ID);
    s.on_post_replay_jump([f64::NAN; 3], [f32::INFINITY; 4], [0.; 3], ID);
    assert_eq!(s.visual_offset, [0.; 3]);
    assert_eq!(s.visual_rot_offset, ID);
}
#[test]
fn controller_uses_live_jump_instead_of_historical_error() {
    let pose = |x, rot| PredictedPose {
        position_m: [x, 0., 0.],
        rotation_xyzw: rot,
        linear_velocity_mps: [0.; 3],
        angular_velocity_rps: [0.; 3],
        sleeping: false,
    };
    let mut c = PredictedEntityController::new(Default::default(), 0.1, 3.);
    let pre = pose(10., ID);
    let post = pose(9.75, TURN);
    c.begin_replay_smoothing(pre);
    let _ = c.evaluate(CompletedTick(1), &pose(2., ID), &pose(0., ID));
    assert!(c.finish_replay_smoothing(post));
    assert!(!c.finish_replay_smoothing(post));
    assert_eq!(c.visual_offset_m(), [0.25, 0., 0.]);
    assert!(c.smoother().visual_rot_offset[2] > 0.08);
}
#[test]
fn causal_gap_counts_from_pruned_or_retained_predecessor() {
    struct Gap;
    impl InputPredictor<u64> for Gap {
        fn predict(&self, ctx: PredictionContext, last: Option<&u64>, _: &u64) -> u64 {
            assert_eq!(ctx.player, 2);
            assert_eq!(
                ctx.last_confirmed_frame.map(BeforeFrame::get),
                last.copied()
            );
            ctx.missing_ticks()
        }
    }
    let mut q = InputQueue::new(16, BeforeFrame::ZERO);
    let gap = |q: &InputQueue<_>, i| q.peek_for_sim(2, BeforeFrame(i), &Gap, &0).unwrap().0;
    assert_eq!(gap(&q, 1), 2);
    q.insert_confirmed(BeforeFrame(2), 2);
    q.insert_confirmed(BeforeFrame(8), 8);
    assert_eq!(gap(&q, 3), 1);
    assert_eq!(gap(&q, 4), 2);
    q.prune_to(BeforeFrame(3));
    assert_eq!(gap(&q, 5), 3);
    q.insert_confirmed(BeforeFrame(5), 5);
    assert_eq!(gap(&q, 6), 1);
}
