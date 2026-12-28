//! Mode-specific validation and propagation through the public facade.
use reelback::core::{DualRadiusInterest, EgressBudgetConfig, SessionConfigError};
use reelback::{ArenaRollbackPreset, AuthoritativePreset};

#[test]
fn minimum_delay_cannot_exceed_active_delay() {
    let mut preset = ArenaRollbackPreset::try_arena_rollback(2, 0, 1).unwrap();
    preset.delay.min_delay = 3;
    assert_eq!(
        preset.validate(),
        Err(SessionConfigError::InvalidPresetConstraint)
    );
}

#[test]
fn authoritative_policies_reach_both_rooms() {
    let mut p = AuthoritativePreset::authoritative_action(19);
    p.interest = DualRadiusInterest::new(4, 9);
    p.egress_budget = Some(EgressBudgetConfig::cloud_wan(480_000));
    p.desired_input_redundancy = 3;
    p.reconcile.deadband_pos_m = 0.002;
    p.validate().unwrap();
    let server = p.server_room_config();
    assert_eq!(server.interest, p.interest);
    assert_eq!(server.egress_budget, p.egress_budget);
    let client = p.client_room_config();
    assert_eq!(client.desired_input_redundancy, 3);
    assert_eq!(client.clock, p.clock);
    let prediction = client.prediction.unwrap();
    assert_eq!(prediction.match_seed, 19);
    assert_eq!(prediction.rollback, p.rollback);
    assert_eq!(prediction.reconcile, p.reconcile);
}
