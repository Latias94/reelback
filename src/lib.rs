//! Reelback — Pure-Rust, engine-agnostic, Sans-IO L5–L6 multiplayer synchronization,
//! transactional rollback, and state-replication microkernel (ADR-0001..0006).
//!
//! # Preset-First Ergonomics (ADR-0006)
//!
//! Start with [`RoomPreset::authoritative_action`] (recommended default for Mode B action,
//! shooter, co-op, and open-world games) or [`RoomPreset::try_arena_rollback`] (Mode A bit-exact
//! deterministic rooms), while keeping full low-level access to [`wire`], [`core`], and opt-in
//! [`simnet`] / [`baryx`] adapters.

#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::indexing_slicing
    )
)]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub use reelback_core as core;
pub use reelback_wire as wire;

#[cfg(feature = "simnet")]
pub use reelback_simnet as simnet;

#[cfg(feature = "baryx")]
pub use reelback_baryx as baryx;

#[cfg(feature = "derive")]
pub use reelback_derive::Replicate;

use reelback_core::{
    ClockDilationController, DesyncPolicy, DualRadiusInterest, InputDelayController, PeerId,
    ReconcileThresholds, RelayAuthorityTable, RelayConfig, RelayError, RollbackConfig,
    SessionConfigError, SessionMode,
};

/// Opinionated preset bundle encapsulating recommended Reelback defaults (ADR-0006).
///
/// Shields gameplay and engine integration code from hand-assembling low-level clock loops,
/// ring capacities, hysteresis radii, and reconciliation thresholds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RoomPreset {
    /// Rollback/session configuration (call [`Self::validate`] after customizing fields).
    pub rollback: RollbackConfig,
    /// Loop 2 bounded anti-oscillation clock dilation controller.
    pub clock: ClockDilationController,
    /// Loop 3 slow hysteresis-gated discrete input delay controller.
    pub delay: InputDelayController,
    /// Mode B three-zone reconciliation thresholds.
    pub reconcile: ReconcileThresholds,
    /// Dual-radius AOI hysteresis policy (`exit >= 1.25 * enter`).
    pub interest: DualRadiusInterest,
    /// Default Mode A datagram input redundancy (auto-clamped to `1` on `ReliableFallback`).
    pub desired_input_redundancy: u8,
}

impl RoomPreset {
    /// **Recommended Production Default (ADR-0006)**: Mode B (`AuthoritativeState`) preset for
    /// single-client local prediction paired with Tier-3 non-destructive server reconciliation.
    ///
    /// Always satisfies [`Self::validate`].
    #[must_use]
    pub const fn authoritative_action(match_seed: u64) -> Self {
        Self {
            rollback: RollbackConfig {
                mode: SessionMode::AuthoritativeState,
                player_count: 1,
                local_player: 0,
                max_prediction: 12,
                max_input_delay: 2,
                initial_input_delay: 0,
                snapshot_capacity: 16,
                input_capacity: 32,
                settled_log_capacity: 128,
                digest_interval: 1,
                match_seed,
                desync_policy: DesyncPolicy::DetectAndReport,
            },
            clock: ClockDilationController::new(),
            delay: InputDelayController::new(0, 2, 0),
            reconcile: ReconcileThresholds {
                deadband_pos_m: 0.005,
                deadband_rot_rad: 0.01,
                deadband_vel_mps: 0.02,
                hard_rollback_pos_m: 0.25,
                hard_rollback_rot_rad: 0.35,
                supports_non_destructive: true,
            },
            interest: DualRadiusInterest::new(100 * 100, 125 * 125),
            desired_input_redundancy: 4,
        }
    }

    /// Validated Mode A (`DeterministicRollback`) preset for bounded deterministic rooms
    /// (fighting, sports, RTS, and `baryx` physics sandboxes).
    pub fn try_arena_rollback(
        player_count: usize,
        local_player: usize,
        match_seed: u64,
    ) -> Result<Self, SessionConfigError> {
        let preset = Self {
            rollback: RollbackConfig {
                mode: SessionMode::DeterministicRollback,
                player_count,
                local_player,
                max_prediction: 10,
                max_input_delay: 6,
                initial_input_delay: 2,
                snapshot_capacity: 16,
                input_capacity: 32,
                settled_log_capacity: 256,
                digest_interval: 1,
                match_seed,
                desync_policy: DesyncPolicy::TriggerResync,
            },
            clock: ClockDilationController::new(),
            delay: InputDelayController::new(1, 6, 2),
            reconcile: ReconcileThresholds {
                deadband_pos_m: 0.0,
                deadband_rot_rad: 0.0,
                deadband_vel_mps: 0.0,
                hard_rollback_pos_m: 0.0,
                hard_rollback_rot_rad: 0.0,
                supports_non_destructive: false,
            },
            interest: DualRadiusInterest::new(u64::MAX / 4, u64::MAX / 2),
            desired_input_redundancy: 6,
        };
        preset.validate()?;
        Ok(preset)
    }

    /// Validates all cross-field invariants on this preset before constructing a session:
    /// - `RollbackConfig` capacities, player bounds, mode, and delay limits
    /// - `InputDelayController` alignment with `RollbackConfig` delay bounds
    /// - `ClockDilationController` sane speed/slew/deadband bounds
    /// - `DualRadiusInterest` hysteresis ratio (`exit >= 1.25 * enter`)
    /// - `ReconcileThresholds` finite non-negative ordered thresholds
    pub fn validate(&self) -> Result<(), SessionConfigError> {
        self.rollback.validate()?;

        if self.desired_input_redundancy == 0 {
            return Err(SessionConfigError::InvalidPresetConstraint);
        }
        if self.delay.min_delay > self.delay.max_delay
            || self.delay.max_delay != self.rollback.max_input_delay
            || self.delay.current_delay() != self.rollback.initial_input_delay
            || self.delay.up_hysteresis_windows == 0
            || self.delay.down_hysteresis_windows == 0
        {
            return Err(SessionConfigError::InvalidPresetConstraint);
        }
        if self.clock.min_speed_permille == 0
            || self.clock.min_speed_permille > 1000
            || self.clock.max_speed_permille < 1000
            || self.clock.max_slew_per_step == 0
            || self.clock.deadband_milli_ticks < 0
            || self.clock.required_streak == 0
        {
            return Err(SessionConfigError::InvalidPresetConstraint);
        }
        let min_exit = DualRadiusInterest::new(self.interest.enter_radius_sq, 0).exit_radius_sq;
        if self.interest.exit_radius_sq < min_exit {
            return Err(SessionConfigError::InvalidPresetConstraint);
        }
        let r = &self.reconcile;
        if !r.deadband_pos_m.is_finite()
            || r.deadband_pos_m < 0.0
            || !r.deadband_rot_rad.is_finite()
            || r.deadband_rot_rad < 0.0
            || !r.deadband_vel_mps.is_finite()
            || r.deadband_vel_mps < 0.0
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

/// Opinionated Mode C (`SharedRelayAuthority`) preset for zero-physics co-op relay rooms (ADR-0004,
/// ADR-0006).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RelayPreset {
    /// Mode C single-owner & bounded-island authority configuration.
    pub relay: RelayConfig,
    /// Dual-radius AOI hysteresis policy for relay interest filtering.
    pub interest: DualRadiusInterest,
}

impl RelayPreset {
    /// Default validated Mode C co-op relay preset (single-owner lock, bounded guest islands,
    /// clamped TTL-decayed collaborator pulls, kinematic envelope sentinel).
    #[must_use]
    pub const fn cooperative_relay() -> Self {
        Self {
            relay: RelayConfig {
                max_entities: 2048,
                max_guest_entities_per_peer: 12,
                max_island_hops: 2,
                max_pull_magnitude: 40.0,
                max_pull_ttl_ticks: 12,
                max_pulls_per_entity: 8,
                max_speed_mps: 35.0,
                kinematic_margin_m: 0.5,
                guest_lease_duration_us: 4_000_000,
                topology_barrier_timeout_us: 5_000_000,
            },
            interest: DualRadiusInterest::new(120 * 120, 150 * 150),
        }
    }

    /// Validates both [`RelayConfig`] and [`DualRadiusInterest`] hysteresis invariants.
    pub fn validate(&self) -> Result<(), RelayError> {
        self.relay.validate()?;
        let min_exit = DualRadiusInterest::new(self.interest.enter_radius_sq, 0).exit_radius_sq;
        if self.interest.exit_radius_sq < min_exit {
            return Err(RelayError::InvalidConfig);
        }
        Ok(())
    }

    /// Builds a validated [`RelayAuthorityTable`] rooted at `session_owner`.
    pub fn build_authority_table(
        &self,
        session_owner: PeerId,
    ) -> Result<RelayAuthorityTable, RelayError> {
        self.validate()?;
        RelayAuthorityTable::new(self.relay, session_owner)
    }
}
