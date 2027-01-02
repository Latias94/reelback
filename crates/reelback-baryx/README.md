# reelback-baryx

First-party Tier-3 deterministic physics rollback, reconciliation, portable checkpoint, and swept 2D/3D lag-compensation adapter for `baryx 0.8.0` and `verim 0.4.4`.

Provides unified `BaryxAdapter<Dim>`, `BaryxHost<Dim, D, E>` (`BaryxHost2d` / `BaryxHost3d`), `BaryxBackendRef`, `PortableState<Dim>` world-rebind seams, zero-mutation `OverThresholdAction::RejectWithoutMutation` soft reconciliation (`reconcile_body_state_with_sleep` / `reconcile_vehicle_with_tolerance`), atomic `destroy_bodies_batch` AOI quarantine, and `LagCompRing2d` / `LagCompRing3d`.

Features: `3d` *(default)*, `2d`, `std`, `f64-world`, `character`, `vehicle`.

See the [crate API](https://docs.rs/reelback-baryx) and the [Reelback integration guide](https://frankorz.com/reelback/recipes/host-best-practices/).

Licensed under MIT or Apache-2.0 at your option.
