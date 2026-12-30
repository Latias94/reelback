# Architecture Decision Records

Accepted contracts governing `reelback` boundaries, wire codecs, transport semantics, rollback
transactions, and entity/lag-compensation lifecycles.

| ADR | Title | Status |
| --- | --- | --- |
| [ADR-0001](0001-workspace-purity-and-capability-tiers.md) | Workspace DAG, `#![no_std]` Purity, and Capability-Tier Extensibility | Accepted |
| [ADR-0002](0002-runtime-schema-and-deterministic-wire.md) | Runtime `SchemaTable`, Flat `[u32]` Shadows, and Deterministic Wire Codec | Accepted |
| [ADR-0003](0003-semantic-three-lane-transport-and-wasm-resilience.md) | Semantic Six-Lane Transport (Amended), Zero Double-ARQ, and Browser Wasm32 Resilience | Accepted (Amended) |
| [ADR-0004](0004-transactional-rollback-and-three-mode-contracts.md) | Single-Owner History, Transactional Rollback, and Three-Mode Correctness Contracts | Accepted |
| [ADR-0005](0005-three-domain-identity-quarantine-and-lag-comp.md) | Three-Domain Entity Identity, Quarantine Lifecycle, and Lag Compensation | Accepted |
| [ADR-0006](0006-facade-ergonomics-mode-discipline-and-scale-evolution.md) | Facade Ergonomics, Mode Selection Discipline, and Large-World Evolution | Accepted |
