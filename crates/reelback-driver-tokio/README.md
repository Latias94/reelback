# reelback-driver-tokio

Shared bounded Tokio transport driver primitives backing `reelback-webtransport-native` and
`reelback-ws`, keeping `reelback-core` and root `reelback` strictly `#![no_std]` and runtime-free.

## Capabilities

- **Bounded per-session queues & non-HoL admission**: `LatestSnapshotSlot` for replaceable
  `Lane::UnreliableLatest` snapshots plus `EventSender` / `EventReceiver`, `InboundCredit`,
  `OutboundCredit`, and `ControlPermit` so reliable traffic and inputs never starve or blow past
  per-session byte budgets.
- **Two-phase deferred & concurrent authentication**: `AuthExecutor` driving serial `AuthHook`,
  bounded concurrent login callbacks, or non-blocking `ServerTransport::{poll_auth_requests,
  complete_auth}` flows under one handshake deadline.
- **Shared driver runtime & telemetry**: `AsyncDriverCore`, `HandshakeStepError`, `ClockAnchor`,
  `SharedSessionStats`, and trait-delegation macros (`delegate_transport_driver!`,
  `delegate_endpoints!`).

See the [crate API](https://docs.rs/reelback-driver-tokio) and the [Reelback integration guide](https://frankorz.com/reelback/recipes/host-best-practices/).

Licensed under MIT or Apache-2.0 at your option.
