# reelback-relay

Zero-physics `#![no_std]` Mode C `SharedRelayAuthority` room server (`RoomRelayServer`) and client (`RelayClient`) driving any Reelback `TransportDriver` or `ClientTransport` (ADR-0004).

Configure rooms via `RelayConfig::cooperative()` with `AuthorityPolicy` single-owner leases (`LeaseDecisionOutcome`), room and entity key-value properties (`PropertyScope`), targeted gameplay RPC events (`RelayEventTarget`), clamped TTL-decayed collaborator pulls, kinematic speedhack sentinels, and atomic `TopologyBarrier` host migration.

See the [crate API](https://docs.rs/reelback-relay) and the [Reelback integration guide](https://frankorz.com/reelback/recipes/host-best-practices/).

Licensed under MIT or Apache-2.0 at your option.
