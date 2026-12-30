# reelback-steam

Isolated `#![no_std]` Valve GameNetworkingSockets / Steamworks semantic six-lane `ServerTransport` (`GnsTransportDriver`) & `ClientTransport` (`GnsClientDriver`) adapter for Reelback (ADR-0003).

Bind Steamworks or open-source GNS handles via `GnsSocketBackend` / `SteamworksGnsBackend`, authenticate synchronously or with two-phase deferred auth (`poll_auth_requests` / `complete_auth`), and enable the `mock` feature for deterministic loopback testing via `MockGnsBackend`.

See the [crate API](https://docs.rs/reelback-steam) and the [Reelback integration guide](https://frankorz.com/reelback/recipes/host-best-practices/).

Licensed under MIT or Apache-2.0 at your option.
