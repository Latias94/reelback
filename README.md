# Reelback

<p align="center">
  <strong>English</strong> | <a href="README.zh-CN.md">简体中文</a>
</p>

Pure-Rust, engine-agnostic, `#![no_std]` (`#![forbid(unsafe_code)]`) Sans-IO L5–L6 multiplayer
synchronization, transactional rollback, and Iris-style state replication microkernel.

Reelback bridges the gap between raw L4.5 transport sockets (`wtransport`, `str0m`, Steam GNS,
WebSocket) and ECS-locked networking stacks. Keep your own ECS, scene graph, or custom physics
world — Reelback owns the wire bit-codec, sliding-baseline delta/residual compression,
priority-budgeted MTU datagram packing, transactional rollback history, remote `f64` snapshot
interpolation, six-lane application RPC / `Lane::ReliableBulk` pass-through, and multi-transport
multiplexing across **Native** and **Browser Wasm32** (15 publishable workspace crates).

Use `ArenaRollbackPreset` for Mode A, `AuthoritativePreset` for Mode B and the `relay` feature for Mode C (`RelayConfig::cooperative()`). Each peer refills at the lowest applicable room share, peer limit and congestion estimate. ACKs and reliable sends use the same budget. Critical records and their atomic groups can borrow one MTU. Bit 23 selects inline keys per record in `0x54` batches. Even single inputs use `0x4A` bundles.

## Highlights

- **Engine- & Physics-Agnostic Microkernel**: Core crates (`reelback-wire`, `reelback-core`,
  `reelback-simnet`, `reelback-baryx`, `reelback-relay`, `reelback-steam`, `reelback-trace`,
  `reelback-udp` Sans-IO core, `reelback-webtransport-web`, root `reelback`) are `#![no_std]` +
  `#![forbid(unsafe_code)]` with zero `tokio`, `bevy_ecs`, `wgpu`, `winit`, or `openssl-sys` leakage.
- **Three Synchronization Modes in One Kernel**:
  - **Mode A (`DeterministicRollback`)**: Turnkey `ArenaRoom` + `DeterministicSession` with `InputAck`
    gap repair, `SettledPrefixLog` + long-window `SettledRollupCheckpoint` XOR stage forensics,
    bounded 16-way online desync bisection (`enable_online_desync_bisection` /
    `ArenaRoomEvent::DesyncLocalized`), unified `StepContext` stage-digest collection, balanced
    external `TelemetrySink` rollback transaction & frontier hooks, `#![no_std]`
    `SpeculativeEffectReconciler`, `PortableCheckpoint` hot-join (`export_portable_checkpoint` /
    `resume_from_checkpoint`), `ArenaRoom::with_telemetry` & `send_app_message`, `#![no_std]`
    `ReplayRecorder`/`ReplayPlayer` (`RBRPLY01`) + `ReplaySegment`, and live/VOD `SpectatorSession`.
  - **Mode B (`AuthoritativeState`, recommended default)**: Iris-style shared `&ShadowTable`,
    unified `ProtocolManifest` readiness fingerprinting, `ReplicationWorld` structural metadata,
    compact `SessionEntitySlot` (`0x54`) wire batches, sliding redundant `PeerInputBuffer` +
    `WIRE_TAG_SERVER_INPUT_ACK` (`0x4E`) driving `ClockDilationController`, per-peer view-filtered
    `StateEncoding::Delta` (`residual_bits`) compression, AOI `parent` + `ViewMask`-filtered
    `EntityRef` dependency closure, atomic `PackingGroupId` / `ApplyGroupId` packing,
    `PriorityAccumulator` anti-starvation, optional `parallel` worker-pool packing,
    `PredictedClientRoom` + `CutAssembler`, presentation-isolated `ClientPresentation` /
    `SampleHistory` / `PresentationSmoother`, and 3-zone reconciliation aligned with Tier-3
    `baryx 0.8.0` + `verim 0.4.4` symmetric 2D/3D physics (`BaryxAdapter` / `BaryxHost` /
    `BaryxBackendRef` / `PortableState<Dim>`, native `OverThresholdAction::RejectWithoutMutation`,
    `reconcile_body_state_with_sleep`, `reconcile_vehicle_with_tolerance`,
    `validate_rollback_capacity`, reusable `SyncTransactionScratch2d`/`3d`, and swept
    `LagCompRing2d`/`LagCompRing3d`).
  - **Mode C (`SharedRelayAuthority`)**: Zero-physics co-op `RoomRelayServer` + `RelayClient`
    configured via `RelayConfig::cooperative()` with `AuthorityPolicy` single-owner leases,
    room/entity properties, targeted RPC events, clamped TTL-decayed collaborator pulls,
    kinematic speedhack sentinels, and atomic `TopologyBarrier` failover.
- **Typed `#[derive(Replicate)]` / `#[derive(ReplicateEnum)]` + Six-Lane App RPCs**: Derive wire
  schemas for structs, enums, quantized vectors (`dyadic_vec2/3`, `fixed_vec2/3`, `quat`),
  `#[reelback(skip)]`, fixed arrays `[T; N]`, and `Option<T>`. Register with
  `schemas.register_replicated::<T>()`, build schema-bound `ComponentProjection` views, upsert via
  `server.upsert_replicated(...)`, decode partial views safely via `ev.apply_component(...)` or
  `client.apply_replicated_at_rev(...)`, and send host RPCs or `Lane::ReliableBulk` checkpoints
  through `send_app_message(...)`.
- **Cross-Play Multi-Transport (`TransportMux`) & Automatic Failover**: Mix Listen-Server
  zero-network `InMemoryServerDriver` (Host Player 0), pure-Rust AEAD `reelback-udp` (Noise-NKpsk
  forward-secret handshake, BLAKE3 anti-amplification cookie, ChaCha20-Poly1305, 4 independent
  selective-ARQ reliable lanes, `UdpSocketBridge::from_socket`, zero `tokio`), shared native Tokio
  core (`reelback-driver-tokio`), native QUIC WebTransport (with 14-day `CertBootstrapServer`),
  browser Wasm32 Dedicated Worker WebTransport + `WebSocketWebDriver` fallback (zero COOP/COEP),
  `wss://` `ReliableFallback` (`WebSocketConfig::wan_fallback()`, explicit compile-time
  `WebSocketTlsConfig` with `native-roots` default / `webpki-roots` / standalone `tls` or
  `default-features = false` for plain `ws://`), WebRTC DataChannels (`str0m`),
  and Steam SDR/GNS (`SteamworksGnsBackend`) inside one room with two-phase deferred server auth
  (`poll_auth_requests` / `complete_auth`) and zero double-ARQ. Wrap ordered candidates (`UDP -> WT -> WS`
  or Browser `WT -> WS`) in `FallbackTransportDriver` with visibility/resync passthrough
  (`notify_visibility` / `take_resync_needed`) and fail-closed
  `DisconnectReason::AuthRejected(AuthRejectReason)` symmetry, and tune public-WAN rooms via
  `ServerRoomConfig::wan_tuned(EgressBudgetConfig::cloud_wan(bps).with_packet_overhead(64))`
  (`0x55` `InputAck` piggybacking onto `StateBatch` datagrams).
- **Zero-Allocation Hot Paths & 3-Arch Bit-Exact Parity**: Verified in `tests/alloc_budget.rs`
  (`CountingAlloc == 0`) and proven bit-exact across **x86_64 == ARM64 == wasm32-unknown-unknown**
  on `baryx 0.8.0` + `verim 0.4.4` (`tools/check_wasm_budget.py`).

## Verified Benchmarks & Determinism

| Benchmark / Gate | Scenario | Measured Result |
| --- | --- | --- |
| **Bandwidth Density** (`bandwidth_density`) | 64p × 500 entities (50 active / 450 sleeping, 60 Hz, 1150 B MTU) | **`0x54` compact: 764 B/tick (366.7 kbps/client, 15.3 B/active, 1 MTU dgram, 54.0 µs)** — **21.1× smaller** than `bincode` (16,103 B/tick) |
| **ServerRoom Tick Budget** (`server_room_tick_budget`) | Single-threaded poll + inputs + AOI + compact `0x54` fanout (16.67 ms budget) | **64 CCU**: P50 `1.00 ms` / P99 `1.39 ms` (`8.4%`); **128 CCU**: P50 `1.86 ms` / P99 `2.71 ms` (`16.3%`); **128 CCU Heavy** (4,096 deltas/tick): P99 `3.79 ms` (`22.8%`) |
| **Anti-HoL under Loss** (`hol_bench`, Linux `tc netem`) | 80 ms RTT, ~6% round-trip loss + 2×256 KiB bulk bursts on `veth` | **WebSocket (TCP)**: P99 `677.3 ms`; **QUIC WebTransport**: P99 `156.1 ms` (**4.3× lower**); **`reelback-udp` AEAD**: P99 `90.6 ms` (**7.5× lower** than TCP) |
| **Wasm32 Parity & Budgets** (`check_wasm_budget.py`) | 180 ticks 3D physics (`baryx 0.8.0`) + 6-frame rollbacks + tick-90 `BARYXWLD v1` hot-join | **x86_64 == ARM64 == wasm32** bit-exact BLAKE3; 64-entity compact decode **`0.016–0.040 ms/tick`** (`<= 2.0 ms`); 3-scene browser demo gzip **`176.2 KiB`** (`<= 192 KiB`) |
| **Real Browser WT & WT -> WS E2E** (`browser_wt_e2e.mjs`) | Headless Chromium Dedicated Worker <-> Native QUIC + `WebSocketServerDriver` | **19/19 PASS** (zero COOP/COEP, 14-day cert hash, `allowPooling: false`, six-lane echo, WT & WS post-connect `AuthRejected`, dead-WT -> WS fallback) |

## Quickstart

```toml
[dependencies]
reelback = { version = "0.2", features = ["std", "derive"] }
```

```rust
use reelback::prelude::*;

#[derive(Debug, Default, PartialEq, Replicate)]
#[reelback(name = "Actor", version = 1, crate_path = "::reelback::wire")]
struct Actor {
    #[reelback(bounded_u32(min = 0, max = 1000), view = "public", residual_bits = 6)]
    hp: u32,
    #[reelback(bounded_u32(min = 0, max = 255), view = "owner")]
    ammo: u32,
}

let preset = AuthoritativePreset::authoritative_action(0xBEEF);
preset.validate().unwrap();

let mut schemas = SchemaTable::new();
let actor = schemas.register_replicated::<Actor>().unwrap();

let mem = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
let connector = mem.connector();
let mut server = ServerRoom::new(schemas.clone(), preset.server_room_config());
server.mount_driver(mem);

let mut host = ClientRoom::new(
    connector.connect_local_client(Vec::new()),
    schemas,
    preset.client_room_config(),
);
let _ = (actor, &mut server, &mut host);
```

See [Host Engine Integration Best Practices](docs/host-integration.md) for the complete end-to-end
loop (readiness barrier, partial-view decoding, app RPCs, speculative effects, and clock smoothing).

## Documentation

- **Host Engine Integration Best Practices**: [English (docs/host-integration.md)](docs/host-integration.md) | [简体中文 (docs/host-integration.zh-CN.md)](docs/host-integration.zh-CN.md)
- **Architecture Overview**: [ARCHITECTURE.md](ARCHITECTURE.md)
- **Architectural Decision Records**: [docs/adr/README.md](docs/adr/README.md)
- **Documentation Site & Interactive WASM Playground**: `website/` (Astro Starlight + live
  `wasm32-unknown-unknown` netcode lab + workspace `rustdoc` mounted at `/api/`)

## Quick Verification

```bash
python tools/check_boundaries.py
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo nextest run --workspace --all-features
cargo test --workspace --doc --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps --all-features
```

## Typed replication and readiness

`schemas.register_replicated::<T>()` returns a `TypedComponent<T>`. Keep this handle as `actor`
for `upsert_replicated`, `decode_latest_replicated`, `apply_replicated_at_rev`, and
`PriorityCandidate::typed(entity, actor, view, priority)`. Use `actor.id()` when constructing raw
`PriorityCandidate::component` entries or comparing raw component IDs on update events.

After loading assets, call `signal_in_game()` once. The client moves from `PeerStage::Loading`
to `PeerStage::Entering` and waits for the server's schema check. Start sending inputs and app
messages when `ClientRoomEvent::InGameConfirmed` changes the stage to `PeerStage::InGame`.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
