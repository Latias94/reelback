# Reelback

<p align="center">
  <strong>English</strong> | <a href="README.zh-CN.md">简体中文</a>
</p>

Pure-Rust, engine-agnostic, `#![no_std]` (`#![forbid(unsafe_code)]`) Sans-IO L5–L6 multiplayer
synchronization, transactional rollback, and Iris-style state replication microkernel.

Reelback bridges the gap between raw L4.5 transport sockets (`wtransport`, `str0m`, Steam GNS,
WebSocket) and ECS-locked networking stacks. Keep your own ECS, scene graph, or custom physics
world — Reelback owns the wire bit-codec, sliding-baseline residual compression, priority-budgeted
MTU datagram packing, transactional rollback history, remote snapshot interpolation, application
RPC / `Lane::ReliableBulk` pass-through, and multi-transport multiplexing across **Native** and
**Browser Wasm32**.

## Highlights

- **Engine- & Physics-Agnostic Microkernel**: Core crates (`reelback-wire`, `reelback-core`,
  `reelback-simnet`, `reelback-relay`, `reelback-steam`, `reelback-webtransport-web`, root
  `reelback`) are `#![no_std]` + `#![forbid(unsafe_code)]` with zero `tokio`, `bevy_ecs`,
  `wgpu`, or `openssl-sys` leakage.
- **Three Synchronization Modes in One Kernel**:
  - **Mode A (`DeterministicRollback`)**: Bit-exact rollback with `InputAck` gap repair,
    `SettledPrefixLog` BLAKE3 verification, configurable `digest_interval`, and `PortableCheckpoint`
    hot-join.
  - **Mode B (`AuthoritativeState`, recommended default)**: Iris-style shared `&ShadowTable`,
    per-peer view-filtered `Residual` delta compression, `PriorityAccumulator` anti-starvation,
    `ScopedEntities` ACK-confirmed Spawn/Despawn, 3-zone reconciliation, and `f64`
    `SnapshotInterpolationBuffer`.
  - **Mode C (`SharedRelayAuthority`)**: Zero-physics co-op `RoomRelayServer` with single-owner
    leases, clamped TTL-decayed collaborator pulls, kinematic speedhack sentinels, and atomic
    `TopologyBarrier` failover.
- **Typed `#[derive(Replicate)]` + 3-Lane App RPCs**: Register components with
  `schemas.register_replicated::<T>()`, upsert without magic word indices via
  `server.upsert_replicated(...)`, decode partial views safely via
  `client.apply_replicated_at_rev(...)`, and send host RPCs or `Lane::ReliableBulk` checkpoints
  through `send_app_message(...)`.
- **Cross-Play Multi-Transport (`TransportMux`)**: Mix Listen-Server zero-network
  `InMemoryServerDriver` (Host Player 0), native QUIC WebTransport, `wss://` `ReliableFallback`,
  WebRTC DataChannels (`str0m`), and Steam SDR/GNS inside one room without double-ARQ.
- **Zero-Allocation Hot Paths**: Verified in `tests/alloc_budget.rs` (`CountingAlloc` == `0` heap
  allocations across wire codec, `ShadowTable::upsert`, Iris fanout, tight-MTU
  `MtuStateDatagramPacker`, `decode_state_batch_datagram`, `SnapshotInterpolationBuffer`, and
  `BaryxHost3d` CoW rollback).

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
for `upsert_replicated`, `decode_latest_replicated` and `apply_replicated_at_rev`. Pass `actor.id()`
to `PriorityCandidate::component` and compare that ID with the raw component ID on update events.

After loading assets, call `signal_in_game()` once. The client moves from `PeerStage::Loading`
to `PeerStage::Entering` and waits for the server's schema check. Start sending inputs and app
messages when `ClientRoomEvent::InGameConfirmed` changes the stage to `PeerStage::InGame`.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
