# Reelback

<p align="center">
  <a href="README.md">English</a> | <strong>简体中文</strong>
</p>

纯 Rust、引擎无关、`#![no_std]`（`#![forbid(unsafe_code)]`）的 Sans-IO L5–L6 游戏联机同步、事务性回滚与 Iris 风格状态复制微内核。

Reelback 旨在填补 Rust 联机生态中“底层传输管道（`wtransport`、`str0m`、Steam GNS、WebSocket）”与“强绑单一 ECS 全家桶”之间的断层。你可以自由保留自己的 ECS、场景树、SlotMap 或确定性物理世界——Reelback 负责比特级编解码、滑动基线残差压缩、MTU 预算与优先级防饥饿打包、事务性回滚历史、远端 `f64` 快照插值、三车道应用层 RPC / 大块校验点透传，以及打通 **Native** 与 **浏览器 Wasm32** 的多传输汇聚。

## 核心亮点

- **引擎与物理引擎无关的纯 Rust 微内核**：核心 crate（`reelback-wire`、`reelback-core`、`reelback-simnet`、`reelback-relay`、`reelback-steam`、`reelback-webtransport-web` 与根 facade `reelback`）全部坚持 `#![no_std]` + `#![forbid(unsafe_code)]`，不将 `tokio`、`bevy_ecs`、`wgpu`、`winit` 或 `openssl-sys` 污染进核心依赖图。
- **单核统一三种主流联机模式**：
  - **Mode A（`DeterministicRollback` 确定性回滚）**：`InputAck` 丢包补洞、`SettledPrefixLog` BLAKE3 累积前缀比对、可配置 `digest_interval`、`PortableCheckpoint` 中途热加入，以及失败闭环 `pre_plan_rescue` 事务回滚保护。
  - **Mode B（`AuthoritativeState` 权威状态同步，推荐默认）**：UE5 Iris 风格共享 `&ShadowTable`、按 `ViewMask` 裁剪的 `Residual` 残差压缩、`PriorityAccumulator` 防饥饿装箱、`ScopedEntities` ACK 确认型 Spawn/Despawn、三区非破坏式物理纠偏，以及 `f64` 100 km 无抖动 `SnapshotInterpolationBuffer`。
  - **Mode C（`SharedRelayAuthority` 零物理轻量中继）**：面向多人合作物理派对游戏的 `RoomRelayServer`，支持单主控租约、限幅 TTL 衰减协作者拉力、运动学外挂哨兵与原子 `TopologyBarrier` 房主迁移。
- **开箱即用的 `#[derive(Replicate)]` 与三车道应用消息**：通过 `schemas.register_replicated::<T>()` 注册组件、`server.upsert_replicated(...)` 类型安全写入影子表、`client.apply_replicated_at_rev(...)` 按视野安全局部解包，并通过 `send_app_message(...)` 在 `Lane::ReliableOrdered` / `Lane::ReliableBulk` / `Lane::UnreliableFast` 上收发自定义游戏 RPC 或热加入检查点。
- **跨端多传输混排（`TransportMux`）**：同一房间内可同时挂载 Listen-Server 零网络开销 `InMemoryServerDriver`（本地房主 Player 0）、Native QUIC WebTransport、`wss://` `ReliableFallback`、WebRTC DataChannel（`str0m`）与 Steam SDR/GNS，全程零双层 ARQ（`software_retransmits == 0`）。
- **持续守卫的零堆分配热路径**：由 `tests/alloc_budget.rs`（`CountingAlloc == 0`）强制校验，覆盖 wire 编解码、`ShadowTable::upsert`、Iris 扇出、紧 MTU 持续延迟 `MtuStateDatagramPacker`、`decode_state_batch_datagram`、`SnapshotInterpolationBuffer` 与 `BaryxHost3d` CoW 快照捕获/恢复/休眠纠偏。

## 快速上手

```toml
[dependencies]
reelback = { version = "0.1", features = ["std", "simnet", "derive"] }
```

```rust
use reelback::{Replicate, RoomPreset};
use reelback::core::{
    ClientRoom, CompletedTick, EntityKey, InMemoryConfig, InMemoryServerDriver, Lane,
    NetDbgBitProfiler, NetworkEntityId, PollBudget, PriorityCandidate, SequentialAuthHook,
    ServerRoom, Timestamp,
};
use reelback::wire::{SchemaTable, ViewMask};

#[derive(Debug, Default, PartialEq, Replicate)]
#[reelback(name = "Actor", version = 1, crate_path = "::reelback::wire")]
struct Actor {
    #[reelback(bounded_u32(min = 0, max = 1000), view = "public", residual_bits = 6)]
    hp: u32,
    #[reelback(bounded_u32(min = 0, max = 255), view = "owner")]
    ammo: u32,
}

let preset = RoomPreset::authoritative_action(0xBEEF);
preset.validate().unwrap();

let mut schemas = SchemaTable::new();
let actor = schemas.register_replicated::<Actor>().unwrap();

let mem = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
let connector = mem.connector();
let mut server = ServerRoom::new(schemas.clone(), preset.server_room_config());
server.add_driver(Box::new(mem));

let mut host = ClientRoom::new(
    connector.connect_local_client(Vec::new()),
    schemas,
    preset.client_room_config(),
);
```

完整端到端示例（含握手栅栏、局部视野解包、应用 RPC 与时钟平滑）请查阅中文宿主接入最佳实践文档。

## 文档导航

- **宿主引擎接入最佳实践**：[简体中文 (docs/host-integration.zh-CN.md)](docs/host-integration.zh-CN.md) | [English (docs/host-integration.md)](docs/host-integration.md)
- **架构总览与子系统边界**：[ARCHITECTURE.md](ARCHITECTURE.md)
- **架构决策记录（ADR-0001..0006）**：[docs/adr/README.md](docs/adr/README.md)
- **在线文档站与浏览器 WASM 交互实验室**：`website/`（Astro Starlight + 零导入 `wasm32-unknown-unknown` 实时联机实验台 + `/api/` 全工作区 `rustdoc`）

## 本地验证命令

```bash
python tools/check_boundaries.py
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo nextest run --workspace --all-features
cargo test --workspace --doc --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps --all-features
```

## 类型化复制与就绪确认

`schemas.register_replicated::<T>()` 返回 `TypedComponent<T>`。将句柄保存为 `actor`，直接传给
`upsert_replicated`、`decode_latest_replicated` 和 `apply_replicated_at_rev`。填写 `PriorityCandidate::component`
或与更新事件里的组件 ID 比较时用 `actor.id()`。

资源就绪后调用一次 `signal_in_game()`，客户端从 `PeerStage::Loading` 进入 `PeerStage::Entering`，
等待服务端校验模式指纹。收到 `ClientRoomEvent::InGameConfirmed`、进入 `PeerStage::InGame` 后再发送输入与应用消息。

## 开源协议

采用 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE) 双协议授权，可任选其一使用。
