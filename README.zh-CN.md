# Reelback

<p align="center">
  <a href="README.md">English</a> | <strong>简体中文</strong>
</p>

纯 Rust、引擎无关、`#![no_std]`（`#![forbid(unsafe_code)]`）的 Sans-IO L5–L6 游戏联机同步、事务性回滚与 Iris 风格状态复制微内核。

Reelback 旨在填补 Rust 联机生态中“底层传输管道（`wtransport`、`str0m`、Steam GNS、WebSocket）”与“强绑单一 ECS 全家桶”之间的断层。你可以自由保留自己的 ECS、场景树、SlotMap 或确定性物理世界——Reelback 负责比特级编解码、滑动基线增量/残差压缩、MTU 预算与优先级防饥饿打包、事务性回滚历史、远端 `f64` 快照插值、六车道应用层 RPC / 大块校验点透传，以及打通 **Native** 与 **浏览器 Wasm32** 的多传输汇聚（共 15 个可发布工作区 crate）。

模式 A 使用 `ArenaRollbackPreset`，模式 B 使用 `AuthoritativePreset`，开启 `relay` 后可使用模式 C 的 `RelayConfig::cooperative()`。每个连接按房间公平份额、单端上限和拥塞估算中的最低可用速率补充令牌。确认和可靠消息消耗同一预算。关键记录及其原子组最多借用一个 MTU。状态批次 `0x54` 的第 23 位为每条记录选择内联实体键，单条输入也使用 `0x4A`。

## 核心亮点

- **引擎与物理引擎无关的纯 Rust 微内核**：核心 crate（`reelback-wire`、`reelback-core`、`reelback-simnet`、`reelback-baryx`、`reelback-relay`、`reelback-steam`、`reelback-trace`、`reelback-udp` Sans-IO 协议核、`reelback-webtransport-web` 与根 facade `reelback`）全部坚持 `#![no_std]` + `#![forbid(unsafe_code)]`，不将 `tokio`、`bevy_ecs`、`wgpu`、`winit` 或 `openssl-sys` 污染进核心依赖图。
- **单核统一三种主流联机模式**：
  - **Mode A（`DeterministicRollback` 确定性回滚）**：开箱即用 `ArenaRoom` + `DeterministicSession`，提供 `InputAck` 丢包补洞、`SettledPrefixLog` + 长窗口 `SettledRollupCheckpoint` 异或阶段取证、有界 16 路在线失步二分定位（`enable_online_desync_bisection` / `ArenaRoomEvent::DesyncLocalized`）、统一 `StepContext` 分阶段摘要收集、平衡的外部 `TelemetrySink` 回滚事务与确认前沿钩子、`#![no_std]` `SpeculativeEffectReconciler` 预测音画纠偏、`PortableCheckpoint` 中途热加入（`export_portable_checkpoint` / `resume_from_checkpoint`）、`ArenaRoom::with_telemetry` 与 `send_app_message`、环外救援保护（`AbortDisposition::RescuedToPrePlan`），以及 `#![no_std]` 便携录像 `ReplayRecorder`/`ReplayPlayer`（`RBRPLY01`）+ `ReplaySegment` 与直播/录播观战 `SpectatorSession`。
  - **Mode B（`AuthoritativeState` 权威状态同步，推荐默认）**：UE5 Iris 风格共享 `&ShadowTable`、统一 `ProtocolManifest` 就绪指纹、`ReplicationWorld` 结构元数据、紧凑 `SessionEntitySlot`（`0x54`）状态批编码、Mode B 滑动冗余输入缓冲 `PeerInputBuffer` + `WIRE_TAG_SERVER_INPUT_ACK`（`0x4E`）驱动 `ClockDilationController`、按 `ViewMask` 裁剪的 `StateEncoding::Delta`（`residual_bits`）压缩、AOI 父级与按视野过滤的 `EntityRef` 依赖闭包、原子 `PackingGroupId` / `ApplyGroupId` 装箱与提交、`PriorityAccumulator` 防饥饿、可选 `parallel` 线程池并行打包、`PredictedClientRoom` + `CutAssembler`、表现层隔离的 `ClientPresentation` / `SampleHistory` / `PresentationSmoother`，以及对齐三级 `baryx 0.8.0` + `verim 0.4.4` 对称 2D/3D 物理（`BaryxAdapter` / `BaryxHost` / `BaryxBackendRef` / `PortableState<Dim>`，原生 `OverThresholdAction::RejectWithoutMutation`、`reconcile_body_state_with_sleep`、`reconcile_vehicle_with_tolerance`、`validate_rollback_capacity`、可复用 `SyncTransactionScratch2d`/`3d` 与 2D/3D `LagCompRing2d`/`LagCompRing3d`）的三区非破坏式纠偏。
  - **Mode C（`SharedRelayAuthority` 零物理轻量中继）**：面向多人合作物理派对游戏的 `RoomRelayServer` + `RelayClient`（通过 `RelayConfig::cooperative()` 配置），支持 `AuthorityPolicy` 单主控租约、房间/实体属性同步、定向 RPC 事件、限幅 TTL 衰减协作者拉力、运动学外挂哨兵与原子 `TopologyBarrier` 房主迁移。
- **类型安全的 `#[derive(Replicate)]` / `#[derive(ReplicateEnum)]` 与六车道应用消息**：原生支持结构体、枚举、量化向量（`dyadic_vec2/3`、`fixed_vec2/3`、`quat`）、`#[reelback(skip)]`、定长数组 `[T; N]` 与 `Option<T>`；通过 `schemas.register_replicated::<T>()` 注册、按模式指纹绑定 `ComponentProjection`、`server.upsert_replicated(...)` 写入影子表、`ev.apply_component(...)` 或 `client.apply_replicated_at_rev(...)` 按视野安全局部解包，并通过 `send_app_message(...)` 在六车道收发自定义游戏 RPC 或热加入检查点。
- **跨端多传输混排（`TransportMux`）与自动降级**：同一房间内可同时挂载 Listen-Server 零网络开销 `InMemoryServerDriver`（本地房主 Player 0）、纯 Rust AEAD `reelback-udp`（Noise-NKpsk 前向保密握手、BLAKE3 抗放大 Cookie、ChaCha20-Poly1305、四路独立选择性 ARQ、`UdpSocketBridge::from_socket`，零 `tokio`）、共享原生 Tokio 驱动底座（`reelback-driver-tokio`）、Native QUIC WebTransport（附 14 天开发态自签证书 `CertBootstrapServer`）、浏览器 Wasm32 零 COOP/COEP Dedicated Worker WebTransport 与 `WebSocketWebDriver` 回退、`wss://` `ReliableFallback`（`WebSocketConfig::wan_fallback()` Latest-Wins 快照覆盖 + 编译期显式 `WebSocketTlsConfig`，默认 `native-roots` / 可选 `webpki-roots` / 独立 `tls` 或 `default-features = false` 纯 `ws://`）、WebRTC DataChannel（`str0m`）与 Steam SDR/GNS（`SteamworksGnsBackend`），支持两阶段异步非阻塞鉴权（`poll_auth_requests` / `complete_auth`）且全程零双层 ARQ（`software_retransmits == 0`）。支持用 `FallbackTransportDriver` 串联有序候选传输（Native `UDP -> WT -> WS` / 浏览器 `WT -> WS`），透传浏览器可见性/切回重同步信号（`notify_visibility` / `take_resync_needed`）并保持建连后 `DisconnectReason::AuthRejected(AuthRejectReason)` 闭环停止，以及 `ServerRoomConfig::wan_tuned(EgressBudgetConfig::cloud_wan(bps).with_packet_overhead(64))`（`0x55` `InputAck` 捎带与线缆开销出口预算）。
- **零堆分配热路径与三架构比特级确定性**：由 `tests/alloc_budget.rs`（`CountingAlloc == 0`）强制守卫，并经 `tools/check_wasm_budget.py` 在 `baryx 0.8.0` + `verim 0.4.4` 上实测验证 **x86_64 == ARM64 == wasm32-unknown-unknown** 比特级一致。

## 实测性能与确定性基准

| 基准 / 门禁 | 压测场景 | 实测数据 |
| --- | --- | --- |
| **带宽压缩密度**（`bandwidth_density`） | 64 人 × 500 实体（50 活跃 / 450 休眠，60 Hz，1150 B MTU） | **`0x54` 紧凑格式：764 B/tick（366.7 kbps/人，15.3 B/活跃实体，单 MTU 数据报装完，54.0 µs）** —— 较 `bincode`（16,103 B/tick）**省 21.1×** |
| **服务端单核帧预算**（`server_room_tick_budget`） | 单线程全链路 poll + 输入缓冲 + AOI + 紧凑 `0x54` 扇出（16.67 ms 预算） | **64 CCU**：P50 `1.00 ms` / P99 `1.39 ms`（占 `8.4%`）；**128 CCU**：P50 `1.86 ms` / P99 `2.71 ms`（占 `16.3%`）；**128 CCU 重载**（4,096 deltas/tick）：P99 `3.79 ms`（占 `22.8%`） |
| **抗队头阻塞**（`hol_bench`，Linux `tc netem`） | `veth` 实测 80 ms RTT、约 6% 往返丢包 + 2×256 KiB 大块突发 | **WebSocket（TCP）**：P99 `677.3 ms`；**QUIC WebTransport**：P99 `156.1 ms`（**低 4.3×**）；**`reelback-udp` AEAD**：P99 `90.6 ms`（**较 TCP 低 7.5×**） |
| **Wasm32 一致性与体积预算**（`check_wasm_budget.py`） | 180 帧 3D 物理（`baryx 0.8.0`）+ 6 帧强制回滚 + 第 90 帧 `BARYXWLD v1` 热加入 | **x86_64 == ARM64 == wasm32** BLAKE3 比特一致；64 实体解码 **`0.016–0.040 ms/tick`**（`<= 2.0 ms`）；三场景浏览器 Demo gzip **`176.2 KiB`**（`<= 192 KiB`） |
| **真实浏览器 WT 与 WT -> WS 端到端**（`browser_wt_e2e.mjs`） | Headless Chromium Dedicated Worker <-> Native QUIC + `WebSocketServerDriver` | **19/19 通过**（零 COOP/COEP、14 天证书哈希、`allowPooling: false`、六车道回显、WT 与 WS 双端建连后 `AuthRejected`、死端口 `WT -> WS` 回退） |

## 快速上手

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

完整端到端示例（含握手栅栏、局部视野解包、预测音画纠偏、应用 RPC 与时钟平滑）请查阅[中文宿主接入最佳实践文档](docs/host-integration.zh-CN.md)。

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
`upsert_replicated`、`decode_latest_replicated`、`apply_replicated_at_rev` 以及
`PriorityCandidate::typed(entity, actor, view, priority)`。构造底层 `PriorityCandidate::component`
或与更新事件里的组件 ID 比较时用 `actor.id()`。

资源就绪后调用一次 `signal_in_game()`，客户端从 `PeerStage::Loading` 进入 `PeerStage::Entering`，
等待服务端校验模式指纹。收到 `ClientRoomEvent::InGameConfirmed`、进入 `PeerStage::InGame` 后再发送输入与应用消息。

## 开源协议

采用 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE) 双协议授权，可任选其一使用。
