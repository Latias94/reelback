# 宿主引擎接入最佳实践

> **语言**：[English (docs/host-integration.md)](https://github.com/Latias94/reelback/blob/main/docs/host-integration.md) | **简体中文**

本指南总结了将 Reelback（`reelback`、`reelback-core`、`reelback-wire` 及按需选用的传输/物理适配器）接入自研 Rust 游戏引擎、ECS 调度器、Listen-Server（玩家自建房主机）或 Native + 浏览器 Wasm32 跨端联机栈的工程规范。

## 1. 选择同步模式与预设

在编写任何自定义适配器之前，先按房间玩法选择一种主同步模式并使用自带跨字段校验的预设（`RoomPreset` / `RelayPreset`）：

| 模式 | 预设入口 | 典型场景 | 权威真相来源 |
| --- | --- | --- | --- |
| **Mode B — 权威状态同步** *(默认推荐)* | `RoomPreset::authoritative_action` | 动作 RPG、射击、物理沙盒、多人合作、2–128 人跨端 | Dedicated 或 Listen-Server 侧 `ServerRoom` + `ShadowTable`；本地主角预测回滚，远端实体平滑插值。 |
| **Mode A — 确定性回滚** | `RoomPreset::try_arena_rollback` | 2–8 人格斗、球类/体育、RTS、跨端比特一致 `baryx` 竞技场 | 共享确定性 `RollbackSession` + `InputAck` 补洞 + BLAKE3 累积前缀校验。 |
| **Mode C — 零物理中继共享权威** | `RelayPreset::cooperative_relay` | 低云成本多人物理派对/合作游戏 | 轻量无物理 `RoomRelayServer` 仲裁单主控租约、协作者拉力与原子 `TopologyBarrier` 房主迁移。 |

- **默认首选 Mode B，除非业务明确要求全图比特级确定性**：Mode B 容忍预测窗口之外的微小跨指令集浮点差异，原生支持 AOI 兴趣域裁剪与中途热加入，并可在同一房间内混排“本地预测回滚”与“远端快照插值”。
- **改完预设务必调用 `preset.validate()?`**，再通过 `preset.server_room_config()` 与 `preset.client_room_config()` 构造房间配置。`validate()` 会一次性检查 `RollbackConfig`、`InputDelayController`、`ClockDilationController`、`DualRadiusInterest`（`exit_radius >= 1.25 * enter_radius`）和 `ReconcileThresholds` 之间的跨字段不变量。

## 2. 标准固定帧（Fixed-Tick）主循环顺序

所有联机状态推进必须以纯 Sans-IO 方式运行在固定模拟步长（如 `dt = 1/60s`）内；表现层平滑（`SnapshotInterpolationBuffer`、`PresentationSmoother`）则严格隔离在可变帧率渲染阶段，绝不反向污染模拟输入或物理坐标。

```text
权威服务端 / Listen-Server 房主（固定模拟帧 T）：
  1. room.poll(now, budget, &mut server_events)
     - 接纳新连接（初始处于 PeerStage::Loading，绝不下发实体或快照）
     - 收到 ClientInGame 后校验 256-bit BLAKE3 SchemaFingerprint -> 晋级 PeerStage::InGame
     - 消费 ClientInputReceived、AppMessageReceived（自定义 RPC / Bulk）、Lane 0 ACK 与 Lane 2 ScopeAck
     - 异常或作弊连接立刻调用 room.disconnect_peer(session, reason) 闭环冻结并断连
  2. 推进权威玩法与物理世界模拟（第 T 帧）
  3. 导出本帧脏组件写入共享 ShadowTable：
     - 类型安全（推荐）：room.upsert_replicated(entity, actor, CompletedTick(T), &comp, is_sleeping)?
     - 底层字数组：      room.upsert_component(entity, comp_id, CompletedTick(T), &words, is_sleeping)?
     - 销毁实体调用：    room.despawn_entity(entity)
  4. 按需发送游戏 RPC（Lane::ReliableOrdered）或热加入检查点（Lane::ReliableBulk）：
     - 遍历 room.in_game_peers()，调用 room.send_app_message(session, lane, payload)?
  5. room.broadcast_tick(CompletedTick(T), now, |session, peer, visible, candidates| { ... }, &mut telemetry)?
     - 按轮转游标对账 ScopedEntities（严格按 max_reliable_message 切片下发 Spawn/Despawn）
     - 按优先级累加器与动态路径 MTU 装箱不可靠状态增量
     - 仅当传输层 try_send 成功时才提交 SentBatchRing 并清零已发实体的等待债务

客户端（本地房主 Player 0 或远端 Native / Wasm32 客户端）：
  1. client.poll(now, budget, &mut client_events)
     - 收到 Connected -> 加载关卡资源 -> 调用 client.signal_in_game()?
     - 处理 AppMessageReceived（可靠 RPC / Lane::ReliableBulk 热加入检查点）
     - 处理 EntitySpawned / EntityDespawned（严格保证 Spawn 先于 ComponentUpdated）
     - 收到 ComponentUpdated { entity, component, rev, view, tick, .. }：
       - 局部视野解包（推荐）：client.apply_replicated_at_rev(entity, actor, rev, view, &mut comp)?
       - 底层精确版本读取：    client.component_words_at_rev(entity, component, rev)
       - 本地预测实体 -> 交给三区纠偏器 / RollbackSession
       - 远端实体     -> 推入 InterpTransformSample 至 client.interpolation_mut()
  2. 调用 client.update_clock_dilation(local_tick, tick_dt_us) 获取 ±2% 平滑追帧倍率（permille）
  3. 采集本地输入 -> client.send_input(tick, &encoded_input)?
  4. 定期探测往返延迟 -> client.send_clock_ping(now)?
  5. 渲染阶段（可变帧率，仅表现空间）：
     - 用 client.recommended_render_tick() 查询 client.interpolation().sample_at(...)
     - 对预测实体执行 PresentationSmoother::step_visual(render_dt, vel) 衰减视觉纠偏残差
```

- **严守 `Loading -> Entering -> InGame` 就绪栅栏**：切勿绕过 `signal_in_game()`。在客户端完成资源加载并通过 BLAKE3 Schema 指纹校验前，`ServerRoom` 不会推送任何 Spawn、快照或应用消息；指纹不匹配会立即冻结 peer 并以 `DisconnectReason::AuthRejected(SCHEMA_MISMATCH_DISCONNECT_CODE)` 断开。
- **突发多包到达时按精确 `rev` 取字**：弱网突发时单次 `client.poll()` 可能连续交付多个批次，写入 `SnapshotInterpolationBuffer` 时务必使用 `apply_replicated_at_rev` 或 `component_words_at_rev(entity, comp, rev)`（而非 `latest_component_words`），确保每个历史样本都与对应权威 `tick` 精确对齐。

## 3. `#[derive(Replicate)]`、Listen-Server 同构 `TransportMux` 与应用 RPC

在同一个 `ServerRoom` 中混挂载多个 `TransportDriver`（例如 `InMemoryServerDriver` 给房主 Player 0，搭配 Native QUIC WebTransport / WebRTC / WebSocket / Steam SDR 给远端玩家），房主客户端即可运行与远端玩家 100% 相同的 `ClientRoom` 业务代码：

```rust
use reelback::{Replicate, RoomPreset};
use reelback::core::{
    ClientRoom, ClientRoomEvent, CompletedTick, EntityKey, InMemoryConfig, InMemoryServerDriver,
    Lane, NetDbgBitProfiler, NetworkEntityId, PollBudget, PriorityCandidate, SequentialAuthHook,
    ServerRoom, Timestamp,
};
use reelback::wire::{SchemaTable, ViewMask, q_abs_from_f64};

#[derive(Debug, Default, PartialEq, Replicate)]
#[reelback(name = "ActorState", version = 1, crate_path = "::reelback::wire")]
struct ActorState {
    #[reelback(
        dyadic_i64(frac_bits = 10, cell_bits = 18, cell_min = -512, cell_max = 511),
        view = "public",
        residual_bits = 12
    )]
    px: i64,
    #[reelback(
        dyadic_i64(frac_bits = 10, cell_bits = 18, cell_min = -512, cell_max = 511),
        view = "public",
        residual_bits = 12
    )]
    py: i64,
    #[reelback(bounded_u32(min = 0, max = 1023), view = "public", residual_bits = 4)]
    hp: u32,
    #[reelback(bounded_u32(min = 0, max = 255), view = "owner")]
    ammo: u32,
}

fn main() {
    let preset = RoomPreset::authoritative_action(0xBEEF);
    preset.validate().unwrap();

    let mut schemas = SchemaTable::new();
    let actor = schemas.register_replicated::<ActorState>().unwrap();

    // 1. 挂载 InMemoryServerDriver 服务本地房主（可同场并行挂载 QUIC / WebRTC / WS / Steam）
    let mem_srv = InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let connector = mem_srv.connector();

    let mut server = ServerRoom::new(schemas.clone(), preset.server_room_config());
    server.add_driver(Box::new(mem_srv));

    let mut host_client = ClientRoom::new(
        connector.connect_local_client(Vec::new()),
        schemas,
        preset.client_room_config(),
    );

    let (mut s_evs, mut c_evs, mut profiler) = (Vec::new(), Vec::new(), NetDbgBitProfiler::new());

    // 2. 建立连接并跨过 BLAKE3 指纹校验的 Loading -> Entering -> InGame 栅栏
    let t0 = Timestamp::from_millis(16);
    server.poll(t0, PollBudget::default(), &mut s_evs);
    host_client.poll(t0, PollBudget::default(), &mut c_evs);
    host_client.signal_in_game().unwrap();
    assert_eq!(host_client.stage(), reelback::core::PeerStage::Entering);
    server.poll(t0, PollBudget::default(), &mut s_evs);
    host_client.poll(t0, PollBudget::default(), &mut c_evs);
    assert!(c_evs.iter().any(|ev| matches!(ev, ClientRoomEvent::InGameConfirmed)));

    // 3. 向已就绪玩家发送可靠游戏 RPC 或 Lane::ReliableBulk 热加入检查点
    for (sid, _peer) in server.in_game_peers().collect::<Vec<_>>() {
        server
            .send_app_message(sid, Lane::ReliableOrdered, b"match_start")
            .unwrap();
    }

    // 4. 类型安全写入 ShadowTable，并在客户端按 ViewMask 安全局部合入
    let hero = EntityKey::new(NetworkEntityId::new(1).unwrap(), 0);
    let mut observed = ActorState { ammo: 99, ..Default::default() };

    for tick in 1..=4u64 {
        let now = Timestamp::from_millis(tick * 16 + 16);
        let state = ActorState {
            px: q_abs_from_f64(tick as f64 * 0.25, 10).unwrap(),
            py: q_abs_from_f64(1.0, 10).unwrap(),
            hp: 100,
            ammo: 30,
        };
        server.upsert_replicated(hero, actor, CompletedTick(tick), &state, false).unwrap();
        server.poll(now, PollBudget::default(), &mut s_evs);
        server
            .broadcast_tick(
                CompletedTick(tick),
                now,
                |_sid, _peer, vis, cands| {
                    vis.push((hero, ViewMask::PUBLIC));
                    cands.push(PriorityCandidate {
                        entity: hero,
                        component: actor.id(),
                        view: ViewMask::PUBLIC,
                        base_relevance: 2000,
                        spawn_gen: 0,
                    });
                },
                &mut profiler,
            )
            .unwrap();
        c_evs.clear();
        host_client.poll(now, PollBudget::default(), &mut c_evs);
        for ev in &c_evs {
            if let ClientRoomEvent::ComponentUpdated { entity, component, rev, view, .. } = ev && *component == actor.id() {
                host_client
                    .apply_replicated_at_rev(*entity, actor, *rev, *view, &mut observed)
                    .unwrap();
            }
        }
    }

    assert_eq!(observed.hp, 100);
    assert_eq!(observed.ammo, 99); // PUBLIC 视野更新绝不覆盖本地隐藏的 OWNER 字段
}
```

## 4. 按能力分层接入物理引擎与宿主世界

Reelback 不锁死任何 ECS 或物理引擎，宿主按自身能力实现对应层级 Trait 即可：

| 层级 | 需要实现的 Trait | 解锁能力 | 典型宿主 |
| --- | --- | --- | --- |
| **Tier 1** | `ReplicationBridge` | Mode B `PredictiveInterpolate`、`ShadowTable` 比特压缩、Mode C 共享中继 | 任意 ECS、SlotMap、场景树、纯运动学服务端 |
| **Tier 2** | + `RollbackBackend` | 完整事务性 `RollbackSession`（环外 `pre_plan_rescue`、`AbortDisposition`、`Poisoned` 故障闭环） | Jolt（`StateRecorder`）、Box2D v3、Rapier、自研确定性步进器 |
| **Tier 3** | + `NonDestructiveReconcile`、`PortableCheckpoint`、`DeterminismDiagnostics` | 零唤醒休眠堆叠纠偏、中途热加入检查点（`BARYXWLD v1`）、6 阶段分歧二分诊断 | 官方 `reelback-baryx`（`BaryxHost2d` / `BaryxHost3d`）或自研确定性物理 |

- **事务性救援不变量**：`RollbackSession::execute_reconcile` 与 `execute_advance` 在改动宿主世界前都会捕获一份环外救援快照 `pre_plan_rescue`。务必在 `RollbackBackend::capture` / `restore` 中复用预分配快照槽位（`recycle_slot`），确保热态 CoW 物理捕获与恢复 0 堆分配。
- **休眠堆叠零唤醒（Mode B）**：在修改刚体前先用 `classify_reconcile_zone` 分类误差；落在 `ReconcileThresholds` 死区内的对象返回 `ReconcileZone::SkipNoOp`，绝不写入刚体或唤醒休眠岛。
- **稀疏摘要配置（`digest_interval`）**：对 60 Hz 竞技场而言，设置 `digest_interval = 8` 可降低哈希频率，并可通过交换远端前缀调用 `SettledPrefixLog::locate_first_divergence` 定位首个分歧**采样点**；需要精确到单帧时改为 `digest_interval = 1` 或对该 8 帧区间重放即可。

## 5. 大世界精度、远端插值与防瞬移拉扯

- **全局二进制定点坐标（`FieldKind::DyadicI64`）**：世界坐标统一采用全局量化 `i64`（`DyadicAxisConfig`）。`Full` 包按 `(cell, local)` 编码消除跨格跳变；`Residual` 包发送无包裹 `dq: i64` 残差，跨网格边界依然只占十几 bit。
- **双精度 `f64` 插值（`SnapshotInterpolationBuffer`）**：远端插值全程使用 `f64` 位置 + 精确 `u64` tick 区间定位（即使超过 `2^55` 帧仍保持平移不变性）+ 最短路径四元数 NLERP。
- **彻底消灭传送/复活穿墙拉丝**：实体传送、复活或瞬移时递增 `InterpTransformSample::teleport_epoch`，并配合 `InterpConfig::max_smoothing_distance_m` 作为空间兜底阈值，触发瞬移截断（`output.snapped == true`）。

## 6. M5 宿主人体工学：枚举/数组/Option、紧凑编码、AOI 闭包、开箱房间与录像

在基础 `ServerRoom` / `ClientRoom` 循环之上，M5 补齐了 Mode A/B/C 宿主高频使用的开箱原语：

- **更丰富的 `#[derive(Replicate)]` 类型**：通过 `#[derive(ReplicateEnum)]`（`#[reelback(enum_u32)]`）派生紧凑枚举，并支持任意字段编码上的定长数组 `[T; N]`（`1..=64`）与 `Option<T>`，全程保持零 panic `#![no_std]` 与确定性 BLAKE3 Schema 指纹。
- **紧凑 `0x54` 编码与 Mode B 滑动冗余输入闭环**：`ServerRoom` 为每个 peer 的可见实体分配紧凑 `SessionEntitySlot`（`0x54` 前缀仅 6–8 B）；`ClientRoom::send_input` 自动按滑动冗余窗口发送 `WIRE_TAG_CLIENT_INPUT_BUNDLE`（`0x4A`，`ReliableFallback` 自动钳制为 `1`）给服务端 `PeerInputBuffer`，并接收 `WIRE_TAG_SERVER_INPUT_ACK`（`0x4E`）驱动 `ClockDilationController`。
- **AOI 依赖闭包与原子 `ReplicationGroup`**：支持父子挂接（`server.set_entity_parent`）与 `FieldKind::EntityRef` 8 跳防环依赖扩展（按每个 peer 的 `ViewMask` 过滤，绝不将 `OWNER` 字段引用泄漏给 `PUBLIC` 旁观者），并通过 `ReplicationGroup` 保证载具与乘员在 MTU 装箱时原子同帧到达。
- **按实体分级 `SyncTier` 与批量插值**：支持 `PredictedRollback` / `Interpolated` / `DeterministicSpawnOnly` 实体分级，配合 `PredictedEntityController` 与 `ClientRoom::sample_interpolated_batch` 简化本地预测与远端批量渲染采样。
- **开箱房间、录像与纯 Rust 传输**：
  - Mode A：`ArenaRoom<D, B, P>` 一键整合 `RollbackSession` + 传输 + `InputAck` + 带 `basis_token` 的摘要比对；`ReplayRecorder` / `ReplayPlayer`（`RBRPLY01`）提供 `#![no_std]` BLAKE3 整包防篡改录像与关键帧跳转。
  - Mode C：`RelayClient<D>` 与 `RoomRelayServer` 配套提供所有权申请、协作者拉力与 `TopologyBarrier` 状态机。
  - 传输层：新增纯 Rust `#![no_std]` AEAD 3-Lane 传输 `reelback-udp`（BLAKE3 抗放大 Cookie + ChaCha20-Poly1305 + 选择性 ARQ，零 `tokio`）、`reelback-steam` 的 `SteamworksGnsBackend<S>`，以及 `reelback-webtransport-native` 的 14 天开发态证书引导服务 `CertBootstrapServer`。

## 7. 带宽核算与零堆分配纪律

- **按视野裁剪字段（`ViewMask`）**：把仅本地预测所需的速度/技能冷却字段标为 `ViewMask::PREDICTED` 或 `ViewMask::OWNER`，远端围观客户端只收 `ViewMask::PUBLIC` 位置与公开状态，组件载荷带宽立省 30%–50%。
- **字段级比特剖析（`FieldBitStats` & `NetDbgBitProfiler`）**：把 `NetDbgBitProfiler` 直接传给 `ServerRoom::broadcast_tick` 即可被动统计每个组件的实际比特开销；调试面板中调用 `encode_component_delta_profiled` 可精确查看每个字段的 bit 占比，对生产快速编码路径零分支开销。
- **启动预留 + 生成预热实现热帧 0 分配**：直驱 `MtuStateDatagramPacker` 时，启动期调用 `peer.reserve_batch_ring_capacity(64)`、`priority.reserve_scratch(n)`、`packer.reserve_candidates(n)`、`scoped.reserve_scratch(n)`、`StateBatchDecodeScratch::with_capacity(max_words)`，并在实体生成时调用 `priority.warm_entity(entity, comp_id)`（或 `server.warm_peer_priority(session, entity, comp_id)`），即可保证即使在紧 MTU 持续延迟下也维持严格 0 堆分配。

## 8. 常见踩坑与协议契约速查表

| 常见坑 | 典型症状 | Reelback 契约与正确做法 |
| --- | --- | --- |
| **把 ACK 放到 `Lane::ReliableOrdered`** | 突发丢包触发队头阻塞，增量基线长时间停滞 | `InputAck`、`StateAck`、`BaselineMissing` 必须严格走 `Lane::UnreliableFast`，`ServerRoom` 会直接拒收错车道 ACK。 |
| **客户端只存单槽位基线** | 100+ ms 高延迟下多帧共享同一 `base_rev` 的残差被重复叠加 | `ClientRoom` 维护 32 槽按 `rev` 索引的基线环，同 `rev` 视野单调合入，每条记录显式携带 `(base_rev, record_rev)`。 |
| **忽略晚到 Lane 0 包的 `spawn_gen`** | 已销毁实体被延迟 `Full` 复活或污染重入代次 | 每条记录绑定非零 `spawn_gen`；`ClientRoom` 拒绝 `spawn_gen == 0`、未生成或代次不匹配记录且不置位 `StateAck`。 |
| **在 `try_send` 成功前就清零优先级** | 传输层 `WouldBlock` 导致饥饿债务丢失且空耗 `SentBatchRing` | 使用两阶段 `prepare_for_peer` -> `try_send` -> `commit_prepared` / `discard_prepared`（`ServerRoom::broadcast_tick` 已内置）。 |
| **在 `wss://` 上固定 `input_redundancy > 1`** | TCP 重传叠加输入冗余包引发拥塞雪崩 | 始终使用 `TransportCapabilities::effective_input_redundancy(desired)`，`ReliableFallback` 自动钳制为 `1`。 |
| **AOI 移出刚体未禁用实时碰撞** | 离场运动刚体在提交前形成隐形“幽灵墙” | 移出时立即入队 `QuarantineTable::quarantine_on_exit` 并关闭物理体碰撞，待 `exit_tick < committed` 再销毁。 |
| **直接调 `mux.disconnect` 而非 `server.disconnect_peer`** | 同一次 `poll()` 批次内已取出的后续包仍可能晋级或交付输入 | 踢人统一调用 `ServerRoom::disconnect_peer(session, reason)`，立刻闭环冻结该 peer。 |
