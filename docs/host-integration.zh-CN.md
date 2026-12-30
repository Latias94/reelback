# 宿主引擎接入最佳实践

> **语言**：[English (docs/host-integration.md)](https://github.com/Latias94/reelback/blob/main/docs/host-integration.md) | **简体中文**

本指南总结了将 Reelback（`reelback`、`reelback-core`、`reelback-wire` 及按需选用的传输/物理适配器）接入自研 Rust 游戏引擎、ECS 调度器、Listen-Server（玩家自建房主机）或 Native + 浏览器 Wasm32 跨端联机栈的工程规范。

模式 A 使用 `ArenaRollbackPreset`，模式 B 使用 `AuthoritativePreset`，开启 `relay` 后可使用模式 C 的 `RelayConfig::cooperative()`。每个连接按房间公平份额、单端上限和拥塞估算中的最低可用速率补充令牌。确认和可靠消息消耗同一预算。关键记录及其原子组最多借用一个 MTU。状态批次 `0x54` 的第 23 位为每条记录选择内联实体键，单条输入也使用 `0x4A`。

## 1. 选择同步模式与预设

在编写任何自定义适配器之前，先按房间玩法选择一种主同步模式并使用自带跨字段校验的预设（`AuthoritativePreset` / `ArenaRollbackPreset` / `RelayConfig`）：

| 模式 | 预设入口 | 典型场景 | 谁决定最终状态 |
| --- | --- | --- | --- |
| **Mode B — 权威状态同步** *(默认推荐)* | `AuthoritativePreset::authoritative_action` | 动作 RPG、射击、物理沙盒、多人合作、2–128 人跨端 | Dedicated 或 Listen-Server 侧 `ServerRoom` + `ShadowTable`；本地主角预测回滚，远端实体平滑插值。 |
| **Mode A — 确定性回滚** | `ArenaRollbackPreset::try_arena_rollback` | 2–8 人格斗、球类/体育、RTS、跨端比特一致 `baryx` 竞技场 | 共享确定性 `DeterministicSession` + `InputAck` 补洞 + BLAKE3 累积前缀校验。 |
| **Mode C — 零物理中继共享权威** | `RelayConfig::cooperative` | 低云成本多人物理派对/合作游戏 | 轻量无物理 `RoomRelayServer` 仲裁单主控租约、协作者拉力与原子 `TopologyBarrier` 房主迁移。 |

- **默认首选 Mode B，除非业务明确要求全图比特级确定性**：Mode B 容忍预测窗口之外的微小跨指令集浮点差异，原生支持 AOI 兴趣域裁剪与中途热加入，并可在同一房间内混排“本地预测回滚”与“远端快照插值”。
- **改完预设务必调用 `preset.validate()?`**，再通过 `preset.server_room_config()` 与 `preset.client_room_config()` 构造房间配置。`validate()` 会一次性检查 `RollbackConfig`、`InputDelayController`、`ClockDilationController`、`DualRadiusInterest`（`exit_radius >= 1.25 * enter_radius`）和 `ReconcileThresholds` 之间的跨字段不变量。

## 2. 标准固定帧（Fixed-Tick）主循环顺序

所有联机状态推进必须以纯 Sans-IO 方式运行在固定模拟步长（如 `dt = 1/60s`）内；表现层平滑（`ClientPresentation`、`SampleHistory`、`PresentationSmoother`）则严格隔离在可变帧率渲染阶段，绝不反向污染模拟输入或物理坐标。

```text
权威服务端 / Listen-Server 房主（固定模拟帧 T）：
  1. room.poll(now, budget, &mut server_events)
     - 接纳新连接（初始处于 PeerStage::Loading，绝不下发实体或快照）
     - 收到 ClientInGame 后校验统一 ProtocolManifest 就绪指纹 -> 晋级 PeerStage::InGame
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
     - 收到 ComponentUpdated { entity, component, words, view, tick, .. }：
       - 局部视野解包（推荐）：if let Some(result) = ev.apply_component(actor, &mut comp) { result? }
       - 或按模式绑定投影：    ev.apply_projection(&projection, &mut target)
       - 本地预测实体 -> 交给 PredictedClientRoom / AuthoritativeSession
       - 远端实体     -> 推入 InterpTransformSample 至 presentation.interpolation_mut()
  2. 调用 client.update_clock_dilation(local_tick, tick_dt_us) 获取 ±2% 平滑追帧倍率（permille）
  3. 采集本地输入 -> client.send_input(tick, &encoded_input)?
  4. 定期探测往返延迟 -> client.send_clock_ping(now)?
  5. 渲染阶段（可变帧率，仅表现空间）：
     - 用 presentation.advance_from_room(&client, dt_us, tick_duration_us) 推进 RenderTime
     - 查询 presentation.interpolation().sample(...)（或 sample_interpolated_batch / SampleHistory<T>）
     - 对预测实体执行 presentation.smoother_mut(entity).step_visual(render_dt, vel) 衰减视觉纠偏残差
```

- **严守 `Loading -> Entering -> InGame` 就绪栅栏**：切勿绕过 `signal_in_game()`。在客户端完成资源加载并通过 `ProtocolManifest` 指纹校验前，`ServerRoom` 不会推送任何 Spawn、快照或应用消息；指纹不匹配会立即冻结 peer 并以 `DisconnectReason::AuthRejected(AuthRejectReason::SchemaMismatch)` 断开。
- **突发多包优先用 `ClientRoom::poll_with` 零拷贝就地消费（或读取事件自带的字数组）**：
  推荐使用 `client.poll_with(now, budget, |ev| ...)` 在轮询回调内直接借用 `ClientEventRef::ComponentUpdated { words, .. }` 切片，零堆分配且完全避免同批次超过 32 次修订覆写或销毁重置造成的竞态；若使用缓冲式 `client.poll(...)`，请直接将 `ClientRoomEvent::ComponentUpdated` 中的 `words` 与同一事件的 `tick` 配对写入插值缓冲区。

## 3. `#[derive(Replicate)]`、Listen-Server 同构 `TransportMux` 与应用 RPC

在同一个 `ServerRoom` 中混挂载多个 `TransportDriver`（例如 `InMemoryServerDriver` 给房主 Player 0，搭配 Native QUIC WebTransport / WebRTC / WebSocket / Steam SDR 给远端玩家），房主客户端即可运行与远端玩家 相同的 `ClientRoom` 业务代码。

示例用闭包实现 `AuthHook`，只接纳一名本地玩家。上线时应验证会话令牌，为每个连接分配唯一的 `PeerId`。场景中有多个角色时，先按实体分发事件，再调用 `ev.apply_component` 检查组件类型并合并当前视图可见的字段。

```rust
use reelback::prelude::*;
use reelback::wire::q_abs_from_f64;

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
    let preset = AuthoritativePreset::authoritative_action(0xBEEF);
    preset.validate().unwrap();

    let mut schemas = SchemaTable::new();
    let actor = schemas.register_replicated::<ActorState>().unwrap();

    // 1. Mount InMemoryServerDriver for Host Player 0 (add QUIC/WebRTC/WS/Steam drivers alongside).
    let mem_srv = InMemoryServerDriver::new(InMemoryConfig::default(), |token: &[u8]| {
        if token == b"local" { Ok(PeerId(1)) } else { Err(401) }
    });
    let connector = mem_srv.connector();

    let mut server = ServerRoom::new(schemas.clone(), preset.server_room_config());
    server.mount_driver(mem_srv);

    let mut host_client = ClientRoom::new(
        connector.connect_local_client(b"local".to_vec()),
        schemas,
        preset.client_room_config(),
    );

    let mut s_evs = Vec::new();
    let mut c_evs = Vec::new();
    let mut profiler = NetDbgBitProfiler::new();

    // 2. Connect & cross the schema-verified Loading -> Entering -> InGame readiness fence.
    let t0 = Timestamp::from_millis(16);
    let _ = server.poll(t0, PollBudget::default(), &mut s_evs);
    let _ = host_client.poll(t0, PollBudget::default(), &mut c_evs);
    host_client.signal_in_game().unwrap();
    assert_eq!(host_client.stage(), PeerStage::Entering);
    let _ = server.poll(t0, PollBudget::default(), &mut s_evs);
    let _ = host_client.poll(t0, PollBudget::default(), &mut c_evs);
    assert!(c_evs.iter().any(|ev| matches!(ev, ClientRoomEvent::InGameConfirmed)));
    assert_eq!(server.in_game_peer_count(), 1);

    // 3. Send reliable game RPCs or Lane::ReliableBulk hot-join blobs to active InGame peers.
    for (sid, _peer) in server.in_game_peers().collect::<Vec<_>>() {
        server
            .send_app_message(sid, Lane::ReliableOrdered, b"match_start")
            .unwrap();
    }

    // 4. Upsert typed components via reused scratch and apply partial views cleanly on the client.
    let hero = EntityKey::try_from_raw(1, 0).unwrap();
    let mut observed = ActorState {
        ammo: 99, // A PUBLIC update must preserve this local value.
        ..Default::default()
    };
    let mut saw_rpc = false;

    for tick in 1..=4u64 {
        let now = Timestamp::from_millis(tick * 16 + 16);
        let state = ActorState {
            px: q_abs_from_f64(tick as f64 * 0.25, 10).unwrap(),
            py: q_abs_from_f64(1.0, 10).unwrap(),
            hp: 100,
            ammo: 30,
        };
        server
            .upsert_replicated(hero, actor, CompletedTick(tick), &state, false)
            .unwrap();
        let _ = server.poll(now, PollBudget::default(), &mut s_evs);
        server
            .broadcast_tick(
                CompletedTick(tick),
                now,
                |_sid, _peer, vis, cands| {
                    vis.push((hero, ViewMask::PUBLIC));
                    cands.push(PriorityCandidate::typed(hero, actor, ViewMask::PUBLIC, 2000));
                },
                &mut profiler,
            )
            .unwrap();
        c_evs.clear();
        let _ = host_client.poll(now, PollBudget::default(), &mut c_evs);
        for ev in &c_evs {
            if matches!(ev, ClientRoomEvent::AppMessageReceived {
                lane: Lane::ReliableOrdered, payload
            } if payload == b"match_start") {
                saw_rpc = true;
            }
            if let Some(result) = ev.apply_component(actor, &mut observed) {
                result.unwrap();
            }
        }
    }

    assert!(saw_rpc);
    assert!(host_client.is_entity_spawned(hero));
    assert_eq!(observed.hp, 100);
    assert_eq!(observed.ammo, 99); // OWNER field untouched by PUBLIC update!
    assert!(profiler.total_component_bits() > 0);
}
```

## 4. 按能力分层接入物理引擎与宿主世界

Reelback 不锁死任何 ECS 或物理引擎，宿主按自身能力实现对应层级 Trait 即可：

| 层级 | 需要实现的 Trait | 解锁能力 | 典型宿主 |
| --- | --- | --- | --- |
| **Tier 1** | `ReplicateShadow` | Mode B `PredictiveInterpolate`、`ShadowTable` 比特压缩、Mode C 共享中继 | 任意 ECS、SlotMap、场景树、纯运动学服务端 |
| **Tier 2** | + `RollbackBackend` | 完整事务性 `DeterministicSession`（环外 `pre_plan_rescue`、`AbortDisposition`、`Poisoned` 故障闭环） | Jolt（`StateRecorder`）、Box2D v3、Rapier、自研确定性步进器 |
| **Tier 3** | + `NonDestructiveReconcile`、`PortableCheckpoint`、`DeterminismDiagnostics` | 零唤醒休眠堆叠纠偏、中途热加入检查点（`BARYXWLD v1`）、6 阶段分歧二分诊断 | 官方 `reelback-baryx`（`baryx 0.7`，`BaryxAdapter` / `BaryxHost2d` / `BaryxHost3d`）或自研确定性物理 |

- **事务性救援、外部生命周期钩子与预测态事件 Diff**：`DeterministicSession::execute_reconcile`、`execute_advance`、`apply_portable_checkpoint`、`export_portable_checkpoint`、`AuthoritativeSession` 与 `SpectatorSession` 在改动宿主世界前均会捕获环外救援快照 `pre_plan_rescue`，并通过外部 `TelemetrySink` 按严格配对契约回调 `on_transaction_begin(RollbackTransaction)` ->（`on_transaction_committed(RollbackCommit)` 或 `on_transaction_aborted(txn, disposition)`）以及单调推进的 `on_frontier_committed(CompletedTick)`（必在 `on_transaction_committed` 之后触发）。把生命周期回调收口在外部 `TelemetrySink` 上，可以让 `RollbackBackend` 与 `BaryxSimDriver` 保持 100% 纯确定性，绝不污染回滚快照或摘要；对于要求零延迟响应的音频/VFX 表现层，则可将 `StepContext::emit` 搭配 `SpeculativeEffectReconciler` 直接获取 SnapNet 风格的 `Predicted` / `Replaced` / `Canceled` / `Confirmed` 增量事件：仅存在唯一呈现器且无需另行处理确认态玩法事件时，调用 `sync_and_prune_effects`；存在多个呈现器或还需通过 `drain_confirmed_effects` 处理不可逆玩法后果时，务必**先**对所有呈现器调用只读的 `sync_speculative_effects`，**最后**统一调用 `drain_confirmed_effects`（或 `prune_confirmed_effects`），避免提前裁剪导致遗漏或触发 `AlreadyDrained`。同时请务必在 `capture` / `restore` 中复用预分配快照槽位（`recycle_slot`），保持热态 CoW 0 堆分配。
- **休眠堆叠零唤醒与 `baryx 0.7` 2D/3D 对称适配（Mode B）**：在修改刚体前先通过 `classify_reconcile_zone(&ReconcileSample { .. }, &host.reconcile_thresholds())` 分类误差。`ReconcileThresholds::default()` 与 `baryx::ReconcilePolicy::default()` 统一为 `0.1 m / 0.1 rad`（零死区），并纳入角速度死区（`0.02 rad/s`）与权威休眠态比对（`authoritative_sleeping != local_sleeping` 时绝不落入 `SkipNoOp`）。`BaryxAdapter<Dim>` / `BaryxHost2d` / `BaryxHost3d` 直连原生 `OverThresholdAction::RejectWithoutMutation`、`reconcile_body_state_with_sleep`、`reconcile_vehicle_with_tolerance`、`validate_rollback_capacity`、O(1) `set_determinism_log_enabled` 与可复用 `SyncTransactionScratch`（`TransactionError`），默认将 `adapter_metadata_digest()` 折入 `RollbackBackend::state_digest()`（纯物理摘要走 `world_state_digest()`），每步强校验 `step_index` 严格 `+1`，支持 2D/3D 对称 `reserve_capacity_parity` 与原子 `destroy_bodies_batch` 隔离回收，并通过 `PortableState<Dim>` 向反序列化接口透传 `&Dim::World`，让载具等世界内约束句柄（`VehicleController3d::rebind`）在 `decode_checkpoint` 事务内原子重绑。虚拟角色在 `RollbackState` 建议优先使用强类型零分配 `CharacterSnapshot2d`/`CharacterSnapshot3d`，在 `PortableState` 使用 `encode_binary_state`/`decode_binary_state`。
- **定期哈希、长窗口汇总与在线 16 路失步二分**：`RollbackConfig::digest_interval`（`Option<NonZeroU32>`）支持逐帧（`1`）、抽样（`8`）或关闭（`None`）。在 `RollbackBackend::step` 内检查 `ctx.wants_stage_digests()` 并调用 `StepContext::record_stage_digest` / `record_stage_entries`（`BaryxHost` 会自动写入 Baryx 6 阶段摘要，并可与宿主自定义玩法阶段 `6..16` 无缝拼合），常规 `execute_advance`、`execute_reconcile`、`advance_local_frame` 与 `poll_and_reconcile` 即会自动把阶段摘要事务化沉淀到 `SettledPrefixLog`，并按默认 64 帧步长、1024 槽容量（覆盖 65,536 帧）维护紧凑 `Copy` 的 `SettledRollupCheckpoint` 与顺序敏感抗抵消 XOR 分阶段累计值，支持亚毫秒级 `locate_rollup_divergence`（配合 `current_rollup()` 闭合尾窗）下钻；在 `ArenaRoom` 内，相邻确认帧匹配时可零 RTT 直接证明 `DesyncReport::first_divergent_tick`，遇摘要丢包或大采样间隔时即使已进入 `DesyncPolicy::Halt` / `TriggerResync`，仍会自动通过有界防放大 16 路在线二分收口并触发 `ArenaRoomEvent::DesyncLocalized`（给出精确 `last_matched_tick`、`first_divergent_tick` 与 `first_divergent_stage`）。

## 5. 大世界精度、远端插值与防瞬移拉扯

- **全局二进制定点坐标（`FieldKind::DyadicI64`）**：世界坐标统一采用全局量化 `i64`（`DyadicAxisConfig`）。`Full` 包按 `(cell, local)` 编码消除跨格跳变；`Residual` 包发送无包裹 `dq: i64` 残差，跨网格边界依然只占十几 bit。
- **双精度 `f64` 插值（`SnapshotInterpolationBuffer`）**：远端插值全程使用 `f64` 位置 + 精确 `u64` tick 区间定位（即使超过 `2^55` 帧仍保持平移不变性）+ 最短路径四元数 NLERP。
- **彻底消灭传送/复活穿墙拉丝**：实体传送、复活或瞬移时递增 `InterpTransformSample::teleport_epoch`，并配合 `InterpConfig::max_smoothing_distance_m` 作为空间兜底阈值，触发瞬移截断（`output.snapped == true`）。

```rust
use reelback::prelude::*;
use reelback::core::{
    InterpConfig, InterpTransformSample,
    SmoothingAction, SnapshotInterpolationBuffer,
};

fn main() {
    let mut interp = SnapshotInterpolationBuffer::new(InterpConfig {
        interpolation_delay_ticks: 2,
        smoothing_action: SmoothingAction::InterpolateAndExtrapolate {
            max_extrapolation_ticks: 2,
        },
        max_smoothing_distance_m: 6.0,
        ring_capacity: 16,
    });
    let entity = EntityKey::try_from_raw(7, 0).unwrap();

    // 100 km open-world coordinates stay jitter-free in f64.
    interp.push_sample(entity, InterpTransformSample {
        tick: CompletedTick(10),
        position_f64: [100_000.0, 2.0, -50_000.0],
        teleport_epoch: 0,
        ..Default::default()
    });
    interp.push_sample(entity, InterpTransformSample {
        tick: CompletedTick(12),
        position_f64: [100_002.0, 2.0, -50_000.0],
        teleport_epoch: 0,
        ..Default::default()
    });

    // Render tick 13.0 with delay 2 -> exact midpoint at tick 11.0.
    let mid = interp.sample(entity, reelback::core::RenderTime { whole: CompletedTick(13), fraction: 0.0 }, 1.0 / 60.0).unwrap();
    assert!(!mid.snapped);
    assert!((mid.position_f64[0] - 100_001.0).abs() < 1e-9);

    // Portal jump bumps `teleport_epoch` -> immediate cut, zero wall smear.
    interp.push_sample(entity, InterpTransformSample {
        tick: CompletedTick(14),
        position_f64: [100_003.0, 2.0, -50_000.0],
        teleport_epoch: 1,
        ..Default::default()
    });
    let cut = interp.sample(entity, reelback::core::RenderTime { whole: CompletedTick(15), fraction: 0.0 }, 1.0 / 60.0).unwrap();
    assert!(cut.snapped);
    assert!((cut.position_f64[0] - 100_003.0).abs() < 1e-9);
}
```

## 6. 类型安全的房间、回滚补丁与录像

在基础 `ServerRoom` / `ClientRoom` 循环之上，Reelback 补齐了 Mode A/B/C 宿主高频使用的开箱原语与地道 Rust 零拷贝抽象：

- **更丰富的 `#[derive(Replicate)]` 类型、投影与协议清单指纹**：通过 `#[derive(ReplicateEnum)]`（`#[reelback(enum_u32)]`，实现 `ReplicatedEnum` 并把变体名与顺序纳入 BLAKE3 语义标签，避免重排变体静默错位）派生紧凑枚举，支持量化向量（`dyadic_vec2/3`、`fixed_vec2/3`、`quat`）、`#[reelback(skip)]`、定长数组 `[T; N]`（`1..=64`）与 `Option<T>`，全程保持零 panic `#![no_std]`。通过 `ComponentProjection::from_schema` 绑定视野投影，并用 `ProtocolManifest` 将组件、玩法事件与生成布局统一纳入就绪指纹。
- **紧凑 `0x54` 编码、类型安全广播 RPC 与借用轮询**：`ServerRoom` 为每个 peer 的可见实体分配紧凑 `SessionEntitySlot`（`0x54` 槽位前缀通常为 6–8 B，无槽位时该条记录另加 20 B），提供 `ServerRoom::broadcast_app_message` / `AppMessage` 广播原语，并配合 `ClientRoom::poll_with`（`ClientEventRef<'_>`）实现突发零分配就地消费；`ClientRoom::send_input` 自动按滑动冗余窗口发送 `WIRE_TAG_CLIENT_INPUT_BUNDLE`（`0x4A`，`ReliableFallback` 自动钳制为 `1`）给服务端 `PeerInputBuffer`，通过 `AuthoritativePreset` 自动驱动 `ClockDilationController` 与 `ClientPresentation::advance_from_room`（`RenderTime`）。
- **AOI 依赖闭包、原子 `ReplicationGroup` 与 `ReplicationWorld`**：支持父子挂接（`server.entity_meta().set_entity_parent` 或通过 `ReplicationWorld`）与 `FieldKind::EntityRef` 8 跳防环依赖扩展（按每个 peer 的 `ViewMask` 过滤，绝不将 `OWNER` 引用泄漏给 `PUBLIC` 旁观者），并通过 `ReplicationGroup` 保证载具与乘员原子同帧到达。
- **模式 B 确认切片、预测与表现层隔离**：先用 `server.entity_meta().set_entity_scope(entity, scope)` 指定结构域，再配合 `ServerRoom::bump_scope_epoch`、`prepare_confirmation_cut` / `drive_confirmation_cut` 与 `CutAssembler`、`ClientRoomEvent::ConfirmationCutReady` / `ClientRoom::rewind_confirmation_cuts` 实现有界分片（`1..=64`）的整帧确认切面（用 `ConfirmationCutEntry::apply` 保留不可见字段）。用 `PredictedClientRoom` / `PredictedEntityController` 管理预测生成与纠偏，并用独立于 `ClientRoom` 的 `ClientPresentation`（`sample_interpolated_batch`）或泛型 `SampleHistory<T>` 管理远端表现层插值。调用 `AuthoritativeSession::execute_authoritative_reconcile` 时，通过 `EffectReconcile::{Keep, ClearTick, Custom}` 选择保留、清空或自定义修改被修正帧的副作用；在步进回调中通过 `StepContext::pass()` 区分 `SimulationPass::Live` 与 `SimulationPass::Replay`。
- **类型安全 `TransportMux`、开箱房间、大块分片、录像/观战与加固 UDP**：
  - `TransportMux`：通过 `mux.mount(driver) -> DriverKey<D>` 提供强类型 `driver` / `driver_mut` 访问与 `register_outbound_session_for(key, local_session)` 预登记。
  - Mode A：`ArenaRoom<D, B, P = RepeatLastInputPredictor, T = NoopTelemetrySink>` 一键整合 `DeterministicSession` + 传输 + 时间线隔离 `InputAck` + 带 `basis_token` 的摘要比对，原生支持六车道 `send_app_message` / `ArenaRoomEvent::AppMessageReceived`、内建可插拔 `TelemetrySink`（`ArenaRoom::with_telemetry`）、`export_portable_checkpoint` 与原子 `ArenaRoom::resume_from_checkpoint`。大世界 `4 MiB` `RBBX` 检查点可通过 `#![no_std]` `BulkTransferManager` / `BulkChunkSender` / `BulkReassembler`（`BulkSenderConfig::from_payload_limits` / `BulkReassemblerConfig::from_payload_limits`）平滑跨过 `256 KiB` 传输单消息上限。`ReplayRecorder::into_bytes` / `ReplayPlayer::record_ref`（`RBRPLY01`）配合 `ReplaySegment` 与 `SpectatorSession` 提供零拷贝 `#![no_std]` BLAKE3 录像、关键帧跳转及直播/录播观战回放。
  - Mode C：`RelayClient<D>` 与 `RoomRelayServer`（`RelayConfig::cooperative()`）配套提供 `AuthorityPolicy` 租约、房间/实体属性、定向 RPC 事件、`despawn_entity` / `EntityDespawned` 墓碑回收、背压公平轮转分页快照同步（`InitialStateReady` / `latest_state`）与 `local_peer_id` / `has_state_authority` / `AuthorityStatus` 迁移写保护。
  - 传输层：`reelback-udp` 提供纯 Rust `#![no_std]` Noise-NKpsk 前向保密 AEAD + BLAKE3 抗放大 Cookie + 六车道 UDP 传输（零 `tokio`，开启 `std` 特性支持 `UdpSocketBridge::from_socket` 绑定外部套接字），内置 Valve GNS 1-MTU 令牌桶平滑器、`str0m` 风格延迟/丢包/ALR 拥塞控制（`CongestionConfig`）、`yojimbo` 风格 `acked_bandwidth_bps` / `queue_delay_us` 遥测，以及 RFC 8899 静默路径 MTU 黑洞自动降级（`1200 → 1024 → 576`）与 `ReliableSkip` 在途无死锁重分片（`PayloadLimitsChanged`）；`reelback-steam` 提供 `SteamworksGnsBackend<S>`；`reelback-webtransport-native` 通过 `CertBootstrapServer` 提供开发证书指纹（有效期 10–13 天，低于浏览器的 14 天上限）。

### 规模扩展与诊断

  - **空间 AOI 与距离分档频控（`reelback-core`）**：使用 `#![no_std]` 零分配 `SpatialGridInterest`（`SpatialGridConfig`、`SpatialPos`）执行定点格子半径查询与进出迟滞，配合 `ServerRoom::broadcast_tick_with_interest` 与 `DistanceSendRatePolicy`（按实体设置发送间隔，单端 LOD 可覆盖默认值）按距离对远端实体做 1/2x–1/8x 降频；开启零第三方依赖的 `feature = "parallel"`（`ServerRoomConfig::parallel_peer_threshold` / `parallel_max_threads`）即可利用多核线程池并行打包（含 panic 隔离）且保证串行与并行输出比特完全一致。
  - **二进制抓包与实时 NetDbg 面板（`reelback-trace`）**：通过 `#![no_std]` `TraceRecorder` / `TraceReader` 录制带 BLAKE3 校验尾的 `RBTRC02` 抓包（支持 JSON 导出与多端时间线对齐合并），用零依赖 `TraceSseServer`（`/stream`、`/trace.json`、`/trace.rbtrace`、`/health`）实时推流，并在交互式浏览器 NetDbg 面板（`/reelback/zh-cn/showcase/netdbg/`）中对齐排查 6 条网络与回滚时序轨道。

### 公网带宽预算与传输回退

  - **出口预算与 `InputAck` 捎带（`reelback-core`）**。`ServerRoomConfig::wan_tuned(EgressBudgetConfig::cloud_wan(max_bps).with_packet_overhead(64))` 会把包头开销计入房间和单端预算，并启用 `InputAckPolicy::PiggybackOnState`，将 20 字节的 Mode B `InputAck` 与 `StateBatch` 合并为一个 Lane 0 数据报（`WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK = 0x55`）。使用 `0x55` 需部署同版本 `ServerRoom` 与 `ClientRoom`。空闲或 MTU 不足时可按间隔单独发送 ACK。对于 `ReliableFallback` 连接，服务端始终按间隔发送不可替换的独立 ACK，以免快照被覆盖时丢失确认。
  - **抗队头阻塞的 `WebSocket` 回退（`reelback-ws` 与 `reelback-webtransport-web`）**。服务端使用 `WebSocketConfig::wan_fallback()`（开启快照 Latest-Wins 覆盖槽与 `tcp_send_buffer_bytes: Some(16 * 1024)`，减少内核 `SO_SNDBUF` 中的陈旧快照积压）。`reelback-ws` 默认启用 `tls-native-roots`（零 `CDLA-Permissive-2.0` 默认依赖），可选 `tls-webpki-roots` 或通过 `default-features = false` 裁剪用于纯 `ws://` 与反代场景。企业代理拦截 UDP/QUIC 时，浏览器可从 `WebTransportWebDriver` 回退到 `WebSocketWebDriver`（`WebSocketWebConfig::wan_fallback()`）。两种驱动共享内嵌的 Worker 脚本（`WORKER_SCRIPT_SOURCE`），无需 COOP/COEP 响应头。每次拨号都会创建独立的单会话 Dedicated Worker，重连或回退时不能复用上一次的 Worker 实例。
  - **自动回退、可见性透传与 `AuthRejectReason` 对称闭环**：使用 `FallbackTransportDriver` 串联有序候选传输（Native `UDP -> WebTransport -> WebSocket`，浏览器 `WebTransport -> WebSocket`），并通过 `ClientRoom::notify_visibility` / `take_resync_needed` 向底层活动驱动透传标签页切后台与切回重同步信号。各原生与浏览器驱动均完整保留建连后的 `DisconnectReason::AuthRejected(AuthRejectReason)`（如 `AuthRejectReason::SchemaMismatch`、`AuthRejectReason::DuplicatePeerId` 或 `AuthRejectReason::Custom(u16)`），收到拒绝后立即闭环停止回退和重连。

### 录制并验证回放

```rust
use reelback::prelude::*;
use reelback::core::{ReplayPlayer, ReplayRecorder};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ReplicateEnum)]
#[reelback(crate_path = "::reelback::wire")]
enum Stance { Idle, Sprint, Crouch }

#[derive(Debug, PartialEq, Replicate)]
#[reelback(name = "Loadout", version = 1, crate_path = "::reelback::wire")]
struct Loadout {
    #[reelback(enum_u32, view = "public")]
    stance: Stance,
    #[reelback(bounded_u32(min = 0, max = 99), view = "owner")]
    slots: [u32; 3],
    #[reelback(enum_u32, view = "public")]
    queued_stance: Option<Stance>,
}

fn main() {
    let mut schemas = SchemaTable::new();
    let _comp = schemas.register_replicated::<Loadout>().unwrap();
    let sample = Loadout {
        stance: Stance::Sprint,
        slots: [10, 20, 30],
        queued_stance: Some(Stance::Crouch),
    };
    let mut words = vec![0u32; Loadout::word_count().unwrap()];
    sample.encode_shadow(&mut words).unwrap();
    assert_eq!(Loadout::decode_shadow(&words).unwrap(), sample);

    // Record and validate a portable #![no_std] BLAKE3-authenticated replay (RBRPLY01).
    let mut rec = ReplayRecorder::new(42, 60, schemas.fingerprint().0, 4096).unwrap();
    rec.record_keyframe(0, b"kf0").unwrap();
    rec.record_input(1, 0, [1, 0, 0, 0]).unwrap();
    let bytes = rec.finalize().unwrap();
    let player = ReplayPlayer::from_bytes(&bytes, bytes.len()).unwrap();
    assert_eq!(player.total_records(), 2);
    assert_eq!(player.seek_keyframe_at_or_before(1), Some((0, 0, &b"kf0"[..])));
}
```

## 7. 带宽核算与零堆分配实践

- **按视野裁剪字段（`ViewMask`）**：把仅本地预测所需的速度/技能冷却字段标为 `ViewMask::PREDICTED` 或 `ViewMask::OWNER`，远端围观客户端只收 `ViewMask::PUBLIC` 位置与公开状态，组件载荷带宽立省 30%–50%。
- **字段级比特剖析（`FieldBitStats` 与 `NetDbgBitProfiler`）**。将 `NetDbgBitProfiler` 传给 `ServerRoom::broadcast_tick` 可以统计各组件的实际比特开销。调用 `ComponentSchema::encode_delta` 时，传入 `Some(&mut stats)` 可查看各字段的位数，传入 `None` 则跳过统计。
- **启动预留 + 生成预热实现热帧 0 分配**：直驱 `MtuStateDatagramPacker` 时，启动期调用 `peer.reserve_batch_ring_capacity(64)`、`priority.reserve_scratch(n)`、`packer.reserve_candidates(n)`、`scoped.reserve_scratch(n)`、`StateBatchDecodeScratch::with_capacity(max_words)`，并在实体生成时调用 `priority.warm_entity(entity, comp_id)`（或 `server.warm_peer_priority(session, entity, comp_id)`），即可保证即使在紧 MTU 持续延迟下也维持严格 0 堆分配。

## 8. 常见踩坑与协议契约速查表

| 常见坑 | 典型症状 | Reelback 契约与正确做法 |
| --- | --- | --- |
| **把 ACK 放到 `Lane::ReliableOrdered`** | 突发丢包触发队头阻塞，增量基线长时间停滞 | `InputAck`、`StateAck`、`BaselineMissing` 必须严格走 `Lane::UnreliableFast`，`ServerRoom` 会直接拒收错车道 ACK。 |
| **客户端只存单槽位基线** | 100+ ms 高延迟下多帧共享同一 `base_rev` 的残差被重复叠加 | `ClientRoom` 维护 32 槽按 `rev` 索引的基线环，同 `rev` 视野单调合入，每条记录显式携带 `(base_rev, record_rev)`。 |
| **忽略晚到 Lane 0 包的 `spawn_gen`** | 已销毁实体被延迟 `Full` 复活或污染重入代次 | 每条记录绑定非零 `spawn_gen`；`ClientRoom` 拒绝 `spawn_gen == 0`、未生成或代次不匹配记录且不置位 `StateAck`。 |
| **在 `try_send` 成功前就清零优先级** | 传输层 `WouldBlock` 导致饥饿债务丢失且空耗 `SentBatchRing` | 使用两阶段 `prepare` -> `try_send` -> `commit` / `discard`（`ServerRoom::broadcast_tick` 已内置）。 |
| **在 `wss://` 上固定 `input_redundancy > 1`** | TCP 重传叠加输入冗余包引发拥塞雪崩 | 始终使用 `TransportCapabilities::effective_input_redundancy(desired)`，`ReliableFallback` 自动钳制为 `1`。 |
| **AOI 移出刚体未禁用实时碰撞** | 离场运动刚体在提交前形成隐形“幽灵墙” | 移出时立即入队 `QuarantineTable::quarantine_on_exit` 并关闭物理体碰撞，待 `exit_tick < committed` 再销毁。 |
| **直接调 `mux.disconnect` 而非 `server.disconnect_peer`** | 同一次 `poll()` 批次内已取出的后续包仍可能晋级或交付输入 | 踢人统一调用 `ServerRoom::disconnect_peer(session, reason)`，立刻闭环冻结该 peer。 |
