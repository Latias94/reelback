# 宿主引擎接入最佳实践

> **语言**：[English (docs/host-integration.md)](https://github.com/Latias94/reelback/blob/main/docs/host-integration.md) | **简体中文**

本指南总结了将 Reelback（`reelback`、`reelback-core`、`reelback-wire` 及按需选用的传输/物理 crate）接入自研 Rust 游戏引擎、ECS 调度器、Listen-Server（玩家自建房主机）或 Native + 浏览器 Wasm32 跨端联机栈的工程规范。

## 选择同步模式与预设

在编写宿主胶水代码前，先按房间玩法选择一种主同步模式并使用自带跨字段校验的预设：

| 模式 | 预设入口 | 典型场景 | 权威真相归属 |
| --- | --- | --- | --- |
| **Mode B — 权威状态同步** *(默认推荐)* | `AuthoritativePreset::authoritative_action` | 动作 RPG、射击、物理沙盒、多人合作、2–128 人跨端 | Dedicated 或 Listen-Server 侧 `ServerRoom` + `&ShadowTable`；本地主角预测回滚，远端实体平滑插值。 |
| **Mode A — 确定性回滚** | `ArenaRollbackPreset::try_arena_rollback` | 2–8 人格斗、体育/球类、RTS、跨端比特一致 `baryx` 竞技场 | 共享确定性 `ArenaRoom` / `DeterministicSession` + `InputAck` 补洞 + BLAKE3 累积前缀校验。 |
| **Mode C — 零物理中继共享权威** | `RelayConfig::cooperative` | 低云成本多人合作物理派对游戏（`reelback-relay`） | 轻量无物理 `RoomRelayServer` 仲裁单主控租约、协作者拉力、房间属性、事件与 `TopologyBarrier` 房主迁移。 |

- **默认首选 Mode B，除非玩法明确要求全图比特级确定性**：Mode B 容忍预测窗口之外的微小跨指令集浮点差异，原生支持空间 AOI 裁剪与中途热加入，并可在同一房间内混排“本地预测回滚”与“远端快照插值”。
- **修改预设后务必调用 `validate()?`**：
  - **Mode B（`AuthoritativePreset`）**：调用 `preset.validate()?`，再通过 `preset.server_room_config()` 与 `preset.client_room_config()` 构造房间；校验覆盖 `RollbackConfig`、`ClockDilationConfig`、`DualRadiusInterest`（`exit_radius >= 1.25 * enter_radius`）与 `ReconcileThresholds`。
  - **Mode A（`ArenaRollbackPreset`）**：调用 `preset.validate()?`，再通过 `preset.room_config(tick_duration_us)` 构造房间配置；校验覆盖 `RollbackConfig`、`ClockDilationConfig` 与 `InputDelayConfig`。
  - **Mode C（`RelayConfig::cooperative()`）**：开启 `relay` 特性，构造 `RoomRelayServer` 前先调用 `config.validate()?`。

## 标准固定帧（Fixed-Tick）主循环

严格将 Reelback 划分为三个互不污染的状态空间：

1. **模拟状态（Simulation state）**（宿主世界、ECS、物理、RNG）：只在固定步长（如 `dt = 1/60s`）推进，绝不被有损线缆快照直接覆盖，必须经过显式纠偏策略。
2. **复制影子表（`&ShadowTable`）**：扁平预量化 `[u32]` 记录，每个脏实体只量化一次，跨所有客户端只读共享。
3. **表现状态（`ClientPresentation`、`SampleHistory<T>`、`PresentationSmoother`）**：仅在可变帧率渲染阶段推进，严禁反向回流进模拟输入。

```text
权威服务端 / Listen-Server 房主（固定模拟帧 T）：
  1. room.poll(now, budget, &mut server_events)
     - 接纳新连接（初始处于 PeerStage::Loading，绝不下发实体或快照）
     - 收到 ClientInGame 后校验统一 ProtocolManifest 指纹 -> 晋级 PeerStage::InGame
     - 消费 ClientInputReceived、AppMessageReceived（自定义 RPC / Bulk）、
       Lane::UnreliableFast ACK 与 Lane::ReliableOrdered ScopeAck
     - 异常或作弊连接立刻调用 room.disconnect_peer(session, reason) 闭环冻结并断连
  2. 推进权威玩法与物理世界模拟（第 T 帧）
  3. 导出本帧脏组件写入共享 ShadowTable：
     - 类型安全：room.upsert_replicated(entity, actor, CompletedTick(T), &comp, is_sleeping)?
     - 底层字数组：room.upsert_component(entity, comp_id, CompletedTick(T), &words, is_sleeping)?
     - 销毁实体：room.despawn_entity(entity)
  4. 按需通过 send_app_message / send_typed_app_message 发送游戏 RPC（ReliableOrdered /
     ReliableOrderedGameplay / ReliableUnordered）或热加入检查点（Lane::ReliableBulk）
  5. room.broadcast_tick(CompletedTick(T), now, |session, peer, visible, candidates| { ... }, &mut telemetry)?
     - 按轮转游标对账 ScopedEntities（严格按 max_reliable_message 切片下发 Spawn/Despawn）
     - 按优先级累加器、动态路径 MTU 与出口令牌桶装箱不可靠状态增量
     - 仅当传输层 try_send 成功时才提交 SentBatchRing 并清零已发实体的等待债务

客户端（本地房主 Player 0 或远端 Native / Wasm32 客户端）：
  1. client.poll_with(now, budget, |ev| { ... })   // 或缓冲式 client.poll(...)
     - 收到 Connected -> 加载关卡资源 -> 调用 client.signal_in_game()?
     - 收到 InGameConfirmed（进入 PeerStage::InGame）后再发送输入与应用消息
     - 处理 AppMessageReceived（可靠 RPC / Lane::ReliableBulk 热加入检查点）
     - 处理 EntitySpawned / EntityDespawned（严格保证 Spawn 先于 ComponentUpdated）
     - 收到 ComponentUpdated { entity, component, words, view, tick, .. }：
       - 局部视野解包（推荐）：if let Some(res) = ev.apply_component(actor, &mut comp) { res? }
       - 或按模式绑定投影：    if let Some(proj) = ev.projection() { proj.apply(actor, &mut target)?; }
       - 本地预测实体 -> 交给 PredictedClientRoom / AuthoritativeSession
       - 远端实体     -> 推入 InterpTransformSample 至 presentation.interpolation_mut()
  2. 调用 client.update_clock_dilation(local_tick, tick_dt_us) 获取 ±2% 平滑追帧倍率（permille）
  3. 采集本地输入 -> client.send_input(CompletedTick(tick), &encoded_input)?
  4. 定期探测往返延迟 -> client.send_clock_ping(now)?
  5. 渲染阶段（可变帧率，仅表现空间）：
     - 用 presentation.advance_from_room(&client, dt_us, tick_duration_us) 推进 RenderTime
     - 查询 presentation.interpolation().sample(entity, render_time, dt_secs)
       （或 presentation.sample_interpolated_batch(...) / 泛型 SampleHistory<T>）
     - 对预测实体执行 presentation.smoother_mut(entity).step_visual(render_dt, vel) 衰减视觉纠偏残差
```

- **严守 `Loading -> Entering -> InGame` 就绪栅栏**：切勿绕过 `signal_in_game()`。在客户端完成资源加载并通过 `ProtocolManifest` 校验前，`ServerRoom` 不会发送任何 Spawn、快照或应用消息；协议不匹配的客户端会被立即冻结并以 `DisconnectReason::AuthRejected(AuthRejectReason::SchemaMismatch)` 断开。
- **突发多包优先用 `ClientRoom::poll_with` 零拷贝消费**：`poll_with` 在轮询回调内直接借用 `ClientEventRef::ComponentUpdated { words, .. }` 切片，零堆分配且彻底避免同批次超过 32 槽基线环覆写或销毁重置竞态；使用缓冲式 `client.poll(...)` 时，务必把同一事件的 `words` 与 `tick` 配对消费。

## 类型安全组件、同构 Listen-Server 与应用 RPC

- **派生零 panic 编解码**：`#[derive(Replicate)]` 与 `#[derive(ReplicateEnum)]` 生成 `#![no_std]` 的 `ComponentSchema` 与 `ReplicateShadow` 实现，原生支持量化向量（`dyadic_vec2/3`、`fixed_vec2/3`、`quat`）、`#[reelback(skip)]`（可选 `default = "..."`）、带 BLAKE3 变体名/顺序指纹的枚举（`#[reelback(enum_u32)]`），以及任意标量字段编解码器上的定长数组 `[T; N]`（`1..=64`）与 `Option<T>`。
- **保留 `TypedComponent<T>` 句柄**：`let actor = schemas.register_replicated::<T>()?;` 可直接传给 `upsert_replicated`、`PriorityCandidate::typed`、`ev.apply_component`、`decode_latest_replicated` 与 `apply_replicated_at_rev`。需要按需局部投影时用 `ComponentProjection::from_schema`，并用 `ProtocolManifest` 将组件、玩法事件与生成布局统一纳入就绪指纹。
- **用 `TransportMux` 统一本地房主与远端玩家**：在同一房间内同时挂载 `InMemoryServerDriver`（房主 Player 0）与 Native QUIC、UDP、WebRTC、WebSocket 或 Steam SDR 驱动；`mux.mount(driver) -> DriverKey<D>` 保留强类型 `driver` / `driver_mut` 访问与 `register_outbound_session_for`。发送原始字节走 `send_app_message` / `broadcast_app_message`，发送类型化 `AppMessage` 走 `send_typed_app_message` / `broadcast_typed_app_message`。

下例用闭包 `AuthHook` 接纳一名本地房主；上线时应校验会话令牌并为每个连接分配唯一 `PeerId`，多角色场景先按 `EntityKey` 路由事件再调用 `ev.apply_component`：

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

    // 1. Mount InMemoryServerDriver for Host Player 0 (add QUIC/UDP/WebRTC/WS/Steam alongside).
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

## Mode B 状态复制、兴趣域、预测与表现层

- **紧凑 `0x54` 批次与 `0x4A` 冗余输入**：`ServerRoom` 为每个 peer 的可见实体分配 18 位 `SessionEntitySlot`（`0x54` 头部第 23 位仅为无槽位记录选择内联 20 字节实体键与生成代次）。`ClientRoom::send_input` 始终以 `WIRE_TAG_CLIENT_INPUT_BUNDLE`（`0x4A`，单条输入亦然，`ReliableFallback` 自动钳制冗余度为 `1`）发送给服务端 `PeerInputBuffer`，自动驱动 `ClockDilationController` 与 `ClientPresentation::advance_from_room`。
- **结构元数据、AOI 依赖闭包与距离分档频控**：
  - 通过 `EntityMetaTable` 或 `ReplicationWorld` 登记父子挂接（`set_entity_parent`）、原子装箱与提交单元（`set_packing_group` / `set_apply_group`，使用 `PackingGroupId` 与 `ApplyGroupId`）以及 `FieldKind::EntityRef` 引用（按每个 peer 的 `ViewMask` 执行 8 跳防环 BFS，绝不将 `OWNER` 引用泄漏给 `PUBLIC` 旁观者）。
  - 用 `#![no_std]` `SpatialGridInterest`（`SpatialGridConfig`、`SpatialPos`）搭配 `ServerRoom::broadcast_tick_with_interest` 与 `DistanceSendRatePolicy`（或 `EntityMetaTable::set_entity_min_send_interval` 配合单端 `PriorityAccumulator::set_min_send_interval` 覆盖）按距离对远端实体灵活降频。
  - 开启零第三方依赖的 `parallel` 特性（`ServerRoomConfig::parallel_peer_threshold` / `parallel_max_threads`），即可用多核线程池并行打包（含 panic 隔离），且保证并行与串行输出比特完全一致。
- **确认切片与客户端预测**：
  - 先用 `EntityMetaTable::set_entity_scope` 划分结构域，再组合 `ServerRoom::bump_scope_epoch`、`prepare_confirmation_cut` / `drive_confirmation_cut` 与 `CutAssembler`、`ClientRoomEvent::ConfirmationCutReady`、`ClientRoom::rewind_confirmation_cuts` 组装有界（`1..=64` 分片）的整帧确认切面（用 `ConfirmationCutEntry::apply` 保留不可见字段）。
  - 用 `PredictedClientRoom` / `PredictedEntityController` 管理预测生成与纠偏。调用 `AuthoritativeSession::execute_authoritative_reconcile` 时显式选择 `EffectReconcile::{Keep, ClearTick, Custom}`，通过 `RollbackBackend::Effect` 定义副作用类型，并在步进回调内用 `StepContext::pass()` 区分 `SimulationPass::Live` 与 `SimulationPass::Replay`。
- **大世界坐标与防瞬移拉丝的 `f64` 插值**：
  - 世界坐标统一使用 `FieldKind::DyadicI64`（`DyadicAxisConfig`）：`Full` 编码半开区间 `(cell, local)` 彻底消除跨格跳变，`StateEncoding::Delta` 跨网格边界发送无包裹 `dq: i64` 残差。
  - 远端插值独立托管在 `ClientPresentation`（`sample_interpolated_batch`）或泛型 `SampleHistory<T>`（`Interpolatable`），全程运行在 `f64` 世界空间并带精确 `u64` tick 定位与最短路径四元数 NLERP。传送或复活时递增 `InterpTransformSample::teleport_epoch` 并配置 `InterpConfig::max_smoothing_distance_m` 作为空间截断兜底（`output.snapped == true`）：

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

## 事务式回滚、预测音画与三级物理适配

按宿主引擎自身能力实现对应层级 Trait 即可：

| 层级 | 需要实现的 Trait | 解锁能力 | 典型宿主 |
| --- | --- | --- | --- |
| **Tier 1** | `ReplicateShadow` | Mode B `PredictiveInterpolate`、`&ShadowTable` 比特压缩、Mode C 共享中继 | 任意 ECS、SlotMap、场景树、纯运动学服务端 |
| **Tier 2** | + `RollbackBackend` | 完整事务性 `DeterministicSession` / `AuthoritativeSession`（环外 `pre_plan_rescue`、`AbortDisposition`、`Poisoned` 故障闭环） | Jolt（`StateRecorder`）、Box2D v3、Rapier、自研确定性步进器 |
| **Tier 3** | + `NonDestructiveReconcile`、`PortableCheckpoint`、`DeterminismDiagnostics` | 零唤醒休眠堆叠纠偏、中途热加入检查点（`BARYXWLD v1`）、6 阶段分歧二分诊断 | 官方 `reelback-baryx`（`baryx 0.7.0` + `verim 0.4.3`，`BaryxAdapter<Dim>` / `BaryxHost<Dim, D, E>` / `BaryxBackendRef`） |

- **外部 `TelemetrySink` 生命周期钩子**：`DeterministicSession`、`AuthoritativeSession`（含同步推进前沿的 `confirm_authoritative_reconciled` 与 `set_required_scopes`）、`ArenaRoom`、`PredictedClientRoom` 与 `SpectatorSession` 在每次宿主世界变更前后都会按严格配对契约触发 `TelemetrySink::on_transaction_begin(RollbackTransaction)` ->（`on_transaction_committed(RollbackCommit)` 或 `on_transaction_aborted(txn, disposition)`），并在 `on_transaction_committed` 之后单调触发 `on_frontier_committed(CompletedTick)`。未触碰宿主前的干净拒收绝不触发 `begin`/`aborted`，且 `RollbackTransaction::TemporaryCheckpointExport` 可让外部观察者忽略临时检查点回退。将钩子留在外部 `TelemetrySink` 上可使 `RollbackBackend` 与 `BaryxSimDriver` 保持 100% 纯确定性。同时务必实现 `recycle_slot` 复用预分配槽位，保持热态 CoW 0 堆分配。
- **零延迟预测音效与特效（`SpeculativeEffectReconciler`）**：将 `StepContext::emit` 与 `#![no_std]` `SpeculativeEffectReconciler` 搭配，把回滚前后的预测副作用 Diff 为最小 `Predicted` / `Replaced` / `Canceled` / `Confirmed { was_predicted }` 事件流（`Canceled` 必先于 `Predicted` 下发以便有界声道/特效池先回收槽位；`was_predicted == true` 时保持在播声道不重复触发）：
  - 仅存在唯一表现层消费者（无需单独处理确认态玩法后果）：调用 `sync_and_prune_effects`。
  - 存在多消费者或还需处理不可逆玩法后果：务必**先**对所有呈现器调用只读的 `sync_speculative_effects`，**最后**统一调用 `drain_confirmed_effects`（或 `prune_confirmed_effects`），避免提前裁剪触发 `EffectSyncError::AlreadyDrained`。
  - Mode A `ArenaRoom` 暴露只读 `room.session()` 与 `room.drain_confirmed_effects()`，应先调 `room.session().sync_speculative_effects(...)`，再调 `room.drain_confirmed_effects()`。
- **三级 `baryx 0.7.0` + `verim 0.4.3` 最佳实践（`reelback-baryx`）**：
  - `reelback-baryx` 在顶层重导出了所需的核心集成类型与 Trait。独立持有物理世界时使用 `BaryxHost<Dim, D, E>`（`BaryxHost2d` / `BaryxHost3d`）；ECS 独立管理世界/驱动/扩展资源时使用 `BaryxAdapter<Dim>` + `adapter.bind_backend(&mut world, &driver, &mut extra)`（`BaryxBackendRef`）。
  - 修改刚体前先用 `classify_reconcile_zone(&ReconcileSample { .. }, &host.reconcile_thresholds())` 分类误差。`ReconcileThresholds::default()` 保留微小死区（`0.005 m`、`0.01 rad`、`0.02 m/s`、`0.02 rad/s`），并将硬回滚阈值上限与 `baryx::ReconcilePolicy::default()` 对齐为 `0.1 m / 0.1 rad`，且在 `authoritative_sleeping != local_sleeping` 时绝不返回 `SkipNoOp`。
  - 2D 与 3D 对称直连原生 `OverThresholdAction::RejectWithoutMutation`、`reconcile_body_state_with_sleep`、`reconcile_vehicle_with_tolerance`、`validate_rollback_capacity`、不可失败 O(1) `set_determinism_log_enabled`、可复用 `SyncTransactionScratch2d`/`3d`（`TransactionError`）、对称 `reserve_capacity_parity`、事务性 `unbind_replicated_body` / `rebind_replicated_body`、原子 `destroy_bodies_batch` 隔离回收、每步严格 `+1` `step_index` 校验、折入 `adapter_metadata_digest()` 的 `state_digest()`（纯物理摘要走 `world_state_digest()`），以及 2D/3D `LagCompRing2d` / `LagCompRing3d`。
  - 实现 `PortableState<Dim>` 时利用传入的 `&Dim::World` 在 `decode_checkpoint` 事务内原子重绑世界内约束句柄（如 `VehicleController3d::rebind`）。虚拟角色建议在 `RollbackState` 使用强类型零分配 `CharacterSnapshot2d`/`CharacterSnapshot3d`，在 `PortableState` 使用 `encode_binary_state`/`decode_binary_state`。
- **Mode A `ArenaRoom`、统一 `StepContext` 取证与在线 16 路失步二分**：
  - `ArenaRoom<D, S, I, E = (), P = RepeatLastInputPredictor, T = NoopTelemetrySink>` 整合 `DeterministicSession` + `TransportDriver` + 时间线隔离 `InputAck` + 带 `basis_token` 的 `WIRE_TAG_ARENA_DIGEST` 比对 + 六车道 `send_app_message` / `AppMessageReceived` + 可插拔 `ArenaRoom::with_telemetry` + `export_portable_checkpoint` / `resume_from_checkpoint`。
  - 大世界 `4 MiB` `RBBX` 检查点可通过 `#![no_std]` `BulkTransferManager` / `BulkChunkSender` / `BulkReassembler`（`BulkSenderConfig::from_payload_limits` / `BulkReassemblerConfig::from_payload_limits`）平滑跨过较低的传输单消息上限（如 `reelback-udp` 默认的 `256 KiB`）。
  - 通过 `RollbackConfig::digest_interval` 选择逐帧（`1`）、抽样（`8`）或关闭（`None`）。在 `RollbackBackend::step` 中检查 `ctx.wants_stage_digests()` 并调用 `StepContext::record_stage_digest` / `record_stage_entries`。注意 Baryx 确定性日志**默认关闭**，务必在 `BaryxSimDriver::step_world` 调用 `world.step(dt)` 前使用不可失败 O(1) 开关 `step.world_mut().set_determinism_log_enabled(ctx.wants_stage_digests())`（或启动时调用 `host.set_determinism_log_enabled(true)`）；开启后 `BaryxHost`/`BaryxBackendRef` 会自动写入 6 个物理阶段摘要，并可与宿主玩法阶段 `6..16` 无缝组合。
  - 已结算阶段摘要自动归档到紧凑 `Copy` 的 `SettledRollupCheckpoint`（默认步长 `64`、容量 `1024`，覆盖 65,536 帧，可通过 `set_forensics_rollup_config` 调整）与顺序敏感 XOR 分阶段累计器（支持亚毫秒级 `locate_rollup_divergence`，配合 `current_rollup()` 闭合尾窗）。开启 `ArenaRoomConfig::enable_online_desync_bisection`（默认 `true`）后，相邻确认帧匹配时可零 RTT 证明 `DesyncReport::first_divergent_tick`，遇抽样或丢包时即使进入 `DesyncPolicy::Halt` / `TriggerResync` 仍能以有界 16 路在线二分收敛并触发 `ArenaRoomEvent::DesyncLocalized`。

### 录制并验证回放

使用 `ReplayRecorder` / `ReplayPlayer`（`RBRPLY01`）、`ReplaySegment` 与 `SpectatorSession` 实现零拷贝 `#![no_std]` BLAKE3 录像、关键帧跳转与直播/录播观战：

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

## Mode C 协作中继、跨端传输与公网调优

- **Mode C 协作中继（`reelback-relay`）**：`RoomRelayServer` + `RelayClient<D>`（通过 `RelayConfig::cooperative()` 配置）提供 `AuthorityPolicy` 单主控与接触岛租约（`LeaseDecisionOutcome`）、房间/实体键值属性（`PropertyScope`）、定向玩法事件（`RelayEventTarget`）、`despawn_entity` / `EntityDespawned` 墓碑回收、公平轮转分页快照同步（`InitialStateReady` / `latest_state`），以及在原子 `TopologyBarrier` 房主迁移期间保护写入的 `local_peer_id` / `has_state_authority` / `AuthorityStatus`。
- **按平台选用隔离的六车道传输（零双层 ARQ）**：
  - **`reelback-udp`**：`#![no_std]` Sans-IO Noise-NKpsk 前向保密 ChaCha20-Poly1305 + BLAKE3 抗放大 Cookie + 4 路独立选择性 ARQ 可靠窗口 + GNS 1-MTU 平滑 + 延迟/丢包/ALR 拥塞控制（`CongestionConfig`）+ RFC 8899 黑洞 PMTU 降级（`1200 -> 1024 -> 576`）；开启 `std` 提供零 `tokio` 的非阻塞 `UdpServerDriver`/`UdpClientDriver`/`UdpSocketBridge::from_socket`。
  - **`reelback-webtransport-native`**（复用 **`reelback-driver-tokio`**）：原生 QUIC/WebTransport，固定 `2..=4` 多路流池（`Ordered`、`Gameplay`、`Unordered`、`Bulk`）、10–13 天自签证书 `SelfSignedIdentity` 与 HTTP `/cert-hash` `CertBootstrapServer`。
  - **`reelback-webtransport-web`**：`#![no_std]` Wasm32 `WebTransportWebDriver` + `WebSocketWebDriver`，共享零 COOP/COEP 内嵌 Dedicated Worker（`WORKER_SCRIPT_SOURCE`；每次拨号或回退必须创建新驱动与独立 Worker，严禁复用）。
  - **`reelback-ws`**（复用 **`reelback-driver-tokio`**）：原生 `ws://`/`wss://` `ReliableFallback`，使用 `WebSocketConfig::wan_fallback()`（Latest-Wins 覆盖 `UnreliableLatest` + `tcp_send_buffer_bytes: Some(16 * 1024)`）；`WebSocketClientDriver::connect` 要求显式传入编译期受检的 `WebSocketTlsConfig`（默认 `native-roots` 零 `CDLA-Permissive-2.0`、可选 `webpki-roots`、独立 `tls` 传入 `Custom`，或 `default-features = false` 仅开放 `Plaintext` / 反代服务端）。
  - **`reelback-webrtc`**（基于 `str0m`、零 `tokio`、6 条 SCTP 数据通道）与 **`reelback-steam`**（`#![no_std]` Valve GNS / `SteamworksGnsBackend<S>`）。
  - **非阻塞服务端鉴权**：全部服务端驱动均同时支持同步 `AuthHook` 与两阶段异步延迟鉴权（`ServerTransport::{poll_auth_requests, complete_auth}`），查库或验票绝不阻塞固定模拟帧。
- **自动回退、可见性透传与公网出口预算**：
  - 使用 `FallbackTransportDriver` 串联有序 `ClientTransport` 候选（Native `UDP -> WebTransport -> WebSocket`，浏览器 `WebTransport -> WebSocket`）。通过 `ClientRoom::notify_visibility` / `take_resync_needed`（或 `RelayClient`）透传标签页可见性与切回重同步信号，`FallbackTransportDriver` 会直接转发并在切路过渡期间锁存未消费的重同步标记。全部原生与浏览器驱动均对称保留 `DisconnectReason::AuthRejected(AuthRejectReason)`（`SchemaMismatch`、`DuplicatePeer`、`ProtocolMismatch`、`Custom(u16)`），收到拒绝后立即闭环停止回退。
  - 公网房间使用 `ServerRoomConfig::wan_tuned(EgressBudgetConfig::cloud_wan(max_bps).with_packet_overhead(64))`。每个连接按房间公平份额、单端上限与拥塞估算中的最低值补充令牌，ACK、可靠消息与确认切片共享同一预算（关键记录与其原子组最多预借一个 MTU；令牌恢复后确认切片从首个未发送分片续传）。`InputAckPolicy::PiggybackOnState` 将 36 字节 Mode B `ServerInputAck`（`SERVER_INPUT_ACK_BYTES`）与 `StateBatch` 合并为一个 `Lane::UnreliableFast` `0x55` 数据报（需部署同版本两端；`ReliableFallback` 连接始终走不可替换的独立 ACK）。
- **二进制抓包与实时 NetDbg（`reelback-trace`）**：通过 `#![no_std]` `TraceRecorder` / `TraceReader` 录制带 BLAKE3 校验尾的 `RBTRC01` 抓包（支持 JSON 导出与多端时间线合并），用 `TraceSseServer`（`/stream`、`/snapshot`、`/trace.json`、`/trace.rbtrace`、`/health`）实时推流，并在 `/reelback/zh-cn/showcase/netdbg/` 排查 6 条对齐时序轨道。

## 带宽核算与零堆分配实践

- **按视野裁剪字段（`ViewMask`）**：将仅用于本地预测的速度/冷却字段标为 `ViewMask::PREDICTED` 或 `ViewMask::OWNER`，远端旁观客户端只收 `ViewMask::PUBLIC` 字段，通常可节省 30%–50% 旁观带宽。
- **字段级比特剖析（`FieldBitStats` 与 `NetDbgBitProfiler`）**：把 `NetDbgBitProfiler` 传给 `ServerRoom::broadcast_tick` 被动统计各组件比特消耗；调用 `ComponentSchema::encode_delta` 时传入 `Some(&mut stats)` 精确查看单字段位数（传 `None` 跳过统计）。
- **启动预留 + 生成预热实现热帧 0 分配**：直驱 `MtuStateDatagramPacker` 时，启动期调用 `peer.reserve_batch_ring_capacity(64)`、`packer.reserve_candidates(n)`、`packer.reserve_mtu(mtu)`、`scoped.reserve_scratch(n)` 与 `StateBatchDecodeScratch::with_capacity(max_words)`，并在实体生成时调用 `priority.warm_entity(entity, comp_id)`（或 `server.warm_peer_priority(session, entity, comp_id)`），即使在紧 MTU 持续延迟下也维持严格 0 堆分配。

## 常见踩坑与协议契约速查表

| 常见坑 | 典型症状 | Reelback 契约与正确做法 |
| --- | --- | --- |
| **把 ACK 放到 `Lane::ReliableOrdered`** | 突发丢包触发队头阻塞，增量基线长时间停滞 | `InputAck`、`StateAck`、`BaselineMissing` 与 `0x55` 必须严格走 `Lane::UnreliableFast`，`ServerRoom` 会直接拒收错车道 ACK。 |
| **客户端只存单槽位基线** | 100+ ms 高延迟下多帧共享同一 `base_rev` 的残差被重复叠加 | `ClientRoom` 维护 32 槽按 `rev` 索引的基线环，同 `rev` 视野单调合入，每条记录显式携带 `(base_rev, record_rev)`。 |
| **忽略晚到不可靠状态包的 `spawn_gen`** | `UnreliableLatest`/`UnreliableFast` 上的延迟 `Full` 包复活已销毁实体 | 每条记录绑定非零 `spawn_gen`；`ClientRoom` 拒绝 `0`、未生成或代次不匹配记录且不置位 `StateAck::applied_mask`。 |
| **在 `try_send` 成功前就清零优先级** | 传输层 `WouldBlock` 导致饥饿债务丢失且空耗 `SentBatchRing` | 始终使用两阶段 `prepare` -> `try_send` -> `commit` / `discard`（`ServerRoom::broadcast_tick` 已内置）。 |
| **在 `wss://` 上固定 `input_redundancy > 1`** | TCP 重传叠加输入冗余包引发拥塞雪崩 | 始终调用 `TransportCapabilities::effective_input_redundancy(desired)`，`ReliableFallback` 自动钳制为 `1`。 |
| **AOI 移出刚体未禁用实时碰撞** | 离场运动刚体在提交前形成隐形“幽灵墙” | 移出时立即入队 `QuarantineTable::quarantine_on_exit` 并关闭碰撞，待 `exit_tick < committed` 再执行原子批销毁。 |
| **直接调 `mux.disconnect` 而非 `server.disconnect_peer`** | 同一次 `poll()` 批次内已取出的后续包仍可能晋级或交付输入 | 踢人统一调用 `ServerRoom::disconnect_peer(session, reason)`，立刻闭环冻结该 peer。 |
| **提前裁剪确认态特效，或未打开 Baryx 确定性日志** | 呈现器遇到 `EffectSyncError::AlreadyDrained` 或漏收 `Confirmed`；阶段取证摘要为空 | 先对所有呈现器调 `sync_speculative_effects` 再调 `drain_confirmed_effects` / `prune_confirmed_effects`；在 `world.step(dt)` 前调 `step.world_mut().set_determinism_log_enabled(ctx.wants_stage_digests())`。 |
