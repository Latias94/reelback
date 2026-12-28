//! M4 Oracle & Regression Tests — `PriorityAccumulator`, `MtuStateDatagramPacker`,
//! `ScopedEntities`, `SnapshotInterpolationBuffer`, `InMemoryTransport`,
//! `FieldBitStats`/`NetDbgBitProfiler`, and `ServerRoom`/`ClientRoom` session runtime.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use reelback_core::{
    AuthHook, ClientRoom, ClientRoomConfig, ClientRoomEvent, CompletedTick,
    DUPLICATE_PEER_DISCONNECT_CODE, DecodedRecordAction, DisconnectReason, EntityKey,
    FastAckMessage, InMemoryConfig, InMemoryConnector, InMemoryServerDriver, InterpConfig,
    InterpTransformSample, Lane, MtuStateDatagramPacker, NetDbgBitProfiler, NetDbgComponentStats,
    NetworkEntityId, NoopTelemetrySink, OutboundMessage, PayloadLimits, PeerId,
    PeerReplicationState, PeerStage, PollBudget, PriorityAccumulator, PriorityCandidate,
    RecordApplyOutcome, ReplicationError, SCHEMA_MISMATCH_DISCONNECT_CODE, ScopeLifecycleCmd,
    ScopedEntities, ScopedEntityPhase, SendError, SequentialAuthHook, ServerRoom, ServerRoomConfig,
    ServerRoomEvent, SessionId, ShadowTable, SmoothingAction, SnapshotInterpolationBuffer,
    StateBatchDecodeScratch, StateBatchSink, Timestamp, TransportDriver, TransportEvent,
    TransportMux, WIRE_TAG_CLIENT_IN_GAME, WIRE_TAG_CLIENT_INPUT, WIRE_TAG_FAST_ACK,
    WIRE_TAG_SCOPE_LIFECYCLE, WIRE_TAG_STATE_BATCH, compute_base_relevance,
    decode_state_batch_datagram,
};
use reelback_wire::{
    BitWriter, BudgetTracker, ComponentId, ComponentSchema, DecodeBudget, DecodeError,
    DyadicAxisConfig, EncodeError, FieldBitStats, FieldDesc, FieldKind, SchemaTable, StateEncoding,
    ViewMask, encode_component_delta, encode_component_delta_profiled, encode_component_full,
    encode_component_full_profiled, q_abs_from_f64,
};

pub(crate) const POS_AXIS: DyadicAxisConfig = DyadicAxisConfig {
    frac_bits: 10,
    cell_bits: 18,
    cell_min: -512,
    cell_max: 511,
};

pub(crate) static TRANSFORM_FIELDS: [FieldDesc; 6] = [
    FieldDesc::new("px", FieldKind::DyadicI64(POS_AXIS))
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(12),
    FieldDesc::new("py", FieldKind::DyadicI64(POS_AXIS))
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(12),
    FieldDesc::new("pz", FieldKind::DyadicI64(POS_AXIS))
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(12),
    FieldDesc::new("hp", FieldKind::BoundedU32 { min: 0, max: 1023 })
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(4),
    FieldDesc::new("ammo", FieldKind::BoundedU32 { min: 0, max: 255 }).with_view(ViewMask::OWNER),
    FieldDesc::new("stamina", FieldKind::BoundedU32 { min: 0, max: 255 })
        .with_view(ViewMask::PREDICTED),
];

pub(crate) static ALT_FIELDS: [FieldDesc; 2] = [
    FieldDesc::new("score", FieldKind::BoundedU32 { min: 0, max: 65535 })
        .with_view(ViewMask::PUBLIC),
    FieldDesc::new("alive", FieldKind::Bool).with_view(ViewMask::PUBLIC),
];

pub(crate) fn make_schema_table() -> (SchemaTable, ComponentId) {
    let schema = ComponentSchema::new("M4Transform", 1, &TRANSFORM_FIELDS).unwrap();
    let id = schema.id();
    let mut table = SchemaTable::new();
    table.register(schema).unwrap();
    (table, id)
}

pub(crate) fn pack_words_full(pos_m: [f64; 3], hp: u32, ammo: u32, stamina: u32) -> [u32; 9] {
    let p0 = q_abs_from_f64(pos_m[0], POS_AXIS.frac_bits).unwrap() as u64;
    let p1 = q_abs_from_f64(pos_m[1], POS_AXIS.frac_bits).unwrap() as u64;
    let p2 = q_abs_from_f64(pos_m[2], POS_AXIS.frac_bits).unwrap() as u64;
    [
        p0 as u32,
        (p0 >> 32) as u32,
        p1 as u32,
        (p1 >> 32) as u32,
        p2 as u32,
        (p2 >> 32) as u32,
        hp,
        ammo,
        stamina,
    ]
}

pub(crate) fn pack_words(pos_m: [f64; 3], hp: u32, ammo: u32) -> [u32; 9] {
    pack_words_full(pos_m, hp, ammo, 50)
}

pub(crate) fn entity(id: u64, inc: u32) -> EntityKey {
    EntityKey::new(NetworkEntityId::new(id).unwrap(), inc)
}

#[derive(Default)]
pub(crate) struct TestDecodeSink {
    pub(crate) baselines: BTreeMap<(EntityKey, ComponentId, u64), Vec<u32>>,
    pub(crate) applied: Vec<(EntityKey, StateEncoding)>,
    pub(crate) missing: Vec<EntityKey>,
    pub(crate) reject_entities: Vec<EntityKey>,
}

impl StateBatchSink for TestDecodeSink {
    fn load_baseline(
        &mut self,
        entity: EntityKey,
        component: ComponentId,
        base_rev: u64,
        out_words: &mut Vec<u32>,
    ) -> bool {
        if let Some(words) = self.baselines.get(&(entity, component, base_rev)) {
            out_words.clear();
            out_words.extend_from_slice(words);
            true
        } else {
            false
        }
    }

    fn on_record(
        &mut self,
        _batch_id: u32,
        entity: EntityKey,
        _spawn_gen: u64,
        component: ComponentId,
        record_rev: u64,
        _view: ViewMask,
        _tick: CompletedTick,
        action: DecodedRecordAction,
        decoded_words: &[u32],
    ) -> RecordApplyOutcome {
        if self.reject_entities.contains(&entity) {
            return RecordApplyOutcome::Rejected;
        }
        match action {
            DecodedRecordAction::Applied(enc) => {
                let slot = self
                    .baselines
                    .entry((entity, component, record_rev))
                    .or_default();
                slot.clear();
                slot.extend_from_slice(decoded_words);
                self.applied.push((entity, enc));
                RecordApplyOutcome::Applied
            }
            DecodedRecordAction::MissingBaseline => {
                self.missing.push(entity);
                RecordApplyOutcome::Rejected
            }
        }
    }
}

mod baseline_fuzz;
mod bulk;
mod egress_budget;
mod host_ergonomics_m5;
#[cfg(feature = "parallel")]
mod parallel_packing;
mod priority_packing;
mod room_lifecycle;
mod spatial_rates;
mod typed_api;
