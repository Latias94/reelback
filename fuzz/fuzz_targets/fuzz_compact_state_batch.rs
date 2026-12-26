#![no_main]

use libfuzzer_sys::fuzz_target;
use reelback_core::{
    CompletedTick, DecodedRecordAction, EntityKey, NetworkEntityId, RecordApplyOutcome,
    SessionEntitySlot, StateBatchDecodeScratch, StateBatchSink,
    decode_compact_state_batch_datagram, decode_state_batch_datagram,
};
use reelback_wire::{
    BudgetTracker, ComponentId, ComponentSchema, DecodeBudget, DyadicAxisConfig, FieldDesc,
    FieldKind, SchemaTable, ViewMask,
};

const POS_AXIS: DyadicAxisConfig = DyadicAxisConfig {
    frac_bits: 10,
    cell_bits: 18,
    cell_min: -512,
    cell_max: 511,
};

static FIELDS: [FieldDesc; 4] = [
    FieldDesc::new("px", FieldKind::DyadicI64(POS_AXIS))
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(12),
    FieldDesc::new("vx", FieldKind::UnitI16)
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(7),
    FieldDesc::new("hp", FieldKind::BoundedU32 { min: 0, max: 1023 })
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(4),
    FieldDesc::new("flags", FieldKind::BoundedU32 { min: 0, max: 255 }).with_view(ViewMask::PUBLIC),
];

struct FuzzSink {
    word_count: usize,
    invocations: usize,
}

impl StateBatchSink for FuzzSink {
    fn load_baseline(
        &mut self,
        _entity: EntityKey,
        _component: ComponentId,
        _base_rev: u64,
        out_words: &mut Vec<u32>,
    ) -> bool {
        out_words.clear();
        out_words.resize(self.word_count, 0);
        true
    }

    fn on_record(
        &mut self,
        _batch_id: u32,
        _entity: EntityKey,
        _spawn_gen: u64,
        _component: ComponentId,
        _record_rev: u64,
        _view: ViewMask,
        _tick: CompletedTick,
        _action: DecodedRecordAction,
        _decoded_words: &[u32],
    ) -> RecordApplyOutcome {
        self.invocations += 1;
        RecordApplyOutcome::Applied
    }
}

fuzz_target!(|data: &[u8]| {
    let schema = ComponentSchema::new("FuzzBatch", 1, &FIELDS).unwrap();
    let word_count = schema.word_count();
    let mut schemas = SchemaTable::new();
    schemas.register(schema).unwrap();

    let mut scratch = StateBatchDecodeScratch::with_capacity(word_count);
    let mut sink = FuzzSink {
        word_count,
        invocations: 0,
    };
    let mut budget = BudgetTracker::new(DecodeBudget::default());

    let res_compact = decode_compact_state_batch_datagram(
        &schemas,
        data,
        &mut budget,
        &mut scratch,
        |slot: SessionEntitySlot| {
            let id = u64::from(slot.slot()) + 1;
            NetworkEntityId::new(id).map(|nid| (EntityKey::new(nid, 0), 1))
        },
        &mut sink,
    );
    if res_compact.is_err() {
        assert_eq!(
            sink.invocations, 0,
            "compact batch decode must be atomic on error"
        );
    }

    let mut sink2 = FuzzSink {
        word_count,
        invocations: 0,
    };
    let mut budget2 = BudgetTracker::new(DecodeBudget::default());
    let res_full =
        decode_state_batch_datagram(&schemas, data, &mut budget2, &mut scratch, &mut sink2);
    if res_full.is_err() {
        assert_eq!(
            sink2.invocations, 0,
            "full batch decode must be atomic on error"
        );
    }
});
