#![no_main]

use libfuzzer_sys::fuzz_target;
use reelback_core::FastAckMessage;
use reelback_wire::{
    BitReader, BudgetTracker, ComponentSchema, DecodeBudget, DyadicAxisConfig, FieldDesc,
    FieldKind, ViewMask, decode_component, validate_quat_smallest_three_u32,
    validate_quat_smallest_three_u64,
};

const POS_AXIS: DyadicAxisConfig = DyadicAxisConfig {
    frac_bits: 10,
    cell_bits: 18,
    cell_min: -512,
    cell_max: 511,
};

static FIELDS: [FieldDesc; 6] = [
    FieldDesc::new("px", FieldKind::DyadicI64(POS_AXIS))
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(12),
    FieldDesc::new("rot32", FieldKind::Quat32).with_view(ViewMask::PUBLIC),
    FieldDesc::new("rot62", FieldKind::Quat62).with_view(ViewMask::PUBLIC),
    FieldDesc::new("hp", FieldKind::BoundedU32 { min: 0, max: 1023 })
        .with_view(ViewMask::PUBLIC)
        .with_residual_bits(5),
    FieldDesc::new("flag", FieldKind::Bool).with_view(ViewMask::PUBLIC),
    FieldDesc::new("target", FieldKind::EntityRef).with_view(ViewMask::PUBLIC),
];

fuzz_target!(|data: &[u8]| {
    let schema = ComponentSchema::new("FuzzWire", 1, &FIELDS).unwrap();
    let baseline = vec![0u32; schema.word_count()];
    let mut out = vec![0u32; schema.word_count()];

    // 1. Decode component without baseline (Full).
    let mut reader = BitReader::new(data);
    let mut budget = BudgetTracker::new(DecodeBudget::default());
    let _ = decode_component(
        &schema,
        None,
        ViewMask::ALL,
        &mut reader,
        &mut budget,
        &mut out,
    );

    // 2. Decode component with baseline (Residual / Sparse / Full).
    let mut reader2 = BitReader::new(data);
    let mut budget2 = BudgetTracker::new(DecodeBudget::default());
    let _ = decode_component(
        &schema,
        Some(&baseline),
        ViewMask::ALL,
        &mut reader2,
        &mut budget2,
        &mut out,
    );

    // 3. FastAckMessage decode.
    let _ = FastAckMessage::decode(data);

    // 4. Quaternion sphere bounds checks.
    if data.len() >= 4 {
        let raw32 = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let _ = validate_quat_smallest_three_u32(raw32);
    }
    if data.len() >= 8 {
        let raw64 = u64::from_le_bytes([
            data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
        ]);
        let _ = validate_quat_smallest_three_u64(raw64);
    }
});
