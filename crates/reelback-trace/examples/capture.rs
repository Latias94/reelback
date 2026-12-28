//! Generate matching binary and JSON captures for the NetDbg viewer.
//! Pass an existing output directory. Both files must be new.
use reelback_core::{
    BeforeFrame, CompletedTick, Lane, PeerId, TelemetryEvent, TelemetrySink, TransportTelemetry,
};
use reelback_trace::{TraceCategory, TraceRecorder};
use reelback_wire::{
    ComponentSchema, FieldBitStats, FieldDesc, FieldKind, SchemaTable, StateEncoding,
};
use std::{env, fs::File, io::Write, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(env::args_os().nth(1).ok_or("Pass the output directory")?);
    static FIELDS: [FieldDesc; 1] =
        [
            FieldDesc::new("score", FieldKind::BoundedU32 { min: 0, max: 65535 })
                .with_residual_bits(3),
        ];
    let mut schemas = SchemaTable::new();
    let component = schemas.register(ComponentSchema::new("Player", 1, &FIELDS)?)?;
    let mut recorder = TraceRecorder::new("Arena \"Ω\"\nRound 1", 60, &schemas, 240);
    for tick in 0..240 {
        recorder.begin_tick(CompletedTick(tick), tick * 1_000_000 / 60);
        let full = tick % 8 == 0;
        let bits = if full { 17 } else { 6 };
        recorder.on_event(TelemetryEvent::ComponentEncoded {
            component,
            encoding: if full {
                StateEncoding::Full
            } else {
                StateEncoding::Delta
            },
            bits,
        });
        let mut stats = FieldBitStats::new();
        if let Some(field) = stats.field_bits.first_mut() {
            *field = if full { 16 } else { 4 };
        }
        recorder.record_field_bits(component, &stats);
        recorder.record_transport_telemetry(&TransportTelemetry {
            smoothed_rtt_us: Some(32000 + tick % 13 * 100),
            jitter_us: Some(0),
            packet_loss_ppm: Some(15000),
            queue_delay_us: Some(tick % 10 * 100),
            estimated_bandwidth_bps: Some(128000),
            acked_bandwidth_bps: full.then_some(64000),
            ..Default::default()
        });
        recorder.record_custom_event(TraceCategory::Custom, 42, tick, u64::MAX);
        if tick == 48 {
            recorder.on_event(TelemetryEvent::RollbackExecuted {
                restore_frame: BeforeFrame(42),
                steps: 6,
            });
            recorder.record_custom_event(TraceCategory::Rollback, 1, 42, 6);
        }
        if tick == 96 {
            recorder.on_event(TelemetryEvent::BudgetDrop {
                lane: Lane::ReliableBulk,
                bytes: 920,
            });
            recorder.record_custom_event(TraceCategory::Bandwidth, u16::MAX, 1, 920);
        }
        if tick == 144 {
            recorder.on_event(TelemetryEvent::DesyncDetected {
                peer: PeerId(7),
                tick: CompletedTick(tick),
            });
            recorder.on_event(TelemetryEvent::RollbackAborted { rescued: true });
        }
        recorder.finish_tick();
    }
    File::create_new(dir.join("capture.rbtrace"))?.write_all(&recorder.encode_rbtrace()?)?;
    File::create_new(dir.join("capture.json"))?.write_all(recorder.to_json().as_bytes())?;
    Ok(())
}
