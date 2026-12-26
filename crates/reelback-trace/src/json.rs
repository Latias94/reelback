//! JSON snapshots and single-line EventSource payloads share a header and frame shape.
use super::*;
use alloc::string::ToString;
use core::fmt::Write;

fn quoted(s: &str) -> String {
    let mut out = String::from("\"");
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0'..='\u{1f}' => {
                let _ = write!(out, "\\u{:04x}", ch as u32);
            }
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

// Preserve wide tick numbers and marker payloads across JSON.parse.
fn integer(n: u64) -> String {
    if n > (1 << 53) - 1 {
        quoted(&n.to_string())
    } else {
        n.to_string()
    }
}
fn optional(n: Option<u64>) -> String {
    n.map_or_else(|| "null".into(), integer)
}

fn array<T>(items: impl IntoIterator<Item = T>, mut emit: impl FnMut(T) -> String) -> String {
    let mut out = String::from("[");
    for (i, item) in items.into_iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        out.push_str(&emit(item));
    }
    out.push(']');
    out
}

impl TraceRecorder {
    /// Header for TraceSseServer::publish_document_header.
    pub fn header_to_json(&self) -> String {
        let components = array(&self.dict.components, |c| {
            alloc::format!(
                r#"{{"id":"{}","name":{},"field_names":{}}}"#,
                c.id.0,
                quoted(&c.name),
                array(&c.field_names, |s| quoted(s))
            )
        });
        alloc::format!(
            r#"{{"session_label":{},"tick_hz":{},"components":{components}}}"#,
            quoted(&self.session_label),
            self.tick_hz
        )
    }
    /// Snapshot compatible with the live server's /snapshot response.
    pub fn to_json(&self) -> String {
        alloc::format!(
            r#"{{"header":{},"frames":{}}}"#,
            self.header_to_json(),
            array(&self.frames, |f| frame_to_json(f, &self.dict))
        )
    }
    /// Format a standalone frame for live publishing.
    pub fn frame_to_json(frame: &TraceTickFrame, dict: &TraceSchemaDict) -> String {
        frame_to_json(frame, dict)
    }
}

/// Encode a standalone frame, including readable component names and exact decimal IDs.
pub fn frame_to_json(f: &TraceTickFrame, dict: &TraceSchemaDict) -> String {
    let components = array(&f.components, |c| {
        let name = dict
            .components
            .binary_search_by_key(&c.component, |d| d.id)
            .ok()
            .and_then(|i| dict.components.get(i))
            .map_or_else(|| c.component.0.to_string(), |d| d.name.clone());
        alloc::format!(
            r#"{{"component":"{}","name":{},"record_count":{},"full_count":{},"delta_count":{},"total_bits":{},"max_record_bits":{},"field_bits":{}}}"#,
            c.component.0,
            quoted(&name),
            c.record_count,
            c.full_count,
            c.delta_count,
            c.total_bits,
            c.max_record_bits,
            array(&c.field_bits, |(i, b)| alloc::format!("[{i},{b}]"))
        )
    });
    let events = array(&f.events, |e| {
        alloc::format!(
            r#"{{"category":"{:?}","kind":{},"a":{},"b":{}}}"#,
            e.category,
            e.kind,
            integer(e.a),
            integer(e.b)
        )
    });
    alloc::format!(
        concat!(
            r#"{{"tick":{},"timestamp_us":{},"total_bits":{},"rollback_steps":{},"reconcile_wakes":{},"budget_drops":{},"#,
            r#""rtt_us":{},"jitter_us":{},"packet_loss_ppm":{},"queue_delay_us":{},"estimated_bandwidth_bps":{},"acked_bandwidth_bps":{},"#,
            r#""clock_speed_permille":{},"input_delay_ticks":{},"components":{},"events":{}}}"#
        ),
        integer(f.tick.0),
        integer(f.timestamp_us),
        integer(f.total_bits),
        f.rollback_steps,
        f.reconcile_wakes,
        f.budget_drops,
        optional(f.rtt_us),
        optional(f.jitter_us),
        optional(f.packet_loss_ppm.map(u64::from)),
        optional(f.queue_delay_us),
        optional(f.estimated_bandwidth_bps),
        optional(f.acked_bandwidth_bps),
        f.clock_speed_permille,
        f.input_delay_ticks,
        components,
        events
    )
}
