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

// Every u64 is a decimal string, including zero. Missing measurements remain null.
fn wide(n: u64) -> String {
    alloc::format!(r#""{n}""#)
}
fn optional(n: Option<u64>) -> String {
    n.map_or_else(|| "null".into(), wide)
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

impl Header {
    pub(super) fn to_json(&self) -> String {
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
}
impl TraceRecorder {
    /// Encode the session metadata and dictionary.
    pub fn header_to_json(&self) -> String {
        self.header.to_json()
    }
    /// Snapshot compatible with the live server's /snapshot response.
    pub fn to_json(&self) -> String {
        alloc::format!(
            r#"{{"header":{},"frames":{}}}"#,
            self.header_to_json(),
            array(self.frames(), |f| frame_to_json(f, self.dict()))
        )
    }
}

fn event_json(e: &TraceEventPayload) -> String {
    use BuiltinTraceEvent::*;
    let category = e.category();
    let (name, a, b) = match e {
        TraceEventPayload::Custom { kind, a, b, .. } => {
            return alloc::format!(
                r#"{{"type":"Custom","category":"{category:?}","kind":{kind},"a":"{a}","b":"{b}"}}"#
            );
        }
        TraceEventPayload::Builtin(event) => match event {
            RollbackExecuted {
                restore_frame,
                steps,
            } => ("RollbackExecuted", restore_frame.0, u64::from(*steps)),
            RollbackAborted { rescued } => ("RollbackAborted", u64::from(*rescued), 0),
            DesyncDetected { peer, tick } => ("DesyncDetected", u64::from(peer.0), tick.0),
            BudgetDrop { lane, bytes } => ("BudgetDrop", *lane as u64, *bytes),
            OversizedUnit {
                packing_group,
                apply_group,
                first_entity,
                record_count,
            } => {
                return alloc::format!(
                    r#"{{"type":"OversizedUnit","category":"{category:?}","packing_group":{},"apply_group":{},"entity_id":"{}","spawn_incarnation":{},"record_count":{},"a":"{}","b":"{}"}}"#,
                    packing_group.0,
                    apply_group.0,
                    first_entity.network_id.get(),
                    first_entity.spawn_incarnation,
                    record_count,
                    first_entity.network_id.get(),
                    record_count
                );
            }
        },
    };
    alloc::format!(r#"{{"type":"{name}","category":"{category:?}","a":"{a}","b":"{b}"}}"#)
}

/// Encode a standalone frame, including readable component names and exact decimal IDs.
pub fn frame_to_json(f: &TraceTickFrame, dict: &TraceSchemaDict) -> String {
    let components = array(&f.components, |c| {
        let name = dict
            .components
            .iter()
            .find(|d| d.id == c.component)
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
    let events = array(&f.events, event_json);
    alloc::format!(
        concat!(
            r#"{{"tick":{},"timestamp_us":{},"total_bits":{},"rollback_steps":{},"reconcile_wakes":{},"budget_drops":{},"#,
            r#""rtt_us":{},"jitter_us":{},"packet_loss_ppm":{},"queue_delay_us":{},"estimated_bandwidth_bps":{},"acked_bandwidth_bps":{},"#,
            r#""clock_speed_permille":{},"input_delay_ticks":{},"components":{},"events":{}}}"#
        ),
        wide(f.tick.0),
        wide(f.timestamp_us),
        wide(f.total_bits),
        f.rollback_steps,
        f.reconcile_wakes,
        f.budget_drops,
        optional(f.rtt_us),
        optional(f.jitter_us),
        f.packet_loss_ppm
            .map_or_else(|| "null".into(), |n| n.to_string()),
        optional(f.queue_delay_us),
        optional(f.estimated_bandwidth_bps),
        optional(f.acked_bandwidth_bps),
        f.clock_speed_permille,
        f.input_delay_ticks,
        components,
        events
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_fields_have_one_json_type_across_the_entire_range() {
        for n in [0, (1 << 53) - 1, 1 << 53, u64::MAX] {
            let frame = TraceTickFrame {
                tick: CompletedTick(n),
                timestamp_us: n,
                rtt_us: Some(n),
                packet_loss_ppm: Some(0),
                events: alloc::vec![TraceEventPayload::Custom {
                    category: TraceCategory::Rollback,
                    kind: u16::MAX,
                    a: n,
                    b: n
                }],
                ..Default::default()
            };
            let json = frame_to_json(&frame, &TraceSchemaDict::default());
            for key in ["tick", "timestamp_us", "rtt_us", "a", "b"] {
                assert!(json.contains(&alloc::format!(r#""{key}":"{n}""#)));
            }
            assert!(json.contains(r#""packet_loss_ppm":0,"#));
            assert!(json.contains(r#""kind":65535,"#));
        }
    }
}
