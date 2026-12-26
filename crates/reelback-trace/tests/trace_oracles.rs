//! Wire, room, timeline and live diagnostics oracles.
use reelback_core::*;
use reelback_trace::*;
use reelback_wire::{
    BitWriter, ComponentSchema, FieldBitStats, FieldDesc, FieldKind, SchemaTable, ViewMask,
    encode_component_full_profiled,
};

fn recorder(cap: usize) -> TraceRecorder {
    TraceRecorder::new("sample", 60, &SchemaTable::new(), cap)
}
fn read(r: &TraceRecorder) -> TraceDocument {
    let bytes = r.encode_rbtrace().unwrap();
    assert_eq!(bytes, r.encode_rbtrace().unwrap());
    assert_eq!(&bytes[..12], b"RBTRC01\0\x01\0<\0");
    let doc = TraceReader::from_bytes(&bytes, bytes.len()).unwrap();
    assert!(doc.frames.iter().eq(r.frames()));
    doc
}

#[test]
fn room_wire_costs_and_clock_survive_offline_capture() {
    static FIELDS: [FieldDesc; 2] = [
        FieldDesc::new("health", FieldKind::BoundedU32 { min: 0, max: 255 })
            .with_view(ViewMask::PUBLIC),
        FieldDesc::new("alive", FieldKind::Bool).with_view(ViewMask::PUBLIC),
    ];
    let mut schemas = SchemaTable::new();
    let id = schemas
        .register(ComponentSchema::new("Vitals", 1, &FIELDS).unwrap())
        .unwrap();
    let mut r = TraceRecorder::new("Match Ω", 60, &schemas, 8);
    let driver =
        InMemoryServerDriver::new(InMemoryConfig::default(), SequentialAuthHook::default());
    let connector = driver.connector();
    let mut server = ServerRoom::new(schemas.clone(), ServerRoomConfig::default());
    server.add_driver(Box::new(driver));
    let mut client = ClientRoom::new(
        connector.connect_local_client(Vec::new()),
        schemas.clone(),
        ClientRoomConfig::default(),
    );
    let entity = EntityKey::new(NetworkEntityId::new(1).unwrap(), 0);
    let words = [83, 1];
    server
        .upsert_component(entity, id, CompletedTick(1), &words, false)
        .unwrap();
    for i in 1..=3 {
        let time = Timestamp::from_millis(i * 10);
        let _ = server.poll(time, PollBudget::default(), &mut Vec::new());
        r.begin_tick(CompletedTick(i), i * 10000);
        server
            .broadcast_tick(
                CompletedTick(i),
                time,
                |_, _, vis, candidates| {
                    vis.push((entity, ViewMask::PUBLIC));
                    candidates.push(PriorityCandidate {
                        entity,
                        component: id,
                        view: ViewMask::PUBLIC,
                        base_relevance: 1000,
                        spawn_gen: 0,
                    });
                },
                &mut r,
            )
            .unwrap();
        let _ = client.poll(time, PollBudget::default(), &mut Vec::new());
        if i == 1 {
            client.signal_in_game().unwrap();
        }
        if i < 3 {
            r.finish_tick();
        }
    }
    assert_eq!(client.latest_component_words(entity, id).unwrap(), words);
    let mut buf = [0; 32];
    let mut stats = FieldBitStats::new();
    encode_component_full_profiled(
        schemas.get(id).unwrap(),
        &words,
        ViewMask::PUBLIC,
        &mut BitWriter::new(&mut buf),
        &mut stats,
    )
    .unwrap();
    let mut reference = NetDbgBitProfiler::new();
    reference.on_event(TelemetryEvent::ComponentEncoded {
        component: id,
        encoding: 0,
        bits: stats.total_bits() as u32,
    });
    r.record_field_bits(id, &stats);
    r.record_transport_telemetry(&TransportTelemetry {
        smoothed_rtt_us: Some(32100),
        jitter_us: Some(15),
        packet_loss_ppm: Some(30000),
        queue_delay_us: Some(1200),
        estimated_bandwidth_bps: Some(450000),
        acked_bandwidth_bps: Some(320000),
        ..Default::default()
    });
    r.record_netdbg_snapshot(&NetDbgSnapshot {
        clock_speed_permille: 994,
        input_delay_ticks: 2,
        total_replay_steps: 900,
        smoothed_rtt_us: Some(1),
        ..Default::default()
    });
    for e in [
        TelemetryEvent::RollbackExecuted {
            restore_frame: BeforeFrame(1),
            steps: 2,
        },
        TelemetryEvent::RollbackAborted { rescued: true },
        TelemetryEvent::ReconciliationApplied { woke_body: true },
        TelemetryEvent::DesyncDetected {
            peer: PeerId(7),
            tick: CompletedTick(2),
        },
        TelemetryEvent::BudgetDrop {
            lane: 1,
            bytes: 250,
        },
    ] {
        r.on_event(e);
    }
    r.finish_tick();
    let doc = read(&r);
    assert_eq!(doc.session_label, "Match Ω");
    assert_eq!(
        doc.dict.components[0],
        ComponentDictEntry {
            id,
            name: "Vitals".into(),
            field_names: vec!["health".into(), "alive".into()]
        }
    );
    let f = &doc.frames[2];
    assert_eq!(f.total_bits, reference.total_component_bits());
    assert_eq!(
        f.components[0],
        TraceComponentSample {
            component: id,
            record_count: 1,
            full_count: 1,
            delta_count: 0,
            total_bits: 11,
            max_record_bits: 11,
            field_bits: vec![(0, 8), (1, 1)]
        }
    );
    assert_eq!(
        (f.rtt_us, f.jitter_us, f.packet_loss_ppm, f.queue_delay_us),
        (Some(32100), Some(15), Some(30000), Some(1200))
    );
    assert_eq!(
        (f.estimated_bandwidth_bps, f.acked_bandwidth_bps),
        (Some(450000), Some(320000))
    );
    assert_eq!(
        (
            f.clock_speed_permille,
            f.input_delay_ticks,
            f.rollback_steps,
            f.reconcile_wakes,
            f.budget_drops
        ),
        (994, 2, 2, 1, 1)
    );
    assert_eq!(
        f.events
            .iter()
            .map(|e| (e.kind, e.a, e.b))
            .collect::<Vec<_>>(),
        [(1, 1, 2), (2, 1, 0), (3, 1, 0), (4, 7, 2), (5, 1, 250)]
    );
}

#[test]
fn ring_evicts_and_clears_per_tick_state() {
    for cap in [0, 1, 17] {
        let mut r = recorder(cap);
        for i in 0..1000 {
            r.begin_tick(CompletedTick(i), i);
            if i % 2 == 0 {
                r.on_event(TelemetryEvent::BudgetDrop { lane: 0, bytes: 1 });
            }
            assert_eq!(r.finish_tick().is_some(), cap != 0);
            assert!(r.finish_tick().is_none());
            assert!(r.frames().len() <= cap);
        }
        let doc = read(&r);
        assert_eq!(doc.frames.len(), cap);
        for (i, f) in doc.frames.iter().enumerate() {
            assert_eq!(f.tick.0, (1000 - cap + i) as u64);
            assert_eq!(f.budget_drops, u32::from(f.tick.0 % 2 == 0));
        }
    }
}

#[test]
fn aligned_queries_keep_ties_and_source_labels() {
    let mut r = recorder(8);
    for t in [4, 2, 3] {
        r.begin_tick(CompletedTick(t), 0);
        for c in [
            TraceCategory::Rollback,
            TraceCategory::Bandwidth,
            TraceCategory::Transport,
            TraceCategory::Scope,
            TraceCategory::Clock,
            TraceCategory::Custom,
        ] {
            r.record_custom_event(c, 77, t, u64::MAX);
        }
        r.finish_tick();
    }
    let server = read(&r);
    assert_eq!(
        server
            .frames_in_range(CompletedTick(2), CompletedTick(3))
            .count(),
        2
    );
    for cat in [
        TraceCategory::Rollback,
        TraceCategory::Bandwidth,
        TraceCategory::Transport,
    ] {
        assert_eq!(
            server
                .events_by_category(cat)
                .filter(|(t, e)| e.category == cat && t.0 == e.a)
                .count(),
            3
        );
    }
    let mut client = server.clone();
    client.frames.truncate(1);
    let merged = TraceDocument::merge_timelines(&[("Server", &server), ("Client", &client)]);
    assert_eq!(
        merged
            .iter()
            .map(|e| (e.tick.0, e.source))
            .collect::<Vec<_>>(),
        [(2, "Server"), (3, "Server"), (4, "Server"), (4, "Client")]
    );
}

#[test]
fn checksum_precedes_parse_and_all_prefixes_fail_closed() {
    let mut r = recorder(12);
    for t in 0..12 {
        r.begin_tick(CompletedTick(t), t);
        r.finish_tick();
    }
    let mut bytes = r.encode_rbtrace().unwrap();
    for i in 0..bytes.len() {
        assert!(TraceReader::from_bytes(&bytes[..i], i).is_err());
        assert_eq!(
            TraceReader::from_bytes(&bytes, i),
            Err(TraceError::TooLarge)
        );
        bytes[i] ^= 1;
        assert_eq!(
            TraceReader::from_bytes(&bytes, bytes.len()),
            Err(TraceError::IntegrityMismatch)
        );
        bytes[i] ^= 1;
    }
}

#[test]
fn valid_digest_does_not_authorize_malformed_lengths_or_tags() {
    let mut r = recorder(1);
    r.begin_tick(CompletedTick(1), 0);
    r.record_custom_event(TraceCategory::Custom, 0, 0, 0);
    r.finish_tick();
    let mut body = r.encode_rbtrace().unwrap();
    body.truncate(body.len() - 32);
    let check = |mut data: Vec<u8>| {
        data.extend_from_slice(blake3::hash(&data).as_bytes());
        TraceReader::from_bytes(&data, data.len()).unwrap_err()
    };
    for (pos, err) in [
        (0, TraceError::InvalidMagic),
        (8, TraceError::UnsupportedVersion),
        (16, TraceError::InvalidString),
        (66, TraceError::InvalidTag),
        (78, TraceError::InvalidTag),
    ] {
        let mut bad = body.clone();
        bad[pos] = 255;
        assert_eq!(check(bad), err);
    }
    for pos in [12, 22, 26, 70, 74] {
        for n in 0..64 {
            let mut bad = body.clone();
            bad[pos..pos + 4].copy_from_slice(&(u32::MAX - n).to_le_bytes());
            assert!(matches!(
                check(bad),
                TraceError::Truncated | TraceError::Overflow
            ));
        }
    }
    for n in 0..body.len() {
        assert_eq!(check(body[..n].to_vec()), TraceError::Truncated);
    }
    body.push(0);
    assert_eq!(check(body), TraceError::TrailingBytes);
}

#[test]
fn json_escapes_controls_and_retains_wide_integers() {
    let mut r = TraceRecorder::new("ω\"\\\r\n\t\u{0}\u{1f}", 60, &SchemaTable::new(), 1);
    r.begin_tick(CompletedTick(u64::MAX), 0);
    r.finish_tick();
    let s = r.to_json();
    assert!(s.contains(r#""session_label":"ω\"\\\r\n\t\u0000\u001f""#));
    assert!(s.contains(r#""tick":"18446744073709551615""#));
    assert!(!s.chars().any(char::is_control));
}

#[cfg(feature = "std")]
#[test]
fn loopback_http_replay_live_limit_and_shutdown() {
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::{Ipv4Addr, TcpStream},
        time::Duration,
    };
    let server = TraceSseServer::bind((Ipv4Addr::LOCALHOST, 0).into(), 1).unwrap();
    let addr = server.local_addr();
    let request = |path: &str| {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        write!(s, "{path} HTTP/1.1\r\n\r\n").unwrap();
        BufReader::new(s)
    };
    let get = |path: &str| {
        let mut s = String::new();
        request(path).read_to_string(&mut s).unwrap();
        assert!(s.contains("Access-Control-Allow-Origin: *"));
        s
    };
    server.publish_document_header(r#"{"tick_hz":60}"#.into());
    server.publish_frame_json("1".into());
    let health = get("GET /health");
    assert!(health.contains("200 OK") && health.ends_with(r#"{"ok":true}"#));
    let options = get("OPTIONS /stream");
    assert!(options.contains("204 No Content") && !options.contains("Content-Length"));
    assert!(get("GET /snapshot").ends_with(r#"{"header":{"tick_hz":60},"frames":[1]}"#));
    let suffix = " HTTP/1.1\r\n\r\n";
    assert!(get(&"a".repeat(4097 - suffix.len())).contains("431"));
    let mut live = request("GET /stream");
    let mut block = || {
        let mut buf = String::new();
        while !buf.ends_with("\n\n") && !buf.ends_with("\r\n\r\n") {
            assert_ne!(live.read_line(&mut buf).unwrap(), 0);
        }
        buf
    };
    let headers = block();
    assert!(
        headers.contains("text/event-stream; charset=utf-8")
            && headers.contains("Cache-Control: no-cache")
    );
    assert_eq!(block(), "event: header\ndata: {\"tick_hz\":60}\n\n");
    assert_eq!(block(), "event: frame\ndata: 1\n\n");
    server.publish_frame_json("2".into());
    assert_eq!(block(), "event: frame\ndata: 2\n\n");
    let mut busy = String::new();
    request("GET /health").read_line(&mut busy).unwrap();
    assert!(busy.contains("503"));
    drop(server);
    assert!(TcpStream::connect(addr).is_err());
}

#[test]
fn all_transport_presence_masks_distinguish_missing_samples_and_zero() {
    let mut r = recorder(64);
    for mask in 0..64 {
        r.begin_tick(CompletedTick(mask), u64::MAX);
        r.record_transport_telemetry(&TransportTelemetry {
            smoothed_rtt_us: (mask & 1 != 0).then_some(0),
            jitter_us: (mask & 2 != 0).then_some(u64::MAX),
            packet_loss_ppm: (mask & 4 != 0).then_some(0),
            queue_delay_us: (mask & 8 != 0).then_some(7),
            estimated_bandwidth_bps: (mask & 16 != 0).then_some(9),
            acked_bandwidth_bps: (mask & 32 != 0).then_some(11),
            ..Default::default()
        });
        r.finish_tick();
    }
    let doc = read(&r);
    assert_eq!(doc.frames[0].rtt_us, None);
    assert_eq!(doc.frames[1].rtt_us, Some(0));
    assert_eq!(doc.frames[2].jitter_us, Some(u64::MAX));
}

#[test]
fn mixed_full_mask_and_residual_records_merge_fields_and_reset_between_ticks() {
    static FIELDS: [FieldDesc; 1] = [FieldDesc::new("x", FieldKind::Bool)];
    let mut schemas = SchemaTable::new();
    let id = schemas
        .register(ComponentSchema::new("Flag", 1, &FIELDS).unwrap())
        .unwrap();
    let mut r = TraceRecorder::new("mixed", 60, &schemas, 3);
    r.begin_tick(CompletedTick(0), 0);
    r.record_custom_event(TraceCategory::Custom, 1, 1, 1);
    r.begin_tick(CompletedTick(1), 1);
    let mut stats = FieldBitStats::new();
    stats.field_bits[0] = 1;
    for (encoding, bits) in [(0, 3), (1, 4), (2, 5)] {
        r.on_event(TelemetryEvent::ComponentEncoded {
            component: id,
            encoding,
            bits,
        });
        r.record_field_bits(id, &stats);
    }
    r.finish_tick();
    r.begin_tick(CompletedTick(2), 2);
    r.on_event(TelemetryEvent::ComponentEncoded {
        component: id,
        encoding: 0,
        bits: 3,
    });
    r.finish_tick();
    let doc = read(&r);
    assert!(doc.frames[0].events.is_empty());
    assert_eq!(
        doc.frames[0].components[0],
        TraceComponentSample {
            component: id,
            record_count: 3,
            full_count: 1,
            delta_count: 2,
            total_bits: 12,
            max_record_bits: 5,
            field_bits: vec![(0, 3)]
        }
    );
    assert!(doc.frames[1].components[0].field_bits.is_empty());
    assert_eq!(doc.frames[1].total_bits, 3);
}
