//! Wire, room, timeline and live diagnostics oracles.
use reelback_core::*;
use reelback_trace::*;
use reelback_wire::{
    BitWriter, ComponentSchema, FieldBitStats, FieldDesc, FieldKind, SchemaTable, StateEncoding,
    ViewMask,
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
    server.mount_driver(driver);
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
    schemas
        .get(id)
        .unwrap()
        .encode_full(
            schemas.get(id).unwrap().validate_words(&words).unwrap(),
            ViewMask::PUBLIC,
            &mut BitWriter::new(&mut buf),
            Some(&mut stats),
        )
        .unwrap();
    let mut reference = NetDbgBitProfiler::new();
    reference.on_event(TelemetryEvent::ComponentEncoded {
        component: id,
        encoding: StateEncoding::Full,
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
    r.set_frame_metrics(TraceFrameMetrics {
        clock_speed_permille: 994,
        input_delay_ticks: 2,
        reconcile_wakes: 1,
        smoothed_rtt_us: Some(1),
    });
    for e in [
        TelemetryEvent::RollbackExecuted {
            restore_frame: BeforeFrame(1),
            steps: 2,
        },
        TelemetryEvent::RollbackAborted { rescued: true },
        TelemetryEvent::DesyncDetected {
            peer: PeerId(7),
            tick: CompletedTick(2),
        },
        TelemetryEvent::BudgetDrop {
            lane: Lane::ReliableBulk,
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
            total_bits: 10,
            max_record_bits: 10,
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
    use BuiltinTraceEvent::*;
    assert_eq!(
        f.events,
        [
            RollbackExecuted {
                restore_frame: BeforeFrame(1),
                steps: 2
            },
            RollbackAborted { rescued: true },
            DesyncDetected {
                peer: PeerId(7),
                tick: CompletedTick(2)
            },
            BudgetDrop {
                lane: Lane::ReliableBulk,
                bytes: 250
            },
        ]
        .map(TraceEventPayload::Builtin)
    );
}

#[test]
fn binary_lane_tags_match_canonical_lane_discriminants() {
    for lane in Lane::ALL {
        let mut r = recorder(1);
        r.begin_tick(CompletedTick(1), 0);
        r.on_event(TelemetryEvent::BudgetDrop { lane, bytes: 7 });
        r.finish_tick();
        assert_eq!(r.encode_rbtrace().unwrap()[79], lane as u8);
        read(&r);
    }
}

#[test]
fn custom_markers_never_alias_builtin_events() {
    let mut r = recorder(1);
    r.begin_tick(CompletedTick(0), 0);
    r.on_event(TelemetryEvent::RollbackExecuted {
        restore_frame: BeforeFrame(7),
        steps: 1,
    });
    for kind in [0, 1, 2, 3, 4, 5, u16::MAX] {
        r.record_custom_event(TraceCategory::Rollback, kind, 7, 1);
    }
    for lane in Lane::ALL {
        r.on_event(TelemetryEvent::BudgetDrop {
            lane,
            bytes: usize::MAX,
        });
    }
    r.finish_tick();
    let doc = read(&r);
    let frame = &doc.frames[0];
    assert_eq!(frame.rollback_steps, 1);
    assert_eq!(frame.budget_drops, Lane::COUNT as u32);
    assert!(matches!(frame.events[0], TraceEventPayload::Builtin(_)));
    assert!(matches!(
        frame.events[2],
        TraceEventPayload::Custom { kind: 1, .. }
    ));
    assert_eq!(r.to_json().matches(r#""type":"Custom""#).count(), 7);
}

#[test]
fn ring_evicts_and_clears_per_tick_state() {
    for cap in [0, 1, 17] {
        let mut r = recorder(cap);
        for i in 0..1000 {
            r.begin_tick(CompletedTick(i), i);
            if i % 2 == 0 {
                r.on_event(TelemetryEvent::BudgetDrop {
                    lane: Lane::UnreliableFast,
                    bytes: 1,
                });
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
                .filter(|(t, e)| e.category() == cat
                    && matches!(e, TraceEventPayload::Custom {a,..} if t.0 == *a))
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
        (79, TraceError::InvalidTag),
    ] {
        let mut bad = body.clone();
        bad[pos] = 255;
        assert_eq!(check(bad), err);
    }
    // A valid checksum must not admit noncanonical booleans or unknown lanes.
    for (tag, value) in [(2, 2), (4, 6)] {
        let mut bad = body.clone();
        bad[78] = tag;
        bad[79] = value;
        assert_eq!(check(bad), TraceError::InvalidTag);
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

#[test]
fn json_resolves_unsorted_dictionary_and_preserves_sparse_field_order() {
    use reelback_wire::ComponentId;
    let dict = TraceSchemaDict {
        components: [9, 3, 5]
            .map(|id| ComponentDictEntry {
                id: ComponentId(id),
                name: format!("name-{id}"),
                field_names: vec![],
            })
            .into(),
    };
    let frame = TraceTickFrame {
        components: [3, 9, 5, 7]
            .map(|id| TraceComponentSample {
                component: ComponentId(id),
                record_count: 1,
                full_count: 1,
                delta_count: 0,
                total_bits: 8,
                max_record_bits: 8,
                field_bits: vec![(4, 2), (1, 6)],
            })
            .into(),
        ..Default::default()
    };
    let json = frame_to_json(&frame, &dict);
    for id in [3, 9, 5] {
        assert!(json.contains(&format!(r#""component":"{id}","name":"name-{id}""#)));
    }
    assert!(json.contains(r#""component":"7","name":"7""#));
    assert_eq!(json.matches(r#""field_bits":[[4,2],[1,6]]"#).count(), 4);
}

#[cfg(feature = "std")]
mod http {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::{Ipv4Addr, Shutdown, TcpStream},
        time::{Duration, Instant},
    };

    fn bind(limit: usize) -> TraceSseServer {
        TraceSseServer::bind((Ipv4Addr::LOCALHOST, 0).into(), limit).unwrap()
    }
    fn request(server: &TraceSseServer, path: &str) -> BufReader<TcpStream> {
        let mut addr = server.local_addr();
        if addr.ip().is_unspecified() {
            addr.set_ip(Ipv4Addr::LOCALHOST.into());
        }
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        let req = format!("{path} HTTP/1.1\r\n\r\n");
        match s.write_all(req.as_bytes()) {
            Ok(()) => {}
            // Non-blocking 503 reject or early 431 reject may write its response and close
            // before the client finishes writing the request; the caller still reads and asserts
            // the complete HTTP response from the receive buffer.
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                ) => {}
            Err(err) => panic!("unexpected HTTP write error: {err}"),
        }
        BufReader::new(s)
    }
    fn get(server: &TraceSseServer, path: &str) -> String {
        let mut s = String::new();
        match request(server, path).read_to_string(&mut s) {
            Ok(_) => {}
            // Non-blocking 503 reject closes after writing; on BSD/macOS a late client
            // request packet can elicit RST after the full response is already buffered.
            Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset && !s.is_empty() => {}
            Err(err) => panic!("unexpected HTTP read error: {err}"),
        }
        assert!(s.contains("Access-Control-Allow-Origin: *"));
        s
    }
    fn block(live: &mut BufReader<TcpStream>) -> String {
        let mut buf = String::new();
        while !buf.ends_with("\n\n") && !buf.ends_with("\r\n\r\n") {
            assert_ne!(live.read_line(&mut buf).unwrap(), 0);
        }
        buf
    }
    fn idle_stream(server: &TraceSseServer) -> BufReader<TcpStream> {
        let mut live = request(server, "GET /stream?client=viewer");
        assert!(block(&mut live).contains("text/event-stream"));
        assert!(block(&mut live).starts_with("event: header\n"));
        live
    }

    #[test]
    fn idle_accept_wakes_on_stop_even_when_bound_to_a_wildcard() {
        let mut server = TraceSseServer::bind((Ipv4Addr::UNSPECIFIED, 0).into(), 1).unwrap();
        assert!(get(&server, "GET /health").contains("200 OK"));
        server.request_stop();
        assert!(server.shutdown_and_join(Duration::from_secs(2)).clean_exit);
    }

    #[test]
    fn loopback_http_replay_live_limit_and_shutdown() {
        let mut server = bind(1);
        let addr = server.local_addr();
        let mut r = recorder(2);
        server.publish_header(&r).unwrap();
        r.begin_tick(CompletedTick(1), 0);
        server
            .publish_frame(r.finish_tick().unwrap().clone())
            .unwrap();
        let health = get(&server, "GET /health");
        assert!(health.contains("200 OK") && health.ends_with(r#"{"ok":true}"#));
        let options = get(&server, "OPTIONS /stream");
        assert!(options.contains("204 No Content") && !options.contains("Content-Length"));
        assert!(get(&server, "GET /snapshot").ends_with(&r.to_json()));
        let suffix = " HTTP/1.1\r\n\r\n";
        assert!(get(&server, &"a".repeat(4097 - suffix.len())).contains("431"));
        let mut live = request(&server, "GET /stream");
        let headers = block(&mut live);
        assert!(
            headers.contains("text/event-stream; charset=utf-8")
                && headers.contains("Cache-Control: no-cache")
        );
        assert_eq!(
            block(&mut live),
            format!("event: header\ndata: {}\n\n", r.header_to_json())
        );
        let event = |r: &TraceRecorder| {
            format!(
                "event: frame\ndata: {}\n\n",
                frame_to_json(r.frames().back().unwrap(), r.dict())
            )
        };
        assert_eq!(block(&mut live), event(&r));
        r.begin_tick(CompletedTick(2), 0);
        server
            .publish_frame(r.finish_tick().unwrap().clone())
            .unwrap();
        assert_eq!(block(&mut live), event(&r));
        let busy = get(&server, "GET /health");
        let (headers, body) = busy.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        assert_eq!(body, r#"{"error":"Service Unavailable"}"#);
        assert!(headers.ends_with(&format!("Content-Length: {}", body.len())));
        assert!(server.shutdown_and_join(Duration::from_secs(1)).clean_exit);
        assert!(TcpStream::connect(addr).is_err());
    }

    #[test]
    fn slot_is_reusable_as_soon_as_the_peer_observes_eof() {
        let server = bind(1);
        for _ in 0..32 {
            assert!(get(&server, "GET /health").starts_with("HTTP/1.1 200 OK"));
        }
    }

    #[test]
    fn idle_stream_close_releases_slot_before_keepalive() {
        let server = bind(1);
        let mut live = idle_stream(&server);
        live.get_ref()
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        live.get_ref().shutdown(Shutdown::Write).unwrap();
        // EOF synchronizes with the worker's slot release, without sleeps or retries.
        assert_eq!(live.read(&mut [0]).unwrap(), 0);
        assert!(get(&server, "GET /health").contains("200 OK"));
    }

    #[test]
    fn drop_interrupts_all_pending_requests_and_idle_streams() {
        let server = bind(12);
        let mut clients = Vec::new();
        for _ in 0..6 {
            let mut pending = TcpStream::connect(server.local_addr()).unwrap();
            pending.write_all(b"GET /health HTTP/1.1\r\n").unwrap();
            clients.push(BufReader::new(pending));
            clients.push(idle_stream(&server));
        }
        // The last connection is accepted and all twelve slots are occupied.
        assert!(get(&server, "GET /health").contains("503 Service Unavailable"));
        let start = Instant::now();
        drop(server);
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "{:?}",
            start.elapsed()
        );
        drop(clients);
    }

    #[test]
    fn queries_preserve_health_json_and_binary_routes() {
        let server = bind(1);
        let mut r = recorder(1);
        r.begin_tick(CompletedTick(42), 9);
        let frame = r.finish_tick().unwrap().clone();
        server.publish_header(&r).unwrap();
        server.publish_frame(frame).unwrap();
        r.begin_tick(CompletedTick(43), 10);
        server
            .publish_frame(r.finish_tick().unwrap().clone())
            .unwrap();
        assert!(get(&server, "GET /health?check").ends_with(r#"{"ok":true}"#));
        for path in ["GET /snapshot?x=1", "GET /trace.json?x=1&y=2"] {
            assert!(get(&server, path).ends_with(&r.to_json()));
        }
        let mut response = Vec::new();
        request(&server, "GET /trace.rbtrace?download")
            .read_to_end(&mut response)
            .unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(response.ends_with(&r.encode_rbtrace().unwrap()));
        let empty = recorder(1);
        server.publish_header(&empty).unwrap();
        response.clear();
        request(&server, "GET /trace.rbtrace")
            .read_to_end(&mut response)
            .unwrap();
        assert!(response.ends_with(&empty.encode_rbtrace().unwrap()));
    }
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
    for (encoding, bits) in [
        (StateEncoding::Full, 3),
        (StateEncoding::Delta, 4),
        (StateEncoding::Delta, 5),
    ] {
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
        encoding: StateEncoding::Full,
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

#[test]
fn field_only_samples_and_latest_optional_rtt_are_preserved() {
    let mut r = recorder(2);
    let mut stats = FieldBitStats::new();
    stats.field_bits[1] = 9;
    r.begin_tick(CompletedTick(0), 0);
    r.record_field_bits(reelback_wire::ComponentId(3), &stats);
    r.record_field_bits(reelback_wire::ComponentId(3), &stats);
    r.record_transport_telemetry(&TransportTelemetry {
        smoothed_rtt_us: Some(33),
        ..Default::default()
    });
    r.set_frame_metrics(TraceFrameMetrics {
        smoothed_rtt_us: Some(44),
        ..Default::default()
    });
    r.record_transport_telemetry(&TransportTelemetry::default());
    let f = r.finish_tick().unwrap();
    assert_eq!(f.rtt_us, Some(44));
    assert_eq!(f.components[0].field_bits, [(1, 18)]);
    assert_eq!(f.components[0].record_count, 0);
    r.begin_tick(CompletedTick(1), 1);
    r.record_transport_telemetry(&TransportTelemetry {
        smoothed_rtt_us: Some(55),
        ..Default::default()
    });
    r.record_transport_telemetry(&TransportTelemetry::default());
    assert_eq!(r.finish_tick().unwrap().rtt_us, None);
    assert!(read(&r).frames[1].components.is_empty());
}
#[test]
fn recorder_caps_open_ticks_history_and_binary_exports() {
    let size = size_of::<TraceTickFrame>();
    let mut r = TraceRecorder::with_config(
        "sample",
        60,
        &SchemaTable::new(),
        TraceRecorderConfig {
            max_frames: 3,
            budgets: TraceBudgets {
                max_frame_bytes: size,
                max_history_bytes: 2 * size,
                max_binary_snapshot_bytes: 8,
            },
        },
    );
    for i in 0..3 {
        r.begin_tick(CompletedTick(i), i);
        r.finish_tick().unwrap();
    }
    assert_eq!(r.history_bytes(), 2 * size);
    assert_eq!(r.frames()[0].tick, CompletedTick(1));
    r.begin_tick(CompletedTick(3), 3);
    r.record_custom_event(TraceCategory::Rollback, 1, 0, 0);
    assert!(r.finish_tick().is_none());
    assert_eq!(r.dropped_frames(), 2);
    assert_eq!(r.encode_rbtrace(), Err(TraceError::TooLarge));
}

#[test]
fn repeated_fields_are_charged_once_and_new_fields_respect_the_open_tick_limit() {
    use reelback_wire::ComponentId;
    let bytes =
        size_of::<TraceTickFrame>() + size_of::<TraceComponentSample>() + size_of::<(u16, u32)>();
    let mut r = TraceRecorder::with_config(
        "fields",
        60,
        &SchemaTable::new(),
        TraceRecorderConfig {
            budgets: TraceBudgets {
                max_frame_bytes: bytes,
                max_history_bytes: bytes,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let mut stats = FieldBitStats::new();
    stats.field_bits[2] = 7;
    r.begin_tick(CompletedTick(1), 1);
    for _ in 0..8 {
        r.record_field_bits(ComponentId(2), &stats);
    }
    assert_eq!(r.finish_tick().unwrap().components[0].field_bits, [(2, 56)]);
    assert_eq!(r.history_bytes(), bytes);
    r.begin_tick(CompletedTick(2), 2);
    stats.field_bits[1] = 1;
    r.record_field_bits(ComponentId(2), &stats);
    assert!(r.finish_tick().is_none());
    assert_eq!(r.dropped_frames(), 1);
    assert_eq!(r.frames()[0].tick, CompletedTick(1));
}

#[test]
fn oversized_unit_event_roundtrips_binary_and_json() {
    use reelback_core::{
        ApplyGroupId, EntityKey, NetworkEntityId, OversizedUnitReport, PackingGroupId,
    };
    let mut r = recorder(4);
    let entity = EntityKey::new(NetworkEntityId::new(42).unwrap(), 3);
    r.begin_tick(CompletedTick(9), 150_000);
    r.on_event(TelemetryEvent::OversizedUnit(OversizedUnitReport {
        packing_group: PackingGroupId(7),
        apply_group: ApplyGroupId(11),
        first_entity: entity,
        record_count: 5,
    }));
    let frame = r.finish_tick().unwrap().clone();
    let expected = TraceEventPayload::Builtin(BuiltinTraceEvent::OversizedUnit {
        packing_group: PackingGroupId(7),
        apply_group: ApplyGroupId(11),
        first_entity: entity,
        record_count: 5,
    });
    assert_eq!(frame.events, [expected]);
    assert_eq!(expected.category(), TraceCategory::Bandwidth);

    let doc = read(&r);
    assert_eq!(doc.frames.len(), 1);
    assert_eq!(doc.frames[0].events, [expected]);

    let json = frame_to_json(&doc.frames[0], &doc.dict);
    assert!(json.contains(r#""type":"OversizedUnit""#));
    assert!(json.contains(r#""packing_group":7"#));
    assert!(json.contains(r#""apply_group":11"#));
    assert!(json.contains(r#""entity_id":"42""#));
    assert!(json.contains(r#""spawn_incarnation":3"#));
    assert!(json.contains(r#""record_count":5"#));
}
