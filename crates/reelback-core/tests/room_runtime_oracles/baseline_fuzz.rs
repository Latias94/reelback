use super::*;

#[test]
fn server_client_room_stateful_baseline_parity_fuzz() {
    // Universal stateful model oracle across 4 deterministic seeds covering simultaneous:
    // - moving AND stationary entities
    // - random view promotions & demotions (PUBLIC / OWNER / PREDICTED / ALL)
    // - random bidirectional packet loss, reordering, duplication, AND selective ACK dropping
    // - random local baseline evictions + proactive request_baseline_resync
    // - random AOI enter/exit flapping
    // Asserts exact bit-for-bit convergence of EVERY visible field after quiescence!
    let (schemas, comp_id) = make_schema_table();

    struct SplitMix(u64);
    impl SplitMix {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn pct(&mut self, p: u64) -> bool {
            (self.next() % 100) < p
        }
    }

    struct ChaosBridge {
        rng: SplitMix,
        chaos_enabled: bool,
        to_client_lane0: Vec<(u64, Vec<u8>)>,
        to_server_lane0: Vec<(u64, Vec<u8>)>,
        to_client_lane2: Vec<Vec<u8>>,
        to_server_lane2: Vec<Vec<u8>>,
    }

    struct ChaosEndpoint {
        is_server: bool,
        connected_sent: bool,
        sid: SessionId,
        bridge: Rc<RefCell<ChaosBridge>>,
    }

    impl TransportDriver for ChaosEndpoint {
        fn poll(
            &mut self,
            now: Timestamp,
            events: &mut Vec<TransportEvent>,
            _budget: PollBudget,
        ) -> reelback_core::PollOutcome {
            if !self.connected_sent {
                self.connected_sent = true;
                events.push(TransportEvent::Connected {
                    session: self.sid,
                    peer_id: None,
                    capabilities: reelback_core::TransportCapabilities {
                        unreliable: reelback_core::UnreliableCapability::Datagram,
                        bulk: reelback_core::BulkCapability::IndependentStreams,
                        reliability_owner: [
                            reelback_core::ReliabilityOwner::None,
                            reelback_core::ReliabilityOwner::Native,
                            reelback_core::ReliabilityOwner::Native,
                        ],
                        max_reliable_message: PayloadLimits::default().max_reliable_message,
                        encrypted: true,
                        native_telemetry: true,
                    },
                    limits: PayloadLimits::default(),
                });
            }
            let mut b = self.bridge.borrow_mut();
            let lane2 = if self.is_server {
                &mut b.to_server_lane2
            } else {
                &mut b.to_client_lane2
            };
            for payload in lane2.drain(..) {
                events.push(TransportEvent::Message(reelback_core::InboundMessage {
                    session: self.sid,
                    lane: Lane::ReliableOrdered,
                    received_at: now,
                    payload,
                }));
            }
            let lane0 = if self.is_server {
                &mut b.to_server_lane0
            } else {
                &mut b.to_client_lane0
            };
            let mut remaining = Vec::new();
            let mut due = Vec::new();
            for (deliver_us, payload) in lane0.drain(..) {
                if deliver_us <= now.as_micros() {
                    due.push(payload);
                } else {
                    remaining.push((deliver_us, payload));
                }
            }
            *lane0 = remaining;
            for payload in due {
                events.push(TransportEvent::Message(reelback_core::InboundMessage {
                    session: self.sid,
                    lane: Lane::UnreliableFast,
                    received_at: now,
                    payload,
                }));
            }
            reelback_core::PollOutcome::default()
        }

        fn try_send(
            &mut self,
            _session: SessionId,
            message: OutboundMessage,
        ) -> Result<(), reelback_core::RejectedMessage> {
            let mut b = self.bridge.borrow_mut();
            if message.lane == Lane::ReliableOrdered {
                if self.is_server {
                    b.to_client_lane2.push(message.payload);
                } else {
                    b.to_server_lane2.push(message.payload);
                }
                return Ok(());
            }
            // Lane 0 chaos: drop 20% (including ACKs & BaselineMissing!), reorder up to 80 ms, dup 10%!
            if b.chaos_enabled && b.rng.pct(20) {
                return Ok(());
            }
            let delay_us = if b.chaos_enabled {
                (b.rng.next() % 5) * 16_000
            } else {
                0
            };
            let dup = b.chaos_enabled && b.rng.pct(10);
            let dup_delay = delay_us + 32_000;
            let q = if self.is_server {
                &mut b.to_client_lane0
            } else {
                &mut b.to_server_lane0
            };
            q.push((delay_us, message.payload.clone()));
            if dup {
                q.push((dup_delay, message.payload));
            }
            Ok(())
        }

        fn capabilities(
            &self,
            _session: SessionId,
        ) -> Option<reelback_core::TransportCapabilities> {
            Some(reelback_core::TransportCapabilities {
                unreliable: reelback_core::UnreliableCapability::Datagram,
                bulk: reelback_core::BulkCapability::IndependentStreams,
                reliability_owner: [
                    reelback_core::ReliabilityOwner::None,
                    reelback_core::ReliabilityOwner::Native,
                    reelback_core::ReliabilityOwner::Native,
                ],
                max_reliable_message: PayloadLimits::default().max_reliable_message,
                encrypted: true,
                native_telemetry: true,
            })
        }
        fn payload_limits(&self, _session: SessionId) -> Option<PayloadLimits> {
            Some(PayloadLimits::default())
        }
        fn telemetry(&self, _session: SessionId) -> Option<reelback_core::TransportTelemetry> {
            Some(reelback_core::TransportTelemetry::default())
        }
        fn flush(&mut self, _now: Timestamp) {}
        fn disconnect(&mut self, _session: SessionId, _reason: DisconnectReason) {}
    }

    let view_palette = [
        ViewMask::PUBLIC,
        ViewMask::PUBLIC.union(ViewMask::OWNER),
        ViewMask::PUBLIC.union(ViewMask::PREDICTED),
        ViewMask::ALL,
    ];

    for seed in [0xA11C_0001u64, 0xB22D_0002, 0xC33E_0003, 0xD44F_0004] {
        let bridge = Rc::new(RefCell::new(ChaosBridge {
            rng: SplitMix(seed),
            chaos_enabled: true,
            to_client_lane0: Vec::new(),
            to_server_lane0: Vec::new(),
            to_client_lane2: Vec::new(),
            to_server_lane2: Vec::new(),
        }));
        let mut server = ServerRoom::new(
            schemas.clone(),
            ServerRoomConfig {
                max_datagram_bytes: 260, // tight MTU forcing multi-tick deferral!
                ..ServerRoomConfig::default()
            },
        );
        server.add_driver(Box::new(ChaosEndpoint {
            is_server: true,
            connected_sent: false,
            sid: SessionId::new(1, 1),
            bridge: Rc::clone(&bridge),
        }));
        let mut client = ClientRoom::new(
            ChaosEndpoint {
                is_server: false,
                connected_sent: false,
                sid: SessionId::new(1, 1),
                bridge: Rc::clone(&bridge),
            },
            schemas.clone(),
            ClientRoomConfig::default(),
        );

        let ents: Vec<EntityKey> = (1..=8u64).map(|id| entity(id, 0)).collect();
        let mut views = [ViewMask::PUBLIC; 8];
        let mut in_scope = [true; 8];
        let mut rng = SplitMix(seed ^ 0x55AA_55AA);
        let mut s_evs = Vec::new();
        let mut c_evs = Vec::new();
        let mut noop = NoopTelemetrySink;

        // Seed initial state (entities 6, 7 stay STATIONARY after tick 1!).
        for (idx, &e) in ents.iter().enumerate() {
            server
                .upsert_component(
                    e,
                    comp_id,
                    CompletedTick(1),
                    &pack_words_full(
                        [idx as f64 * 2.0, 1.0, 0.0],
                        100 + idx as u32,
                        20 + idx as u32,
                        40 + idx as u32,
                    ),
                    idx >= 6,
                )
                .unwrap();
        }

        // Chaos phase: 160 ticks of concurrent mutations, view toggles, evictions, and AOI flaps.
        let mut now_ms = 0u64;
        for tick in 1..=160u64 {
            now_ms += 16;
            let now = Timestamp::from_millis(now_ms);
            // Offset queued packet delivery timestamps to absolute clock inside bridge.
            {
                let mut b = bridge.borrow_mut();
                for (t, _) in &mut b.to_client_lane0 {
                    if *t < 100_000 {
                        *t += now.as_micros();
                    }
                }
                for (t, _) in &mut b.to_server_lane0 {
                    if *t < 100_000 {
                        *t += now.as_micros();
                    }
                }
            }

            // Mutate moving entities (0..6); keep entities 6..8 stationary!
            for (idx, &ent) in ents.iter().enumerate().take(6) {
                if rng.pct(50) {
                    let w = pack_words_full(
                        [
                            idx as f64 * 2.0 + tick as f64 * 0.125,
                            1.0,
                            (tick % 7) as f64 * 0.25,
                        ],
                        (100 + (tick as u32 + idx as u32)) % 1000,
                        ((tick as u32 * 3 + idx as u32) % 250) + 1,
                        ((tick as u32 * 5 + idx as u32) % 250) + 1,
                    );
                    server
                        .upsert_component(ent, comp_id, CompletedTick(tick), &w, false)
                        .unwrap();
                }
            }
            if tick % 7 == 0 {
                let idx = (rng.next() as usize) % 8;
                views[idx] = view_palette[(rng.next() as usize) % view_palette.len()];
            }
            if tick % 13 == 0 {
                let idx = (rng.next() as usize) % 5; // flap entities 0..5
                in_scope[idx] = !in_scope[idx];
            }
            if tick % 19 == 0 {
                let idx = (rng.next() as usize) % 8;
                if client.evict_local_baseline(ents[idx], comp_id) {
                    let _ = client.request_baseline_resync(ents[idx], comp_id);
                }
            }

            let _ = server.poll(now, PollBudget::default(), &mut s_evs);
            let _ = client.poll(now, PollBudget::default(), &mut c_evs);
            if client.session_id().is_some() && client.stage() == PeerStage::Loading {
                client.signal_in_game().unwrap();
            }
            server
                .broadcast_tick(
                    CompletedTick(tick),
                    now,
                    |_, _, vis, cands| {
                        for idx in 0..8usize {
                            if in_scope[idx] {
                                vis.push((ents[idx], views[idx]));
                                cands.push(PriorityCandidate {
                                    entity: ents[idx],
                                    component: comp_id,
                                    view: views[idx],
                                    base_relevance: 500 + (idx as u32) * 100,
                                    spawn_gen: 0,
                                });
                            }
                        }
                    },
                    &mut noop,
                )
                .unwrap();
        }

        // Quiescence phase: disable loss/reordering, keep all 8 entities in scope at stable views
        // (including promoting stationary entities to wide views!), and verify 100% exact convergence!
        bridge.borrow_mut().chaos_enabled = false;
        for tick in 161..=220u64 {
            now_ms += 25; // advance past backoff retry intervals so dropped resyncs fire cleanly!
            let now = Timestamp::from_millis(now_ms);
            let _ = server.poll(now, PollBudget::default(), &mut s_evs);
            let _ = client.poll(now, PollBudget::default(), &mut c_evs);
            server
                .broadcast_tick(
                    CompletedTick(tick),
                    now,
                    |_, _, vis, cands| {
                        for idx in 0..8usize {
                            vis.push((ents[idx], views[idx]));
                            cands.push(PriorityCandidate {
                                entity: ents[idx],
                                component: comp_id,
                                view: views[idx],
                                base_relevance: 1000,
                                spawn_gen: 0,
                            });
                        }
                    },
                    &mut noop,
                )
                .unwrap();
        }

        let schema = schemas.get(comp_id).unwrap();
        for (idx, &e) in ents.iter().enumerate() {
            assert!(
                client.is_entity_spawned(e),
                "seed={seed:#x} entity {idx} must be spawned after quiescence"
            );
            let srv_w = server.shadow().latest_words(e, comp_id).unwrap();
            let cli_w = client
                .latest_component_words(e, comp_id)
                .unwrap_or_else(|| {
                    panic!(
                        "seed={seed:#x} entity {idx} missing materialized baseline after quiescence"
                    )
                });
            let mut rem = schema.fields_for_view(views[idx]);
            while rem != 0 {
                let f_idx = rem.trailing_zeros() as usize;
                rem &= rem - 1;
                let off = schema.field_word_offset(f_idx).unwrap();
                let wc = usize::from(schema.fields()[f_idx].kind.word_count());
                assert_eq!(
                    &cli_w[off..off + wc],
                    &srv_w[off..off + wc],
                    "seed={seed:#x} entity {idx} field {f_idx} diverged under view {:?}",
                    views[idx]
                );
            }
        }
    }
}
