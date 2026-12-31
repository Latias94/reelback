//! Driver-independent transport contracts. Filter out loopback_contracts on socketless hosts.
#![forbid(unsafe_code)]

use reelback_core::*;
use reelback_simnet::{LinkProfile, SimNetwork};
use reelback_steam::{
    GnsClientDriver, GnsConfig, GnsQuickStatus, GnsTransportDriver, MockGnsNetwork,
};
use reelback_udp::{
    UdpClientCore, UdpConfig, UdpPeerAddr, UdpPsk, UdpServerCore, UdpServerKeypair,
};
use reelback_webrtc::{WebRtcClientDriver, WebRtcConfig, WebRtcServerDriver};
use reelback_webtransport_web::{
    WebSocketWebConfig, WebSocketWebCore, WebTransportWebConfig, WebTransportWebCore,
    WorkerCommand, WorkerEvent, state::BrowserCore,
};

const CAP: usize = 4;
const HOLD: PollBudget = PollBudget {
    max_events: 0,
    max_bytes: 0,
};
const ONE: PollBudget = PollBudget {
    max_events: 1,
    max_bytes: 1,
};
struct Auth;
impl AuthHook for Auth {
    fn authenticate(&mut self, payload: &[u8]) -> Result<PeerId, u16> {
        match payload {
            [id @ 1..=2] => Ok(PeerId(u32::from(*id))),
            _ => Err(403),
        }
    }
}

// A fixture only supplies endpoints and the physical packet pump. No transport
// messages are synthesized by the assertions, including for browser workers.
struct Pair<S, C, P> {
    server: S,
    clients: Vec<C>,
    pump: P,
    now: Timestamp,
    server_ids: Vec<SessionId>,
    incoming: Vec<TransportEvent>,
    replies: Vec<Vec<ClientTransportEvent>>,
}
fn pair<S: TransportDriver, C: ClientTransport, P: FnMut(&mut S, &mut [C], Timestamp)>(
    server: S,
    clients: Vec<C>,
    pump: P,
) -> Pair<S, C, P> {
    let mut h = Pair {
        server,
        replies: vec![vec![]; clients.len()],
        clients,
        pump,
        now: Timestamp::ZERO,
        server_ids: vec![],
        incoming: vec![],
    };
    h.until(|h| {
        h.incoming
            .iter()
            .filter(|e| matches!(e, TransportEvent::Connected { .. }))
            .count()
            == h.clients.len()
            && h.replies.iter().all(|events| {
                events
                    .iter()
                    .any(|e| matches!(e, ClientTransportEvent::Connected { .. }))
            })
    });
    let mut ids = vec![];
    for event in h.incoming.drain(..) {
        match event {
            TransportEvent::Connected {
                session, peer_id, ..
            } => ids.push((peer_id, session)),
            TransportEvent::PayloadLimitsChanged { .. } => {}
            _ => panic!("unexpected handshake event {event:?}"),
        }
    }
    ids.sort_by_key(|entry| entry.0);
    h.server_ids = ids.into_iter().map(|entry| entry.1).collect();
    for events in &mut h.replies {
        let mut connected = false;
        for event in events.drain(..) {
            match event {
                ClientTransportEvent::Connected { .. } => connected = true,
                ClientTransportEvent::PayloadLimitsChanged { .. } => {}
                _ => panic!("unexpected handshake event {event:?}"),
            }
        }
        assert!(connected);
    }
    h
}

impl<S: TransportDriver, C: ClientTransport, P: FnMut(&mut S, &mut [C], Timestamp)> Pair<S, C, P> {
    fn step(&mut self, budget: PollBudget) {
        self.now = self.now.saturating_add_micros(5_000);
        let before = self.incoming.len();
        let _ = self.server.poll(self.now, &mut self.incoming, budget);
        assert!(self.incoming.len() - before <= budget.max_events);
        assert!(
            self.incoming[before..]
                .iter()
                .map(TransportEvent::budget_bytes)
                .sum::<usize>()
                <= budget.max_bytes
        );
        self.server.flush(self.now);
        for (client, events) in self.clients.iter_mut().zip(&mut self.replies) {
            let _ = client.poll_client(self.now, events, ONE);
            client.flush(self.now);
        }
        (self.pump)(&mut self.server, &mut self.clients, self.now);
    }
    fn until(&mut self, done: impl Fn(&Self) -> bool) {
        for _ in 0..600 {
            self.step(ONE);
            if done(self) {
                return;
            }
        }
        panic!(
            "no progress at {:?}, server {:?}, clients {:?}",
            self.now, self.incoming, self.replies
        );
    }
    fn hold(&mut self) {
        for _ in 0..12 {
            self.step(HOLD);
        }
    }
    fn send(&mut self, i: usize, m: OutboundMessage) {
        self.clients[i].try_send(m, self.now).unwrap();
    }
    fn lane_fidelity(&mut self) {
        for lane in Lane::ALL {
            self.send(
                0,
                OutboundMessage {
                    lane,
                    payload: vec![lane as u8].into(),
                    deadline: None,
                },
            );
            self.until(|h| !messages(&h.incoming).is_empty());
            assert_eq!(messages(&self.incoming), [(lane, lane as u8)]);
            self.incoming.clear();
        }
    }
    fn deadlines(&mut self) {
        let before = self.clients[0]
            .telemetry(self.now)
            .unwrap()
            .application_drops;
        let past = Timestamp::from_micros(self.now.as_micros() - 1);
        self.send(0, OutboundMessage::fast_input(vec![99], Some(past)));
        assert_eq!(
            self.clients[0]
                .telemetry(self.now)
                .unwrap()
                .application_drops,
            before + 1
        );
        for exact in [false, true] {
            let deadline = if exact { self.now } else { past };
            for mut msg in [
                OutboundMessage::reliable_ordered(vec![1]),
                OutboundMessage::reliable_bulk(vec![2]),
            ] {
                msg.deadline = Some(deadline);
                self.send(0, msg);
            }
            self.until(|h| messages(&h.incoming).len() == 2);
            let mut got = messages(&self.incoming);
            got.sort_by_key(|v| v.1);
            assert_eq!(got, [(Lane::ReliableOrdered, 1), (Lane::ReliableBulk, 2)]);
            assert_eq!(
                self.clients[0]
                    .telemetry(self.now)
                    .unwrap()
                    .application_drops,
                before + 1
            );
            self.incoming.clear();
        }
        // Inclusive deadline: `now == deadline` is accepted at enqueue time, even if
        // a later flush advances past `deadline` and sheds the queued datagram.
        let at_boundary = OutboundMessage::fast_input(vec![98], Some(self.now));
        assert!(!at_boundary.is_expired(self.now));
        self.send(0, at_boundary);
        assert_eq!(
            self.clients[0]
                .telemetry(self.now)
                .unwrap()
                .application_drops,
            before + 1
        );
        for _ in 0..12 {
            self.step(ONE);
        }
        let delivered = messages(&self.incoming);
        assert!(delivered.is_empty() || delivered == [(Lane::UnreliableFast, 98)]);
        self.incoming.clear();

        // Future deadline on `Lane::UnreliableFast` must deliver intact end-to-end.
        let future = self.now.saturating_add_micros(10_000_000);
        self.send(0, OutboundMessage::fast_input(vec![97], Some(future)));
        for _ in 0..12 {
            self.step(ONE);
            if !self.incoming.is_empty() {
                break;
            }
        }
        assert_eq!(messages(&self.incoming), [(Lane::UnreliableFast, 97)]);
        self.incoming.clear();
    }
    fn fast_burst(&mut self, mode: Pressure) {
        let sid = self.server_ids[0];
        let before = self.server.telemetry(sid, self.now).unwrap();
        let mut accepted = 0;
        for i in 0..24 {
            let msg = OutboundMessage::fast_input(vec![i], None);
            match self.clients[0].try_send(msg, self.now) {
                Ok(()) => accepted += 1,
                Err(e) => {
                    assert!(matches!(mode, Pressure::Sender));
                    assert_eq!(e.error, SendError::WouldBlock);
                }
            }
        }
        self.hold();
        match mode {
            Pressure::Shedding(cap) => {
                let drops = self
                    .server
                    .telemetry(sid, self.now)
                    .unwrap()
                    .application_drops
                    - before.application_drops;
                assert!(drops >= (accepted - cap) as u64 && drops <= accepted as u64);
                self.send(0, OutboundMessage::reliable_ordered(vec![42]));
                self.hold();
                self.until(|h| messages(&h.incoming).contains(&(Lane::ReliableOrdered, 42)));
                for _ in 0..CAP {
                    self.step(ONE);
                }
                assert!(messages(&self.incoming).len() <= cap);
            }
            // Memory/SimNet reject excess writes synchronously. Stream transports
            // instead suspend the reader until poll returns receive credits.
            Pressure::Sender | Pressure::Credits => {
                if matches!(mode, Pressure::Sender) {
                    assert_eq!(accepted, CAP);
                    self.until(|h| messages(&h.incoming).len() == accepted);
                } else {
                    // Tokio reserves one extra receive slot per session.
                    let staged =
                        self.server.telemetry(sid, self.now).unwrap().rx_bytes - before.rx_bytes;
                    assert!(staged <= (CAP + 1) as u64);
                }
                self.send(0, OutboundMessage::reliable_ordered(vec![42]));
                self.until(|h| messages(&h.incoming).contains(&(Lane::ReliableOrdered, 42)));
                if self.server.capabilities(sid).unwrap().unreliable
                    == UnreliableCapability::ReliableFallback
                {
                    self.until(|h| messages(&h.incoming).len() == accepted + 1);
                }
            }
        }
        let got = messages(&self.incoming);
        assert!(
            got.iter()
                .all(|&(lane, b)| (lane == Lane::UnreliableFast && b < 24)
                    || (lane == Lane::ReliableOrdered && b == 42))
        );
        assert_eq!(
            got.iter().filter(|v| v.0 == Lane::ReliableOrdered).count(),
            1
        );
        self.incoming.clear();
    }
    fn mtu(&mut self, slots: usize, mut change: impl FnMut(&mut S, SessionId, usize, Timestamp)) {
        let sid = self.server_ids[0];
        let mut revision = self.server.payload_limits(sid).unwrap().revision;
        for value in [920, 700] {
            for i in 0..slots {
                self.send(0, OutboundMessage::reliable_ordered(vec![i as u8]));
            }
            self.hold();
            change(&mut self.server, sid, value, self.now);
            self.hold();
            self.until(|h| {
                messages(&h.incoming).len() == slots
                    && h.incoming
                        .iter()
                        .any(|e| matches!(e, TransportEvent::PayloadLimitsChanged { .. }))
            });
            assert_eq!(
                messages(&self.incoming),
                (0..slots)
                    .map(|i| (Lane::ReliableOrdered, i as u8))
                    .collect::<Vec<_>>()
            );
            for event in self.incoming.drain(..) {
                if let TransportEvent::PayloadLimitsChanged { session, limits } = event {
                    assert_eq!(session, sid);
                    assert!(limits.revision > revision);
                    revision = limits.revision;
                }
            }
            let limits = self.server.payload_limits(sid).unwrap();
            assert_eq!(limits.revision, revision);
            assert_eq!(limits.max_unreliable_payload, value);
        }
    }
    fn isolate(&mut self) {
        let bad = self.server_ids[0];
        let good = self.server_ids[1];
        assert_ne!(bad, good);
        for b in 0..CAP + 2 {
            self.send(0, OutboundMessage::reliable_ordered(vec![b as u8]));
        }
        self.hold();
        self.until(|h| {
            h.incoming
                .iter()
                .any(|e| matches!(e, TransportEvent::Disconnected { .. }))
        });
        let closes: Vec<_> = self
            .incoming
            .iter()
            .filter_map(|e| match e {
                TransportEvent::Disconnected { session, reason } => Some((*session, *reason)),
                _ => None,
            })
            .collect();
        assert!(
            matches!(closes.as_slice(),[(id,DisconnectReason::TransportFault(_))] if *id==bad),
            "{closes:?}"
        );
        assert!(self.server.capabilities(bad).is_none());
        self.incoming.clear();
        self.send(1, OutboundMessage::reliable_ordered(vec![55]));
        self.server
            .try_send(good, OutboundMessage::reliable_bulk(vec![66]), self.now)
            .unwrap();
        self.until(|h| {
            messages(&h.incoming).contains(&(Lane::ReliableOrdered, 55))
                && client_messages(&h.replies[1]).contains(&(Lane::ReliableBulk, 66))
        });
        assert!(self.incoming.iter().all(|e| e.session_id() == good));
        self.incoming.clear();
    }
    fn close(&mut self, i: usize) {
        let sid = self.server_ids[i];
        self.server
            .disconnect(sid, DisconnectReason::LocalClose(11));
        self.until(|h| {
            h.incoming
                .iter()
                .any(|e| matches!(e,TransportEvent::Disconnected{session,..} if *session==sid))
        });
        assert!(self.server.capabilities(sid).is_none());
    }
}
#[derive(Clone, Copy)]
enum Pressure {
    Sender,
    Shedding(usize),
    Credits,
}
fn messages(events: &[TransportEvent]) -> Vec<(Lane, u8)> {
    events
        .iter()
        .filter_map(|e| match e {
            TransportEvent::Message(m) => {
                assert_eq!(m.payload.len(), 1);
                Some((m.lane, m.payload[0]))
            }
            TransportEvent::Disconnected { .. } => panic!("unexpected close {e:?}"),
            _ => None,
        })
        .collect()
}
fn client_messages(events: &[ClientTransportEvent]) -> Vec<(Lane, u8)> {
    events
        .iter()
        .filter_map(|e| match e {
            ClientTransportEvent::Message { lane, payload, .. } => {
                assert_eq!(payload.len(), 1);
                Some((*lane, payload[0]))
            }
            ClientTransportEvent::Disconnected { .. } => panic!("unexpected close {e:?}"),
            _ => None,
        })
        .collect()
}

// Inclusive deadline contract: `now == deadline` is still valid; `now > deadline`
// expires only on the two unreliable lanes.
#[test]
fn fast_deadline_is_inclusive_and_expires_strictly_after() {
    let deadline = Timestamp::from_millis(1);
    let after = deadline.saturating_add_micros(1);
    let msg = OutboundMessage::fast_input(vec![1], Some(deadline));
    assert!(!msg.is_expired(deadline));
    assert!(msg.is_expired(after));
}

#[test]
fn memory() {
    let server = InMemoryServerDriver::new(
        InMemoryConfig {
            max_pending_messages: CAP,
            ..Default::default()
        },
        Auth,
    );
    let client = server.connect_local_client(vec![1]);
    let mut h = pair(server, vec![client], |_, _, _| {});
    h.lane_fidelity();
    h.deadlines();
    h.fast_burst(Pressure::Sender);
    h.mtu(CAP, |s, id, n, _| {
        assert!(s.set_payload_limits(
            id,
            PayloadLimits {
                max_unreliable_payload: n,
                ..Default::default()
            }
        ))
    });
    h.close(0);
}
#[test]
fn simnet() {
    let net = SimNetwork::new(42);
    let s = net.create_endpoint();
    let c = net.create_endpoint();
    let link = LinkProfile {
        max_send_queue_bytes: CAP,
        ..LinkProfile::lan()
    };
    let (_, cid) = net
        .try_connect_pair(&s, &c, LinkProfile::lan(), link)
        .unwrap();
    let mut h = pair(s, vec![SingleSessionClient::new(c, cid)], |_, _, _| {});
    h.lane_fidelity();
    h.deadlines();
    h.fast_burst(Pressure::Sender);
    h.mtu(CAP, |s, id, n, _| {
        net.set_max_unreliable_payload(s, id, n).unwrap();
    });
    h.close(0);
}
#[test]
fn gns() {
    let net = MockGnsNetwork::new();
    let backend = net.create_backend();
    let cfg = GnsConfig {
        max_pending_events: CAP,
        ..Default::default()
    };
    let server = GnsTransportDriver::new_server(backend.clone(), cfg, Auth).unwrap();
    let mut handles = vec![];
    let clients = (1..=2)
        .map(|i| {
            let b = net.create_backend();
            handles.push(net.connect(&backend, &b, GnsQuickStatus::default()).0);
            GnsClientDriver::new(b, cfg, vec![i]).unwrap()
        })
        .collect();
    let mut h = pair(server, clients, |_, _, _| {});
    h.lane_fidelity();
    h.deadlines();
    h.fast_burst(Pressure::Shedding(CAP / 2));
    h.mtu(CAP / 2, |_, _, n, _| {
        backend.set_status(
            handles[0],
            GnsQuickStatus {
                max_unreliable_payload: Some(n + reelback_steam::protocol::GNS_DATA_FRAME_OVERHEAD),
                ..Default::default()
            },
        )
    });
    h.isolate();
    h.close(1);
    assert_eq!(h.server.session_count(), 0);
}

#[test]
fn udp_sans_io() {
    let addr = UdpPeerAddr::V4([127, 0, 0, 1], 4000);
    let psk = UdpPsk::new([15; 32]);
    let mut cfg = UdpConfig {
        max_pending_events: CAP,
        max_messages_per_packet: 1,
        ..Default::default()
    };
    cfg.congestion.enabled = false;
    cfg.reliable.max_rto_us = 100_000;
    let ceiling = std::cell::Cell::new(1200);
    let server_kp = UdpServerKeypair::from_secret_bytes([16; 32]);
    let server_pk = server_kp.public_key();
    let server = UdpServerCore::new(
        server_kp,
        psk.clone(),
        [3; 32],
        Auth,
        cfg.clone(),
        Timestamp::ZERO,
    );
    let clients = (1..=2)
        .map(|i| {
            UdpClientCore::new(
                addr,
                server_pk,
                psk.clone(),
                [i; 32],
                vec![i],
                cfg.clone(),
                Timestamp::ZERO,
            )
            .unwrap()
        })
        .collect();
    let peer = |i: usize| UdpPeerAddr::V4([127, 0, 0, 1], 4100 + i as u16);
    let mut h = pair(server, clients, |s, clients, now| {
        for (i, c) in clients.iter_mut().enumerate() {
            for d in c.drain_outbound() {
                s.receive_datagram(peer(i), &d.payload, now);
            }
        }
        for d in s.drain_outbound() {
            if d.payload.len() > ceiling.get() {
                continue;
            }
            clients[usize::from(d.peer == peer(1))].receive_datagram(addr, &d.payload, now);
        }
    });
    h.lane_fidelity();
    h.deadlines();
    h.fast_burst(Pressure::Shedding(CAP / 2));
    // Force actual PMTU discovery with a full peer quota. Short reverse
    // probes keep the connection live without draining reliable ingress.
    let sid = h.server_ids[0];
    let mut revision = h.server.payload_limits(sid).unwrap().revision;
    for wire_size in [1024, 576] {
        for i in 0..CAP / 2 {
            h.send(0, OutboundMessage::reliable_ordered(vec![i as u8]));
        }
        h.hold();
        ceiling.set(wire_size);
        h.server
            .try_send(sid, OutboundMessage::reliable_bulk(vec![4; 2048]), h.now)
            .unwrap();
        for _ in 0..24 {
            h.now = h.now.saturating_add_micros(110_000);
            h.send(0, OutboundMessage::fast_input(vec![1], None));
            h.step(HOLD);
            if h.server.payload_limits(sid).unwrap().revision > revision {
                break;
            }
        }
        h.until(|h| {
            h.incoming
                .iter()
                .any(|e| matches!(e, TransportEvent::PayloadLimitsChanged { .. }))
                && messages(&h.incoming).len() == CAP / 2
        });
        assert_eq!(
            messages(&h.incoming),
            [(Lane::ReliableOrdered, 0), (Lane::ReliableOrdered, 1)]
        );
        let limits = h.server.payload_limits(sid).unwrap();
        assert!(h.incoming.contains(&TransportEvent::PayloadLimitsChanged {
            session: sid,
            limits
        }));
        assert_eq!(
            limits.max_unreliable_payload
                + reelback_udp::wire::DATA_OVERHEAD_BYTES
                + reelback_udp::wire::INNER_FAST_HEADER_BYTES,
            wire_size
        );
        assert!(limits.revision > revision);
        revision = limits.revision;
        h.incoming.clear();
    }
    h.isolate();
    h.close(1);
    assert_eq!(h.server.active_session_count(), 0);
}

#[test]
fn webrtc_virtual() {
    let cfg = WebRtcConfig {
        max_pending_events: CAP,
        ..Default::default()
    };
    let addr = |port| std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let mut server = WebRtcServerDriver::new(cfg.clone(), addr(4200), Auth).unwrap();
    let clients = (1..=2)
        .map(|i| {
            let mut c =
                WebRtcClientDriver::new(cfg.clone(), addr(4200 + u16::from(i)), vec![i]).unwrap();
            let (id, offer) = c.create_offer(Timestamp::ZERO).unwrap();
            let (_, answer) = server.accept_offer(&offer, Timestamp::ZERO).unwrap();
            c.accept_answer(id, &answer, Timestamp::ZERO).unwrap();
            c
        })
        .collect();
    let mut h = pair(server, clients, rtc_pump);
    h.lane_fidelity();
    h.deadlines();
    h.fast_burst(Pressure::Shedding(CAP));
    h.isolate();
    h.close(1);
}
fn rtc_pump(s: &mut WebRtcServerDriver, clients: &mut [WebRtcClientDriver], now: Timestamp) {
    let mut packets = vec![];
    s.drain_transmits(&mut packets);
    for d in packets.drain(..) {
        let c = &mut clients[usize::from(d.destination.port() - 4201)];
        let _ = c.handle_datagram(d.source, d.destination, &d.payload, now);
    }
    for c in clients {
        c.drain_transmits(&mut packets);
        for d in packets.drain(..) {
            let _ = s.handle_datagram(d.source, d.destination, &d.payload, now);
        }
    }
}

fn browser<const WS: bool>(mut server: BrowserCore<WS>, mut client: BrowserCore<WS>) {
    for core in [&mut server, &mut client] {
        assert!(matches!(
            core.pop_worker_command(),
            Some(WorkerCommand::Connect { .. } | WorkerCommand::ConnectWebSocket { .. })
        ));
        core.push_worker_event(
            WorkerEvent::Connected {
                bulk_streams: if WS { 1 } else { 2 },
                max_reliable_message: 4096,
                max_unreliable_payload: 1100,
                preferred_bulk_chunk: 1024,
            },
            Timestamp::ZERO,
        );
    }
    let mut credits = CAP / 2;
    let mut h = pair(
        ClientAsDriver::new(server),
        vec![client],
        move |s, clients, now| {
            while let Some(command) = s.inner_mut().pop_worker_command() {
                if let WorkerCommand::GrantRxCredit { count } = command {
                    credits += count;
                }
            }
            let c = &mut clients[0];
            // WS consumes a Worker credit for every lane. For WT we deliberately
            // inject a full window of Worker events to stress control admission.
            while (!WS || credits > 0)
                && let Some(command) = c.pop_worker_command()
            {
                if let WorkerCommand::Send { lane, payload, .. } = command {
                    if WS {
                        credits -= 1;
                    }
                    let bytes = payload.len();
                    s.inner_mut().push_worker_event(
                        WorkerEvent::Message {
                            lane,
                            payload: payload.into_vec(),
                        },
                        now,
                    );
                    c.push_worker_event(
                        WorkerEvent::TxAck {
                            lane,
                            bytes,
                            delivered: true,
                        },
                        now,
                    );
                }
            }
        },
    );
    h.lane_fidelity();
    h.deadlines();
    h.fast_burst(if WS {
        Pressure::Credits
    } else {
        Pressure::Shedding(CAP)
    });
    if !WS {
        h.mtu(CAP, |s, _, n, t| {
            s.inner_mut().push_worker_event(
                WorkerEvent::PayloadLimitsChanged {
                    max_unreliable_payload: n,
                },
                t,
            );
        });
    }
    h.close(0);
}
#[test]
fn browser_wt() {
    let make = || {
        WebTransportWebCore::connect(
            "https://example.test/".into(),
            vec![],
            WebTransportWebConfig {
                max_pending_events: CAP,
                ..Default::default()
            },
        )
        .unwrap()
    };
    browser(make(), make());
}
#[test]
fn browser_ws() {
    let make = || {
        WebSocketWebCore::connect(
            "wss://example.test/".into(),
            vec![],
            WebSocketWebConfig {
                max_pending_events: CAP,
                ..Default::default()
            },
        )
        .unwrap()
    };
    browser(make(), make());
}

#[test]
fn fallback_reject_and_timeout_retire_pending_sessions() {
    for reject in [true, false] {
        let mut s = InMemoryServerDriver::new(
            InMemoryConfig {
                max_sessions: 1,
                ..Default::default()
            },
            Auth,
        );
        let connector = s.connector();
        let child = std::cell::Cell::new(None);
        let mut f = FallbackTransportDriver::new(
            vec![CandidateSpec::new("memory", 10)],
            ReconnectPolicy::no_reconnect(),
            |_| {
                let c = connector.connect_local_client(vec![if reject { 0 } else { 1 }]);
                assert!(child.replace(Some(c.session_id())).is_none());
                Ok(Box::new(c))
            },
        )
        .unwrap();
        let mut events = vec![];
        let _ = f.poll_client(Timestamp::ZERO, &mut events, ONE);
        if reject {
            let _ = s.poll(Timestamp::ZERO, &mut vec![], ONE);
        }
        let now = Timestamp::from_millis(11);
        let _ = f.poll_client(now, &mut events, ONE);
        assert_eq!(f.active_candidate(), None);
        if reject {
            assert_eq!(
                f.stop_reason(),
                Some(FallbackStopReason::AuthRejected(
                    reelback_core::AuthRejectReason::Custom(403)
                ))
            );
            assert!(matches!(
                events.as_slice(),
                [ClientTransportEvent::Disconnected {
                    reason: DisconnectReason::AuthRejected(
                        reelback_core::AuthRejectReason::Custom(403)
                    ),
                }]
            ));
        } else {
            assert_eq!(f.stop_reason(), Some(FallbackStopReason::Exhausted));
            assert_eq!(f.last_failure(), Some(DisconnectReason::TimedOut));
            assert_eq!(
                events,
                vec![ClientTransportEvent::Disconnected {
                    reason: DisconnectReason::TimedOut,
                }]
            );
        }
        // A single-slot server must accept a new peer even after a cancelled dial.
        let replacement = s.connect_local_client(vec![1]);
        let mut accepted = vec![];
        let _ = s.poll(now, &mut accepted, PollBudget::default());
        assert!(s.peer_id(child.get().unwrap()).is_none());
        assert!(
            matches!(accepted.as_slice(),[TransportEvent::Connected{session,..}] if *session==replacement.session_id())
        );
    }
}

#[test]
fn fallback_never_reuses_external_session_ids() {
    // Both children deliberately start their own allocator at the same ID.
    // Mounting the reconnecting `FallbackTransportDriver` through `ClientAsDriver`
    // must assign a fresh generational `SessionId` per connection lifecycle.
    let mut servers = [0, 1].map(|_| InMemoryServerDriver::new(InMemoryConfig::default(), Auth));
    let mut connectors = servers.each_ref().map(|s| s.connector()).into_iter();
    let policy = ReconnectPolicy {
        initial_backoff_us: 1,
        jitter_permille: 0,
        max_cycles: Some(1),
        retry_on_remote_close: true,
        ..ReconnectPolicy::no_reconnect()
    };
    let mut f = ClientAsDriver::new(
        FallbackTransportDriver::new(vec![CandidateSpec::new("memory", 100)], policy, |_| {
            Ok(Box::new(
                connectors.next().unwrap().connect_local_client(vec![1]),
            ))
        })
        .unwrap(),
    );
    let mut ids = vec![];
    for (i, s) in servers.iter_mut().enumerate() {
        let now = Timestamp::from_millis(i as u64);
        let mut events = vec![];
        let _ = f.poll(now, &mut events, ONE);
        assert!(events.is_empty());
        let mut accepted = vec![];
        let _ = s.poll(now, &mut accepted, ONE);
        let inner = accepted[0].session_id();
        let _ = f.poll(now, &mut events, ONE);
        let [TransportEvent::Connected { session, .. }] = events.as_slice() else {
            panic!("{events:?}")
        };
        let external = *session;
        assert!(f.capabilities(external).is_some());
        for &old in &ids {
            assert_ne!(old, external);
            assert!(f.capabilities(old).is_none());
            assert_eq!(
                f.try_send(old, OutboundMessage::fast_input(vec![1], None), now)
                    .unwrap_err()
                    .error,
                SendError::NotConnected
            );
            // Disconnecting a retired generational handle MUST be a no-op on the live session.
            f.disconnect(old, DisconnectReason::LocalClose(99));
            assert!(f.capabilities(external).is_some());
        }
        ids.push(external);
        s.disconnect(inner, DisconnectReason::LocalClose(7));
        events.clear();
        let _ = f.poll(now, &mut events, ONE);
        assert!(
            matches!(events.as_slice(),[TransportEvent::Disconnected{session,..}] if *session==external)
        );
        assert!(f.capabilities(external).is_none());
    }
    assert_eq!(f.inner().stop_reason(), Some(FallbackStopReason::Exhausted));
}

mod loopback_contracts {
    use super::*;
    use reelback_stress::webrtc_udp::{UdpWebRtcClientAdapter, UdpWebRtcServerAdapter};
    use reelback_udp::{UdpClientDriver, UdpServerDriver};
    use reelback_webtransport_native::{
        ClientTlsConfig, SelfSignedIdentity, WebTransportClientDriver, WebTransportConfig,
        WebTransportServerDriver,
    };
    use reelback_ws::{WebSocketClientDriver, WebSocketConfig, WebSocketServerDriver};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::time::Duration;
    use tokio::runtime::Runtime;

    const LOCAL: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    fn runtime() -> Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    }
    // With max_sessions=1, the subsequent successful dial proves that the
    // failed authentication did not consume the server's only session slot.
    fn reject(rt: &Runtime, mut bad: impl ClientTransport) {
        let mut events = vec![];
        rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(1), async {
                let mut ticks = tokio::time::interval(Duration::from_millis(2));
                let start = tokio::time::Instant::now();
                while events.is_empty() {
                    ticks.tick().await;
                    let now = Timestamp::from_micros(start.elapsed().as_micros() as u64);
                    let _ = bad.poll_client(now, &mut events, ONE);
                }
            })
            .await
            .expect("loopback rejection timeout");
        });
        terminal_client(
            &bad,
            &events,
            DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(403)),
        );
    }
    fn exercise<S: TransportDriver, C: ClientTransport>(
        rt: &Runtime,
        s: S,
        clients: Vec<C>,
        pressure: Pressure,
    ) {
        let stop = std::time::Instant::now() + Duration::from_secs(2);
        let mut interval = rt.block_on(async { tokio::time::interval(Duration::from_millis(2)) });
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut h = pair(s, clients, |_, _, _| {
            assert!(
                std::time::Instant::now() < stop,
                "loopback timeout (requires OS sockets)"
            );
            rt.block_on(interval.tick());
        });
        h.lane_fidelity();
        h.deadlines();
        h.fast_burst(pressure);
        if matches!(pressure, Pressure::Shedding(_)) {
            h.isolate();
            h.close(1);
        } else {
            h.close(0);
        }
    }
    #[test]
    fn ws() {
        let rt = runtime();
        let cfg = WebSocketConfig {
            inbound_event_capacity: CAP,
            max_sessions: 1,
            ..Default::default()
        };
        let s = WebSocketServerDriver::bind(LOCAL, cfg, Auth, rt.handle()).unwrap();
        let url = format!("ws://{}", s.local_addr());
        reject(
            &rt,
            WebSocketClientDriver::connect(
                url.clone(),
                reelback_ws::WebSocketTlsConfig::Plaintext,
                vec![3],
                cfg,
                rt.handle(),
            )
            .unwrap(),
        );
        let c = WebSocketClientDriver::connect(
            url,
            reelback_ws::WebSocketTlsConfig::Plaintext,
            vec![1],
            cfg,
            rt.handle(),
        )
        .unwrap();
        exercise(&rt, s, vec![c], Pressure::Credits);
    }
    #[test]
    fn wt_native() {
        let rt = runtime();
        let cfg = WebTransportConfig {
            inbound_event_capacity: CAP,
            max_sessions: 1,
            ..Default::default()
        };
        let identity = SelfSignedIdentity::build_dev_lan(["localhost", "127.0.0.1"], 12).unwrap();
        let s = WebTransportServerDriver::bind(LOCAL, &identity, cfg, Auth, rt.handle()).unwrap();
        let url = format!("https://{}", s.local_addr());
        let tls = ClientTlsConfig::ServerCertificateHashes(vec![s.cert_sha256()]);
        reject(
            &rt,
            WebTransportClientDriver::connect(url.clone(), tls.clone(), vec![3], cfg, rt.handle())
                .unwrap(),
        );
        let c = WebTransportClientDriver::connect(url, tls, vec![1], cfg, rt.handle()).unwrap();
        exercise(&rt, s, vec![c], Pressure::Credits);
    }
    #[test]
    fn udp_socket() {
        let rt = runtime();
        let psk = UdpPsk::new([29; 32]);
        let cfg = UdpConfig {
            max_pending_events: CAP,
            max_messages_per_packet: 1,
            ..Default::default()
        };
        let s = UdpServerDriver::bind(
            LOCAL,
            UdpServerKeypair::from_secret_bytes([30; 32]),
            psk.clone(),
            Auth,
            cfg.clone(),
            Timestamp::ZERO,
        )
        .unwrap();
        let pk = s.public_key();
        let clients = (1..=2)
            .map(|i| {
                UdpClientDriver::connect(
                    s.local_addr().unwrap(),
                    pk,
                    psk.clone(),
                    vec![i],
                    cfg.clone(),
                    Timestamp::ZERO,
                )
                .unwrap()
            })
            .collect();
        exercise(&rt, s, clients, Pressure::Shedding(CAP / 2));
    }
    #[test]
    fn webrtc_socket() {
        let rt = runtime();
        let cfg = WebRtcConfig {
            max_pending_events: CAP,
            ..Default::default()
        };
        let (s, signal) = UdpWebRtcServerAdapter::bind_loopback(cfg.clone(), Auth).unwrap();
        let clients = (1..=2)
            .map(|i| {
                UdpWebRtcClientAdapter::connect_loopback(
                    cfg.clone(),
                    vec![i],
                    &signal,
                    Timestamp::ZERO,
                )
                .unwrap()
                .0
            })
            .collect();
        exercise(&rt, s, clients, Pressure::Shedding(CAP));
    }
}

fn terminal(driver: &impl TransportDriver, events: &[TransportEvent], expected: DisconnectReason) {
    let [TransportEvent::Disconnected { session, reason }] = events else {
        panic!("expected a single terminal event, got {events:?}")
    };
    assert_eq!(*reason, expected);
    assert!(driver.capabilities(*session).is_none());
    assert!(driver.payload_limits(*session).is_none());
}

fn terminal_client(
    client: &impl ClientTransport,
    events: &[ClientTransportEvent],
    expected: DisconnectReason,
) {
    let [ClientTransportEvent::Disconnected { reason }] = events else {
        panic!("expected a single terminal event, got {events:?}")
    };
    assert_eq!(*reason, expected);
    assert!(client.capabilities().is_none());
    assert!(client.payload_limits().is_none());
}

#[test]
fn udp_preconnect() {
    for timeout in [false, true] {
        let psk = UdpPsk::new([3; 32]);
        let cfg = UdpConfig {
            handshake_timeout_us: 200_000,
            ..Default::default()
        };
        let kp = UdpServerKeypair::from_secret_bytes([4; 32]);
        let pk = kp.public_key();
        let mut s =
            UdpServerCore::new(kp, psk.clone(), [1; 32], Auth, cfg.clone(), Timestamp::ZERO);
        let mut c = UdpClientCore::new(
            UdpPeerAddr::Virtual(1),
            pk,
            psk,
            [2; 32],
            vec![3],
            cfg,
            Timestamp::ZERO,
        )
        .unwrap();
        let mut events = vec![];
        for tick in 0..40 {
            let now = Timestamp::from_millis(tick * 10);
            let _ = c.poll_client(now, &mut events, ONE);
            for d in c.drain_outbound() {
                s.receive_datagram(UdpPeerAddr::Virtual(2), &d.payload, now);
            }
            let mut server_events = vec![];
            let _ = s.poll(now, &mut server_events, ONE);
            assert!(server_events.is_empty());
            for d in s.drain_outbound() {
                if !timeout {
                    c.receive_datagram(UdpPeerAddr::Virtual(1), &d.payload, now);
                }
            }
        }
        terminal_client(
            &c,
            &events,
            if timeout {
                DisconnectReason::TimedOut
            } else {
                DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(403))
            },
        );
        assert_eq!(s.active_session_count(), 0);
        assert_eq!(s.pending_handshake_count(), 0);
    }
}

#[test]
fn gns_preconnect() {
    let net = MockGnsNetwork::new();
    let backend = net.create_backend();
    let bad = net.create_backend();
    let silent = net.create_backend();
    let cfg = GnsConfig {
        handshake_timeout_us: 200_000,
        ..Default::default()
    };
    let mut s = GnsTransportDriver::new_server(backend.clone(), cfg, Auth).unwrap();
    let mut c = GnsClientDriver::new(bad.clone(), cfg, vec![3]).unwrap();
    net.connect(&backend, &bad, GnsQuickStatus::default());
    net.connect(&backend, &silent, GnsQuickStatus::default());
    let mut events = vec![];
    let mut server_events = vec![];
    for ms in [0, 10, 20, 30, 250, 300] {
        let now = Timestamp::from_millis(ms);
        let _ = c.poll_client(now, &mut events, ONE);
        let _ = s.poll(now, &mut server_events, ONE);
        if ms == 30 {
            assert_eq!(s.session_count(), 1);
        }
    }
    terminal_client(
        &c,
        &events,
        DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(403)),
    );
    assert!(
        !server_events
            .iter()
            .any(|e| matches!(e, TransportEvent::Connected { .. }))
    );
    assert_eq!(s.session_count(), 0);
    assert_eq!(backend.active_link_count(), 0);
}

#[test]
fn webrtc_preconnect() {
    for timeout in [false, true] {
        let cfg = WebRtcConfig {
            handshake_timeout_us: 500_000,
            ..Default::default()
        };
        let mut s =
            WebRtcServerDriver::new(cfg.clone(), ([127, 0, 0, 1], 4200).into(), Auth).unwrap();
        let mut c = WebRtcClientDriver::new(cfg, ([127, 0, 0, 1], 4201).into(), vec![3]).unwrap();
        let (id, offer) = c.create_offer(Timestamp::ZERO).unwrap();
        let (_, answer) = s.accept_offer(&offer, Timestamp::ZERO).unwrap();
        c.accept_answer(id, &answer, Timestamp::ZERO).unwrap();
        let mut events = vec![];
        let mut server_events = vec![];
        for tick in 0..160 {
            let now = Timestamp::from_millis(tick * 10);
            let _ = c.poll_client(now, &mut events, ONE);
            let _ = s.poll(now, &mut server_events, ONE);
            if !timeout {
                rtc_pump(&mut s, std::slice::from_mut(&mut c), now);
            }
        }
        let reason = if timeout {
            DisconnectReason::TimedOut
        } else {
            DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(403))
        };
        terminal_client(&c, &events, reason);
        terminal(&s, &server_events, reason);
        assert_eq!(s.session_count(), 0);
    }
}

#[test]
fn browser_preconnect() {
    fn check<const WS: bool>(mut c: BrowserCore<WS>, reason: DisconnectReason) {
        c.pop_worker_command().unwrap();
        c.push_worker_event(WorkerEvent::Disconnected { reason }, Timestamp::ZERO);
        let mut events = vec![];
        for _ in 0..2 {
            let _ = c.poll_client(Timestamp::ZERO, &mut events, ONE);
        }
        terminal_client(&c, &events, reason);
    }
    for reason in [
        DisconnectReason::AuthRejected(reelback_core::AuthRejectReason::Custom(403)),
        DisconnectReason::TimedOut,
    ] {
        check(
            WebSocketWebCore::connect("wss://example.test/".into(), vec![], Default::default())
                .unwrap(),
            reason,
        );
        check(
            WebTransportWebCore::connect(
                "https://example.test/".into(),
                vec![],
                Default::default(),
            )
            .unwrap(),
            reason,
        );
    }
}
