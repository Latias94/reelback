//! Real client/server room contracts across transport swaps.
#![forbid(unsafe_code)]

use std::cell::Cell;
use std::net::{Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

use reelback_core::{
    AuthHook, CandidateSpec, ClientRoom, ClientRoomConfig, ClientRoomEvent, CompletedTick,
    DisconnectReason, EntityKey, FallbackEvent, FallbackPhase, FallbackStopReason,
    FallbackTransportDriver, Lane, NetworkEntityId, NoopTelemetrySink, PeerId, PeerStage,
    PollBudget, PriorityCandidate, ReconnectPolicy, SequentialAuthHook, ServerRoom,
    ServerRoomConfig, ServerRoomEvent, SessionId, Timestamp, TransportDriver, UnreliableCapability,
};
use reelback_udp::{UdpClientDriver, UdpConfig, UdpPsk, UdpServerDriver};
use reelback_webtransport_native::{
    ClientTlsConfig, SelfSignedIdentity, WebTransportClientDriver, WebTransportConfig,
    WebTransportServerDriver,
};
use reelback_wire::{ComponentId, ComponentSchema, FieldDesc, FieldKind, SchemaTable, ViewMask};
use reelback_ws::{WebSocketClientDriver, WebSocketConfig, WebSocketServerDriver};
use tokio::runtime::{Builder, Runtime};

const WS: CandidateSpec = CandidateSpec::new("websocket", 3000);

fn runtime() -> Runtime {
    Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

fn listen(rt: &Runtime, server: &mut ServerRoom, auth: impl AuthHook + Send + 'static) -> String {
    let ws = WebSocketServerDriver::bind(
        (Ipv4Addr::LOCALHOST, 0).into(),
        WebSocketConfig::default(),
        auth,
        rt.handle(),
    )
    .unwrap();
    let url = format!("ws://{}", ws.local_addr());
    server.add_driver(Box::new(ws));
    url
}

fn ws_client(rt: &Runtime, url: &str) -> Box<dyn TransportDriver> {
    Box::new(
        WebSocketClientDriver::connect(
            url.to_owned(),
            Vec::new(),
            WebSocketConfig::default(),
            rt.handle(),
        )
        .unwrap(),
    )
}

struct Game {
    server: ServerRoom,
    schemas: SchemaTable,
    component: ComponentId,
    epoch: Instant,
    tick: u64,
}

impl Game {
    fn new() -> Self {
        static FIELDS: [FieldDesc; 1] =
            [
                FieldDesc::new("hp", FieldKind::BoundedU32 { min: 0, max: 100 })
                    .with_view(ViewMask::PUBLIC),
            ];
        let schema = ComponentSchema::new("Health", 1, &FIELDS).unwrap();
        let component = schema.id();
        let mut schemas = SchemaTable::new();
        schemas.register(schema).unwrap();
        Self {
            server: ServerRoom::new(schemas.clone(), ServerRoomConfig::default()),
            schemas,
            component,
            epoch: Instant::now(),
            tick: 0,
        }
    }

    fn now(&self) -> Timestamp {
        Timestamp::from_micros(self.epoch.elapsed().as_micros() as u64)
    }

    // Require both a spawn and a subsequent change, plus an ordered round trip on this session.
    fn play<D: TransportDriver>(&mut self, client: &mut ClientRoom<D>, hp: u32) -> SessionId {
        let deadline = Instant::now() + Duration::from_secs(6);
        let (mut se, mut ce) = (Vec::new(), Vec::new());
        let entity = EntityKey::new(NetworkEntityId::new(7).unwrap(), 0);
        let component = self.component;
        let (mut confirmed, mut echoed, mut spawned) = (false, false, false);
        let mut connected = None;
        while Instant::now() < deadline {
            let now = self.now();
            let _ = self.server.poll(now, PollBudget::default(), &mut se);
            for event in se.drain(..) {
                if let ServerRoomEvent::AppMessageReceived {
                    session,
                    lane,
                    payload,
                    ..
                } = event
                {
                    assert_eq!(lane, Lane::ReliableOrdered);
                    assert_eq!(payload, b"ping");
                    self.server
                        .send_app_message(session, lane, b"pong")
                        .unwrap();
                }
            }
            if confirmed {
                self.tick += 1;
                let tick = CompletedTick(self.tick);
                let value = if spawned { hp - 1 } else { hp };
                self.server
                    .upsert_component(entity, component, tick, &[value], false)
                    .unwrap();
                self.server
                    .broadcast_tick(
                        tick,
                        now,
                        |_, _, visible, candidates| {
                            visible.push((entity, ViewMask::PUBLIC));
                            candidates.push(PriorityCandidate {
                                entity,
                                component,
                                view: ViewMask::PUBLIC,
                                base_relevance: 1000,
                                spawn_gen: 0,
                            });
                        },
                        &mut NoopTelemetrySink,
                    )
                    .unwrap();
            }
            let _ = client.poll(now, PollBudget::default(), &mut ce);
            for event in ce.drain(..) {
                match event {
                    ClientRoomEvent::Connected { session, .. } => {
                        assert!(connected.replace(session).is_none());
                        assert_eq!(client.stage(), PeerStage::Loading);
                        let caps = client.capabilities().unwrap();
                        assert_eq!(caps.unreliable, UnreliableCapability::ReliableFallback);
                        assert_eq!(caps.effective_input_redundancy(4), 1);
                        client.signal_in_game().unwrap();
                    }
                    ClientRoomEvent::InGameConfirmed => {
                        confirmed = true;
                        client
                            .send_app_message(Lane::ReliableOrdered, b"ping")
                            .unwrap();
                    }
                    ClientRoomEvent::AppMessageReceived { lane, payload } => {
                        assert_eq!(lane, Lane::ReliableOrdered);
                        assert_eq!(payload, b"pong");
                        echoed = true;
                    }
                    ClientRoomEvent::Disconnected { reason } => {
                        panic!("unexpected disconnect {reason:?}")
                    }
                    _ => {}
                }
            }
            let words = client.latest_component_words(entity, component);
            spawned |= words == Some(&[hp][..]);
            if echoed && confirmed && spawned && words == Some(&[hp - 1][..]) {
                assert_eq!(client.stage(), PeerStage::InGame);
                return connected.unwrap();
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        panic!(
            "game deadline, connected={connected:?} confirmed={confirmed} spawned={spawned} echoed={echoed}"
        );
    }
}

#[test]
fn unreachable_webtransport_falls_back_to_live_websocket_gameplay() {
    let rt = runtime();
    let mut game = Game::new();
    let url = listen(&rt, &mut game.server, SequentialAuthHook::default());
    // Hold a silent UDP port for the entire handshake to prevent a bind race.
    let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let wt_url = format!("https://{}", sink.local_addr().unwrap());
    let driver = FallbackTransportDriver::new(
        vec![CandidateSpec::new("webtransport", 300), WS],
        ReconnectPolicy::no_reconnect(),
        |index| {
            if index == 0 {
                Ok(Box::new(
                    WebTransportClientDriver::connect(
                        wt_url.clone(),
                        ClientTlsConfig::ServerCertificateHashes(vec![[42; 32]]),
                        Vec::new(),
                        WebTransportConfig::default(),
                        rt.handle(),
                    )
                    .unwrap(),
                ))
            } else {
                Ok(ws_client(&rt, &url))
            }
        },
    )
    .unwrap();
    let mut client = ClientRoom::new(driver, game.schemas.clone(), ClientRoomConfig::default());
    game.play(&mut client, 90);
    assert_eq!(client.driver().active_candidate(), Some((1, "websocket")));
    let mut history = Vec::new();
    client.driver_mut().drain_fallback_events(&mut history);
    assert!(
        matches!(
            history.as_slice(),
            [
                FallbackEvent::Attempting {
                    candidate_index: 0,
                    ..
                },
                FallbackEvent::FailedOver {
                    from_index: 0,
                    to_index: 1,
                    reason: DisconnectReason::TimedOut | DisconnectReason::TransportFault(_)
                },
                FallbackEvent::Attempting {
                    candidate_index: 1,
                    ..
                },
                FallbackEvent::Connected {
                    candidate_index: 1,
                    ..
                }
            ]
        ),
        "{history:?}"
    );
}

struct Reject;
impl AuthHook for Reject {
    fn authenticate(&mut self, _: &[u8]) -> Result<PeerId, u16> {
        Err(401)
    }
}

#[test]
fn rejected_websocket_never_dials_open_server() {
    let rt = runtime();
    let mut game = Game::new();
    let rejected = listen(&rt, &mut game.server, Reject);
    let open = listen(&rt, &mut game.server, SequentialAuthHook::default());
    let calls = Cell::new(0);
    let driver = FallbackTransportDriver::new(
        vec![WS, CandidateSpec::new("open", 3000)],
        ReconnectPolicy::default(),
        |i| {
            calls.set(calls.get() + 1);
            Ok(ws_client(&rt, if i == 0 { &rejected } else { &open }))
        },
    )
    .unwrap();
    let mut client = ClientRoom::new(driver, game.schemas.clone(), ClientRoomConfig::default());
    let mut events = Vec::new();
    while game.epoch.elapsed() < Duration::from_secs(4) && events.is_empty() {
        let now = game.now();
        let _ = game
            .server
            .poll(now, PollBudget::default(), &mut Vec::new());
        let _ = client.poll(now, PollBudget::default(), &mut events);
        std::thread::sleep(Duration::from_millis(2));
    }
    let outcome = client.poll(
        Timestamp::from_millis(60_000),
        PollBudget::default(),
        &mut events,
    );
    let mut history = Vec::new();
    client.driver_mut().drain_fallback_events(&mut history);
    assert_eq!(calls.get(), 1, "unexpected dial history {history:?}");
    assert_eq!(
        events,
        vec![ClientRoomEvent::Disconnected {
            reason: DisconnectReason::AuthRejected(401)
        }]
    );
    assert_eq!(
        client.driver().phase(),
        FallbackPhase::Stopped {
            reason: FallbackStopReason::AuthRejected(401)
        }
    );
    assert_eq!(outcome.next_wakeup, None);
}

#[test]
fn live_websocket_reconnects_and_replication_resumes() {
    let rt = runtime();
    let mut game = Game::new();
    let url = listen(&rt, &mut game.server, SequentialAuthHook::default());
    // WS encodes a server kick as a peer close with an application code.
    let policy = ReconnectPolicy {
        retry_on_remote_close: true,
        initial_backoff_us: 40_000,
        jitter_permille: 0,
        ..ReconnectPolicy::default()
    };
    let driver =
        FallbackTransportDriver::new(vec![WS], policy, |_| Ok(ws_client(&rt, &url))).unwrap();
    let mut client = ClientRoom::new(driver, game.schemas.clone(), ClientRoomConfig::default());
    let first = game.play(&mut client, 80);
    let (sid, _) = game.server.in_game_peers().next().unwrap();
    assert!(
        game.server
            .disconnect_peer(sid, DisconnectReason::TransportFault(99))
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut events = Vec::new();
    loop {
        assert!(Instant::now() < deadline, "client missed server disconnect");
        let now = game.now();
        let _ = game
            .server
            .poll(now, PollBudget::default(), &mut Vec::new());
        let out = client.poll(now, PollBudget::default(), &mut events);
        if let Some(reason) = events.drain(..).find_map(|event| match event {
            ClientRoomEvent::Disconnected { reason } => Some(reason),
            _ => None,
        }) {
            assert!(
                matches!(
                    reason,
                    DisconnectReason::RemoteClose(99) | DisconnectReason::TransportFault(_)
                ),
                "unexpected kick reason {reason:?}"
            );
            assert_eq!(out.next_wakeup, Some(now.saturating_add_micros(40_000)));
            assert_eq!(client.stage(), PeerStage::Loading);
            assert_eq!(client.session_id(), None);
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let second = game.play(&mut client, 50);
    assert_ne!(first, second);
    assert!(client.driver().capabilities(first).is_none());
}

struct FixedPeer;
impl AuthHook for FixedPeer {
    fn authenticate(&mut self, _: &[u8]) -> Result<PeerId, u16> {
        Ok(PeerId(77))
    }
}

fn check_post_connect_rejections<D: TransportDriver + 'static>(
    game: &mut Game,
    candidate: CandidateSpec,
    dial: impl Fn(Timestamp) -> D,
) {
    assert_stops_after_one_dial(game, candidate, &dial, SchemaTable::new(), 0x5343);

    // Reserve the same identity only after the schema-mismatched session has retired.
    let deadline = Instant::now() + Duration::from_secs(5);
    let (mut se, mut ce) = (Vec::new(), Vec::new());
    while game.server.peer_count() != 0 {
        assert!(
            Instant::now() < deadline,
            "schema mismatch session still live"
        );
        let _ = game.server.poll(game.now(), PollBudget::default(), &mut se);
        std::thread::yield_now();
    }
    let mut holder = ClientRoom::new(
        dial(game.now()),
        game.schemas.clone(),
        ClientRoomConfig::default(),
    );
    while holder.session_id().is_none() || game.server.session_for_peer(PeerId(77)).is_none() {
        assert!(
            Instant::now() < deadline,
            "holder failed to connect: {se:?} {ce:?}"
        );
        let now = game.now();
        let _ = game.server.poll(now, PollBudget::default(), &mut se);
        let _ = holder.poll(now, PollBudget::default(), &mut ce);
        std::thread::yield_now();
    }
    let original = game.server.session_for_peer(PeerId(77));
    assert_stops_after_one_dial(game, candidate, &dial, game.schemas.clone(), 409);
    assert_eq!(game.server.session_for_peer(PeerId(77)), original);
}

fn assert_stops_after_one_dial<D: TransportDriver + 'static>(
    game: &mut Game,
    candidate: CandidateSpec,
    dial: impl Fn(Timestamp) -> D,
    schemas: SchemaTable,
    code: u16,
) {
    let policy = ReconnectPolicy {
        retry_on_remote_close: true,
        initial_backoff_us: 20_000,
        jitter_permille: 0,
        ..ReconnectPolicy::default()
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    let (mut se, mut ce) = (Vec::new(), Vec::new());
    let calls = Cell::new(0);
    let start = game.now();
    let driver = FallbackTransportDriver::new(
        vec![candidate, CandidateSpec::new("backup", 3000)],
        policy,
        |index| {
            calls.set(calls.get() + 1);
            assert_eq!(index, 0, "unexpected fallback for {code}");
            Ok(Box::new(dial(start)))
        },
    )
    .unwrap();
    let mut client = ClientRoom::new(driver, schemas, ClientRoomConfig::default());
    let mut disconnected = None;
    while disconnected.is_none() && Instant::now() < deadline {
        let now = game.now();
        let _ = game.server.poll(now, PollBudget::default(), &mut se);
        let _ = client.poll(now, PollBudget::default(), &mut ce);
        for event in ce.drain(..) {
            match event {
                ClientRoomEvent::Connected { .. } if code == 0x5343 => {
                    client.signal_in_game().unwrap()
                }
                ClientRoomEvent::Disconnected { reason } => disconnected = Some(reason),
                _ => {}
            }
        }
        std::thread::yield_now();
    }
    assert_eq!(
        disconnected,
        Some(DisconnectReason::AuthRejected(code)),
        "{se:?}"
    );
    let reason = FallbackStopReason::AuthRejected(code);
    assert_eq!(client.driver().phase(), FallbackPhase::Stopped { reason });
    let out = client.poll(
        Timestamp::from_millis(60_000),
        PollBudget::default(),
        &mut ce,
    );
    let mut history = Vec::new();
    client.driver_mut().drain_fallback_events(&mut history);
    assert_eq!(out.next_wakeup, None);
    assert_eq!(calls.get(), 1, "{history:?}");
    assert!(
        matches!(
            history.as_slice(),
            [
                FallbackEvent::Attempting { candidate_index: 0, cycle: 0, .. },
                FallbackEvent::Connected { candidate_index: 0, .. },
                FallbackEvent::Stopped { reason: stopped },
            ] if *stopped == reason
        ),
        "{history:?}"
    );
}

#[test]
fn post_connect_schema_mismatch_and_duplicate_peer_never_reconnect_over_ws() {
    let rt = runtime();
    let mut game = Game::new();
    let url = listen(&rt, &mut game.server, FixedPeer);
    check_post_connect_rejections(&mut game, WS, |_| {
        WebSocketClientDriver::connect(
            url.clone(),
            Vec::new(),
            WebSocketConfig::default(),
            rt.handle(),
        )
        .unwrap()
    });
}

#[test]
fn post_connect_schema_mismatch_and_duplicate_peer_never_reconnect_over_udp() {
    let mut game = Game::new();
    let psk = UdpPsk::new([42; 32]);
    let server = UdpServerDriver::bind(
        (Ipv4Addr::LOCALHOST, 0),
        psk.clone(),
        FixedPeer,
        UdpConfig::default(),
        game.now(),
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    game.server.add_driver(Box::new(server));
    check_post_connect_rejections(&mut game, CandidateSpec::new("udp", 3000), |now| {
        UdpClientDriver::connect(addr, psk.clone(), Vec::new(), UdpConfig::default(), now).unwrap()
    });
}

#[test]
fn post_connect_schema_mismatch_and_duplicate_peer_never_reconnect_over_webtransport() {
    let rt = runtime();
    let mut game = Game::new();
    let identity = SelfSignedIdentity::build_dev_lan(["localhost", "127.0.0.1"], 12).unwrap();
    let cfg = WebTransportConfig::default();
    let server = WebTransportServerDriver::bind(
        (Ipv4Addr::LOCALHOST, 0).into(),
        &identity,
        cfg,
        FixedPeer,
        rt.handle(),
    )
    .unwrap();
    let url = format!("https://{}", server.local_addr());
    let hash = server.cert_sha256();
    game.server.add_driver(Box::new(server));
    check_post_connect_rejections(&mut game, CandidateSpec::new("webtransport", 3000), |_| {
        WebTransportClientDriver::connect(
            url.clone(),
            ClientTlsConfig::ServerCertificateHashes(vec![hash]),
            Vec::new(),
            cfg,
            rt.handle(),
        )
        .unwrap()
    });
}

#[test]
fn current_thread_fallback_disconnect_flushes_ws_close_code_to_server() {
    // P1 #5: On a single-threaded runtime, `FallbackTransportDriver::disconnect` calls
    // `inner.disconnect` and immediately drops `WebSocketClientDriver`; the active WS session
    // task MUST still flush its RFC 6455 Close frame with code 42 instead of aborting!
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let mut server = WebSocketServerDriver::bind(
            (Ipv4Addr::LOCALHOST, 0).into(),
            WebSocketConfig::default(),
            SequentialAuthHook::default(),
            &tokio::runtime::Handle::current(),
        )
        .unwrap();
        let url = format!("ws://{}", server.local_addr());
        let handle = tokio::runtime::Handle::current();
        let mut drv =
            FallbackTransportDriver::new(vec![WS], ReconnectPolicy::no_reconnect(), |_| {
                Ok(Box::new(
                    WebSocketClientDriver::connect(
                        url.clone(),
                        Vec::new(),
                        WebSocketConfig::default(),
                        &handle,
                    )
                    .unwrap(),
                ))
            })
            .unwrap();

        let (mut se, mut ce) = (Vec::new(), Vec::new());
        let mut cli_sid = None;
        let mut srv_connected = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while (cli_sid.is_none() || !srv_connected) && tokio::time::Instant::now() < deadline {
            se.clear();
            let _ = server.poll(Timestamp::ZERO, &mut se, PollBudget::default());
            if se
                .iter()
                .any(|e| matches!(e, reelback_core::TransportEvent::Connected { .. }))
            {
                srv_connected = true;
            }
            ce.clear();
            let _ = drv.poll(Timestamp::ZERO, &mut ce, PollBudget::default());
            for ev in ce.drain(..) {
                if let reelback_core::TransportEvent::Connected { session, .. } = ev {
                    cli_sid = Some(session);
                }
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let sid = cli_sid.expect("fallback ws must connect");
        drv.disconnect(sid, DisconnectReason::LocalClose(42));

        let mut observed = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while observed.is_none() && tokio::time::Instant::now() < deadline {
            se.clear();
            let _ = server.poll(Timestamp::ZERO, &mut se, PollBudget::default());
            for ev in se.drain(..) {
                if let reelback_core::TransportEvent::Disconnected { reason, .. } = ev {
                    observed = Some(reason);
                }
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(observed, Some(DisconnectReason::RemoteClose(42)));
    });
}

#[test]
fn wt_wrong_cert_hash_fails_fast_over_to_ws_while_wt_auth_reject_stops_without_ws_dial() {
    struct Forbidden;
    impl AuthHook for Forbidden {
        fn authenticate(&mut self, _: &[u8]) -> Result<PeerId, u16> {
            Err(403)
        }
    }
    let rt = runtime();
    let identity = SelfSignedIdentity::build_dev_lan(["localhost", "127.0.0.1"], 12).unwrap();
    let cfg = WebTransportConfig::default();
    let server = WebTransportServerDriver::bind(
        (Ipv4Addr::LOCALHOST, 0).into(),
        &identity,
        cfg,
        Forbidden,
        rt.handle(),
    )
    .unwrap();
    let wt_url = format!("https://{}", server.local_addr());
    let mut game = Game::new();
    let ws_url = listen(&rt, &mut game.server, SequentialAuthHook::default());
    for wrong_hash in [true, false] {
        let mut hash = server.cert_sha256();
        if wrong_hash {
            hash[0] ^= 1;
        }
        let calls = Cell::new(0);
        let started = Instant::now();
        let mut driver = FallbackTransportDriver::new(
            vec![CandidateSpec::new("webtransport", 3000), WS],
            ReconnectPolicy::no_reconnect(),
            |i| {
                calls.set(calls.get() + 1);
                if i == 0 {
                    Ok(Box::new(
                        WebTransportClientDriver::connect(
                            wt_url.clone(),
                            ClientTlsConfig::ServerCertificateHashes(vec![hash]),
                            vec![],
                            cfg,
                            rt.handle(),
                        )
                        .unwrap(),
                    ))
                } else {
                    assert!(wrong_hash, "auth rejection must be terminal");
                    Ok(ws_client(&rt, &ws_url))
                }
            },
        )
        .unwrap();
        let mut events = vec![];
        while events.is_empty() && started.elapsed() < Duration::from_secs(4) {
            let now = Timestamp::from_micros(started.elapsed().as_micros() as u64);
            let _ = driver.poll(now, &mut events, PollBudget::default());
            std::thread::yield_now();
        }
        if wrong_hash {
            assert_eq!(driver.active_candidate(), Some((1, "websocket")));
            assert!(matches!(
                events.as_slice(),
                [reelback_core::TransportEvent::Connected { .. }]
            ));
            assert!(started.elapsed() < Duration::from_secs(1));
            assert_eq!(calls.get(), 2);
            let mut history = vec![];
            driver.drain_fallback_events(&mut history);
            assert!(history.iter().any(|ev| matches!(
                ev,
                FallbackEvent::FailedOver {
                    reason: DisconnectReason::TransportFault(_),
                    ..
                }
            )));
        } else {
            let _ = driver.poll(
                Timestamp::from_millis(60_000),
                &mut events,
                PollBudget::default(),
            );
            assert_eq!(
                driver.phase(),
                FallbackPhase::Stopped {
                    reason: FallbackStopReason::AuthRejected(403)
                }
            );
            assert_eq!(calls.get(), 1);
        }
    }
}
