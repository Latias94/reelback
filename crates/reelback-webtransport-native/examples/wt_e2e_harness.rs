//! Headless Chromium <-> Native WebTransport six-lane E2E echo server harness.
//!
//! Spawns a `SelfSignedIdentity` (13-day dev/LAN cert), `CertBootstrapServer` (`/cert-hash`),
//! and `WebTransportServerDriver` on loopback, prints one JSON ready line to stdout, echoes
//! messages on all six semantic lanes, and
//! exits cleanly once the browser client disconnects (or on 20s safety timeout).

#![forbid(unsafe_code)]

use std::io::Write;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use reelback_core::{
    Lane, OutboundMessage, PollBudget, SequentialAuthHook, Timestamp, TransportDriver,
    TransportEvent,
};
use reelback_webtransport_native::{
    CertBootstrapServer, SelfSignedIdentity, WebTransportConfig, WebTransportServerDriver,
};

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let identity = SelfSignedIdentity::build_dev_lan(["127.0.0.1", "localhost"], 13)
        .expect("build self-signed identity");
    let cert_server = CertBootstrapServer::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &identity,
        rt.handle(),
    )
    .expect("bind CertBootstrapServer");

    let cfg = WebTransportConfig::default();
    let mut wt_server = WebTransportServerDriver::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &identity,
        cfg,
        SequentialAuthHook::default(),
        rt.handle(),
    )
    .expect("bind WebTransportServerDriver");

    let wt_addr = wt_server.local_addr();
    let cert_addr = cert_server.local_addr();
    let sha_hex: String = identity
        .cert_sha256()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    println!(
        "{{\"wt_url\":\"https://127.0.0.1:{}/\",\"cert_url\":\"http://127.0.0.1:{}/cert-hash\",\"sha256_hex\":\"{}\"}}",
        wt_addr.port(),
        cert_addr.port(),
        sha_hex
    );
    let _ = std::io::stdout().flush();

    let start = Instant::now();
    let mut events = Vec::new();
    let mut connected_count = 0u32;
    let mut echoed_fast = 0u32;
    let mut echoed_bulk = 0u32;
    let mut echoed_ordered = 0u32;
    let mut bulk_bytes = 0usize;

    while start.elapsed() < Duration::from_secs(20) {
        let now = Timestamp::from_micros(start.elapsed().as_micros() as u64);
        events.clear();
        let _ = wt_server.poll(now, &mut events, PollBudget::default());

        let mut saw_disconnect = false;
        for ev in events.drain(..) {
            match ev {
                TransportEvent::Connected { .. } => {
                    connected_count += 1;
                }
                TransportEvent::Message(msg) => {
                    let reply = match msg.lane {
                        Lane::UnreliableLatest => OutboundMessage::fast_snapshot(msg.payload, None),
                        Lane::ReliableUnordered => OutboundMessage::reliable_unordered(msg.payload),
                        Lane::ReliableOrderedGameplay => {
                            OutboundMessage::reliable_gameplay(msg.payload)
                        }
                        Lane::UnreliableFast => {
                            echoed_fast += 1;
                            OutboundMessage::fast_input(msg.payload, None)
                        }
                        Lane::ReliableBulk => {
                            echoed_bulk += 1;
                            bulk_bytes += msg.payload.len();
                            OutboundMessage::reliable_bulk(msg.payload)
                        }
                        Lane::ReliableOrdered => {
                            echoed_ordered += 1;
                            OutboundMessage::reliable_ordered(msg.payload)
                        }
                    };
                    let _ = wt_server.try_send(msg.session, reply, now);
                }
                TransportEvent::Disconnected { .. } => {
                    saw_disconnect = true;
                }
                TransportEvent::PayloadLimitsChanged { .. } => {}
            }
        }
        wt_server.flush(now);
        if saw_disconnect && connected_count > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    eprintln!(
        "{{\"connected\":{},\"echoed_fast\":{},\"echoed_bulk\":{},\"bulk_bytes\":{},\"echoed_ordered\":{}}}",
        connected_count, echoed_fast, echoed_bulk, bulk_bytes, echoed_ordered
    );
    drop(cert_server);
    drop(wt_server);
}
