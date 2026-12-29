//! Loopback echo servers for the Chromium WebTransport and WebSocket fallback tests.

#![forbid(unsafe_code)]

use std::io::Write;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use reelback_core::{
    DisconnectReason, Lane, OutboundMessage, PollBudget, SequentialAuthHook, Timestamp,
    TransportDriver, TransportEvent,
};
use reelback_webtransport_native::{
    CertBootstrapServer, SelfSignedIdentity, WebTransportConfig, WebTransportServerDriver,
};
use reelback_ws::{WebSocketConfig, WebSocketServerDriver};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let rt = tokio::runtime::Runtime::new()?;
    let local = SocketAddr::from(([127, 0, 0, 1], 0));
    let identity = SelfSignedIdentity::build_dev_lan(["127.0.0.1", "localhost"], 13)?;
    let cert = CertBootstrapServer::bind(local, &identity, rt.handle())?;
    let mut wt = WebTransportServerDriver::bind(
        local,
        &identity,
        WebTransportConfig::default(),
        SequentialAuthHook::default(),
        rt.handle(),
    )?;
    let mut ws = WebSocketServerDriver::bind(
        local,
        WebSocketConfig::wan_fallback(),
        SequentialAuthHook::default(),
        rt.handle(),
    )?;
    // Drop the temporary UDP socket before advertising the unreachable QUIC endpoint.
    let dead = UdpSocket::bind(local)?.local_addr()?;
    println!(
        r#"{{"wt_url":"https://{}/","cert_url":"http://{}/cert-hash","dead_wt_url":"https://{dead}/","ws_url":"ws://{}/"}}"#,
        wt.local_addr(),
        cert.local_addr(),
        ws.local_addr()
    );
    std::io::stdout().flush()?;

    let start = Instant::now();
    let mut events = Vec::new();
    while start.elapsed() < Duration::from_secs(90) {
        let now = Timestamp::from_micros(start.elapsed().as_micros() as u64);
        for (is_ws, driver) in [
            (false, &mut wt as &mut dyn TransportDriver),
            (true, &mut ws),
        ] {
            let _ = driver.poll(now, &mut events, PollBudget::default());
            for event in events.drain(..) {
                match event {
                    TransportEvent::Message(msg) => {
                        if msg.lane == Lane::ReliableOrdered
                            && msg.payload == b"trigger-auth-reject"
                        {
                            driver.disconnect(
                                msg.session,
                                DisconnectReason::AuthRejected(
                                    reelback_core::AuthRejectReason::SchemaMismatch,
                                ),
                            );
                            continue;
                        }
                        let reply = OutboundMessage {
                            lane: msg.lane,
                            payload: msg.payload,
                            deadline: None,
                        };
                        driver
                            .try_send(msg.session, reply, now)
                            .map_err(|e| format!("echo failed: {:?}", e.error))?;
                    }
                    // A final independent WS client closes with 4007 after the auth rejection.
                    TransportEvent::Disconnected {
                        reason: DisconnectReason::RemoteClose(7),
                        ..
                    } if is_ws => return Ok(()),
                    _ => {}
                }
            }
            driver.flush(now);
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    Err("browser E2E timed out".into())
}
