//! Real 3-Lane Anti-Head-of-Line (HoL) Benchmark comparing:
//! 1. `reelback-webtransport-native` (QUIC Datagrams + independent Bulk streams)
//! 2. `reelback-udp` (Pure-Rust ChaCha20-Poly1305 Datagrams + independent KCP Bulk lane)
//! 3. `reelback-ws` (Single TCP stream WebSocket fallback)
//!
//! Supports both single-process loopback (default) and split `--server <ip>` / `--client ...`
//! processes across a Linux `veth` network namespace pair with real kernel `tc netem` shaping.

#![forbid(unsafe_code)]

use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use reelback_core::{
    DisconnectReason, Lane, OutboundMessage, PollBudget, SequentialAuthHook, SessionId, Timestamp,
    TransportDriver, TransportEvent,
};
use reelback_udp::{UdpClientDriver, UdpConfig, UdpPsk, UdpServerDriver, UdpServerKeypair};
use reelback_webtransport_native::{
    ClientTlsConfig, SelfSignedIdentity, WebTransportClientDriver, WebTransportConfig,
    WebTransportServerDriver,
};
use reelback_ws::{WebSocketClientDriver, WebSocketConfig, WebSocketServerDriver};

const FAST_PACKETS: usize = 120; // 2 seconds at 60 Hz
const BULK_PAYLOAD_BYTES: usize = 256 * 1024;
const BULK_BURST_TICKS: [usize; 2] = [20, 70];
const SHARED_PSK: [u8; 32] = [0x55u8; 32];
const BENCH_SERVER_KEY: [u8; 32] = [0x56u8; 32];

struct HolStats {
    name: &'static str,
    fast_sent: usize,
    fast_recv: usize,
    bulk_recv: usize,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    max_ms: f64,
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn hex_encode(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn hex_decode_32(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("valid hex");
    }
    out
}

fn udp_config() -> UdpConfig {
    let base = UdpConfig::default();
    let mut reassembly_budget = base.reassembly_budget;
    reassembly_budget.max_reliable_message_bytes = 512 * 1024;
    // Include metadata for the smallest PMTU layout of a 512 KiB transfer.
    reassembly_budget.max_per_peer_reassembly_bytes = 2 * 1024 * 1024;
    reassembly_budget.max_global_reassembly_bytes = 2 * 1024 * 1024;
    UdpConfig {
        max_reliable_message: 512 * 1024,
        reassembly_budget,
        ..base
    }
}

fn wt_config() -> WebTransportConfig {
    WebTransportConfig {
        max_reliable_message: 512 * 1024,
        ..WebTransportConfig::default()
    }
}

fn ws_config() -> WebSocketConfig {
    WebSocketConfig {
        max_reliable_message: 512 * 1024,
        ..WebSocketConfig::default()
    }
}

fn run_client_side(
    name: &'static str,
    client: &mut dyn TransportDriver,
    client_sid: SessionId,
) -> HolStats {
    let start = Instant::now();
    let now = || Timestamp::from_micros(start.elapsed().as_micros() as u64);
    let budget = PollBudget {
        max_events: 1024,
        max_bytes: 4 * 1024 * 1024,
    };

    let mut cev = Vec::new();
    let mut connected = false;
    while start.elapsed() < Duration::from_secs(10) {
        let t = now();
        cev.clear();
        let _ = client.poll(t, &mut cev, budget);
        if cev
            .iter()
            .any(|e| matches!(e, TransportEvent::Connected { .. }))
        {
            connected = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(connected, "{name}: client failed to connect");

    let mut fast_latencies_ms = Vec::with_capacity(FAST_PACKETS);
    let mut fast_sent = 0usize;
    let mut bulk_recv = 0usize;

    let bench_start = Instant::now();
    let mut next_tick_at = bench_start;
    let tick_interval = Duration::from_millis(16);

    while bench_start.elapsed() < Duration::from_secs(8) {
        let loop_now = Instant::now();
        let t = now();

        if fast_sent < FAST_PACKETS && loop_now >= next_tick_at {
            let mut payload = Vec::with_capacity(16);
            payload.extend_from_slice(&(fast_sent as u64).to_le_bytes());
            payload.extend_from_slice(&t.as_micros().to_le_bytes());
            if client
                .try_send(
                    client_sid,
                    OutboundMessage::fast_input(payload, None),
                    now(),
                )
                .is_ok()
            {
                fast_sent += 1;
            }
            next_tick_at += tick_interval;
        }

        cev.clear();
        let _ = client.poll(t, &mut cev, budget);
        for ev in &cev {
            if let TransportEvent::Message(msg) = ev {
                match msg.lane {
                    Lane::UnreliableFast if msg.payload.len() == 16 => {
                        let sent_us = u64::from_le_bytes(msg.payload[8..16].try_into().unwrap());
                        let rtt_ms = (now().as_micros().saturating_sub(sent_us) as f64) / 1000.0;
                        fast_latencies_ms.push(rtt_ms);
                    }
                    Lane::ReliableBulk if msg.payload.len() == BULK_PAYLOAD_BYTES => {
                        bulk_recv += 1;
                    }
                    _ => {}
                }
            }
        }
        client.flush(t);

        if fast_sent >= FAST_PACKETS
            && bulk_recv >= BULK_BURST_TICKS.len()
            && bench_start.elapsed() >= Duration::from_millis(2500)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }

    client.disconnect(client_sid, DisconnectReason::LocalClose(0));
    client.flush(now());
    std::thread::sleep(Duration::from_millis(50));

    fast_latencies_ms.sort_by(|a, b| a.total_cmp(b));
    HolStats {
        name,
        fast_sent,
        fast_recv: fast_latencies_ms.len(),
        bulk_recv,
        p50_ms: percentile(&fast_latencies_ms, 0.50),
        p95_ms: percentile(&fast_latencies_ms, 0.95),
        p99_ms: percentile(&fast_latencies_ms, 0.99),
        max_ms: fast_latencies_ms.last().copied().unwrap_or(f64::NAN),
    }
}

fn pump_server(
    srv: &mut dyn TransportDriver,
    t: Timestamp,
    bulk_blob: &[u8],
    rx_counter: &mut usize,
    done: &mut bool,
    evs: &mut Vec<TransportEvent>,
) {
    let budget = PollBudget {
        max_events: 1024,
        max_bytes: 4 * 1024 * 1024,
    };
    evs.clear();
    let _ = srv.poll(t, evs, budget);
    for ev in evs.drain(..) {
        match ev {
            TransportEvent::Message(msg)
                if msg.lane == Lane::UnreliableFast && msg.payload.len() == 16 =>
            {
                *rx_counter += 1;
                let _ = srv.try_send(
                    msg.session,
                    OutboundMessage::fast_input(msg.payload, None),
                    t,
                );
                if BULK_BURST_TICKS.contains(rx_counter) {
                    let _ = srv.try_send(
                        msg.session,
                        OutboundMessage::reliable_bulk(bulk_blob.to_vec()),
                        t,
                    );
                }
            }
            TransportEvent::Disconnected { .. } if *rx_counter > 0 => {
                *done = true;
            }
            _ => {}
        }
    }
    srv.flush(t);
}

fn run_server_process(bind_ip: IpAddr, rt: &tokio::runtime::Runtime) {
    let ip_str = bind_ip.to_string();
    let id =
        SelfSignedIdentity::build_dev_lan(["127.0.0.1", "localhost", ip_str.as_str()], 13).unwrap();
    let wt_cfg = wt_config();
    let mut wt_srv = WebTransportServerDriver::bind(
        SocketAddr::new(bind_ip, 0),
        &id,
        wt_cfg,
        SequentialAuthHook::default(),
        rt.handle(),
    )
    .unwrap();

    let mut udp_srv = UdpServerDriver::bind(
        SocketAddr::new(bind_ip, 0),
        UdpServerKeypair::from_secret_bytes(BENCH_SERVER_KEY),
        UdpPsk::new(SHARED_PSK),
        SequentialAuthHook::default(),
        udp_config(),
        Timestamp::ZERO,
    )
    .unwrap();

    let ws_cfg = ws_config();
    let mut ws_srv = WebSocketServerDriver::bind(
        SocketAddr::new(bind_ip, 0),
        ws_cfg,
        SequentialAuthHook::default(),
        rt.handle(),
    )
    .unwrap();

    println!(
        "READY {} {} {} {}",
        wt_srv.local_addr().port(),
        udp_srv.local_addr().unwrap().port(),
        ws_srv.local_addr().port(),
        hex_encode(&id.cert_sha256())
    );
    let _ = std::io::stdout().flush();

    let start = Instant::now();
    let bulk_blob = vec![0x5Au8; BULK_PAYLOAD_BYTES];
    let mut evs = Vec::new();
    let (mut wt_rx, mut udp_rx, mut ws_rx) = (0usize, 0usize, 0usize);
    let (mut wt_done, mut udp_done, mut ws_done) = (false, false, false);

    while start.elapsed() < Duration::from_secs(40) && !(wt_done && udp_done && ws_done) {
        let t = Timestamp::from_micros(start.elapsed().as_micros() as u64);
        pump_server(
            &mut wt_srv,
            t,
            &bulk_blob,
            &mut wt_rx,
            &mut wt_done,
            &mut evs,
        );
        pump_server(
            &mut udp_srv,
            t,
            &bulk_blob,
            &mut udp_rx,
            &mut udp_done,
            &mut evs,
        );
        pump_server(
            &mut ws_srv,
            t,
            &bulk_blob,
            &mut ws_rx,
            &mut ws_done,
            &mut evs,
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn print_table(results: &[HolStats]) {
    println!(
        "\n=== 3-Lane Anti-HoL Benchmark ({FAST_PACKETS}x 60Hz Lane-0 pings + 2x {} KiB Lane-1 Bulk bursts) ===",
        BULK_PAYLOAD_BYTES / 1024
    );
    println!(
        "{:<28} | {:>9} | {:>5} | {:>9} | {:>9} | {:>9} | {:>9}",
        "Transport", "Fast Rx", "Bulk", "P50 (ms)", "P95 (ms)", "P99 (ms)", "Max (ms)"
    );
    println!("{}", "-".repeat(94));
    for r in results {
        println!(
            "{:<28} | {:>4}/{:<4} | {:>3}/2 | {:>9.2} | {:>9.2} | {:>9.2} | {:>9.2}",
            r.name, r.fast_recv, r.fast_sent, r.bulk_recv, r.p50_ms, r.p95_ms, r.p99_ms, r.max_ms
        );
    }
}

fn run_client_process(
    server_ip: IpAddr,
    wt_port: u16,
    udp_port: u16,
    ws_port: u16,
    cert_hash: [u8; 32],
    rt: &tokio::runtime::Runtime,
) {
    let mut results = Vec::new();
    {
        let wt_cfg = wt_config();
        let url = format!("https://{server_ip}:{wt_port}/");
        let mut cli = WebTransportClientDriver::connect(
            url,
            ClientTlsConfig::ServerCertificateHashes(vec![cert_hash]),
            b"hol-wt".to_vec(),
            wt_cfg,
            rt.handle(),
        )
        .unwrap();
        let csid = cli.session_id();
        results.push(run_client_side(
            "WebTransport (QUIC 3-Lane)",
            &mut cli,
            csid,
        ));
    }
    {
        let mut cli = UdpClientDriver::connect(
            SocketAddr::new(server_ip, udp_port),
            UdpServerKeypair::from_secret_bytes(BENCH_SERVER_KEY).public_key(),
            UdpPsk::new(SHARED_PSK),
            b"hol-udp".to_vec(),
            udp_config(),
            Timestamp::ZERO,
        )
        .unwrap();
        let csid = cli.session_id();
        results.push(run_client_side(
            "reelback-udp (AEAD 3-Lane)",
            &mut cli,
            csid,
        ));
    }
    {
        let ws_cfg = ws_config();
        let url = format!("ws://{server_ip}:{ws_port}/");
        let mut cli =
            WebSocketClientDriver::connect(url, b"hol-ws".to_vec(), ws_cfg, rt.handle()).unwrap();
        let csid = cli.session_id();
        results.push(run_client_side("WebSocket (TCP 1-Stream)", &mut cli, csid));
    }
    print_table(&results);
}

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio rt");

    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--server") {
        let ip: IpAddr = args
            .get(2)
            .expect("--server <ip>")
            .parse()
            .expect("valid IP");
        run_server_process(ip, &rt);
        return;
    }
    if args.get(1).map(String::as_str) == Some("--client") {
        let ip: IpAddr = args.get(2).expect("<server_ip>").parse().unwrap();
        let wt_port: u16 = args.get(3).expect("<wt_port>").parse().unwrap();
        let udp_port: u16 = args.get(4).expect("<udp_port>").parse().unwrap();
        let ws_port: u16 = args.get(5).expect("<ws_port>").parse().unwrap();
        let cert_hash = hex_decode_32(args.get(6).expect("<cert_hex>"));
        run_client_process(ip, wt_port, udp_port, ws_port, cert_hash, &rt);
        return;
    }

    // Default single-process loopback mode (spawns server on background thread).
    let ip = IpAddr::from([127, 0, 0, 1]);
    let id = SelfSignedIdentity::build_dev_lan(["127.0.0.1", "localhost"], 13).unwrap();
    let cert_hash = id.cert_sha256();
    let wt_cfg = wt_config();
    let mut wt_srv = WebTransportServerDriver::bind(
        SocketAddr::new(ip, 0),
        &id,
        wt_cfg,
        SequentialAuthHook::default(),
        rt.handle(),
    )
    .unwrap();
    let wt_port = wt_srv.local_addr().port();

    let mut udp_srv = UdpServerDriver::bind(
        SocketAddr::new(ip, 0),
        UdpServerKeypair::from_secret_bytes(BENCH_SERVER_KEY),
        UdpPsk::new(SHARED_PSK),
        SequentialAuthHook::default(),
        udp_config(),
        Timestamp::ZERO,
    )
    .unwrap();
    let udp_port = udp_srv.local_addr().unwrap().port();

    let ws_cfg = ws_config();
    let mut ws_srv = WebSocketServerDriver::bind(
        SocketAddr::new(ip, 0),
        ws_cfg,
        SequentialAuthHook::default(),
        rt.handle(),
    )
    .unwrap();
    let ws_port = ws_srv.local_addr().port();

    let srv_thread = std::thread::spawn(move || {
        let start = Instant::now();
        let bulk_blob = vec![0x5Au8; BULK_PAYLOAD_BYTES];
        let mut evs = Vec::new();
        let (mut wt_rx, mut udp_rx, mut ws_rx) = (0usize, 0usize, 0usize);
        let (mut wt_done, mut udp_done, mut ws_done) = (false, false, false);
        while start.elapsed() < Duration::from_secs(30) && !(wt_done && udp_done && ws_done) {
            let t = Timestamp::from_micros(start.elapsed().as_micros() as u64);
            pump_server(
                &mut wt_srv,
                t,
                &bulk_blob,
                &mut wt_rx,
                &mut wt_done,
                &mut evs,
            );
            pump_server(
                &mut udp_srv,
                t,
                &bulk_blob,
                &mut udp_rx,
                &mut udp_done,
                &mut evs,
            );
            pump_server(
                &mut ws_srv,
                t,
                &bulk_blob,
                &mut ws_rx,
                &mut ws_done,
                &mut evs,
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    });

    run_client_process(ip, wt_port, udp_port, ws_port, cert_hash, &rt);
    let _ = srv_thread.join();
}
