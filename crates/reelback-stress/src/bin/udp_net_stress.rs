//! Real-Network Multi-Flow Fairness, TCP Coexistence, Gilbert-Elliott Burst Loss, and
//! UDP NAT Port-Migration Stress Harness (`udp_net_stress`).
//!
//! Designed to run across a Linux `veth0 <-> veth1` network namespace pair with real kernel
//! `tc tbf` / `tc netem` shaping:
//! - `--server <ip> [--allow-migration]`
//! - `--fairness <ip> <udp_port> <ws_port> [--udp-flows 4] [--tcp-competitor]`
//! - `--gemodel <ip> <udp_port>`
//! - `--high-bdp <ip> <udp_port>`
//! - `--nat-migration <ip> <udp_port>`

#![forbid(unsafe_code)]

use std::io::Write;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use reelback_core::{
    DisconnectReason, Lane, OutboundMessage, PollBudget, SequentialAuthHook, SessionId, Timestamp,
    TransportDriver, TransportEvent,
};
use reelback_udp::wire::{DATA_HEADER_BYTES, TAG_DATA};
use reelback_udp::{
    UdpClientCore, UdpClientDriver, UdpConfig, UdpPeerAddr, UdpPsk, UdpServerDriver,
    UdpServerKeypair,
};
use reelback_ws::{WebSocketClientDriver, WebSocketConfig, WebSocketServerDriver};

const SHARED_PSK: [u8; 32] = [0x67u8; 32];
const STRESS_SERVER_KEY: [u8; 32] = [0x68u8; 32];
const FAIRNESS_BULK_BYTES: usize = 256 * 1024;
const GEMODEL_BULK_BYTES: usize = 128 * 1024;
const NAT_BULK_BYTES: usize = 128 * 1024;

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn udp_config(allow_migration: bool) -> UdpConfig {
    let base = UdpConfig::default();
    let mut reassembly_budget = base.reassembly_budget;
    reassembly_budget.max_reliable_message_bytes = 512 * 1024;
    // Include metadata for the smallest PMTU layout of a 512 KiB transfer.
    reassembly_budget.max_per_peer_reassembly_bytes = 2 * 1024 * 1024;
    reassembly_budget.max_global_reassembly_bytes = 8 * 1024 * 1024;
    UdpConfig {
        max_reliable_message: 512 * 1024,
        allow_address_migration: allow_migration,
        reassembly_budget,
        ..base
    }
}

fn ws_config() -> WebSocketConfig {
    WebSocketConfig {
        max_reliable_message: 512 * 1024,
        ..WebSocketConfig::default()
    }
}

/// Echoes Lane 0 fast pings and Lane 4 ordered RPCs back to sender; responds to a 4-byte
/// `BULK` request on Lane 4 with a `requested_bytes` `Lane::ReliableBulk` transfer.
fn run_server(ip: IpAddr, allow_migration: bool, rt: &tokio::runtime::Runtime) {
    let start = Instant::now();
    let now = || Timestamp::from_micros(start.elapsed().as_micros() as u64);
    let mut udp_srv = UdpServerDriver::bind(
        SocketAddr::new(ip, 0),
        UdpServerKeypair::from_secret_bytes(STRESS_SERVER_KEY),
        UdpPsk::new(SHARED_PSK),
        SequentialAuthHook::default(),
        udp_config(allow_migration),
        now(),
    )
    .expect("bind udp server");
    let udp_port = udp_srv.local_addr().expect("udp local_addr").port();

    let mut ws_srv = WebSocketServerDriver::bind(
        SocketAddr::new(ip, 0),
        ws_config(),
        SequentialAuthHook::default(),
        rt.handle(),
    )
    .expect("bind ws server");
    let ws_port = ws_srv.local_addr().port();

    println!("READY {udp_port} {ws_port}");
    let _ = std::io::stdout().flush();

    let budget = PollBudget {
        max_events: 2048,
        max_bytes: 8 * 1024 * 1024,
    };
    let mut evs = Vec::new();
    let mut ws_evs = Vec::new();
    let bulk_template: Vec<u8> = (0..(256 * 1024)).map(bulk_byte).collect();

    while start.elapsed() < Duration::from_secs(60) {
        let t = now();
        evs.clear();
        let _ = udp_srv.poll(t, &mut evs, budget);
        for ev in &evs {
            if let TransportEvent::Message(msg) = ev {
                match msg.lane {
                    Lane::ReliableOrderedGameplay | Lane::ReliableUnordered => continue,
                    Lane::UnreliableFast | Lane::UnreliableLatest => {
                        let _ = udp_srv.try_send(
                            msg.session,
                            OutboundMessage::fast_snapshot(msg.payload.clone(), None),
                            now(),
                        );
                    }
                    Lane::ReliableOrdered => {
                        if msg.payload.len() == 8 && &msg.payload[..4] == b"BULK" {
                            let req_len =
                                u32::from_le_bytes(msg.payload[4..8].try_into().unwrap()) as usize;
                            let slice = &bulk_template[..req_len.min(bulk_template.len())];
                            let _ = udp_srv.try_send(
                                msg.session,
                                OutboundMessage::reliable_bulk(slice.to_vec()),
                                now(),
                            );
                        } else {
                            let _ = udp_srv.try_send(
                                msg.session,
                                OutboundMessage::reliable_ordered(msg.payload.clone()),
                                now(),
                            );
                        }
                    }
                    Lane::ReliableBulk => {
                        // Echo checksum marker on Lane 4 when client pushes bulk up to server.
                        let sum: u32 = msg
                            .payload
                            .iter()
                            .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)));
                        let mut ack = Vec::with_capacity(12);
                        ack.extend_from_slice(b"BDON");
                        ack.extend_from_slice(&(msg.payload.len() as u32).to_le_bytes());
                        ack.extend_from_slice(&sum.to_le_bytes());
                        let _ = udp_srv.try_send(
                            msg.session,
                            OutboundMessage::reliable_ordered(ack),
                            now(),
                        );
                    }
                }
            }
        }
        udp_srv.flush(t);

        ws_evs.clear();
        let _ = ws_srv.poll(t, &mut ws_evs, budget);
        for ev in &ws_evs {
            if let TransportEvent::Message(msg) = ev
                && msg.lane == Lane::ReliableOrdered
                && msg.payload.len() == 8
                && &msg.payload[..4] == b"BULK"
            {
                let req_len = u32::from_le_bytes(msg.payload[4..8].try_into().unwrap()) as usize;
                let slice = &bulk_template[..req_len.min(bulk_template.len())];
                let _ = ws_srv.try_send(
                    msg.session,
                    OutboundMessage::reliable_bulk(slice.to_vec()),
                    now(),
                );
            }
        }
        ws_srv.flush(t);

        std::thread::sleep(Duration::from_millis(1));
    }
}

fn bulk_byte(i: usize) -> u8 {
    ((i * 13 + 7) & 0xFF) as u8
}

fn bulk_req_payload(len: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(8);
    v.extend_from_slice(b"BULK");
    v.extend_from_slice(&(len as u32).to_le_bytes());
    v
}

struct FlowMetrics {
    label: String,
    bulk_bytes_rx: usize,
    bulk_elapsed_s: f64,
    fast_sent: usize,
    fast_rtts_ms: Vec<f64>,
    est_bw_kbps: Option<u64>,
    acked_bw_kbps: Option<u64>,
}

fn run_fairness(
    server_ip: IpAddr,
    udp_port: u16,
    ws_port: u16,
    udp_flows: usize,
    tcp_competitor: bool,
    rt: &tokio::runtime::Runtime,
) {
    let start = Instant::now();
    let now = || Timestamp::from_micros(start.elapsed().as_micros() as u64);
    let budget = PollBudget {
        max_events: 2048,
        max_bytes: 8 * 1024 * 1024,
    };

    struct UdpFlow {
        driver: UdpClientDriver,
        sid: SessionId,
        connected: bool,
        bulk_chunks_done: usize,
        bulk_bytes_rx: usize,
        bulk_started_at: Option<Instant>,
        bulk_finished_at: Option<Instant>,
        fast_sent: usize,
        fast_rtts_ms: Vec<f64>,
    }

    let mut flows: Vec<UdpFlow> = (0..udp_flows)
        .map(|idx| {
            let drv = UdpClientDriver::connect(
                SocketAddr::new(server_ip, udp_port),
                UdpServerKeypair::from_secret_bytes(STRESS_SERVER_KEY).public_key(),
                UdpPsk::new(SHARED_PSK),
                format!("fair-{idx}").into_bytes(),
                udp_config(false),
                now(),
            )
            .expect("connect udp flow");
            let sid = drv.session_id();
            UdpFlow {
                driver: drv,
                sid,
                connected: false,
                bulk_chunks_done: 0,
                bulk_bytes_rx: 0,
                bulk_started_at: None,
                bulk_finished_at: None,
                fast_sent: 0,
                fast_rtts_ms: Vec::new(),
            }
        })
        .collect();

    let mut ws_comp: Option<(WebSocketClientDriver, SessionId, bool, usize, usize)> =
        if tcp_competitor {
            let drv = WebSocketClientDriver::connect(
                format!("ws://{server_ip}:{ws_port}/"),
                b"tcp-comp".to_vec(),
                ws_config(),
                rt.handle(),
            )
            .expect("connect ws competitor");
            let sid = drv.session_id();
            Some((drv, sid, false, 0, 0))
        } else {
            None
        };

    // Wait for all flows to connect.
    let mut evs = Vec::new();
    while start.elapsed() < Duration::from_secs(10) {
        let t = now();
        let mut all_ready = true;
        for f in &mut flows {
            evs.clear();
            let _ = f.driver.poll(t, &mut evs, budget);
            if evs
                .iter()
                .any(|e| matches!(e, TransportEvent::Connected { .. }))
            {
                f.connected = true;
            }
            if !f.connected {
                all_ready = false;
            }
        }
        if let Some((drv, _, connected, _, _)) = &mut ws_comp {
            evs.clear();
            let _ = drv.poll(t, &mut evs, budget);
            if evs
                .iter()
                .any(|e| matches!(e, TransportEvent::Connected { .. }))
            {
                *connected = true;
            }
            if !*connected {
                all_ready = false;
            }
        }
        if all_ready {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        flows.iter().all(|f| f.connected),
        "all UDP flows must connect"
    );

    // Kick off simultaneous bulk transfers on all flows + aggressive TCP bulk stream!
    let bench_start = Instant::now();
    let target_bulks_per_udp = 2usize; // 2 x 256 KiB = 512 KiB per flow
    for f in &mut flows {
        f.bulk_started_at = Some(bench_start);
        f.driver
            .try_send(
                f.sid,
                OutboundMessage::reliable_ordered(bulk_req_payload(FAIRNESS_BULK_BYTES)),
                now(),
            )
            .unwrap();
    }
    if let Some((drv, sid, _, sent_reqs, _)) = &mut ws_comp {
        for _ in 0..3 {
            let _ = drv.try_send(
                *sid,
                OutboundMessage::reliable_ordered(bulk_req_payload(FAIRNESS_BULK_BYTES)),
                now(),
            );
            *sent_reqs += 1;
        }
    }

    let mut next_tick = bench_start;
    let tick_dt = Duration::from_millis(16);
    let max_dur = Duration::from_secs(12);
    let max_fast = 240usize;

    while bench_start.elapsed() < max_dur {
        let loop_now = Instant::now();
        let t = now();
        let emit_fast = loop_now >= next_tick;
        if emit_fast {
            next_tick += tick_dt;
        }

        for f in &mut flows {
            if emit_fast && f.fast_sent < max_fast {
                let mut payload = Vec::with_capacity(16);
                payload.extend_from_slice(&(f.fast_sent as u64).to_le_bytes());
                payload.extend_from_slice(&t.as_micros().to_le_bytes());
                if f.driver
                    .try_send(f.sid, OutboundMessage::fast_input(payload, None), now())
                    .is_ok()
                {
                    f.fast_sent += 1;
                }
            }
            evs.clear();
            let _ = f.driver.poll(t, &mut evs, budget);
            for ev in &evs {
                if let TransportEvent::Message(m) = ev {
                    match m.lane {
                        Lane::UnreliableLatest if m.payload.len() == 16 => {
                            let sent_us = u64::from_le_bytes(m.payload[8..16].try_into().unwrap());
                            let rtt_ms =
                                (now().as_micros().saturating_sub(sent_us) as f64) / 1000.0;
                            f.fast_rtts_ms.push(rtt_ms);
                        }
                        Lane::ReliableBulk => {
                            f.bulk_chunks_done += 1;
                            f.bulk_bytes_rx += m.payload.len();
                            if f.bulk_chunks_done < target_bulks_per_udp {
                                let _ = f.driver.try_send(
                                    f.sid,
                                    OutboundMessage::reliable_ordered(bulk_req_payload(
                                        FAIRNESS_BULK_BYTES,
                                    )),
                                    now(),
                                );
                            } else if f.bulk_finished_at.is_none() {
                                f.bulk_finished_at = Some(Instant::now());
                            }
                        }
                        _ => {}
                    }
                }
            }
            f.driver.flush(t);
        }

        if let Some((drv, sid, _, sent_reqs, rx_bytes)) = &mut ws_comp {
            evs.clear();
            let _ = drv.poll(t, &mut evs, budget);
            for ev in &evs {
                if let TransportEvent::Message(m) = ev
                    && m.lane == Lane::ReliableBulk
                {
                    *rx_bytes += m.payload.len();
                    if *sent_reqs < 16 {
                        let _ = drv.try_send(
                            *sid,
                            OutboundMessage::reliable_ordered(bulk_req_payload(
                                FAIRNESS_BULK_BYTES,
                            )),
                            now(),
                        );
                        *sent_reqs += 1;
                    }
                }
            }
            drv.flush(t);
        }

        if flows
            .iter()
            .all(|f| f.bulk_chunks_done >= target_bulks_per_udp && f.fast_sent >= 120)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }

    let total_elapsed = {
        let s = bench_start.elapsed().as_secs_f64();
        if s > 0.001 { s } else { 0.001 }
    };
    let mut metrics = Vec::new();
    for (idx, f) in flows.iter_mut().enumerate() {
        f.fast_rtts_ms.sort_by(|a, b| a.total_cmp(b));
        let tel = f.driver.telemetry(f.sid, now());
        let dur_raw = f
            .bulk_finished_at
            .unwrap_or_else(Instant::now)
            .duration_since(f.bulk_started_at.unwrap_or(bench_start))
            .as_secs_f64();
        let dur = if dur_raw > 0.001 { dur_raw } else { 0.001 };
        metrics.push(FlowMetrics {
            label: format!("reelback-udp[{idx}]"),
            bulk_bytes_rx: f.bulk_bytes_rx,
            bulk_elapsed_s: dur,
            fast_sent: f.fast_sent,
            fast_rtts_ms: f.fast_rtts_ms.clone(),
            est_bw_kbps: tel
                .as_ref()
                .and_then(|x| x.estimated_bandwidth_bps.map(|b| b / 1000)),
            acked_bw_kbps: tel
                .as_ref()
                .and_then(|x| x.acked_bandwidth_bps.map(|b| b / 1000)),
        });
        f.driver.disconnect(f.sid, DisconnectReason::LocalClose(0));
    }

    println!(
        "\n=== Multi-Flow Bottleneck Fairness ({udp_flows} UDP flows, tcp_competitor={tcp_competitor}) ==="
    );
    println!(
        "{:<18} | {:>9} | {:>11} | {:>9} | {:>8} | {:>8} | {:>10}",
        "Flow", "Bulk KiB", "Goodput kbps", "Fast Rx", "P50 (ms)", "P99 (ms)", "Est kbps"
    );
    println!("{}", "-".repeat(88));
    let mut rates = Vec::new();
    for m in &metrics {
        let kbps = (m.bulk_bytes_rx as f64 * 8.0) / (m.bulk_elapsed_s * 1000.0);
        rates.push(kbps);
        println!(
            "{:<18} | {:>9} | {:>11.1} | {:>4}/{:<4} | {:>8.2} | {:>8.2} | {:>10}",
            m.label,
            m.bulk_bytes_rx / 1024,
            kbps,
            m.fast_rtts_ms.len(),
            m.fast_sent,
            percentile(&m.fast_rtts_ms, 0.50),
            percentile(&m.fast_rtts_ms, 0.99),
            m.est_bw_kbps.map_or_else(|| "-".into(), |v| v.to_string()),
        );
    }
    if let Some((mut drv, sid, _, _, rx_bytes)) = ws_comp {
        let tcp_kbps = (rx_bytes as f64 * 8.0) / (total_elapsed * 1000.0);
        println!(
            "{:<18} | {:>9} | {:>11.1} | {:>9} | {:>8} | {:>8} | {:>10}",
            "TCP Competitor",
            rx_bytes / 1024,
            tcp_kbps,
            "-",
            "-",
            "-",
            "-"
        );
        drv.disconnect(sid, DisconnectReason::LocalClose(0));
    }

    let sum: f64 = rates.iter().sum();
    let sum_sq: f64 = rates.iter().map(|r| r * r).sum();
    let jain = if sum_sq > 0.0 {
        (sum * sum) / (rates.len() as f64 * sum_sq)
    } else {
        0.0
    };
    println!("Jain Fairness Index (UDP flows): {jain:.4}");

    for (idx, m) in metrics.iter().enumerate() {
        assert!(
            m.bulk_bytes_rx >= FAIRNESS_BULK_BYTES,
            "UDP flow {idx} starved: only received {} bytes (acked_bw={:?} kbps)",
            m.bulk_bytes_rx,
            m.acked_bw_kbps
        );
    }
    if udp_flows >= 2 {
        assert!(
            jain >= 0.75,
            "multi-flow UDP fairness collapsed: Jain={jain:.4} < 0.75"
        );
    }
}

fn run_gemodel(server_ip: IpAddr, udp_port: u16) {
    let start = Instant::now();
    let now = || Timestamp::from_micros(start.elapsed().as_micros() as u64);
    let budget = PollBudget {
        max_events: 2048,
        max_bytes: 8 * 1024 * 1024,
    };

    let mut cli = UdpClientDriver::connect(
        SocketAddr::new(server_ip, udp_port),
        UdpServerKeypair::from_secret_bytes(STRESS_SERVER_KEY).public_key(),
        UdpPsk::new(SHARED_PSK),
        b"gemodel-burst".to_vec(),
        udp_config(false),
        now(),
    )
    .expect("connect udp gemodel");
    let sid = cli.session_id();

    let mut evs = Vec::new();
    let mut connected = false;
    while start.elapsed() < Duration::from_secs(10) {
        let t = now();
        evs.clear();
        let _ = cli.poll(t, &mut evs, budget);
        if evs
            .iter()
            .any(|e| matches!(e, TransportEvent::Connected { .. }))
        {
            connected = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        connected,
        "gemodel client failed to connect under burst loss"
    );

    // Request 128 KiB Bulk + send 64 sequential Ordered RPCs + 180 x 60 Hz Fast pings!
    cli.try_send(
        sid,
        OutboundMessage::reliable_ordered(bulk_req_payload(GEMODEL_BULK_BYTES)),
        now(),
    )
    .unwrap();
    for idx in 0u32..64 {
        cli.try_send(
            sid,
            OutboundMessage::reliable_ordered(format!("ge-rpc-{idx}").into_bytes()),
            now(),
        )
        .unwrap();
    }

    let bench_start = Instant::now();
    let mut next_tick = bench_start;
    let tick_dt = Duration::from_millis(16);
    let mut fast_sent = 0usize;
    let mut fast_rtts_ms = Vec::new();
    let mut got_bulk = false;
    let mut ordered_rx: Vec<String> = Vec::new();

    while bench_start.elapsed() < Duration::from_secs(15) {
        let loop_now = Instant::now();
        let t = now();
        if fast_sent < 180 && loop_now >= next_tick {
            let mut payload = Vec::with_capacity(16);
            payload.extend_from_slice(&(fast_sent as u64).to_le_bytes());
            payload.extend_from_slice(&t.as_micros().to_le_bytes());
            if cli
                .try_send(sid, OutboundMessage::fast_input(payload, None), now())
                .is_ok()
            {
                fast_sent += 1;
            }
            next_tick += tick_dt;
        }

        evs.clear();
        let _ = cli.poll(t, &mut evs, budget);
        for ev in &evs {
            if let TransportEvent::Message(m) = ev {
                match m.lane {
                    Lane::UnreliableLatest if m.payload.len() == 16 => {
                        let sent_us = u64::from_le_bytes(m.payload[8..16].try_into().unwrap());
                        let rtt_ms = (now().as_micros().saturating_sub(sent_us) as f64) / 1000.0;
                        fast_rtts_ms.push(rtt_ms);
                    }
                    Lane::ReliableBulk if m.payload.len() == GEMODEL_BULK_BYTES => {
                        got_bulk = true;
                    }
                    Lane::ReliableOrdered => {
                        if let Ok(s) = String::from_utf8(m.payload.to_vec()) {
                            ordered_rx.push(s);
                        }
                    }
                    _ => {}
                }
            }
        }
        cli.flush(t);

        if got_bulk && ordered_rx.len() == 64 && fast_sent >= 180 {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }

    fast_rtts_ms.sort_by(|a, b| a.total_cmp(b));
    let tel = cli.telemetry(sid, now()).expect("telemetry");
    println!("\n=== Gilbert-Elliott Burst Loss + Reorder Stress ===");
    println!(
        "Bulk 128KiB: {} | Ordered FIFO: {}/64 | Fast Rx: {}/{} | P50={:.2}ms P95={:.2}ms P99={:.2}ms | Retransmits bulk={} ordered={}",
        got_bulk,
        ordered_rx.len(),
        fast_rtts_ms.len(),
        fast_sent,
        percentile(&fast_rtts_ms, 0.50),
        percentile(&fast_rtts_ms, 0.95),
        percentile(&fast_rtts_ms, 0.99),
        tel.lanes[Lane::ReliableBulk.index()].software_retransmits,
        tel.lanes[Lane::ReliableOrdered.index()].software_retransmits
    );

    assert!(
        got_bulk,
        "128 KiB Bulk must converge under gemodel burst loss"
    );
    assert_eq!(ordered_rx.len(), 64, "all 64 Ordered RPCs must arrive");
    for (idx, got) in ordered_rx.iter().enumerate() {
        assert_eq!(got, &format!("ge-rpc-{idx}"), "strict FIFO violated");
    }
    assert!(
        fast_rtts_ms.len() >= 100,
        "majority of Lane 0 fast pings must arrive despite burst loss"
    );
    cli.disconnect(sid, DisconnectReason::LocalClose(0));
}

fn run_nat_migration(server_ip: IpAddr, udp_port: u16) {
    let server_sock_addr = SocketAddr::new(server_ip, udp_port);
    let server_peer_addr = UdpPeerAddr::from(server_sock_addr);
    let start = Instant::now();
    let now = || Timestamp::from_micros(start.elapsed().as_micros() as u64);
    let budget = PollBudget {
        max_events: 1024,
        max_bytes: 4 * 1024 * 1024,
    };

    let sock_a = UdpSocket::bind("0.0.0.0:0").expect("bind sock A");
    sock_a.set_nonblocking(true).unwrap();
    let port_a = sock_a.local_addr().unwrap().port();

    let mut active_sock = sock_a;
    let mut client = UdpClientCore::new(
        server_peer_addr,
        UdpServerKeypair::from_secret_bytes(STRESS_SERVER_KEY).public_key(),
        UdpPsk::new(SHARED_PSK),
        [0x39u8; 32],
        b"nat-migrate".to_vec(),
        udp_config(true),
        now(),
    )
    .expect("valid UDP auth payload");
    let sid = client.session_id();
    let mut rx_buf = [0u8; 2048];
    let mut evs = Vec::new();
    let mut connected = false;
    let mut observed_conn_id: Option<[u8; 8]> = None;

    let mut pump = |sock: &UdpSocket,
                    cli: &mut UdpClientCore,
                    t: Timestamp,
                    out_evs: &mut Vec<TransportEvent>,
                    conn_id_out: &mut Option<[u8; 8]>| {
        for d in cli.drain_outbound() {
            if conn_id_out.is_none()
                && d.payload.first().copied() == Some(TAG_DATA)
                && d.payload.len() >= DATA_HEADER_BYTES
            {
                let mut cid = [0u8; 8];
                cid.copy_from_slice(&d.payload[1..9]);
                *conn_id_out = Some(cid);
            }
            let _ = sock.send_to(&d.payload, server_sock_addr);
        }
        while let Ok((n, from)) = sock.recv_from(&mut rx_buf) {
            cli.receive_datagram(UdpPeerAddr::from(from), &rx_buf[..n], t);
        }
        out_evs.clear();
        let _ = cli.poll(t, out_evs, budget);
        for d in cli.drain_outbound() {
            if conn_id_out.is_none()
                && d.payload.first().copied() == Some(TAG_DATA)
                && d.payload.len() >= DATA_HEADER_BYTES
            {
                let mut cid = [0u8; 8];
                cid.copy_from_slice(&d.payload[1..9]);
                *conn_id_out = Some(cid);
            }
            let _ = sock.send_to(&d.payload, server_sock_addr);
        }
    };

    while start.elapsed() < Duration::from_secs(5) {
        pump(
            &active_sock,
            &mut client,
            now(),
            &mut evs,
            &mut observed_conn_id,
        );
        if evs
            .iter()
            .any(|e| matches!(e, TransportEvent::Connected { .. }))
        {
            connected = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        connected,
        "NAT migration client failed to connect on port A"
    );

    // Pre-migration traffic: send 30 ordered RPCs + start uploading a 128 KiB Bulk payload!
    let bulk_blob: Vec<u8> = (0..NAT_BULK_BYTES)
        .map(|i| ((i * 19 + 3) & 0xFF) as u8)
        .collect();
    let expected_sum: u32 = bulk_blob
        .iter()
        .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)));
    client
        .try_send(sid, OutboundMessage::reliable_bulk(bulk_blob), now())
        .unwrap();
    for idx in 0u32..30 {
        client
            .try_send(
                sid,
                OutboundMessage::reliable_ordered(format!("pre-{idx}").into_bytes()),
                now(),
            )
            .unwrap();
    }

    let mut ordered_rx = Vec::new();
    let mut bulk_acked = false;
    let mut migrated = false;
    let mut port_b = 0u16;
    let mut post_fast_rx = 0usize;

    let run_start = Instant::now();
    while run_start.elapsed() < Duration::from_secs(10) {
        let t = now();
        // Mid-flight NAT rebind after 80ms: drop socket A, bind brand-new ephemeral socket B,
        // and blast 20 spoofed unauthenticated packets from a third-party attacker socket C!
        if !migrated && run_start.elapsed() >= Duration::from_millis(80) {
            let sock_b = UdpSocket::bind("0.0.0.0:0").expect("bind sock B");
            sock_b.set_nonblocking(true).unwrap();
            port_b = sock_b.local_addr().unwrap().port();
            assert_ne!(
                port_a, port_b,
                "NAT rebind must switch to a new ephemeral port"
            );
            active_sock = sock_b;
            migrated = true;

            // Send 30 more Ordered RPCs + 20 post-migration Fast pings over socket B!
            for idx in 0u32..30 {
                client
                    .try_send(
                        sid,
                        OutboundMessage::reliable_ordered(format!("post-{idx}").into_bytes()),
                        now(),
                    )
                    .unwrap();
            }
            for idx in 0u32..20 {
                client
                    .try_send(
                        sid,
                        OutboundMessage::fast_input(format!("fast-{idx}").into_bytes(), None),
                        now(),
                    )
                    .unwrap();
            }

            // Third-party spoofed packets with real `conn_id` but invalid AEAD tag from socket C
            // MUST NOT hijack or break the migrated route!
            if let Some(cid) = observed_conn_id {
                let attacker = UdpSocket::bind("0.0.0.0:0").expect("bind attacker sock C");
                for fake_seq in 9000u64..9020 {
                    let mut pkt = vec![0xAAu8; DATA_HEADER_BYTES + 32];
                    pkt[0] = TAG_DATA;
                    pkt[1..9].copy_from_slice(&cid);
                    pkt[9..17].copy_from_slice(&fake_seq.to_le_bytes());
                    let _ = attacker.send_to(&pkt, server_sock_addr);
                }
            }
        }

        pump(
            &active_sock,
            &mut client,
            t,
            &mut evs,
            &mut observed_conn_id,
        );
        for ev in &evs {
            if let TransportEvent::Message(m) = ev {
                match m.lane {
                    Lane::UnreliableLatest if migrated => post_fast_rx += 1,
                    Lane::ReliableOrdered => {
                        if m.payload.len() == 12 && &m.payload[..4] == b"BDON" {
                            let len =
                                u32::from_le_bytes(m.payload[4..8].try_into().unwrap()) as usize;
                            let sum = u32::from_le_bytes(m.payload[8..12].try_into().unwrap());
                            assert_eq!(len, NAT_BULK_BYTES);
                            assert_eq!(sum, expected_sum);
                            bulk_acked = true;
                        } else if let Ok(s) = String::from_utf8(m.payload.to_vec()) {
                            ordered_rx.push(s);
                        }
                    }
                    _ => {}
                }
            }
        }

        if migrated && bulk_acked && ordered_rx.len() == 60 && post_fast_rx >= 15 {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    println!("\n=== Real OS UDP NAT Port Migration Stress ===");
    println!(
        "Migrated ephemeral port {port_a} -> {port_b} mid-128KiB-Bulk (with 20 spoofed third-party hijack packets): bulk_verified={bulk_acked} ordered={}/60 post_fast_rx={post_fast_rx}/20",
        ordered_rx.len()
    );
    assert!(migrated, "migration must have triggered");
    assert!(
        bulk_acked,
        "128 KiB in-flight Bulk upload must complete seamlessly across NAT port rebind"
    );
    assert_eq!(
        ordered_rx.len(),
        60,
        "all 30 pre + 30 post Ordered RPCs must arrive in FIFO"
    );
    for (idx, got) in ordered_rx.iter().take(30).enumerate() {
        assert_eq!(got, &format!("pre-{idx}"));
    }
    for (idx, got) in ordered_rx.iter().skip(30).take(30).enumerate() {
        assert_eq!(got, &format!("post-{idx}"));
    }
    assert!(
        post_fast_rx >= 15,
        "post-migration Lane 0 fast echoes must arrive on new NAT port B"
    );
}

/// Shape each direction externally with a 2 Mbps TBF and netem delay 75ms 10ms loss 2.5%.
fn run_high_bdp(server_ip: IpAddr, udp_port: u16) {
    const BULK: usize = 256 * 1024;
    const RPCS: usize = 64;
    const PROBES: usize = 300;
    let start = Instant::now();
    let now = || Timestamp::from_micros(start.elapsed().as_micros() as u64);
    let mut client = UdpClientDriver::connect(
        SocketAddr::new(server_ip, udp_port),
        UdpServerKeypair::from_secret_bytes(STRESS_SERVER_KEY).public_key(),
        UdpPsk::new(SHARED_PSK),
        b"high-bdp".to_vec(),
        udp_config(false),
        now(),
    )
    .expect("connect high-BDP client");
    let sid = client.session_id();
    let mut events = Vec::new();
    let mut requested = None;
    let mut bulk_time = None;
    let mut bulk_done_probe_idx: Option<usize> = None;
    let mut ordered = 0;
    let mut sent = 0;
    let mut sent_at = [None; PROBES];
    let mut probe_acked = [false; PROBES];
    let mut rtts = Vec::with_capacity(PROBES);
    let mut rtts_during_bulk = Vec::with_capacity(PROBES);
    let mut drain_until = None;

    while start.elapsed() < Duration::from_secs(25) {
        let t = now();
        let _ = client.poll(t, &mut events, PollBudget::default());
        for event in events.drain(..) {
            match event {
                TransportEvent::Connected { .. } => {
                    requested = Some(Instant::now());
                    client
                        .try_send(
                            sid,
                            OutboundMessage::reliable_ordered(bulk_req_payload(BULK)),
                            now(),
                        )
                        .expect("request bulk");
                    for idx in 0..RPCS {
                        let rpc = format!("hbdp-rpc-{idx}");
                        client
                            .try_send(
                                sid,
                                OutboundMessage::reliable_ordered(rpc.into_bytes()),
                                now(),
                            )
                            .expect("queue ordered RPC");
                    }
                }
                TransportEvent::Message(msg) => match msg.lane {
                    Lane::ReliableOrderedGameplay | Lane::ReliableUnordered => continue,
                    Lane::ReliableBulk => {
                        let elapsed = requested.expect("unsolicited bulk").elapsed();
                        assert_eq!(msg.payload.len(), BULK, "wrong bulk length");
                        assert!(
                            msg.payload
                                .iter()
                                .enumerate()
                                .all(|(i, &byte)| byte == bulk_byte(i)),
                            "corrupt bulk"
                        );
                        assert!(bulk_time.replace(elapsed).is_none(), "duplicate bulk");
                        bulk_done_probe_idx = Some(sent);
                    }
                    Lane::ReliableOrdered => {
                        assert_eq!(
                            msg.payload,
                            format!("hbdp-rpc-{ordered}").as_bytes(),
                            "strict FIFO violated"
                        );
                        ordered += 1;
                    }
                    Lane::UnreliableFast | Lane::UnreliableLatest => {
                        let seq = u32::from_le_bytes(
                            msg.payload.as_slice().try_into().expect("invalid probe"),
                        );
                        let idx = seq as usize;
                        if let Some(stamp) = sent_at.get_mut(idx).and_then(Option::take) {
                            let rtt_ms = now().saturating_sub(stamp) as f64 / 1000.0;
                            rtts.push(rtt_ms);
                            if let Some(slot) = probe_acked.get_mut(idx) {
                                *slot = true;
                            }
                            if bulk_done_probe_idx.is_none_or(|cutoff| idx < cutoff) {
                                rtts_during_bulk.push(rtt_ms);
                            }
                        }
                    }
                },
                TransportEvent::Disconnected { reason, .. } => {
                    panic!("high-BDP disconnect {reason:?}")
                }
                _ => {}
            }
        }
        // Absolute deadlines avoid cumulative drift from scheduler and timer granularity.
        if let Some(epoch) = requested
            && sent < PROBES
            && epoch.elapsed() >= Duration::from_nanos(sent as u64 * 1_000_000_000 / 60)
        {
            let stamp = now();
            let probe = (sent as u32).to_le_bytes().to_vec();
            client
                .try_send(sid, OutboundMessage::fast_input(probe, None), now())
                .expect("queue fast probe");
            sent_at[sent] = Some(stamp);
            sent += 1;
            if sent == PROBES {
                // Include late replies in the tail, even when all reliable work finished early.
                drain_until = Some(Instant::now() + Duration::from_secs(2));
            }
        }
        client.flush(now());
        if bulk_time.is_some()
            && ordered == RPCS
            && (rtts.len() == PROBES || drain_until.is_some_and(|end| Instant::now() >= end))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    rtts.sort_by(f64::total_cmp);
    rtts_during_bulk.sort_by(f64::total_cmp);
    let p99 = percentile(&rtts, 0.99);
    let bulk_sent_probes = bulk_done_probe_idx.unwrap_or(sent).min(PROBES);
    let bulk_p99 = percentile(&rtts_during_bulk, 0.99);
    let mut cur_lost = 0usize;
    let mut max_consecutive_lost = 0usize;
    for &ok in &probe_acked[..sent] {
        if ok {
            cur_lost = 0;
        } else {
            cur_lost += 1;
            max_consecutive_lost = max_consecutive_lost.max(cur_lost);
        }
    }
    let tel = client.telemetry(sid, now()).expect("high-BDP telemetry");
    let metric = |value: Option<u64>| {
        value.map_or_else(|| "-".into(), |v| format!("{:.2}", v as f64 / 1000.0))
    };
    println!("\n=== High-BDP UDP | 150 ms RTT | ~5% round-trip loss | 2 Mbps target ===");
    if let Some(elapsed) = bulk_time {
        let secs = elapsed.as_secs_f64();
        println!(
            "Bulk 256 KiB   | intact | {secs:.3} s | {:.2} kbps",
            BULK as f64 * 8.0 / (1000.0 * secs)
        );
    } else {
        println!("Bulk 256 KiB   | incomplete");
    }
    println!("Ordered FIFO   | {ordered}/{RPCS}");
    println!(
        "Fast Rx        | {}/{PROBES} | sent {sent} | max_lost_run {max_consecutive_lost} | P50 {:.2} | P95 {:.2} | P99 {p99:.2} | Max {:.2} ms",
        rtts.len(),
        percentile(&rtts, 0.50),
        percentile(&rtts, 0.95),
        percentile(&rtts, 1.0)
    );
    println!(
        "During Bulk    | {}/{bulk_sent_probes} | P50 {:.2} | P99 {bulk_p99:.2} ms",
        rtts_during_bulk.len(),
        percentile(&rtts_during_bulk, 0.50),
    );
    println!(
        "Client path    | est_bw_kbps {} | acked_bw_kbps {} | queue_delay_ms {}",
        metric(tel.estimated_bandwidth_bps),
        metric(tel.acked_bandwidth_bps),
        metric(tel.queue_delay_us)
    );
    println!(
        "Client retries | software_retransmits bulk={} ordered={}",
        tel.lanes[Lane::ReliableBulk.index()].software_retransmits,
        tel.lanes[Lane::ReliableOrdered.index()].software_retransmits
    );
    assert!(bulk_time.is_some(), "bulk deadline exceeded");
    assert_eq!(ordered, RPCS, "missing ordered RPCs");
    assert_eq!(sent, PROBES, "probe schedule incomplete");
    assert!(rtts.len() >= 220, "fewer than 220 distinct replies");
    assert!(p99 < 500.0, "Fast P99 exceeded budget at {p99:.2} ms");
    if bulk_sent_probes >= 20 {
        let min_during_bulk = (bulk_sent_probes * 70) / 100;
        assert!(
            rtts_during_bulk.len() >= min_during_bulk,
            "Fast lane stalled during active Bulk: only {}/{bulk_sent_probes} arrived",
            rtts_during_bulk.len()
        );
        assert!(
            bulk_p99 < 500.0,
            "During-Bulk Fast P99 exceeded budget at {bulk_p99:.2} ms"
        );
    }
    assert!(
        max_consecutive_lost <= 12,
        "Fast lane suffered clustered stall: max_consecutive_lost={max_consecutive_lost}"
    );
}

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio rt");

    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("--server") => {
            let ip: IpAddr = args.get(2).expect("--server <ip>").parse().unwrap();
            let allow_migration = args.iter().any(|a| a == "--allow-migration");
            run_server(ip, allow_migration, &rt);
        }
        Some("--fairness") => {
            let ip: IpAddr = args.get(2).expect("<ip>").parse().unwrap();
            let udp_port: u16 = args.get(3).expect("<udp_port>").parse().unwrap();
            let ws_port: u16 = args.get(4).expect("<ws_port>").parse().unwrap();
            let mut udp_flows = 4usize;
            let mut tcp_comp = false;
            let mut i = 5usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--udp-flows" => {
                        udp_flows = args.get(i + 1).and_then(|s| s.parse().ok()).unwrap_or(4);
                        i += 2;
                    }
                    "--tcp-competitor" => {
                        tcp_comp = true;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            run_fairness(ip, udp_port, ws_port, udp_flows, tcp_comp, &rt);
        }
        Some("--high-bdp") => {
            let ip = args.get(2).expect("<ip>").parse().expect("server IP");
            let port = args.get(3).expect("<udp_port>").parse().expect("UDP port");
            run_high_bdp(ip, port);
        }
        Some("--gemodel") => {
            let ip: IpAddr = args.get(2).expect("<ip>").parse().unwrap();
            let udp_port: u16 = args.get(3).expect("<udp_port>").parse().unwrap();
            run_gemodel(ip, udp_port);
        }
        Some("--nat-migration") => {
            let ip: IpAddr = args.get(2).expect("<ip>").parse().unwrap();
            let udp_port: u16 = args.get(3).expect("<udp_port>").parse().unwrap();
            run_nat_migration(ip, udp_port);
        }
        _ => {
            eprintln!(
                "Usage: udp_net_stress --server|--fairness|--gemodel|--high-bdp|--nat-migration ..."
            );
            std::process::exit(2);
        }
    }
}
