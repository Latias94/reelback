//! Real UDP competitor load generator using `renet 2.0.1` + `renet_netcode 2.0.1` matching
//! `reelback_loadgen`'s exact workload (24 clients @ 60 Hz unreliable inputs + reliable ordered
//! RTT echoes) so both can be compared apples-to-apples inside Linux kernel `tc netem`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use renet::{ConnectionConfig, DefaultChannel, RenetClient, RenetServer, ServerEvent};
use renet_netcode::{
    ClientAuthentication, NetcodeClientTransport, NetcodeServerTransport, ServerAuthentication,
    ServerConfig,
};

const PROTOCOL_ID: u64 = 0x5245_4E45_5432_0001;

fn parse_arg<T: std::str::FromStr>(args: &[String], flag: &str, default: T) -> T {
    args.windows(2)
        .find(|w| w[0] == flag)
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(default)
}

fn percentile(sorted: &[u64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() - 1) as f64) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)] as f64
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let clients_n: usize = parse_arg(&args, "--clients", 24);
    let ticks: usize = parse_arg(&args, "--ticks", 100);
    let pace_ms: u64 = parse_arg(&args, "--pace-ms", 16);
    let json_path: Option<String> = args
        .windows(2)
        .find(|w| w[0] == "--json")
        .map(|w| w[1].clone());

    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server_socket = UdpSocket::bind(bind_addr).expect("bind renet server UDP");
    let server_addr = server_socket.local_addr().expect("local_addr");

    let mut server = RenetServer::new(ConnectionConfig::default());
    let now_sys = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("unix epoch");
    let server_cfg = ServerConfig {
        current_time: now_sys,
        max_clients: clients_n + 8,
        protocol_id: PROTOCOL_ID,
        public_addresses: vec![server_addr],
        authentication: ServerAuthentication::Unsecure,
    };
    let mut server_transport =
        NetcodeServerTransport::new(server_cfg, server_socket).expect("NetcodeServerTransport");

    struct ClientEntry {
        client: RenetClient,
        transport: NetcodeClientTransport,
        ordered_sent: usize,
        ordered_echoed: usize,
        fast_sent: usize,
    }

    let mut clients: Vec<ClientEntry> = Vec::with_capacity(clients_n);
    for idx in 0..clients_n {
        let sock = UdpSocket::bind(bind_addr).expect("bind renet client UDP");
        let auth = ClientAuthentication::Unsecure {
            protocol_id: PROTOCOL_ID,
            client_id: (idx as u64) + 1,
            server_addr,
            user_data: None,
        };
        let transport =
            NetcodeClientTransport::new(now_sys, auth, sock).expect("NetcodeClientTransport");
        let client = RenetClient::new(ConnectionConfig::default());
        clients.push(ClientEntry {
            client,
            transport,
            ordered_sent: 0,
            ordered_echoed: 0,
            fast_sent: 0,
        });
    }

    let t0 = Instant::now();
    let mut last_tick = t0;
    let mut server_connected_count = 0usize;

    // 1. Handshake all clients (generous 10s ceiling for impaired netem links).
    let connect_deadline = Instant::now() + Duration::from_secs(10);
    while (server_connected_count < clients_n || clients.iter().any(|c| !c.client.is_connected()))
        && Instant::now() < connect_deadline
    {
        let now = Instant::now();
        let dt = now.saturating_duration_since(last_tick);
        last_tick = now;

        server.update(dt);
        server_transport.update(dt, &mut server).unwrap();
        while let Some(ev) = server.get_event() {
            if matches!(ev, ServerEvent::ClientConnected { .. }) {
                server_connected_count += 1;
            }
        }
        server_transport.send_packets(&mut server);

        for c in &mut clients {
            c.client.update(dt);
            c.transport.update(dt, &mut c.client).unwrap();
            let _ = c.transport.send_packets(&mut c.client);
        }
        std::thread::sleep(Duration::from_millis(pace_ms.max(4)));
    }
    let connect_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(
        server_connected_count, clients_n,
        "expected all {clients_n} renet clients to connect"
    );

    // 2. Drive `ticks` at `pace_ms` (strict 60 Hz cadence: one update + send_packets per tick,
    // matching a real game loop and `reelback_loadgen`'s tick cadence without flooding netem queues).
    let mut rtt_us_samples: Vec<u64> = Vec::new();
    let mut server_fast_rx = 0usize;
    let mut server_ordered_rx = 0usize;
    let mut total_fast_sent = 0usize;
    let mut total_ordered_sent = 0usize;
    let mut total_ordered_echoed = 0usize;

    let run_start = Instant::now();
    for tick in 0..ticks {
        let target_time = run_start + Duration::from_millis(tick as u64 * pace_ms);
        let now_before = Instant::now();
        if target_time > now_before {
            std::thread::sleep(target_time - now_before);
        }

        let now = Instant::now();
        let dt = now.saturating_duration_since(last_tick);
        last_tick = now;

        // Server receives & echoes on 60 Hz tick.
        server.update(dt);
        server_transport.update(dt, &mut server).unwrap();
        for cid in server.clients_id() {
            while server
                .receive_message(cid, DefaultChannel::Unreliable)
                .is_some()
            {
                server_fast_rx += 1;
            }
            while let Some(msg) = server.receive_message(cid, DefaultChannel::ReliableOrdered) {
                server_ordered_rx += 1;
                server.send_message(cid, DefaultChannel::ReliableOrdered, msg);
            }
        }
        server_transport.send_packets(&mut server);

        // Clients receive echoes, send this tick's input + periodic ping, and flush once per tick.
        let now_us = t0.elapsed().as_micros() as u64;
        for (idx, c) in clients.iter_mut().enumerate() {
            c.client.update(dt);
            c.transport.update(dt, &mut c.client).unwrap();
            while let Some(echo) = c.client.receive_message(DefaultChannel::ReliableOrdered) {
                if echo.len() >= 16 && &echo[0..4] == b"PING" {
                    let sent_us = u64::from_le_bytes(echo[8..16].try_into().unwrap());
                    rtt_us_samples.push(now_us.saturating_sub(sent_us));
                    c.ordered_echoed += 1;
                    total_ordered_echoed += 1;
                }
            }

            let mut fast = vec![0u8; 48];
            fast[0..8].copy_from_slice(&(tick as u64).to_le_bytes());
            fast[8..16].copy_from_slice(&(idx as u64).to_le_bytes());
            c.client.send_message(DefaultChannel::Unreliable, fast);
            c.fast_sent += 1;
            total_fast_sent += 1;

            if tick % 5 == 0 {
                let mut ping = vec![0u8; 24];
                ping[0..4].copy_from_slice(b"PING");
                ping[4..8].copy_from_slice(&(tick as u32).to_le_bytes());
                ping[8..16].copy_from_slice(&now_us.to_le_bytes());
                c.client.send_message(DefaultChannel::ReliableOrdered, ping);
                c.ordered_sent += 1;
                total_ordered_sent += 1;
            }
            let _ = c.transport.send_packets(&mut c.client);
        }
    }

    // 3. Drain in-flight reliable ordered echoes at the same 60 Hz cadence up to 5s ceiling.
    let drain_deadline = Instant::now() + Duration::from_secs(5);
    while total_ordered_echoed < total_ordered_sent && Instant::now() < drain_deadline {
        std::thread::sleep(Duration::from_millis(pace_ms.max(4)));
        let now = Instant::now();
        let dt = now.saturating_duration_since(last_tick);
        last_tick = now;

        server.update(dt);
        server_transport.update(dt, &mut server).unwrap();
        for cid in server.clients_id() {
            while server
                .receive_message(cid, DefaultChannel::Unreliable)
                .is_some()
            {
                server_fast_rx += 1;
            }
            while let Some(msg) = server.receive_message(cid, DefaultChannel::ReliableOrdered) {
                server_ordered_rx += 1;
                server.send_message(cid, DefaultChannel::ReliableOrdered, msg);
            }
        }
        server_transport.send_packets(&mut server);

        let now_us = t0.elapsed().as_micros() as u64;
        for c in &mut clients {
            c.client.update(dt);
            c.transport.update(dt, &mut c.client).unwrap();
            while let Some(echo) = c.client.receive_message(DefaultChannel::ReliableOrdered) {
                if echo.len() >= 16 && &echo[0..4] == b"PING" {
                    let sent_us = u64::from_le_bytes(echo[8..16].try_into().unwrap());
                    rtt_us_samples.push(now_us.saturating_sub(sent_us));
                    c.ordered_echoed += 1;
                    total_ordered_echoed += 1;
                }
            }
            let _ = c.transport.send_packets(&mut c.client);
        }
    }

    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    rtt_us_samples.sort_unstable();
    let p50_ms = percentile(&rtt_us_samples, 0.50) / 1000.0;
    let p95_ms = percentile(&rtt_us_samples, 0.95) / 1000.0;
    let p99_ms = percentile(&rtt_us_samples, 0.99) / 1000.0;
    let ordered_pct = if total_ordered_sent > 0 {
        (total_ordered_echoed as f64 / total_ordered_sent as f64) * 100.0
    } else {
        100.0
    };
    let fast_pct = if total_fast_sent > 0 {
        (server_fast_rx as f64 / total_fast_sent as f64) * 100.0
    } else {
        100.0
    };

    println!("=== Renet 2.0.1 + Netcode UDP Loadgen Report ===");
    println!(
        "clients={clients_n} ticks={ticks} pace_ms={pace_ms} connect={connect_ms:.1} ms total={elapsed_ms:.1} ms"
    );
    println!("unreliable_fast: sent={total_fast_sent} server_rx={server_fast_rx} ({fast_pct:.1}%)");
    println!(
        "reliable_ordered: sent={total_ordered_sent} server_rx={server_ordered_rx} echoed={total_ordered_echoed} ({ordered_pct:.1}%)"
    );
    println!(
        "renet_udp_rtt_ms: p50={p50_ms:.2} p95={p95_ms:.2} p99={p99_ms:.2} (samples={})",
        rtt_us_samples.len()
    );

    if let Some(path) = json_path {
        let json = format!(
            "{{\n  \"contender\": \"renet_2_0_1_udp\",\n  \"clients\": {clients_n},\n  \"ticks\": {ticks},\n  \"pace_ms\": {pace_ms},\n  \"connect_ms\": {connect_ms:.3},\n  \"elapsed_ms\": {elapsed_ms:.3},\n  \"fast_sent\": {total_fast_sent},\n  \"fast_server_rx\": {server_fast_rx},\n  \"ordered_sent\": {total_ordered_sent},\n  \"ordered_echoed\": {total_ordered_echoed},\n  \"rtt_p50_ms\": {p50_ms:.3},\n  \"rtt_p95_ms\": {p95_ms:.3},\n  \"rtt_p99_ms\": {p99_ms:.3}\n}}\n"
        );
        std::fs::write(&path, json).expect("write json report");
    }

    assert_eq!(
        total_ordered_echoed, total_ordered_sent,
        "renet reliable ordered delivery incomplete"
    );
}
