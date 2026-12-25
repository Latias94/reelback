//! Zero-dependency statistical benchmark harness, latency percentile recorder, baseline
//! regression comparator, and real-network stress helpers for Reelback.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::hint::black_box;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Parsed CLI options accepted by all `cargo bench` targets (`harness = false`).
#[derive(Debug, Clone)]
pub struct BenchCli {
    /// Substring filter matching benchmark names.
    pub filter: Option<String>,
    /// Quick mode reducing sample count for fast smoke validation.
    pub quick: bool,
    /// Optional path to write structured JSON benchmark output.
    pub json_out: Option<PathBuf>,
    /// Optional path to a prior JSON report for regression checking.
    pub baseline_path: Option<PathBuf>,
    /// Maximum allowed P50 latency regression percentage before exiting non-zero.
    pub max_regression_pct: f64,
}

impl BenchCli {
    /// Parses CLI arguments forwarded by `cargo bench -- <args>`.
    #[must_use]
    pub fn from_env() -> Self {
        let mut filter = None;
        let mut quick = false;
        let mut json_out = None;
        let mut baseline_path = None;
        let mut max_regression_pct = 20.0;

        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--bench" => {}
                "--quick" => quick = true,
                "--filter" => filter = args.next(),
                "--json" => json_out = args.next().map(PathBuf::from),
                "--baseline" => baseline_path = args.next().map(PathBuf::from),
                "--max-regression-pct" => {
                    if let Some(v) = args.next().and_then(|s| s.parse::<f64>().ok()) {
                        max_regression_pct = v;
                    }
                }
                other if !other.starts_with('-') && filter.is_none() => {
                    filter = Some(other.to_string());
                }
                _ => {}
            }
        }
        Self {
            filter,
            quick,
            json_out,
            baseline_path,
            max_regression_pct,
        }
    }

    /// Returns whether `name` passes the active substring filter.
    #[must_use]
    pub fn matches(&self, name: &str) -> bool {
        match self.filter.as_deref() {
            Some(f) => name.contains(f),
            None => true,
        }
    }
}

/// Summary statistics computed from raw nanosecond latency samples.
#[derive(Debug, Clone)]
pub struct LatencyStats {
    /// Sample count.
    pub samples: usize,
    /// Minimum sample latency in nanoseconds.
    pub min_ns: f64,
    /// Median (P50) latency in nanoseconds.
    pub p50_ns: f64,
    /// 95th percentile latency in nanoseconds.
    pub p95_ns: f64,
    /// 99th percentile latency in nanoseconds.
    pub p99_ns: f64,
    /// Maximum sample latency in nanoseconds.
    pub max_ns: f64,
    /// Arithmetic mean latency in nanoseconds.
    pub mean_ns: f64,
    /// Standard deviation in nanoseconds.
    pub stddev_ns: f64,
}

impl LatencyStats {
    /// Computes percentile and dispersion metrics from raw per-op nanosecond timings.
    #[must_use]
    pub fn from_samples_ns(mut ns: Vec<f64>) -> Self {
        if ns.is_empty() {
            return Self {
                samples: 0,
                min_ns: 0.0,
                p50_ns: 0.0,
                p95_ns: 0.0,
                p99_ns: 0.0,
                max_ns: 0.0,
                mean_ns: 0.0,
                stddev_ns: 0.0,
            };
        }
        ns.sort_unstable_by(|a, b| a.total_cmp(b));
        let n = ns.len();
        let sum: f64 = ns.iter().sum();
        let mean_ns = sum / n as f64;
        let var: f64 = ns
            .iter()
            .map(|&x| {
                let d = x - mean_ns;
                d * d
            })
            .sum::<f64>()
            / n as f64;
        let pct = |p: f64| -> f64 {
            let idx = ((p * (n.saturating_sub(1) as f64)).round() as usize).min(n - 1);
            ns[idx]
        };
        Self {
            samples: n,
            min_ns: ns[0],
            p50_ns: pct(0.50),
            p95_ns: pct(0.95),
            p99_ns: pct(0.99),
            max_ns: ns[n - 1],
            mean_ns,
            stddev_ns: var.sqrt(),
        }
    }
}

/// Recorded result for one named benchmark case.
#[derive(Debug, Clone)]
pub struct BenchRecord {
    /// Unique benchmark case name.
    pub name: String,
    /// Statistical timing summary per logical operation.
    pub stats: LatencyStats,
    /// Throughput in logical operations per second (derived from P50).
    pub ops_per_sec: f64,
    /// Optional byte throughput in MiB/s (when `bytes_per_op > 0`).
    pub mib_per_sec: Option<f64>,
    /// Optional human-readable auxiliary metric summary (compression ratio, budget %, etc.).
    pub note: String,
}

/// Zero-dependency statistical benchmark runner with warmup, `black_box`, JSON export, and
/// `--baseline` regression verification.
pub struct BenchRunner {
    suite_name: String,
    cli: BenchCli,
    records: Vec<BenchRecord>,
}

/// Configuration for one benchmark case.
#[derive(Debug, Clone, Copy)]
pub struct BenchSpec<'a> {
    /// Unique benchmark case name.
    pub name: &'a str,
    /// Number of untimed warmup batches.
    pub warmup_batches: usize,
    /// Number of timed sample batches.
    pub samples: usize,
    /// Operations executed inside each timed batch.
    pub batch_iters: usize,
    /// Logical bytes processed per operation (`0` if op/s only).
    pub bytes_per_op: usize,
}

impl BenchRunner {
    /// Constructs a runner for `suite_name` using CLI arguments.
    #[must_use]
    pub fn new(suite_name: impl Into<String>) -> Self {
        Self {
            suite_name: suite_name.into(),
            cli: BenchCli::from_env(),
            records: Vec::new(),
        }
    }

    /// Returns whether `--quick` mode is active.
    #[must_use]
    pub const fn is_quick(&self) -> bool {
        self.cli.quick
    }

    /// Benchmarks `op` using `spec` and records its percentile timings.
    pub fn bench<R>(
        &mut self,
        spec: BenchSpec<'_>,
        note: impl Into<String>,
        mut op: impl FnMut() -> R,
    ) {
        if !self.cli.matches(spec.name) {
            return;
        }
        let eff_warmup = if self.cli.quick {
            spec.warmup_batches.clamp(1, 3)
        } else {
            spec.warmup_batches.max(1)
        };
        let eff_samples = if self.cli.quick {
            spec.samples.clamp(3, 10)
        } else {
            spec.samples.max(5)
        };
        let eff_iters = spec.batch_iters.max(1);

        for _ in 0..eff_warmup {
            for _ in 0..eff_iters {
                black_box(op());
            }
        }

        let mut per_op_ns = Vec::with_capacity(eff_samples);
        for _ in 0..eff_samples {
            let t0 = Instant::now();
            for _ in 0..eff_iters {
                black_box(op());
            }
            let elapsed = t0.elapsed();
            per_op_ns.push(elapsed.as_secs_f64() * 1e9 / eff_iters as f64);
        }

        let stats = LatencyStats::from_samples_ns(per_op_ns);
        let ops_per_sec = if stats.p50_ns > 0.0 {
            1e9 / stats.p50_ns
        } else {
            0.0
        };
        let mib_per_sec = if spec.bytes_per_op > 0 && stats.p50_ns > 0.0 {
            Some((spec.bytes_per_op as f64 * ops_per_sec) / (1024.0 * 1024.0))
        } else {
            None
        };

        self.records.push(BenchRecord {
            name: spec.name.to_string(),
            stats,
            ops_per_sec,
            mib_per_sec,
            note: note.into(),
        });
    }

    /// Prints the summary table, optionally writes JSON output, and checks `--baseline` regression.
    pub fn finish(self) {
        println!(
            "\n=== Reelback Benchmark Suite: {} (arch={}, os={}) ===",
            self.suite_name,
            std::env::consts::ARCH,
            std::env::consts::OS
        );
        println!(
            "{:<42} {:>12} {:>12} {:>12} {:>12}  details",
            "benchmark", "p50", "p95", "p99", "throughput"
        );
        println!("{}", "-".repeat(118));
        for rec in &self.records {
            let tp = match rec.mib_per_sec {
                Some(mib) => format!("{mib:>7.1} MiB/s"),
                None => format!("{:>8.0} op/s", rec.ops_per_sec),
            };
            println!(
                "{:<42} {:>12} {:>12} {:>12} {:>12}  {}",
                rec.name,
                format_ns(rec.stats.p50_ns),
                format_ns(rec.stats.p95_ns),
                format_ns(rec.stats.p99_ns),
                tp,
                rec.note
            );
        }

        if let Some(ref json_path) = self.cli.json_out {
            let json = self.to_json();
            if let Some(parent) = json_path.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = fs::create_dir_all(parent);
            }
            if let Err(err) = fs::write(json_path, json) {
                eprintln!(
                    "ERROR: failed writing JSON report to {}: {err}",
                    json_path.display()
                );
                std::process::exit(1);
            }
            println!("\nWrote JSON benchmark report -> {}", json_path.display());
        }

        if let Some(ref base_path) = self.cli.baseline_path {
            self.compare_baseline(base_path);
        }
    }

    fn to_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str(&format!(
            "  \"suite\": \"{}\",\n  \"arch\": \"{}\",\n  \"os\": \"{}\",\n  \"benchmarks\": [\n",
            escape_json(&self.suite_name),
            std::env::consts::ARCH,
            std::env::consts::OS
        ));
        for (i, r) in self.records.iter().enumerate() {
            let comma = if i + 1 < self.records.len() { "," } else { "" };
            let mib_str = match r.mib_per_sec {
                Some(v) => format!("{v:.3}"),
                None => "null".to_string(),
            };
            out.push_str(&format!(
                "    {{\"name\": \"{}\", \"samples\": {}, \"min_ns\": {:.3}, \"p50_ns\": {:.3}, \"p95_ns\": {:.3}, \"p99_ns\": {:.3}, \"max_ns\": {:.3}, \"mean_ns\": {:.3}, \"stddev_ns\": {:.3}, \"ops_per_sec\": {:.3}, \"mib_per_sec\": {}, \"note\": \"{}\"}}{comma}\n",
                escape_json(&r.name),
                r.stats.samples,
                r.stats.min_ns,
                r.stats.p50_ns,
                r.stats.p95_ns,
                r.stats.p99_ns,
                r.stats.max_ns,
                r.stats.mean_ns,
                r.stats.stddev_ns,
                r.ops_per_sec,
                mib_str,
                escape_json(&r.note),
            ));
        }
        out.push_str("  ]\n}\n");
        out
    }

    fn compare_baseline(&self, base_path: &PathBuf) {
        let raw = match fs::read_to_string(base_path) {
            Ok(s) => s,
            Err(err) => {
                eprintln!(
                    "ERROR: failed reading baseline JSON {}: {err}",
                    base_path.display()
                );
                std::process::exit(1);
            }
        };
        let baseline = parse_baseline_p50_map(&raw);
        let mut regressions = Vec::new();
        println!("\n--- Baseline Comparison ({}) ---", base_path.display());
        for r in &self.records {
            if let Some(&base_p50) = baseline.get(&r.name)
                && base_p50 > 0.0
            {
                let delta_pct = ((r.stats.p50_ns - base_p50) / base_p50) * 100.0;
                let tag = if delta_pct > self.cli.max_regression_pct {
                    regressions.push((r.name.clone(), delta_pct));
                    "REGRESSION"
                } else if delta_pct < -5.0 {
                    "FASTER"
                } else {
                    "OK"
                };
                println!(
                    "  {:<40} base={:>10}  now={:>10}  delta={:+6.1}%  [{tag}]",
                    r.name,
                    format_ns(base_p50),
                    format_ns(r.stats.p50_ns),
                    delta_pct
                );
            }
        }
        if !regressions.is_empty() {
            eprintln!(
                "\nERROR: {} benchmark(s) regressed past +{:.1}% threshold: {regressions:?}",
                regressions.len(),
                self.cli.max_regression_pct
            );
            std::process::exit(2);
        }
    }
}

/// Simple latency recorder used by load generators and soak harnesses.
#[derive(Debug, Default)]
pub struct LatencyRecorder {
    samples_ns: Vec<f64>,
}

impl LatencyRecorder {
    /// Creates a recorder with preallocated capacity.
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            samples_ns: Vec::with_capacity(cap),
        }
    }

    /// Records one measured duration.
    #[inline]
    pub fn record(&mut self, d: Duration) {
        self.samples_ns.push(d.as_secs_f64() * 1e9);
    }

    /// Computes summary statistics across all recorded samples.
    #[must_use]
    pub fn stats(&self) -> LatencyStats {
        LatencyStats::from_samples_ns(self.samples_ns.clone())
    }
}

/// Formats a nanosecond value cleanly into `ns`, `µs`, or `ms`.
#[must_use]
pub fn format_ns(ns: f64) -> String {
    if ns >= 1_000_000.0 {
        format!("{:.3} ms", ns / 1_000_000.0)
    } else if ns >= 1_000.0 {
        format!("{:.2} us", ns / 1_000.0)
    } else {
        format!("{:.1} ns", ns)
    }
}

fn escape_json(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn parse_baseline_p50_map(raw: &str) -> BTreeMap<String, f64> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let Some(name_pos) = line.find("\"name\": \"") else {
            continue;
        };
        let rest_name = &line[name_pos + 9..];
        let Some(name_end) = rest_name.find('"') else {
            continue;
        };
        let name = rest_name[..name_end].to_string();

        let Some(p50_pos) = line.find("\"p50_ns\": ") else {
            continue;
        };
        let rest_p50 = &line[p50_pos + 10..];
        let num_str: String = rest_p50
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == 'e' || *c == 'E' || *c == '-')
            .collect();
        if let Ok(val) = num_str.parse::<f64>() {
            map.insert(name, val);
        }
    }
    map
}

/// Real non-blocking UDP socket wrappers around `reelback-webrtc` so live WebRTC sessions mount
/// seamlessly inside `reelback_core::TransportMux` alongside QUIC and WebSocket drivers.
pub mod webrtc_udp {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
    use std::sync::mpsc;

    use reelback_core::{
        AuthHook, DisconnectReason, OutboundMessage, PayloadLimits, PollBudget, PollOutcome,
        RejectedMessage, SessionId, Timestamp, TransportCapabilities, TransportDriver,
        TransportEvent, TransportTelemetry,
    };
    use reelback_webrtc::{WebRtcClientDriver, WebRtcConfig, WebRtcError, WebRtcServerDriver};

    type OfferAnswer = Result<(SessionId, String), WebRtcError>;
    type OfferAnswerRx = mpsc::Receiver<OfferAnswer>;
    type OfferRequest = (String, mpsc::Sender<OfferAnswer>);

    /// Out-of-band signaling handle for submitting client SDP offers into a mux-mounted
    /// [`UdpWebRtcServerAdapter`].
    #[derive(Clone)]
    pub struct WebRtcSignalingHandle {
        tx: mpsc::Sender<OfferRequest>,
    }

    impl WebRtcSignalingHandle {
        /// Sends a client SDP offer into the server adapter's next `poll()` cycle and returns a
        /// channel that yields the server's `(SessionId, answer_sdp)`.
        pub fn submit_offer(&self, offer_sdp: String) -> Result<OfferAnswerRx, &'static str> {
            let (resp_tx, resp_rx) = mpsc::channel();
            self.tx
                .send((offer_sdp, resp_tx))
                .map_err(|_| "signaling channel closed")?;
            Ok(resp_rx)
        }
    }

    /// `TransportDriver` adapter binding a real non-blocking `UdpSocket` to `WebRtcServerDriver`
    /// so it can be mounted directly inside [`reelback_core::TransportMux`].
    pub struct UdpWebRtcServerAdapter {
        inner: WebRtcServerDriver,
        socket: UdpSocket,
        sig_rx: mpsc::Receiver<OfferRequest>,
    }

    impl UdpWebRtcServerAdapter {
        /// Binds an ephemeral loopback UDP socket and returns `(adapter, signaling_handle)`.
        pub fn bind_loopback<A: AuthHook + Send + 'static>(
            cfg: WebRtcConfig,
            auth: A,
        ) -> Result<(Self, WebRtcSignalingHandle), String> {
            let socket = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .map_err(|e| e.to_string())?;
            socket.set_nonblocking(true).map_err(|e| e.to_string())?;
            let local_addr = socket.local_addr().map_err(|e| e.to_string())?;
            let inner =
                WebRtcServerDriver::new(cfg, local_addr, auth).map_err(|e| e.to_string())?;
            let (sig_tx, sig_rx) = mpsc::channel();
            Ok((
                Self {
                    inner,
                    socket,
                    sig_rx,
                },
                WebRtcSignalingHandle { tx: sig_tx },
            ))
        }
    }

    impl TransportDriver for UdpWebRtcServerAdapter {
        fn poll(
            &mut self,
            now: Timestamp,
            events: &mut Vec<TransportEvent>,
            budget: PollBudget,
        ) -> PollOutcome {
            while let Ok((offer, reply)) = self.sig_rx.try_recv() {
                let res = self.inner.accept_offer(&offer, now);
                let _ = reply.send(res);
            }
            let _ = self.inner.pump_udp_socket(&self.socket, now);
            let out = self.inner.poll(now, events, budget);
            let _ = self.inner.pump_udp_socket(&self.socket, now);
            out
        }

        fn try_send(
            &mut self,
            session: SessionId,
            msg: OutboundMessage,
        ) -> Result<(), RejectedMessage> {
            self.inner.try_send(session, msg)
        }

        fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
            self.inner.payload_limits(session)
        }

        fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
            self.inner.capabilities(session)
        }

        fn telemetry(&self, session: SessionId) -> Option<TransportTelemetry> {
            self.inner.telemetry(session)
        }

        fn flush(&mut self, now: Timestamp) {
            self.inner.flush(now);
            let _ = self.inner.pump_udp_socket(&self.socket, now);
        }

        fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
            self.inner.disconnect(session, reason);
        }
    }

    /// `TransportDriver` client wrapper pairing `WebRtcClientDriver` with a real non-blocking UDP socket.
    pub struct UdpWebRtcClientAdapter {
        inner: WebRtcClientDriver,
        socket: UdpSocket,
        pending_answer: Option<(SessionId, OfferAnswerRx)>,
    }

    impl UdpWebRtcClientAdapter {
        /// Binds an ephemeral loopback UDP socket, creates an SDP offer, and submits it via `sig`.
        pub fn connect_loopback(
            cfg: WebRtcConfig,
            auth_payload: Vec<u8>,
            sig: &WebRtcSignalingHandle,
            now: Timestamp,
        ) -> Result<(Self, SessionId), String> {
            let socket = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .map_err(|e| e.to_string())?;
            socket.set_nonblocking(true).map_err(|e| e.to_string())?;
            let local_addr = socket.local_addr().map_err(|e| e.to_string())?;
            let mut inner = WebRtcClientDriver::new(cfg, local_addr, auth_payload)
                .map_err(|e| e.to_string())?;
            let (sid, offer) = inner.create_offer(now).map_err(|e| e.to_string())?;
            let rx = sig.submit_offer(offer).map_err(|e| e.to_string())?;
            Ok((
                Self {
                    inner,
                    socket,
                    pending_answer: Some((sid, rx)),
                },
                sid,
            ))
        }
    }

    impl TransportDriver for UdpWebRtcClientAdapter {
        fn poll(
            &mut self,
            now: Timestamp,
            events: &mut Vec<TransportEvent>,
            budget: PollBudget,
        ) -> PollOutcome {
            if let Some((sid, rx)) = self.pending_answer.take() {
                match rx.try_recv() {
                    Ok(Ok((_, answer))) => {
                        let _ = self.inner.accept_answer(sid, &answer, now);
                    }
                    Ok(Err(_)) => {}
                    Err(mpsc::TryRecvError::Empty) => {
                        self.pending_answer = Some((sid, rx));
                    }
                    Err(mpsc::TryRecvError::Disconnected) => {}
                }
            }
            let _ = self.inner.pump_udp_socket(&self.socket, now);
            let out = self.inner.poll(now, events, budget);
            let _ = self.inner.pump_udp_socket(&self.socket, now);
            out
        }

        fn try_send(
            &mut self,
            session: SessionId,
            msg: OutboundMessage,
        ) -> Result<(), RejectedMessage> {
            self.inner.try_send(session, msg)
        }

        fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
            self.inner.payload_limits(session)
        }

        fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
            self.inner.capabilities(session)
        }

        fn telemetry(&self, session: SessionId) -> Option<TransportTelemetry> {
            self.inner.telemetry(session)
        }

        fn flush(&mut self, now: Timestamp) {
            self.inner.flush(now);
            let _ = self.inner.pump_udp_socket(&self.socket, now);
        }

        fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
            self.inner.disconnect(session, reason);
        }
    }
}
