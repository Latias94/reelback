//! Zero-dependency statistical benchmark harness, latency percentile recorder, baseline
//! regression comparator, and real-network stress helpers for Reelback.

#![forbid(unsafe_code)]

mod baseline;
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

fn fail_report(reason: &str) -> ! {
    eprintln!("Benchmark error: {reason}");
    std::process::exit(1)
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
            let mut required = || {
                args.next()
                    .filter(|v| !v.is_empty() && !v.starts_with("--"))
                    .unwrap_or_else(|| fail_report(&format!("missing value for {arg}")))
            };
            match arg.as_str() {
                "--bench" => {}
                "--quick" => quick = true,
                "--filter" => filter = Some(required()),
                "--json" => json_out = Some(PathBuf::from(required())),
                "--baseline" => baseline_path = Some(PathBuf::from(required())),
                "--max-regression-pct" => {
                    max_regression_pct = required()
                        .parse()
                        .unwrap_or_else(|_| fail_report("invalid regression threshold"));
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
        op: impl FnMut() -> R,
    ) {
        self.measure(spec, note.into(), op, |_| None);
    }

    /// Records byte-aligned component payload totals for each timed operation (excluding warmup).
    pub fn bench_payload(
        &mut self,
        spec: BenchSpec<'_>,
        note: impl Into<String>,
        op: impl FnMut() -> usize,
    ) {
        self.measure(spec, note.into(), op, |n| Some(*n));
    }

    fn measure<R>(
        &mut self,
        spec: BenchSpec<'_>,
        mut note: String,
        mut op: impl FnMut() -> R,
        payload: impl Fn(&R) -> Option<usize>,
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

        let mut lengths: Vec<usize> = Vec::new();
        for _ in 0..eff_warmup {
            for _ in 0..eff_iters {
                if payload(&black_box(op())).is_some() && lengths.capacity() == 0 {
                    lengths.reserve_exact(eff_samples * eff_iters);
                }
            }
        }

        let mut per_op_ns = Vec::with_capacity(eff_samples);

        for _ in 0..eff_samples {
            let t0 = Instant::now();
            for _ in 0..eff_iters {
                if let Some(n) = payload(&black_box(op())) {
                    lengths.push(n);
                }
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
        let bytes_per_op = if lengths.is_empty() {
            spec.bytes_per_op as f64
        } else {
            let total: usize = lengths.iter().sum();
            let bytes =
                LatencyStats::from_samples_ns(lengths.into_iter().map(|n| n as f64).collect());
            note = format!(
                "{note} | component payload only, no transport framing: total={total} B, per op min/p50/p95/max={:.0}/{:.0}/{:.0}/{:.0} B",
                bytes.min_ns, bytes.p50_ns, bytes.p95_ns, bytes.max_ns
            );
            bytes.mean_ns
        };
        if stats.samples <= 50 {
            note.push_str(" | small sample: p99 is max");
        }
        let mib_per_sec = if bytes_per_op > 0.0 && stats.p50_ns > 0.0 {
            Some((bytes_per_op * ops_per_sec) / (1024.0 * 1024.0))
        } else {
            None
        };

        self.records.push(BenchRecord {
            name: spec.name.to_string(),
            stats,
            ops_per_sec,
            mib_per_sec,
            note,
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

        if !self.cli.max_regression_pct.is_finite() || self.cli.max_regression_pct < 0.0 {
            fail_report("invalid regression threshold");
        }
        let json = self.to_json();
        let current = baseline::parse(&json).unwrap_or_else(|reason| fail_report(reason));
        if let Some(ref base_path) = self.cli.baseline_path {
            let mut baseline = baseline::read(base_path, self.cli.json_out.as_deref())
                .unwrap_or_else(|reason| fail_report(reason));
            baseline.retain(|name, _| self.cli.matches(name));
            baseline::coverage(&current, &baseline).unwrap_or_else(|reason| fail_report(reason));
            self.compare_baseline(&baseline);
        }
        if let Some(ref json_path) = self.cli.json_out {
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

    fn compare_baseline(&self, baseline: &std::collections::BTreeMap<String, f64>) {
        let mut regressions = Vec::new();
        println!("--- Baseline Comparison ---");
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
    let mut escaped = String::new();
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                escaped.push('\\');
                escaped.push(c);
            }
            c if c < ' ' => escaped.push_str(&format!("\\u{:04x}", c as u32)),
            c => escaped.push(c),
        }
    }
    escaped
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

    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };

    #[derive(Clone, Default)]
    struct Errors {
        udp: Arc<AtomicU64>,
        signaling: Arc<AtomicU64>,
    }
    impl Errors {
        fn signal(&self) {
            self.signaling.fetch_add(1, Ordering::Relaxed);
        }
        fn pump<T, E>(&self, result: Result<T, E>) {
            if result.is_err() {
                self.udp.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    type OfferAnswer = Result<(SessionId, String), WebRtcError>;
    type OfferAnswerRx = mpsc::Receiver<OfferAnswer>;
    type OfferRequest = (String, mpsc::SyncSender<OfferAnswer>);

    /// Out-of-band signaling handle for submitting client SDP offers into a mux-mounted
    /// [`UdpWebRtcServerAdapter`].
    #[derive(Clone)]
    pub struct WebRtcSignalingHandle {
        errors: Errors,
        tx: mpsc::SyncSender<OfferRequest>,
    }

    impl WebRtcSignalingHandle {
        /// Returns cumulative UDP and signaling failures across both ends of this run.
        #[must_use]
        pub fn error_counts(&self) -> (u64, u64) {
            (
                self.errors.udp.load(Ordering::Relaxed),
                self.errors.signaling.load(Ordering::Relaxed),
            )
        }

        /// Sends a client SDP offer into the server adapter's next `poll()` cycle and returns a
        /// channel that yields the server's `(SessionId, answer_sdp)`.
        pub fn submit_offer(&self, offer_sdp: String) -> Result<OfferAnswerRx, &'static str> {
            let (resp_tx, resp_rx) = mpsc::sync_channel(1);
            self.tx.try_send((offer_sdp, resp_tx)).map_err(|_| {
                self.errors.signal();
                "signaling channel full or closed"
            })?;
            Ok(resp_rx)
        }
    }

    /// `TransportDriver` adapter binding a real non-blocking `UdpSocket` to `WebRtcServerDriver`
    /// so it can be mounted directly inside [`reelback_core::TransportMux`].
    pub struct UdpWebRtcServerAdapter {
        errors: Errors,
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
            let (sig_tx, sig_rx) = mpsc::sync_channel(256);
            let errors = Errors::default();
            Ok((
                Self {
                    inner,
                    socket,
                    errors: errors.clone(),
                    sig_rx,
                },
                WebRtcSignalingHandle { tx: sig_tx, errors },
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
            let mut handled = 0;
            for _ in 0..8 {
                let Ok((offer, reply)) = self.sig_rx.try_recv() else {
                    break;
                };
                handled += 1;
                let res = self.inner.accept_offer(&offer, now);
                if res.is_err() {
                    self.errors.signal();
                }
                if reply.try_send(res).is_err() {
                    self.errors.signal();
                }
            }
            self.errors
                .pump(self.inner.pump_udp_socket(&self.socket, now));
            let mut out = self.inner.poll(now, events, budget);
            out.has_pending_work |= handled == 8;
            self.errors
                .pump(self.inner.pump_udp_socket(&self.socket, now));
            out
        }

        fn try_send(
            &mut self,
            session: SessionId,
            msg: OutboundMessage,
            now: Timestamp,
        ) -> Result<(), RejectedMessage> {
            self.inner.try_send(session, msg, now)
        }

        fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
            self.inner.payload_limits(session)
        }

        fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
            self.inner.capabilities(session)
        }

        fn telemetry(&self, session: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
            self.inner.telemetry(session, now)
        }

        fn flush(&mut self, now: Timestamp) {
            self.inner.flush(now);
            self.errors
                .pump(self.inner.pump_udp_socket(&self.socket, now));
        }

        fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
            self.inner.disconnect(session, reason);
        }
    }

    /// `TransportDriver` client wrapper pairing `WebRtcClientDriver` with a real non-blocking UDP socket.
    pub struct UdpWebRtcClientAdapter {
        errors: Errors,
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
                    errors: sig.errors.clone(),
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
                        if self.inner.accept_answer(sid, &answer, now).is_err() {
                            self.errors.signal();
                        }
                    }
                    Ok(Err(_)) => {} // Counted once at the server.
                    Err(mpsc::TryRecvError::Empty) => {
                        self.pending_answer = Some((sid, rx));
                    }
                    Err(mpsc::TryRecvError::Disconnected) => self.errors.signal(),
                }
            }
            self.errors
                .pump(self.inner.pump_udp_socket(&self.socket, now));
            let out = self.inner.poll(now, events, budget);
            self.errors
                .pump(self.inner.pump_udp_socket(&self.socket, now));
            out
        }

        fn try_send(
            &mut self,
            session: SessionId,
            msg: OutboundMessage,
            now: Timestamp,
        ) -> Result<(), RejectedMessage> {
            self.inner.try_send(session, msg, now)
        }

        fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
            self.inner.payload_limits(session)
        }

        fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
            self.inner.capabilities(session)
        }

        fn telemetry(&self, session: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
            self.inner.telemetry(session, now)
        }

        fn flush(&mut self, now: Timestamp) {
            self.inner.flush(now);
            self.errors
                .pump(self.inner.pump_udp_socket(&self.socket, now));
        }

        fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
            self.inner.disconnect(session, reason);
        }
    }
}
