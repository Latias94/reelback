//! One bounded replay log, independent socket writers. No socket I/O under the log lock.
use super::{
    Header, History, TraceBudgets, TraceRecorder, TraceRecorderConfig, TraceTickFrame,
    frame_to_json,
};
use alloc::{format, sync::Arc, vec::Vec};
use std::sync::mpsc;
use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        Condvar, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const CORS: &str = "Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, OPTIONS\r\nAccess-Control-Allow-Headers: *\r\n";
const WAKE_TIMEOUT: Duration = Duration::from_millis(250);
const INITIAL_RETRY: Duration = Duration::from_millis(2);
const MAX_RETRY: Duration = Duration::from_millis(100);
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(2);
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const PROBE_INTERVAL: Duration = Duration::from_millis(100);
const KEEPALIVE: Duration = Duration::from_secs(2);

/// A rejected publication leaves the previous capture readable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TracePublishError {
    /// Shutdown has started.
    Stopped,
    /// Publish a valid header before sending more frames.
    MissingHeader,
    /// The header or frame exceeds the configured limits, or capture is disabled.
    TooLarge,
}
impl core::fmt::Display for TracePublishError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Trace publication failed: {self:?}")
    }
}
impl core::error::Error for TracePublishError {}

/// Cumulative worker status after a shutdown attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SseShutdownReport {
    /// All tasks exited without listener failure, panic or poisoned state.
    pub clean_exit: bool,
    /// Workers still running, including the accept thread.
    pub remaining: usize,
    /// Failed thread joins.
    pub panicked_threads: usize,
    /// A poisoned lock required recovery.
    pub poisoned: bool,
}
#[derive(Default)]
struct Workers {
    sockets: Vec<Arc<TcpStream>>,
    tasks: Vec<JoinHandle<()>>,
    accepting: bool,
    listener_failed: bool,
    panics: usize,
}
struct Log {
    header: Arc<Header>,
    ready: bool,
    history: History<Arc<TraceTickFrame>>,
    next: u64,
}
struct Shared {
    log: Mutex<Log>,
    changed: Condvar,
    stop: AtomicBool,
    workers: Mutex<Workers>,
    completed: Condvar,
    poisoned: AtomicBool,
    budgets: TraceBudgets,
    drops: AtomicUsize,
}
impl Shared {
    fn new(budgets: TraceBudgets) -> Self {
        Self {
            log: Mutex::new(Log {
                header: Arc::new(Header {
                    session_label: "Live".into(),
                    tick_hz: 0,
                    dict: Default::default(),
                }),
                ready: false,
                history: History::new(TraceRecorderConfig {
                    budgets,
                    ..Default::default()
                }),
                next: 0,
            }),
            changed: Condvar::new(),
            stop: AtomicBool::new(false),
            workers: Mutex::new(Workers {
                accepting: true,
                ..Default::default()
            }),
            completed: Condvar::new(),
            poisoned: AtomicBool::new(false),
            budgets,
            drops: AtomicUsize::new(0),
        }
    }
    fn lock(&self) -> MutexGuard<'_, Log> {
        self.recover(&self.log, self.log.lock())
    }
    fn recover<T, U>(&self, mutex: &Mutex<T>, result: std::sync::LockResult<U>) -> U {
        match result {
            Ok(guard) => guard,
            Err(error) => {
                self.poisoned.store(true, Ordering::Release);
                mutex.clear_poison();
                error.into_inner()
            }
        }
    }
    fn workers(&self) -> MutexGuard<'_, Workers> {
        self.recover(&self.workers, self.workers.lock())
    }
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }
    fn snapshot(&self) -> (Arc<Header>, History<Arc<TraceTickFrame>>) {
        let log = self.lock();
        (log.header.clone(), log.history.clone())
    }
    fn publish(
        &self,
        update: impl FnOnce(&mut Log) -> Result<(), TracePublishError>,
    ) -> Result<(), TracePublishError> {
        let mut log = self.lock();
        if self.stopped() {
            return Err(TracePublishError::Stopped);
        }
        let result = update(&mut log);
        drop(log);
        if result.is_ok() {
            self.changed.notify_all();
        } else {
            self.drops.fetch_add(1, Ordering::Relaxed);
        }
        result
    }
}

// Registered before spawning, so a spawn failure and an unwind also signal completion.
struct ActiveSlot {
    state: Arc<Shared>,
    socket: Option<Arc<TcpStream>>,
}
impl Drop for ActiveSlot {
    fn drop(&mut self) {
        let mut workers = self.state.workers();
        if let Some(socket) = &self.socket {
            workers.sockets.retain(|s| !Arc::ptr_eq(s, socket));
        } else {
            // If cancellation raced a registry update, finish interrupting active I/O here.
            workers.interrupt();
            workers.accepting = false;
        }
        self.state.completed.notify_all();
    }
}
impl Workers {
    fn interrupt(&self) {
        for socket in &self.sockets {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }
    fn reap(&mut self, all: bool) {
        let mut i = 0;
        while let Some(task) = self.tasks.get(i) {
            if all || task.is_finished() {
                self.panics += usize::from(self.tasks.swap_remove(i).join().is_err());
            } else {
                i += 1;
            }
        }
    }
}

enum Wake {
    Interrupt,
    Finished,
}

// Only the accept thread can confirm that a wake reached it. A successful TCP
// connect alone does not imply the listener has returned from accept().
fn wake_listener(rx: mpsc::Receiver<Wake>, mut connect: impl FnMut()) {
    if !matches!(rx.recv(), Ok(Wake::Interrupt)) {
        return;
    }
    let mut delay = INITIAL_RETRY;
    loop {
        connect();
        match rx.recv_timeout(delay) {
            Ok(Wake::Finished) | Err(mpsc::RecvTimeoutError::Disconnected) => return,
            Ok(Wake::Interrupt) | Err(mpsc::RecvTimeoutError::Timeout) => {
                delay = (delay * 2).min(MAX_RETRY);
            }
        }
    }
}

/// Plain HTTP diagnostics bridge with wildcard CORS. Bind only on a trusted interface.
/// Each socket has an independent writer and cursor into the same typed history.
pub struct TraceSseServer {
    addr: SocketAddr,
    shared: Arc<Shared>,
    worker: Option<JoinHandle<()>>,
    wake: mpsc::SyncSender<Wake>,
}
impl TraceSseServer {
    /// Accept at most max_clients simultaneous connections, including pending requests.
    pub fn bind(addr: SocketAddr, max_clients: usize) -> io::Result<Self> {
        Self::bind_with_budgets(addr, max_clients, TraceBudgets::default())
    }
    /// Bind with explicit replay and binary snapshot limits.
    /// Fails if the host prevents self-connections needed to interrupt blocking accept.
    pub fn bind_with_budgets(
        addr: SocketAddr,
        max_clients: usize,
        budgets: TraceBudgets,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(addr)?;
        let addr = listener.local_addr()?;
        let shared = Arc::new(Shared::new(budgets));
        let state = shared.clone();
        // std has no nonblocking TCP constructor. Allocate the wake worker at bind time
        // so Drop only signals it, even if the TCP backlog is full or thread creation fails.
        let (wake, rx) = mpsc::sync_channel(1);
        let mut target = addr;
        if target.ip().is_unspecified() {
            target.set_ip(if target.is_ipv4() {
                std::net::Ipv4Addr::LOCALHOST.into()
            } else {
                std::net::Ipv6Addr::LOCALHOST.into()
            });
        }
        // Some sandboxes permit bind but forbid connect. Fail before starting a
        // listener that cannot be woken. The probe never occupies a client slot.
        let probe = TcpStream::connect_timeout(&target, WAKE_TIMEOUT)?;
        let probe_addr = probe.local_addr()?;
        let finished = wake.clone();
        let waker = thread::Builder::new().spawn(move || {
            wake_listener(rx, || {
                let _ = TcpStream::connect_timeout(&target, WAKE_TIMEOUT);
            });
        })?;
        let worker = thread::Builder::new().spawn(move || {
            let _accept = ActiveSlot {
                state: state.clone(),
                socket: None,
            };
            accept(&listener, &state, max_clients, Some(probe_addr));
            let _ = finished.send(Wake::Finished);
            let _ = waker.join();
        })?;
        Ok(Self {
            addr,
            shared,
            worker: Some(worker),
            wake,
        })
    }
    /// Actual bound address, including any automatically assigned port.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }
    /// Start an empty capture using the recorder's dictionary and retention policy.
    /// Server byte budgets are hard ceilings. A rejected header blocks further frames
    /// until a valid header is published, keeping the previous capture intact.
    pub fn publish_header(&self, recorder: &TraceRecorder) -> Result<(), TracePublishError> {
        let mut config = recorder.history.config;
        let b = &mut config.budgets;
        let cap = self.shared.budgets;
        b.max_frame_bytes = b.max_frame_bytes.min(cap.max_frame_bytes);
        b.max_history_bytes = b.max_history_bytes.min(cap.max_history_bytes);
        b.max_binary_snapshot_bytes = b
            .max_binary_snapshot_bytes
            .min(cap.max_binary_snapshot_bytes);
        let fits = recorder.header_to_json().len() <= b.max_frame_bytes;
        self.shared.publish(|log| {
            log.ready = fits;
            if !fits {
                return Err(TracePublishError::TooLarge);
            }
            log.header = Arc::new(recorder.header.clone());
            log.history = History::new(config);
            log.next = 0;
            Ok(())
        })
    }
    /// Append a committed tick and wake live readers without waiting for socket I/O.
    pub fn publish_frame(&self, frame: TraceTickFrame) -> Result<(), TracePublishError> {
        self.shared.publish(|log| {
            if !log.ready {
                return Err(TracePublishError::MissingHeader);
            }
            let before = log.history.frames.len();
            if !log.history.push(Arc::new(frame)) {
                return Err(TracePublishError::TooLarge);
            }
            self.shared
                .drops
                .fetch_add(before + 1 - log.history.frames.len(), Ordering::Relaxed);
            log.next = log.next.wrapping_add(1);
            Ok(())
        })
    }
    /// Evictions and rejected publications since binding.
    pub fn dropped_items(&self) -> usize {
        self.shared.drops.load(Ordering::Relaxed)
    }
    fn signal_stop(&self) {
        // Serialize the stop transition with the predicate check before waiting.
        {
            let _guard = self.shared.lock();
            self.shared.stop.store(true, Ordering::Release);
        }
        if self
            .worker
            .as_ref()
            .is_some_and(|worker| !worker.is_finished())
        {
            let _ = self.wake.try_send(Wake::Interrupt);
        }
        self.shared.changed.notify_all();
        self.shared.completed.notify_all();
    }
    /// Cancel socket I/O without waiting for threads to exit.
    pub fn request_stop(&self) {
        self.signal_stop();
        // The accept guard also interrupts sockets on exit, covering a concurrent registration.
        match self.shared.workers.try_lock() {
            Ok(workers) => workers.interrupt(),
            Err(std::sync::TryLockError::Poisoned(error)) => self
                .shared
                .recover(&self.shared.workers, Err(error))
                .interrupt(),
            Err(std::sync::TryLockError::WouldBlock) => {}
        }
    }
    /// Wait for worker completion. A timed-out call can be retried.
    pub fn shutdown_and_join(&mut self, timeout: Duration) -> SseShutdownReport {
        let start = Instant::now();
        self.request_stop();
        let mut workers = self.shared.workers();
        workers.interrupt();
        while workers.accepting || !workers.sockets.is_empty() {
            let left = timeout.saturating_sub(start.elapsed());
            if left.is_zero() {
                break;
            }
            let wait = self.shared.completed.wait_timeout(workers, left);
            (workers, _) = self.shared.recover(&self.shared.workers, wait);
        }
        if !workers.accepting
            && let Some(worker) = self.worker.take()
        {
            workers.panics += usize::from(worker.join().is_err());
        }
        let done = !workers.accepting && workers.sockets.is_empty();
        workers.reap(done);
        let remaining =
            workers.tasks.len().max(workers.sockets.len()) + usize::from(workers.accepting);
        let poisoned = self.shared.poisoned.load(Ordering::Acquire);
        SseShutdownReport {
            clean_exit: remaining == 0
                && workers.panics == 0
                && !workers.listener_failed
                && !poisoned,
            remaining,
            panicked_threads: workers.panics,
            poisoned,
        }
    }
}
impl Drop for TraceSseServer {
    fn drop(&mut self) {
        self.signal_stop();
    }
}

fn recoverable_accept(error: &io::Error) -> bool {
    use io::ErrorKind::*;
    if matches!(
        error.kind(),
        WouldBlock
            | Interrupted
            | ConnectionAborted
            | ConnectionReset
            | TimedOut
            | OutOfMemory
            | ResourceBusy
            | NetworkDown
            | NetworkUnreachable
            | HostUnreachable
    ) {
        return true;
    }
    // File descriptor and socket buffer exhaustion have no portable ErrorKind.
    #[cfg(windows)]
    {
        // WSAEMFILE, WSAENOBUFS
        matches!(error.raw_os_error(), Some(10024 | 10055))
    }
    #[cfg(unix)]
    {
        // ENFILE and EMFILE, plus platform-specific ENOBUFS.
        match error.raw_os_error() {
            Some(23 | 24) => true,
            #[cfg(target_os = "linux")]
            Some(71) => true, // EPROTO from a pending connection.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Some(105) => true,
            #[cfg(any(
                target_vendor = "apple",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_os = "dragonfly"
            ))]
            Some(55) => true,
            _ => false,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

fn accept_with_retry<T>(shared: &Shared, mut incoming: impl FnMut() -> io::Result<T>) -> Option<T> {
    let mut delay = INITIAL_RETRY;
    while !shared.stopped() {
        match incoming() {
            Ok(pair) => return Some(pair),
            Err(error) if recoverable_accept(&error) => {
                // Publishing a frame also notifies this condvar. Keep the backoff
                // on unrelated wakes, but release the listener immediately on stop.
                let wait = shared
                    .changed
                    .wait_timeout_while(shared.lock(), delay, |_| !shared.stopped());
                drop(shared.recover(&shared.log, wait));
                delay = (delay * 2).min(MAX_RETRY);
            }
            Err(_) => {
                shared.workers().listener_failed = true;
                shared.stop.store(true, Ordering::Release);
                shared.changed.notify_all();
                return None;
            }
        }
    }
    None
}

fn accept(
    listener: &TcpListener,
    shared: &Arc<Shared>,
    limit: usize,
    mut probe: Option<SocketAddr>,
) {
    while let Some((mut socket, peer)) = accept_with_retry(shared, || listener.accept()) {
        if shared.stopped() {
            break;
        }
        if probe == Some(peer) {
            probe = None;
            continue;
        }
        let Ok(control) = socket.try_clone().map(Arc::new) else {
            continue;
        };
        let mut workers = shared.workers();
        if shared.stopped() {
            break;
        }
        workers.reap(false);
        if workers.sockets.len() >= limit {
            drop(workers);
            reject(&mut socket);
            continue;
        }
        workers.sockets.push(control.clone());
        drop(workers);
        let slot = ActiveSlot {
            state: shared.clone(),
            socket: Some(control),
        };
        if let Ok(task) = thread::Builder::new().spawn(move || {
            let _ = socket
                .set_nonblocking(false)
                .and_then(|()| process(&mut socket, &slot.state));
            drop(slot);
            let _ = socket.shutdown(Shutdown::Write);
            if socket.set_nonblocking(true).is_ok() {
                let _ = socket.read(&mut [0; 4096]);
            }
        }) {
            shared.workers().tasks.push(task);
        }
    }
}

trait Socket: Write {
    fn read_timeout(&self, timeout: Duration) -> io::Result<()>;
    fn write_timeout(&self, timeout: Duration) -> io::Result<()>;
    fn peer_closed(&self) -> io::Result<bool>;
}
impl Socket for TcpStream {
    fn read_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(timeout))
    }
    fn write_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.set_write_timeout(Some(timeout))
    }
    fn peer_closed(&self) -> io::Result<bool> {
        self.set_nonblocking(true)?;
        let result = self.peek(&mut [0u8; 1]);
        self.set_nonblocking(false)?;
        match result {
            Ok(n) => Ok(n == 0),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }
}

fn remaining(deadline: Instant, shared: &Shared) -> io::Result<Duration> {
    if shared.stopped() {
        return Err(io::ErrorKind::ConnectionAborted.into());
    }
    let timeout = deadline.saturating_duration_since(Instant::now());
    if timeout.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(timeout)
}

fn write_all_bounded(
    out: &mut impl Socket,
    shared: &Shared,
    chunks: &[&[u8]],
    timeout: Duration,
) -> io::Result<()> {
    write_until(out, shared, chunks, Instant::now() + timeout)
}

fn write_until(
    out: &mut impl Socket,
    shared: &Shared,
    chunks: &[&[u8]],
    deadline: Instant,
) -> io::Result<()> {
    for mut bytes in chunks.iter().copied() {
        while !bytes.is_empty() {
            out.write_timeout(remaining(deadline, shared)?)?;
            // Bound work between cancellation checks even for a single huge frame.
            match out.write(bytes.get(..64 * 1024).unwrap_or(bytes)) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => bytes = bytes.get(n..).ok_or(io::ErrorKind::InvalidData)?,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

fn reject(socket: &mut TcpStream) {
    if socket.set_nonblocking(true).is_ok() {
        // Drain only what is already queued. Operations stay best-effort and non-blocking.
        let _ = socket.read(&mut [0; 4096]);
        let body = r#"{"error":"Service Unavailable"}"#;
        let response = format!(
            "HTTP/1.1 503 Service Unavailable\r\n{CORS}Connection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let _ = socket.write(response.as_bytes());
        let _ = socket.shutdown(Shutdown::Write);
        let _ = socket.read(&mut [0; 4096]);
    }
}

fn process(socket: &mut (impl Read + Socket), shared: &Shared) -> io::Result<()> {
    let deadline = Instant::now() + REQUEST_READ_TIMEOUT;
    let mut buf = [0u8; 4097];
    let mut used = 0;
    loop {
        let Some(dst) = buf.get_mut(used..) else {
            return Ok(());
        };
        socket.read_timeout(PROBE_INTERVAL.min(remaining(deadline, shared)?))?;
        let n = match socket.read(dst) {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            result => result?,
        };
        if n == 0 || shared.stopped() || Instant::now() >= deadline {
            return Ok(());
        }
        used += n;
        let Some(request) = buf.get(..used) else {
            return Ok(());
        };
        if request
            .windows(4)
            .take(4093)
            .skip((used - n).saturating_sub(3))
            .any(|s| s == b"\r\n\r\n")
        {
            return route(socket, shared, request);
        }
        if used > 4096 {
            return json(socket, shared, "431 Request Header Fields Too Large", "");
        }
    }
}
fn reply(
    out: &mut impl Socket,
    shared: &Shared,
    status: &str,
    mime: &str,
    body: &[u8],
    timeout: Duration,
) -> io::Result<()> {
    reply_parts(out, shared, status, mime, &[body], timeout)
}
fn reply_parts(
    out: &mut impl Socket,
    shared: &Shared,
    status: &str,
    mime: &str,
    body: &[&[u8]],
    timeout: Duration,
) -> io::Result<()> {
    let length = body
        .iter()
        .try_fold(0usize, |len, part| len.checked_add(part.len()))
        .ok_or(io::ErrorKind::InvalidData)?;
    let allow = if status == "405 Method Not Allowed" {
        "Allow: GET, OPTIONS\r\n"
    } else {
        ""
    };
    let headers = format!(
        "HTTP/1.1 {status}\r\n{CORS}{allow}Connection: close\r\nContent-Type: {mime}\r\nContent-Length: {length}\r\n\r\n"
    );
    let deadline = Instant::now() + timeout;
    write_until(out, shared, &[headers.as_bytes()], deadline)?;
    write_until(out, shared, body, deadline)
}
fn json(out: &mut impl Socket, shared: &Shared, status: &str, body: &str) -> io::Result<()> {
    reply(
        out,
        shared,
        status,
        "application/json",
        body.as_bytes(),
        WRITE_TIMEOUT,
    )
}
fn route(out: &mut impl Socket, shared: &Shared, request: &[u8]) -> io::Result<()> {
    let end = request
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(request.len());
    let mut parts = request.get(..end).unwrap_or_default().split(|&b| b == b' ');
    let method = parts.next();
    let target = parts.next();
    let valid_method = method.is_some_and(|m| {
        !m.is_empty()
            && m.iter()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
    });
    let valid_target = target.is_some_and(|t| {
        (t.starts_with(b"/") || (t == b"*" && method == Some(b"OPTIONS")))
            && t.iter().all(|b| b.is_ascii_graphic() && *b != b'#')
    });
    if !valid_method
        || !valid_target
        || !matches!(parts.next(), Some(b"HTTP/1.0" | b"HTTP/1.1"))
        || parts.next().is_some()
    {
        return json(out, shared, "400 Bad Request", "");
    }
    let path = target.and_then(|p| p.split(|&b| b == b'?').next());
    match (method, path) {
        (Some(b"OPTIONS"), Some(_)) => write_all_bounded(
            out,
            shared,
            &[format!("HTTP/1.1 204 No Content\r\n{CORS}Connection: close\r\n\r\n").as_bytes()],
            WRITE_TIMEOUT,
        ),
        (Some(b"GET"), Some(b"/health")) => json(out, shared, "200 OK", r#"{"ok":true}"#),
        (Some(b"GET"), Some(b"/trace.rbtrace")) => {
            let (header, history) = shared.snapshot();
            match header.encode(&history) {
                Ok(bytes) => reply(
                    out,
                    shared,
                    "200 OK",
                    "application/octet-stream",
                    &bytes,
                    WRITE_TIMEOUT,
                ),
                Err(super::TraceError::TooLarge) => json(out, shared, "413 Content Too Large", ""),
                Err(_) => json(out, shared, "500 Internal Server Error", ""),
            }
        }
        (Some(b"GET"), Some(b"/snapshot" | b"/trace.json")) => {
            let (header, history) = shared.snapshot();
            let header_json = header.to_json();
            let mut frames = Vec::new();
            for frame in history.frames {
                if shared.stopped() {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
                frames.push(frame_to_json(&frame, &header.dict));
            }
            let mut body: Vec<&[u8]> = Vec::new();
            body.push(br#"{"header":"#);
            body.push(header_json.as_bytes());
            body.push(br#","frames":["#);
            for (i, frame) in frames.iter().enumerate() {
                if i != 0 {
                    body.push(b",");
                }
                body.push(frame.as_bytes());
            }
            body.push(b"]}");
            reply_parts(
                out,
                shared,
                "200 OK",
                "application/json",
                &body,
                WRITE_TIMEOUT,
            )
        }
        (Some(b"GET"), Some(b"/stream")) => stream(out, shared),
        (_, Some(b"/health" | b"/stream" | b"/trace.rbtrace" | b"/snapshot" | b"/trace.json")) => {
            json(out, shared, "405 Method Not Allowed", "")
        }
        _ => json(out, shared, "404 Not Found", ""),
    }
}
fn stream(out: &mut impl Socket, shared: &Shared) -> io::Result<()> {
    let headers = format!(
        "HTTP/1.1 200 OK\r\n{CORS}Content-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n"
    );
    write_all_bounded(out, shared, &[headers.as_bytes()], WRITE_TIMEOUT)?;
    let mut last_write = Instant::now();
    let mut header = None;
    let mut cursor = 0;
    loop {
        let log = shared.lock();
        if shared.stopped() {
            return Ok(());
        }
        if !header.as_ref().is_some_and(|h| Arc::ptr_eq(h, &log.header)) {
            let data = log.header.clone();
            cursor = log.next.wrapping_sub(log.history.frames.len() as u64);
            drop(log);
            write_all_bounded(
                out,
                shared,
                &[b"event: header\ndata: ", data.to_json().as_bytes(), b"\n\n"],
                WRITE_TIMEOUT,
            )?;
            header = Some(data);
        } else if cursor != log.next {
            // A writer that fell behind the ring reconnects for a consistent replay.
            let pending = log.next.wrapping_sub(cursor);
            if pending > log.history.frames.len() as u64 {
                return Ok(());
            }
            let Some(data) = log
                .history
                .frames
                .get(log.history.frames.len() - pending as usize)
                .cloned()
            else {
                return Ok(());
            };
            let owner = log.header.clone();
            drop(log);
            let data = frame_to_json(&data, &owner.dict);
            write_all_bounded(
                out,
                shared,
                &[b"event: frame\ndata: ", data.as_bytes(), b"\n\n"],
                WRITE_TIMEOUT,
            )?;
            cursor = cursor.wrapping_add(1);
        } else {
            let delay = PROBE_INTERVAL.min(KEEPALIVE.saturating_sub(last_write.elapsed()));
            let (guard, _) = shared.recover(&shared.log, shared.changed.wait_timeout(log, delay));
            drop(guard);
            if shared.stopped() || out.peer_closed()? {
                return Ok(());
            }
            if last_write.elapsed() < KEEPALIVE {
                continue;
            }
            write_all_bounded(out, shared, &[b": keepalive\n\n"], WRITE_TIMEOUT)?;
        }
        last_write = Instant::now();
    }
}

#[cfg(test)]
#[path = "sse_tests.rs"]
mod tests;
