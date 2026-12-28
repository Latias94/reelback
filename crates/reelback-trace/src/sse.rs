//! One bounded replay log, independent socket writers. No socket I/O under the log lock.
use alloc::{collections::VecDeque, format, string::String, sync::Arc, vec::Vec};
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

const HISTORY: usize = 256;
const CORS: &str = "Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, OPTIONS\r\nAccess-Control-Allow-Headers: *\r\n";
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(2);
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const REJECT_TIMEOUT: Duration = Duration::from_millis(50);
const PROBE_INTERVAL: Duration = Duration::from_millis(100);
const KEEPALIVE: Duration = Duration::from_secs(2);

/// Replay and export limits in bytes. Headers share the single-frame limit.
#[derive(Debug, Clone, Copy)]
pub struct SseBudgets {
    /// Retained JSON frames.
    pub max_history_bytes: usize,
    /// Largest JSON frame or header.
    pub max_frame_bytes: usize,
    /// Largest complete RBTRC01 document.
    pub max_binary_snapshot_bytes: usize,
}
impl Default for SseBudgets {
    fn default() -> Self {
        Self {
            max_history_bytes: 32 << 20,
            max_frame_bytes: 8 << 20,
            max_binary_snapshot_bytes: 64 << 20,
        }
    }
}
/// Cumulative worker status after a shutdown attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SseShutdownReport {
    /// All tasks exited without panic or poisoned state.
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
    panics: usize,
}
struct Log {
    header: Arc<str>,
    header_rejected: bool,
    frames: VecDeque<Arc<str>>,
    binary: Option<Arc<[u8]>>,
    next: u64,
    bytes: usize,
}
struct Shared {
    log: Mutex<Log>,
    changed: Condvar,
    stop: AtomicBool,
    workers: Mutex<Workers>,
    completed: Condvar,
    poisoned: AtomicBool,
    budgets: SseBudgets,
    drops: AtomicUsize,
}
impl Shared {
    fn new(budgets: SseBudgets) -> Self {
        Self {
            log: Mutex::new(Log {
                header: Arc::from(r#"{"session_label":"Live","tick_hz":0,"components":[]}"#),
                header_rejected: false,
                frames: VecDeque::new(),
                binary: None,
                next: 0,
                bytes: 0,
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
    fn dropped(&self) {
        self.drops.fetch_add(1, Ordering::Relaxed);
    }
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }
    fn publish(&self, json: String, header: bool) -> bool {
        if json.len() > self.budgets.max_frame_bytes
            || (!header && json.len() > self.budgets.max_history_bytes)
        {
            if header {
                self.lock().header_rejected = true;
            }
            self.dropped();
            return false;
        }
        // Newlines outside strings are JSON whitespace. Keep each SSE data field on one line.
        let data: Arc<str> = json.replace(['\r', '\n'], " ").into();
        let mut log = self.lock();
        if header {
            log.header_rejected = false;
            log.header = data;
            log.frames.clear();
            log.bytes = 0;
            log.binary = None;
        } else {
            if log.header_rejected {
                self.dropped();
                return false;
            }
            while log.frames.len() >= HISTORY
                || log.bytes > self.budgets.max_history_bytes - data.len()
            {
                let Some(old) = log.frames.pop_front() else {
                    break;
                };
                log.bytes -= old.len();
                self.dropped();
            }
            log.bytes += data.len();
            log.frames.push_back(data);
            log.next = log.next.wrapping_add(1);
        }
        drop(log);
        self.changed.notify_all();
        true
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

/// Plain HTTP diagnostics bridge with wildcard CORS. Bind only on a trusted interface.
/// Up to 256 recent frames are replayed. Each socket has an independent writer and cursor.
pub struct TraceSseServer {
    addr: SocketAddr,
    shared: Arc<Shared>,
    worker: Option<JoinHandle<()>>,
}
impl TraceSseServer {
    /// Accept at most max_clients simultaneous connections, including pending requests.
    pub fn bind(addr: SocketAddr, max_clients: usize) -> io::Result<Self> {
        Self::bind_with_budgets(addr, max_clients, SseBudgets::default())
    }
    /// Bind with explicit replay and binary snapshot limits.
    pub fn bind_with_budgets(
        addr: SocketAddr,
        max_clients: usize,
        budgets: SseBudgets,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let shared = Arc::new(Shared::new(budgets));
        let state = shared.clone();
        let worker = thread::Builder::new().spawn(move || accept(listener, state, max_clients))?;
        Ok(Self {
            addr,
            shared,
            worker: Some(worker),
        })
    }
    /// Actual bound address, including any automatically assigned port.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }
    /// Start a new document, replacing the previous header and replay history.
    /// Returns false if the header exceeds the frame limit. The previous document
    /// remains readable and new frames are dropped until a header succeeds.
    pub fn publish_document_header(&self, header_json: String) -> bool {
        self.shared.publish(header_json, true)
    }
    /// Append one JSON value and wake all writers without waiting for network I/O.
    pub fn publish_frame_json(&self, frame_json: String) {
        self.shared.publish(frame_json, false);
    }
    /// Serve a frozen capture at /trace.rbtrace until replaced or a new header is published.
    /// The live /snapshot and /trace.json routes continue to reflect the JSON replay log.
    pub fn publish_binary_snapshot(
        &self,
        recorder: &super::TraceRecorder,
    ) -> Result<(), super::TraceError> {
        let bytes = recorder
            .encode_bounded(self.shared.budgets.max_binary_snapshot_bytes)
            .inspect_err(|_| self.shared.dropped())?
            .into();
        self.shared.lock().binary = Some(bytes);
        Ok(())
    }
    /// Evictions and rejected publications since binding.
    pub fn dropped_items(&self) -> usize {
        self.shared.drops.load(Ordering::Relaxed)
    }
    /// Cancel socket I/O without waiting for threads to exit.
    pub fn request_stop(&self) {
        self.shared.stop.store(true, Ordering::Release);
        self.shared.changed.notify_all();
        if let Some(worker) = &self.worker {
            worker.thread().unpark();
        }
        // Never wait for the registry in Drop. The accept guard also interrupts sockets
        // on exit, covering a concurrent registration or worker completion.
        match self.shared.workers.try_lock() {
            Ok(workers) => workers.interrupt(),
            Err(std::sync::TryLockError::Poisoned(error)) => self
                .shared
                .recover(&self.shared.workers, Err(error))
                .interrupt(),
            Err(std::sync::TryLockError::WouldBlock) => {}
        }
        self.shared.completed.notify_all();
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
            clean_exit: remaining == 0 && workers.panics == 0 && !poisoned,
            remaining,
            panicked_threads: workers.panics,
            poisoned,
        }
    }
}
impl Drop for TraceSseServer {
    fn drop(&mut self) {
        self.request_stop();
    }
}

fn accept(listener: TcpListener, shared: Arc<Shared>, limit: usize) {
    let _accept = ActiveSlot {
        state: shared.clone(),
        socket: None,
    };
    while !shared.stopped() {
        let (mut socket, _) = match listener.accept() {
            Ok(pair) => pair,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                thread::park_timeout(Duration::from_millis(5));
                continue;
            }
        };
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
            let _ = reject(&mut socket, &shared);
            let _ = socket.shutdown(Shutdown::Write);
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
            let _ = socket.shutdown(Shutdown::Both);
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

fn reject(socket: &mut TcpStream, shared: &Shared) -> io::Result<()> {
    // Drain an already queued request before closing to avoid a TCP reset.
    socket.set_nonblocking(true)?;
    while !shared.stopped() {
        match socket.read(&mut [0; 4096]) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            _ => break,
        }
    }
    socket.set_nonblocking(false)?;
    reply(
        socket,
        shared,
        "503 Service Unavailable",
        "application/json",
        br#"{"error":"Service Unavailable"}"#,
        REJECT_TIMEOUT,
    )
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
            let snapshot = shared.lock().binary.clone();
            let Some(bytes) = snapshot else {
                return json(out, shared, "404 Not Found", "");
            };
            reply(
                out,
                shared,
                "200 OK",
                "application/octet-stream",
                &bytes,
                WRITE_TIMEOUT,
            )
        }
        (Some(b"GET"), Some(b"/snapshot" | b"/trace.json")) => {
            let (header, frames) = {
                let log = shared.lock();
                (log.header.clone(), log.frames.clone())
            };
            // Borrow immutable entries after unlocking. Never concatenate the capture.
            let mut body: Vec<&[u8]> = Vec::with_capacity(4 + 2 * frames.len());
            body.push(br#"{"header":"#);
            body.push(header.as_bytes());
            body.push(br#","frames":["#);
            for (i, frame) in frames.iter().enumerate() {
                if shared.stopped() {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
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
            cursor = log.next.wrapping_sub(log.frames.len() as u64);
            drop(log);
            write_all_bounded(
                out,
                shared,
                &[b"event: header\ndata: ", data.as_bytes(), b"\n\n"],
                WRITE_TIMEOUT,
            )?;
            header = Some(data);
        } else if cursor != log.next {
            // A writer that fell behind the ring reconnects for a consistent replay.
            let pending = log.next.wrapping_sub(cursor);
            if pending > log.frames.len() as u64 {
                return Ok(());
            }
            let Some(data) = log.frames.get(log.frames.len() - pending as usize).cloned() else {
                return Ok(());
            };
            drop(log);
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
