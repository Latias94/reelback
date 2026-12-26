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

struct Log {
    header: Arc<str>,
    frames: VecDeque<Arc<str>>,
    binary: Option<Arc<[u8]>>,
    next: u64,
}
struct Shared {
    log: Mutex<Log>,
    changed: Condvar,
    stop: AtomicBool,
}
impl Shared {
    fn new() -> Self {
        Self {
            log: Mutex::new(Log {
                header: Arc::from(r#"{"session_label":"Live","tick_hz":0,"components":[]}"#),
                frames: VecDeque::new(),
                binary: None,
                next: 0,
            }),
            changed: Condvar::new(),
            stop: AtomicBool::new(false),
        }
    }
    fn lock(&self) -> MutexGuard<'_, Log> {
        self.log.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }
    fn publish(&self, json: String, header: bool) {
        // Newlines outside strings are JSON whitespace. Keep each SSE data field on one line.
        let data: Arc<str> = json.replace(['\r', '\n'], " ").into();
        let mut log = self.lock();
        if header {
            log.header = data;
            log.frames.clear();
            log.binary = None;
        } else {
            if log.frames.len() == HISTORY {
                log.frames.pop_front();
            }
            log.frames.push_back(data);
            log.next = log.next.wrapping_add(1);
        }
        drop(log);
        self.changed.notify_all();
    }
}

type Client = (TcpStream, JoinHandle<()>);

struct ActiveSlot(Arc<AtomicUsize>);

impl Drop for ActiveSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

/// Plain HTTP diagnostics bridge with wildcard CORS. Bind only on a trusted interface.
/// Up to 256 recent frames are replayed. Each socket has an independent writer and cursor.
pub struct TraceSseServer {
    addr: SocketAddr,
    shared: Arc<Shared>,
    worker: Option<JoinHandle<Vec<Client>>>,
}
impl TraceSseServer {
    /// Accept at most max_clients simultaneous connections, including pending requests.
    pub fn bind(addr: SocketAddr, max_clients: usize) -> io::Result<Self> {
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let shared = Arc::new(Shared::new());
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
    pub fn publish_document_header(&self, header_json: String) {
        self.shared.publish(header_json, true);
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
        let bytes = recorder.encode_rbtrace()?.into();
        self.shared.lock().binary = Some(bytes);
        Ok(())
    }
    /// Interrupt pending requests and stop accepting connections. Repeated calls are harmless.
    /// Threads that outlive the shared one-second shutdown deadline are detached.
    pub fn stop(&mut self) {
        let Some(worker) = self.worker.take() else {
            return;
        };
        let deadline = Instant::now() + Duration::from_secs(1);
        let guard = self.shared.lock();
        self.shared.stop.store(true, Ordering::Release);
        drop(guard);
        self.shared.changed.notify_all();
        worker.thread().unpark();
        if let Some(clients) = join_until(worker, deadline) {
            // Interrupt every blocked read/write before waiting for any client.
            for (socket, _) in &clients {
                let _ = socket.shutdown(Shutdown::Both);
            }
            for (_, task) in clients {
                let _ = join_until(task, deadline);
            }
        }
    }
}
impl Drop for TraceSseServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn join_until<T>(task: JoinHandle<T>, deadline: Instant) -> Option<T> {
    while !task.is_finished() {
        let left = deadline.checked_duration_since(Instant::now())?;
        thread::sleep(left.min(Duration::from_millis(1)));
    }
    task.join().ok()
}

fn accept(listener: TcpListener, shared: Arc<Shared>, limit: usize) -> Vec<Client> {
    let active = Arc::new(AtomicUsize::new(0));
    let mut clients: Vec<Client> = Vec::new();
    while !shared.stopped() {
        clients.retain(|(_, task)| !task.is_finished());
        let (mut socket, _) = match listener.accept() {
            Ok(pair) => pair,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                thread::park_timeout(Duration::from_millis(5));
                continue;
            }
        };
        if active.load(Ordering::Acquire) >= limit {
            let _ = reject(&mut socket, &shared);
            let _ = socket.shutdown(Shutdown::Write);
            continue;
        }
        let Ok(control) = socket.try_clone() else {
            continue;
        };
        let state = shared.clone();
        // Only the accept thread reserves slots. A failed spawn drops the guard too.
        active.fetch_add(1, Ordering::Relaxed);
        let slot = ActiveSlot(active.clone());
        if let Ok(task) = thread::Builder::new().spawn(move || {
            let _ = socket
                .set_nonblocking(false)
                .and_then(|()| process(&mut socket, &state));
            drop(slot);
            let _ = socket.shutdown(Shutdown::Both);
        }) {
            clients.push((control, task));
        }
    }
    clients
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
    let headers = format!(
        "HTTP/1.1 {status}\r\n{CORS}Connection: close\r\nContent-Type: {mime}\r\nContent-Length: {length}\r\n\r\n"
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
    let line = request.split(|&b| b == b'\r').next().unwrap_or_default();
    let mut parts = line.split(|&b| b == b' ');
    let method = parts.next();
    let path = parts.next().and_then(|p| p.split(|&b| b == b'?').next());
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
            let (guard, _) = shared
                .changed
                .wait_timeout(log, delay)
                .unwrap_or_else(|e| e.into_inner());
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
mod tests {
    use super::*;
    use std::sync::mpsc;

    struct Duplex<'a> {
        request: &'a [u8],
        response: Vec<u8>,
        interrupt_read: bool,
        interrupt_write: bool,
    }
    impl Read for Duplex<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if core::mem::take(&mut self.interrupt_read) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let n = 3.min(buf.len());
            self.request.read(&mut buf[..n])
        }
    }
    impl Socket for Duplex<'_> {
        fn read_timeout(&self, timeout: Duration) -> io::Result<()> {
            assert!(!timeout.is_zero() && timeout <= REQUEST_READ_TIMEOUT);
            Ok(())
        }
        fn write_timeout(&self, timeout: Duration) -> io::Result<()> {
            assert!(!timeout.is_zero() && timeout <= WRITE_TIMEOUT);
            Ok(())
        }
        fn peer_closed(&self) -> io::Result<bool> {
            Ok(self.request.is_empty())
        }
    }
    impl Write for Duplex<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if core::mem::take(&mut self.interrupt_write) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.response.write(&bytes[..bytes.len().min(7)])
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    fn run(shared: &Shared, request: &str) -> String {
        let mut socket = Duplex {
            request: request.as_bytes(),
            response: Vec::new(),
            interrupt_read: true,
            interrupt_write: true,
        };
        process(&mut socket, shared).unwrap();
        String::from_utf8(socket.response).unwrap()
    }

    #[test]
    fn interrupted_and_partial_io_preserves_query_routes() {
        let shared = Shared::new();
        shared.lock().binary = Some(Arc::from(b"test bytes".as_slice()));
        for (path, suffix) in [
            ("/health", r#"{"ok":true}"#),
            ("/trace.json", r#""frames":[]}"#),
            ("/trace.rbtrace", "test bytes"),
            ("/stream", "\n\n"),
        ] {
            let response = run(&shared, &format!("GET {path}?cache=1 HTTP/1.1\r\n\r\n"));
            assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(response.ends_with(suffix));
            if path == "/stream" {
                assert!(response.contains("event: header"));
                assert!(!response.contains(": keepalive"));
            }
        }
    }

    #[test]
    fn stopped_or_expired_writes_do_not_touch_the_socket() {
        let shared = Shared::new();
        let (tx, rx) = mpsc::sync_channel(1);
        let mut pipe = Pipe(tx);
        let mut send = |timeout| {
            write_all_bounded(&mut pipe, &shared, &[b"x"], timeout)
                .unwrap_err()
                .kind()
        };
        assert_eq!(send(Duration::ZERO), io::ErrorKind::TimedOut);
        shared.stop.store(true, Ordering::Release);
        assert_eq!(send(WRITE_TIMEOUT), io::ErrorKind::ConnectionAborted);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn fragmented_requests_and_exact_header_limit() {
        let shared = Shared::new();
        let prefix = "GET /health HTTP/1.1\r\nX: ";
        for n in [4096, 4097] {
            let result = run(
                &shared,
                &format!("{prefix}{}\r\n\r\n", "x".repeat(n - prefix.len() - 4)),
            );
            assert!(result.contains(CORS));
            if n == 4096 {
                assert!(result.ends_with(r#"{"ok":true}"#))
            } else {
                assert!(result.contains("431"))
            }
        }
        for path in ["*", "/stream"] {
            let response = run(&shared, &format!("OPTIONS {path} HTTP/1.1\r\n\r\n"));
            assert!(response.contains("204 No Content") && !response.contains("Content-Length"));
        }
        assert!(run(&shared, "GET /missing HTTP/1.1\r\n\r\n").contains("404"));
    }
    #[test]
    fn snapshot_is_bounded_and_header_change_resets_history() {
        let shared = Shared::new();
        let request = "GET /snapshot HTTP/1.1\r\n\r\n";
        for i in 0..=HISTORY {
            shared.publish(format!("{i}"), false);
        }
        let snapshot = run(&shared, request);
        assert!(snapshot.contains(r#""frames":[1,2,3,"#));
        assert!(snapshot.ends_with("255,256]}"));
        shared.publish("{\r\n}".into(), true);
        assert!(run(&shared, request).ends_with(r#"{"header":{  },"frames":[]}"#));
    }

    #[test]
    fn explicit_stop_interrupts_a_large_snapshot_and_is_idempotent() {
        let mut server =
            TraceSseServer::bind((std::net::Ipv4Addr::LOCALHOST, 0).into(), 1).unwrap();
        server.publish_frame_json(format!(r#""{}""#, "x".repeat(4 * 1024 * 1024)));
        let shared = server.shared.clone();
        let (tx, rx) = mpsc::sync_channel(0);
        // Rendezvous inside the first large frame, independent of TCP buffer sizes.
        let writer =
            thread::spawn(move || route(&mut Pipe(tx), &shared, b"GET /snapshot HTTP/1.1"));
        loop {
            let part = rx.recv_timeout(WRITE_TIMEOUT).unwrap();
            if part.len() >= 64 * 1024 {
                assert_eq!(part.len(), 64 * 1024);
                break;
            }
        }
        let start = Instant::now();
        server.stop();
        server.stop();
        assert!(server.worker.is_none());
        // A write already in progress may finish before the next cancellation check.
        if let Ok(part) = rx.recv_timeout(WRITE_TIMEOUT) {
            assert_eq!(part.len(), 64 * 1024);
        }
        drop(rx);
        assert_eq!(
            writer.join().unwrap().unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    struct Pipe(mpsc::SyncSender<Vec<u8>>);
    impl Socket for Pipe {
        fn read_timeout(&self, _: Duration) -> io::Result<()> {
            Ok(())
        }
        fn write_timeout(&self, _: Duration) -> io::Result<()> {
            Ok(())
        }
        fn peer_closed(&self) -> io::Result<bool> {
            Ok(false)
        }
    }
    impl Write for Pipe {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0
                .send(data.to_vec())
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    #[test]
    fn stalled_writer_cannot_block_replay_or_live_delivery() {
        let shared = Shared::new();
        shared.publish("42".into(), true);
        shared.publish("1".into(), false);
        thread::scope(|scope| {
            let (slow, blocked) = mpsc::sync_channel(0);
            let (fast, rx) = mpsc::sync_channel(8);
            let state = &shared;
            scope.spawn(move || stream(&mut Pipe(slow), state).unwrap_err());
            scope.spawn(move || stream(&mut Pipe(fast), state).unwrap_err());
            // Synchronize with the first writer, then stop draining it.
            blocked.recv_timeout(WRITE_TIMEOUT).unwrap();
            let read = |suffix: &str| {
                let mut bytes = Vec::new();
                while !bytes.ends_with(suffix.as_bytes()) {
                    bytes.extend(rx.recv_timeout(WRITE_TIMEOUT).unwrap());
                }
                String::from_utf8(bytes).unwrap()
            };
            let replay = read("event: frame\ndata: 1\n\n");
            assert!(replay.contains("text/event-stream; charset=utf-8"));
            assert!(replay.contains("event: header\ndata: 42\n\n"));
            shared.publish("2".into(), false);
            assert_eq!(read("\n\n"), "event: frame\ndata: 2\n\n");
            shared.publish("43".into(), true);
            assert_eq!(read("\n\n"), "event: header\ndata: 43\n\n");
            drop(blocked);
            drop(rx);
            shared.publish("3".into(), false);
        });
    }
}
