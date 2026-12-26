//! One bounded replay log, independent socket writers. No socket I/O under the log lock.
use alloc::{collections::VecDeque, format, string::String, sync::Arc, vec::Vec};
use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        Condvar, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const HISTORY: usize = 256;
const CORS: &str = "Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, OPTIONS\r\nAccess-Control-Allow-Headers: *\r\n";
const TIMEOUT: Duration = Duration::from_secs(2);

struct Log {
    header: Arc<str>,
    frames: VecDeque<Arc<str>>,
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
}
impl Drop for TraceSseServer {
    fn drop(&mut self) {
        let guard = self.shared.lock();
        self.shared.stop.store(true, Ordering::Release);
        drop(guard);
        self.shared.changed.notify_all();
        if let Some(worker) = self.worker.take() {
            worker.thread().unpark();
            let _ = worker.join();
        }
    }
}

fn accept(listener: TcpListener, shared: Arc<Shared>, limit: usize) {
    let mut clients: Vec<(TcpStream, JoinHandle<()>)> = Vec::new();
    while !shared.stopped() {
        let accepted = listener.accept();
        clients.retain(|(_, task)| !task.is_finished());
        let Ok((mut socket, _)) = accepted else {
            thread::park_timeout(Duration::from_millis(5));
            continue;
        };
        if clients.len() >= limit {
            if socket.set_nonblocking(true).is_ok() {
                // Drain an already queued request before closing to avoid a TCP reset.
                let _ = socket.read(&mut [0; 4096]);
                let _ = reply(&mut socket, "503 Service Unavailable", "");
                let _ = socket.shutdown(Shutdown::Write);
            }
            continue;
        }
        let Ok(control) = socket.try_clone() else {
            continue;
        };
        let state = shared.clone();
        if let Ok(task) = thread::Builder::new().spawn(move || {
            let _ = serve(&mut socket, &state);
            let _ = socket.shutdown(Shutdown::Both);
        }) {
            clients.push((control, task));
        }
    }
    for (socket, task) in clients {
        let _ = socket.shutdown(Shutdown::Both);
        let _ = task.join();
    }
}

fn serve(socket: &mut TcpStream, shared: &Shared) -> io::Result<()> {
    socket.set_nonblocking(false)?;
    socket.set_write_timeout(Some(TIMEOUT))?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    process(socket, shared)
}
fn process(socket: &mut (impl Read + Write), shared: &Shared) -> io::Result<()> {
    let start = Instant::now();
    let mut buf = [0u8; 4097];
    let mut used = 0;
    loop {
        let Some(dst) = buf.get_mut(used..) else {
            return Ok(());
        };
        let n = socket.read(dst)?;
        if n == 0 || start.elapsed() > TIMEOUT {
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
            return reply(socket, "431 Request Header Fields Too Large", "");
        }
    }
}
fn reply(out: &mut impl Write, status: &str, body: &str) -> io::Result<()> {
    write!(
        out,
        "HTTP/1.1 {status}\r\n{CORS}Connection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}
fn route(out: &mut impl Write, shared: &Shared, request: &[u8]) -> io::Result<()> {
    let line = request.split(|&b| b == b'\r').next().unwrap_or_default();
    let mut parts = line.split(|&b| b == b' ');
    match (parts.next(), parts.next()) {
        (Some(b"OPTIONS"), Some(_)) => write!(
            out,
            "HTTP/1.1 204 No Content\r\n{CORS}Connection: close\r\n\r\n"
        ),
        (Some(b"GET"), Some(b"/health")) => reply(out, "200 OK", r#"{"ok":true}"#),
        (Some(b"GET"), Some(b"/snapshot")) => {
            let (header, frames) = {
                let log = shared.lock();
                (log.header.clone(), log.frames.clone())
            };
            let data = frames
                .iter()
                .map(AsRef::as_ref)
                .collect::<Vec<&str>>()
                .join(",");
            reply(
                out,
                "200 OK",
                &format!(r#"{{"header":{header},"frames":[{data}]}}"#),
            )
        }
        (Some(b"GET"), Some(b"/stream")) => stream(out, shared),
        _ => reply(out, "404 Not Found", ""),
    }
}
fn stream(out: &mut impl Write, shared: &Shared) -> io::Result<()> {
    write!(
        out,
        "HTTP/1.1 200 OK\r\n{CORS}Content-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n"
    )?;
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
            write!(out, "event: header\ndata: {data}\n\n")?;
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
            writeln!(out, "event: frame\ndata: {data}\n")?;
            cursor = cursor.wrapping_add(1);
        } else {
            let (guard, wait) = shared
                .changed
                .wait_timeout(log, Duration::from_secs(2))
                .unwrap_or_else(|e| e.into_inner());
            drop(guard);
            if wait.timed_out() {
                out.write_all(b": heartbeat\n\n")?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    struct Duplex<'a> {
        request: &'a [u8],
        response: Vec<u8>,
    }
    impl Read for Duplex<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = 3.min(buf.len());
            self.request.read(&mut buf[..n])
        }
    }
    impl Write for Duplex<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.response.write(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    fn run(shared: &Shared, request: &str) -> String {
        let mut socket = Duplex {
            request: request.as_bytes(),
            response: Vec::new(),
        };
        process(&mut socket, shared).unwrap();
        String::from_utf8(socket.response).unwrap()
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

    struct Pipe(mpsc::SyncSender<Vec<u8>>);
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
            blocked.recv_timeout(TIMEOUT).unwrap();
            let read = |suffix: &str| {
                let mut bytes = Vec::new();
                while !bytes.ends_with(suffix.as_bytes()) {
                    bytes.extend(rx.recv_timeout(TIMEOUT).unwrap());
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
