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
    let shared = Shared::new(Default::default());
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
    let shared = Shared::new(Default::default());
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
    let shared = Shared::new(Default::default());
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
    let shared = Shared::new(Default::default());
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
fn rejected_header_preserves_committed_document_until_the_next_valid_header() {
    let server = TraceSseServer {
        shared: Arc::new(Shared::new(SseBudgets {
            max_frame_bytes: 3,
            ..Default::default()
        })),
        worker: None,
        addr: (std::net::Ipv4Addr::LOCALHOST, 0).into(),
    };
    let check_routes = |expected: &str| {
        for path in ["/snapshot", "/trace.json"] {
            let response = run(&server.shared, &format!("GET {path} HTTP/1.1\r\n\r\n"));
            assert!(response.ends_with(expected), "{response}");
        }
    };
    assert!(server.publish_document_header(r#""A""#.into()));
    server.publish_frame_json("1".into());
    let recorder = crate::TraceRecorder::new("A", 60, &reelback_wire::SchemaTable::new(), 1);
    server.publish_binary_snapshot(&recorder).unwrap();
    let binary = server.shared.lock().binary.clone().unwrap();
    assert!(!server.publish_document_header(r#""BB""#.into()));
    server.publish_frame_json("2".into());
    server.publish_frame_json("3".into());
    assert_eq!(server.dropped_items(), 3);
    check_routes(r#"{"header":"A","frames":[1]}"#);
    assert_eq!(server.shared.lock().binary.as_ref(), Some(&binary));

    assert!(server.publish_document_header(r#""C""#.into()));
    server.publish_frame_json("4".into());
    check_routes(r#"{"header":"C","frames":[4]}"#);
    assert!(server.shared.lock().binary.is_none());
    assert_eq!(server.dropped_items(), 3);
}

#[test]
fn explicit_stop_interrupts_a_large_snapshot_and_is_idempotent() {
    let mut server = TraceSseServer::bind((std::net::Ipv4Addr::LOCALHOST, 0).into(), 1).unwrap();
    server.publish_frame_json(format!(r#""{}""#, "x".repeat(4 * 1024 * 1024)));
    let shared = server.shared.clone();
    let (tx, rx) = mpsc::sync_channel(0);
    // Rendezvous inside the first large frame, independent of TCP buffer sizes.
    let writer = thread::spawn(move || route(&mut Pipe(tx), &shared, b"GET /snapshot HTTP/1.1"));
    loop {
        let part = rx.recv_timeout(WRITE_TIMEOUT).unwrap();
        if part.len() >= 64 * 1024 {
            assert_eq!(part.len(), 64 * 1024);
            break;
        }
    }
    let start = Instant::now();
    server.request_stop();
    assert!(server.shutdown_and_join(Duration::from_secs(1)).clean_exit);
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
    let shared = Shared::new(Default::default());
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

#[test]
fn exact_http_request_line_and_methods() {
    let shared = Shared::new(Default::default());
    let status = |line: &str| run(&shared, &format!("{line}\r\n\r\n"));
    for line in [
        "GET /health",
        "GET /health HTTP/2",
        "GET  /health HTTP/1.1",
        "GET /health HTTP/1.1 extra",
        "GET /health HTTP/1.1 ",
        "G@T /health HTTP/1.1",
        "GET health HTTP/1.1",
        "GET /health#x HTTP/1.1",
    ] {
        assert!(
            status(line).starts_with("HTTP/1.1 400 Bad Request"),
            "{line}"
        );
    }
    for path in [
        "/health",
        "/stream",
        "/trace.json",
        "/snapshot",
        "/trace.rbtrace",
    ] {
        let response = status(&format!("POST {path}?a HTTP/1.1"));
        assert!(response.starts_with("HTTP/1.1 405 Method Not Allowed"));
        assert!(response.contains("Allow: GET, OPTIONS"));
    }
    assert!(status("GET /health HTTP/1.0").starts_with("HTTP/1.1 200 OK"));
}
#[test]
fn replay_evicts_by_bytes_and_rejects_large_publications() {
    let shared = Shared::new(SseBudgets {
        max_history_bytes: 4,
        max_frame_bytes: 3,
        max_binary_snapshot_bytes: 1,
    });
    for value in ["11", "222", "3333"] {
        shared.publish(value.into(), false);
    }
    assert_eq!(shared.lock().bytes, 3);
    assert_eq!(shared.lock().frames.len(), 1);
    assert_eq!(shared.drops.load(Ordering::Relaxed), 2);
    let mut server = TraceSseServer::bind_with_budgets(
        (std::net::Ipv4Addr::LOCALHOST, 0).into(),
        1,
        shared.budgets,
    )
    .unwrap();
    let recorder = crate::TraceRecorder::new("label", 60, &reelback_wire::SchemaTable::new(), 1);
    assert_eq!(
        server.publish_binary_snapshot(&recorder),
        Err(crate::TraceError::TooLarge)
    );
    assert_eq!(server.dropped_items(), 1);
    assert!(server.shutdown_and_join(Duration::from_secs(1)).clean_exit);
}
#[test]
fn shutdown_timeout_is_retryable_and_records_panics() {
    let shared = Arc::new(Shared::new(Default::default()));
    let (tx, rx) = mpsc::channel();
    let state = shared.clone();
    let worker = thread::spawn(move || {
        let _slot = ActiveSlot {
            state,
            socket: None,
        };
        rx.recv().unwrap();
        panic!("worker failed");
    });
    let mut server = TraceSseServer {
        shared: shared.clone(),
        worker: Some(worker),
        addr: (std::net::Ipv4Addr::LOCALHOST, 0).into(),
    };
    let guard = shared.workers();
    server.request_stop();
    drop(guard);
    assert_eq!(server.shutdown_and_join(Duration::ZERO).remaining, 1);
    tx.send(()).unwrap();
    let report = server.shutdown_and_join(Duration::from_secs(2));
    assert_eq!(report.remaining, 0);
    assert_eq!(report.panicked_threads, 1);
    assert!(!report.clean_exit);
}

#[test]
fn poison_is_cleared_and_reported() {
    let mut server = TraceSseServer::bind((std::net::Ipv4Addr::LOCALHOST, 0).into(), 1).unwrap();
    let shared = server.shared.clone();
    let result = thread::spawn(move || {
        let _guard = shared.lock();
        panic!("poison test");
    })
    .join();
    assert!(result.is_err());
    server.publish_frame_json("1".into());
    assert!(!server.shared.log.is_poisoned());
    let report = server.shutdown_and_join(Duration::from_secs(2));
    assert!(report.poisoned);
    assert!(!report.clean_exit);
}
