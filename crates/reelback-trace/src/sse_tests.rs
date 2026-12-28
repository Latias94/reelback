use super::*;
use alloc::string::String;
use reelback_core::CompletedTick;
use reelback_wire::SchemaTable;

fn server(budgets: TraceBudgets) -> TraceSseServer {
    let shared = Arc::new(Shared::new(budgets));
    shared.workers().accepting = false;
    TraceSseServer {
        shared,
        worker: None,
        wake: mpsc::sync_channel(1).0,
        addr: (std::net::Ipv4Addr::LOCALHOST, 0).into(),
    }
}
fn frame(tick: u64) -> TraceTickFrame {
    TraceTickFrame {
        tick: CompletedTick(tick),
        clock_speed_permille: 1000,
        ..Default::default()
    }
}
fn capture(label: &str, cap: usize) -> TraceRecorder {
    TraceRecorder::new(label, 60, &SchemaTable::new(), cap)
}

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
    String::from_utf8(response(shared, request)).unwrap()
}
fn response(shared: &Shared, request: &str) -> Vec<u8> {
    let mut socket = Duplex {
        request: request.as_bytes(),
        response: Vec::new(),
        interrupt_read: true,
        interrupt_write: true,
    };
    process(&mut socket, shared).unwrap();
    socket.response
}

#[test]
fn interrupted_and_partial_io_preserves_query_routes() {
    let shared = Shared::new(Default::default());
    for (path, suffix) in [
        ("/health", r#"{"ok":true}"#),
        ("/trace.json", r#""frames":[]}"#),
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
    let server = server(Default::default());
    let mut r = capture("demo", 3);
    assert_eq!(
        server.publish_frame(frame(0)),
        Err(TracePublishError::MissingHeader)
    );
    server.publish_header(&r).unwrap();
    for i in 0..6 {
        r.begin_tick(CompletedTick(i), i);
        r.record_custom_event(crate::TraceCategory::Rollback, 1, i, u64::MAX);
        server
            .publish_frame(r.finish_tick().unwrap().clone())
            .unwrap();
        assert!(run(&server.shared, "GET /snapshot HTTP/1.1\r\n\r\n").ends_with(&r.to_json()));
        assert!(
            response(
                &server.shared,
                "GET /trace.rbtrace?download HTTP/1.1\r\n\r\n"
            )
            .ends_with(&r.encode_rbtrace().unwrap())
        );
    }
    let replay = run(&server.shared, "GET /stream HTTP/1.1\r\n\r\n");
    let expected: String = r
        .frames()
        .iter()
        .map(|f| format!("event: frame\ndata: {}\n\n", frame_to_json(f, r.dict())))
        .collect();
    assert_eq!(replay.matches("event: frame").count(), 3);
    assert!(replay.ends_with(&expected));
    let empty = capture("next", 2);
    server.publish_header(&empty).unwrap();
    assert!(run(&server.shared, "GET /snapshot HTTP/1.1\r\n\r\n").ends_with(&empty.to_json()));
    assert!(
        response(&server.shared, "GET /trace.rbtrace HTTP/1.1\r\n\r\n")
            .ends_with(&empty.encode_rbtrace().unwrap())
    );
}

#[test]
fn rejected_header_preserves_committed_document_until_the_next_valid_header() {
    let server = server(TraceBudgets {
        max_frame_bytes: 512,
        ..Default::default()
    });
    let mut r = capture("A", 1);
    server.publish_header(&r).unwrap();
    r.begin_tick(CompletedTick(1), 0);
    server
        .publish_frame(r.finish_tick().unwrap().clone())
        .unwrap();
    assert_eq!(
        server.publish_header(&capture(&"B".repeat(512), 1)),
        Err(TracePublishError::TooLarge)
    );
    assert_eq!(
        server.publish_frame(frame(2)),
        Err(TracePublishError::MissingHeader)
    );
    assert_eq!(server.dropped_items(), 2);
    for path in ["/snapshot", "/trace.json"] {
        assert!(
            run(&server.shared, &format!("GET {path} HTTP/1.1\r\n\r\n")).ends_with(&r.to_json())
        );
    }
    assert!(
        response(&server.shared, "GET /trace.rbtrace HTTP/1.1\r\n\r\n")
            .ends_with(&r.encode_rbtrace().unwrap())
    );
    server.publish_header(&capture("C", 1)).unwrap();
    server.publish_frame(frame(4)).unwrap();
    assert_eq!(server.dropped_items(), 2);
}

#[test]
fn explicit_stop_interrupts_a_large_snapshot_and_is_idempotent() {
    let mut server = server(Default::default());
    server.publish_header(&capture("large", 1)).unwrap();
    let mut f = frame(1);
    f.events.resize(
        8192,
        crate::TraceEventPayload::Custom {
            category: crate::TraceCategory::Scope,
            kind: 1,
            a: 0,
            b: 0,
        },
    );
    server.publish_frame(f).unwrap();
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
    let server = server(Default::default());
    let r = capture("42", 2);
    server.publish_header(&r).unwrap();
    server.publish_frame(frame(1)).unwrap();
    thread::scope(|scope| {
        let (slow, blocked) = mpsc::sync_channel(0);
        let (fast, rx) = mpsc::sync_channel(8);
        let state = &server.shared;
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
        let marker = |tick| {
            format!(
                "event: frame\ndata: {}\n\n",
                frame_to_json(&frame(tick), r.dict())
            )
        };
        let replay = read(&marker(1));
        assert!(replay.contains("text/event-stream; charset=utf-8"));
        assert!(replay.contains(&format!("event: header\ndata: {}\n\n", r.header_to_json())));
        server.publish_frame(frame(2)).unwrap();
        assert_eq!(read("\n\n"), marker(2));
        let next = capture("43", 1);
        server.publish_header(&next).unwrap();
        assert_eq!(
            read("\n\n"),
            format!("event: header\ndata: {}\n\n", next.header_to_json())
        );
        drop(blocked);
        drop(rx);
        server.publish_frame(frame(3)).unwrap();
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
    let size = size_of::<TraceTickFrame>();
    let server = server(TraceBudgets {
        max_history_bytes: 2 * size,
        max_frame_bytes: size,
        max_binary_snapshot_bytes: 1,
    });
    server.publish_header(&capture("label", 7)).unwrap();
    for i in 0..3 {
        server.publish_frame(frame(i)).unwrap();
    }
    let mut oversized = frame(4);
    oversized.events.push(crate::TraceEventPayload::Custom {
        category: crate::TraceCategory::Clock,
        kind: 0,
        a: 0,
        b: 0,
    });
    assert_eq!(
        server.publish_frame(oversized),
        Err(TracePublishError::TooLarge)
    );
    assert_eq!(server.shared.lock().history.bytes, 2 * size);
    assert_eq!(server.shared.lock().history.frames.len(), 2);
    assert_eq!(server.dropped_items(), 2);
    assert!(
        run(&server.shared, "GET /trace.rbtrace HTTP/1.1\r\n\r\n")
            .contains("413 Content Too Large")
    );
    server.request_stop();
    assert_eq!(
        server.publish_frame(frame(5)),
        Err(TracePublishError::Stopped)
    );
}
#[test]
fn accept_retries_transient_failures_and_stops_publication_on_fatal_error() {
    use io::ErrorKind::*;
    for kind in [
        WouldBlock,
        Interrupted,
        ConnectionAborted,
        ConnectionReset,
        TimedOut,
        OutOfMemory,
    ] {
        assert!(recoverable_accept(&kind.into()));
    }
    #[cfg(windows)]
    assert!(recoverable_accept(&io::Error::from_raw_os_error(10024)));
    #[cfg(unix)]
    assert!(recoverable_accept(&io::Error::from_raw_os_error(24)));
    let mut srv = server(Default::default());
    let mut attempts = 0;
    let result = accept_with_retry(&srv.shared, || {
        attempts += 1;
        match attempts {
            1 => Err(WouldBlock.into()),
            2 => Err(ConnectionReset.into()),
            _ => Ok(42),
        }
    });
    assert_eq!(result, Some(42));
    assert_eq!(attempts, 3);
    assert!(!srv.shared.stopped());
    assert_eq!(
        accept_with_retry::<()>(&srv.shared, || Err(InvalidInput.into())),
        None
    );
    assert_eq!(srv.publish_frame(frame(1)), Err(TracePublishError::Stopped));
    let report = srv.shutdown_and_join(Duration::ZERO);
    assert_eq!(report.remaining, 0);
    assert!(!report.clean_exit);
    assert_eq!(report, srv.shutdown_and_join(Duration::ZERO));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_accept_retries_pending_protocol_errors() {
    assert!(recoverable_accept(&io::Error::from_raw_os_error(71)));
}

#[test]
fn signal_stop_interrupts_maximum_accept_backoff() {
    let srv = server(Default::default());
    let shared = srv.shared.clone();
    let (tx, rx) = mpsc::channel();
    let worker = thread::spawn(move || {
        let mut delay = INITIAL_RETRY;
        accept_with_retry::<()>(&shared, || {
            if delay == MAX_RETRY {
                let _ = tx.send(());
            }
            delay = (delay * 2).min(MAX_RETRY);
            Err(io::ErrorKind::Interrupted.into())
        })
    });
    assert!(rx.recv_timeout(WRITE_TIMEOUT).is_ok());
    thread::sleep(MAX_RETRY / 10);
    let start = Instant::now();
    srv.signal_stop();
    assert!(matches!(worker.join(), Ok(None)));
    assert!(start.elapsed() < MAX_RETRY / 2);
}

#[test]
fn wake_retries_until_accept_confirms_exit() {
    let (tx, rx) = mpsc::sync_channel(1);
    assert!(tx.try_send(Wake::Interrupt).is_ok());
    let mut attempts = 0;
    wake_listener(rx, || {
        attempts += 1;
        if attempts == 3 {
            assert!(tx.try_send(Wake::Finished).is_ok());
        }
    });
    assert_eq!(attempts, 3);
}

#[test]
fn timed_out_shutdown_can_wake_the_same_listener_again() {
    let mut srv = server(Default::default());
    let (wake, rx) = mpsc::sync_channel(1);
    srv.wake = wake;
    let state = srv.shared.clone();
    state.workers().accepting = true;
    let (seen, first) = mpsc::channel();
    srv.worker = Some(thread::spawn(move || {
        let _slot = ActiveSlot {
            state,
            socket: None,
        };
        assert!(matches!(
            rx.recv_timeout(WRITE_TIMEOUT),
            Ok(Wake::Interrupt)
        ));
        assert!(seen.send(()).is_ok());
        assert!(matches!(
            rx.recv_timeout(WRITE_TIMEOUT),
            Ok(Wake::Interrupt)
        ));
    }));
    assert_eq!(srv.shutdown_and_join(Duration::ZERO).remaining, 1);
    assert!(first.recv_timeout(WRITE_TIMEOUT).is_ok());
    let report = srv.shutdown_and_join(WRITE_TIMEOUT);
    assert!(report.clean_exit);
    assert_eq!(report, srv.shutdown_and_join(Duration::ZERO));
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
        wake: mpsc::sync_channel(1).0,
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
    let mut server = server(Default::default());
    let shared = server.shared.clone();
    let result = thread::spawn(move || {
        let _guard = shared.lock();
        panic!("poison test");
    })
    .join();
    assert!(result.is_err());
    server.publish_header(&capture("label", 1)).unwrap();
    assert!(!server.shared.log.is_poisoned());
    let report = server.shutdown_and_join(Duration::from_secs(2));
    assert!(report.poisoned);
    assert!(!report.clean_exit);
}
