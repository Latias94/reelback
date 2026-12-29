//! ICE routing and bounded UDP I/O for the single engine owner.

use super::super::{MAX_UDP_PUMP_PACKETS, MAX_UDP_RECV_BYTES};
use super::*;
use std::{io, net::UdpSocket};
use str0m::net::Receive;

// Never let a wildcard steal a concrete candidate from another registered socket.
fn routes_source(bound: SocketAddr, source: SocketAddr, bindings: &[SocketAddr]) -> bool {
    bound == source
        || (bound.ip().is_unspecified()
            && bound.is_ipv4() == source.is_ipv4()
            && bound.port() == source.port()
            && !bindings.contains(&source))
}

fn recoverable_recv(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
    ) || (cfg!(windows) && matches!(error.raw_os_error(), Some(10040 | 10052)))
}

impl WebRtcEngine {
    pub(in crate::driver) fn handle_datagram(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
        now: Timestamp,
    ) -> Result<bool, WebRtcError> {
        let recv_instant = self.time.instant_for(now);
        let Ok(receive) = Receive::new(Protocol::Udp, source, destination, payload) else {
            return Ok(false);
        };
        let input = Input::Receive(recv_instant, receive);

        let mut target: Option<SessionId> = None;
        if let Some(&cached) = self.remote_index.get(&source)
            && let Some(sess) = self.sessions.get(&cached)
            && sess.rtc.is_alive()
            && sess.rtc.accepts(&input)
        {
            target = Some(cached);
        }
        if target.is_none() {
            for (&sid, sess) in &self.sessions {
                if sess.rtc.is_alive() && sess.rtc.accepts(&input) {
                    target = Some(sid);
                    break;
                }
            }
        }
        let Some(session_id) = target else {
            return Ok(false);
        };

        if self
            .sessions
            .get(&session_id)
            .is_some_and(|s| s.needs_drain)
        {
            self.drain_session(session_id, now);
            if !self.sessions.contains_key(&session_id) {
                return Ok(true);
            }
            if self
                .sessions
                .get(&session_id)
                .is_some_and(|s| s.needs_drain)
            {
                return Ok(false);
            }
        }

        let mut disconnect_reason: Option<DisconnectReason> = None;
        if let Some(sess) = self.sessions.get_mut(&session_id) {
            if sess.remote_addr != Some(source) {
                if let Some(old) = sess.remote_addr
                    && self.remote_index.get(&old) == Some(&session_id)
                {
                    self.remote_index.remove(&old);
                }
                sess.remote_addr = Some(source);
                self.remote_index.insert(source, session_id);
            }
            if sess.rtc.handle_input(input).is_err() {
                disconnect_reason = Some(DisconnectReason::TransportFault(
                    reelback_core::TransportFaultKind::IoError,
                ));
            } else {
                sess.needs_drain = true;
            }
        }
        if let Some(reason) = disconnect_reason {
            self.teardown_session(session_id, reason);
        } else {
            self.drain_session(session_id, now);
        }
        Ok(true)
    }

    pub(in crate::driver) fn poll_transmit(&mut self) -> Option<WebRtcDatagram> {
        while let Some(d) = self.outbound_datagrams.pop_front() {
            if d.terminal_deadline
                .is_none_or(|end| end > self.time.last_ts)
            {
                return Some(d.packet);
            }
        }
        None
    }

    pub(in crate::driver) fn drain_transmits(&mut self, out: &mut Vec<WebRtcDatagram>) {
        self.expire_terminal_datagrams();
        out.extend(self.outbound_datagrams.drain(..).map(|d| d.packet));
    }

    pub(in crate::driver) fn pump_udp_sockets(
        &mut self,
        sockets: &[&UdpSocket],
        now: Timestamp,
    ) -> Result<(), WebRtcError> {
        let bindings: Vec<_> = sockets.iter().filter_map(|s| s.local_addr().ok()).collect();
        let mut result = Ok(());
        for socket in sockets {
            result = result.and(self.pump_socket(socket, &bindings, now));
        }
        result
    }

    pub(in crate::driver) fn pump_udp_socket(
        &mut self,
        socket: &UdpSocket,
        now: Timestamp,
    ) -> Result<(), WebRtcError> {
        self.pump_socket(socket, &[], now)
    }

    fn pump_socket(
        &mut self,
        socket: &UdpSocket,
        bindings: &[SocketAddr],
        now: Timestamp,
    ) -> Result<(), WebRtcError> {
        socket
            .set_nonblocking(true)
            .map_err(|e| WebRtcError::Io(e.to_string()))?;
        let local = socket
            .local_addr()
            .map_err(|e| WebRtcError::Io(e.to_string()))?;
        if self.udp_recv_buf.len() < MAX_UDP_RECV_BYTES {
            self.udp_recv_buf.resize(MAX_UDP_RECV_BYTES, 0);
        }
        let mut buf = core::mem::take(&mut self.udp_recv_buf);
        let mut result = Ok(());
        for _ in 0..MAX_UDP_PUMP_PACKETS {
            match socket.recv_from(&mut buf) {
                Ok((len, src)) => {
                    if let Some(slice) = buf.get(..len)
                        && let Err(e) = self.handle_datagram(src, local, slice, now)
                    {
                        result = Err(e);
                        break;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if recoverable_recv(&err) => continue,
                Err(err) => {
                    result = Err(WebRtcError::Io(err.to_string()));
                    break;
                }
            }
        }
        self.udp_recv_buf = buf;
        result?;

        self.flush(now);
        self.pump_sends(Some((local, bindings)), |dgram| {
            socket.send_to(&dgram.payload, dgram.destination)
        })
    }

    pub(super) fn pump_sends(
        &mut self,
        local: Option<(SocketAddr, &[SocketAddr])>,
        mut send: impl FnMut(&WebRtcDatagram) -> io::Result<usize>,
    ) -> Result<(), WebRtcError> {
        let mut result = Ok(());
        let mut index = 0;
        let mut sent = 0;
        while sent < MAX_UDP_PUMP_PACKETS
            && let Some(queued) = self.outbound_datagrams.get(index)
        {
            let dgram = &queued.packet;
            if local.is_some_and(|(addr, bindings)| !routes_source(addr, dgram.source, bindings)) {
                index += 1;
                continue;
            }
            sent += 1;
            match send(dgram) {
                Ok(_) => {
                    let _ = self.outbound_datagrams.remove(index);
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    break;
                }
                Err(err) => {
                    let id = dgram.session;
                    self.outbound_datagrams.remove(index);
                    if let Some(session) = self.sessions.get_mut(&id) {
                        session.application_drops = session.application_drops.saturating_add(1);
                    }
                    if result.is_ok() {
                        result = Err(WebRtcError::Io(format!("session {id:?}: {err}")));
                    }
                }
            }
        }
        result
    }
}

#[test]
fn recoverable_datagram_errors_do_not_end_the_receive_batch() {
    use io::ErrorKind::*;
    for kind in [Interrupted, ConnectionReset, ConnectionRefused] {
        assert!(recoverable_recv(&kind.into()));
    }
    for code in [10040, 10052] {
        assert_eq!(
            recoverable_recv(&io::Error::from_raw_os_error(code)),
            cfg!(windows)
        );
    }
    assert!(!recoverable_recv(&InvalidInput.into()));
    assert!(!recoverable_recv(&WouldBlock.into()));
}

#[test]
fn exact_binding_wins_over_wildcard_of_same_port_and_family() -> Result<(), std::net::AddrParseError>
{
    for (any, exact, other) in [
        ("0.0.0.0:3010", "127.0.0.1:3010", "[::1]:3010"),
        ("[::]:3010", "[::1]:3010", "127.0.0.1:3010"),
    ] {
        let any = any.parse()?;
        let exact = exact.parse()?;
        assert!(routes_source(any, exact, &[]));
        assert!(routes_source(any, exact, &[any]));
        assert!(!routes_source(any, exact, &[any, exact]));
        assert!(routes_source(exact, exact, &[any, exact]));
        assert!(!routes_source(any, other.parse()?, &[]));
        assert!(!routes_source(any, SocketAddr::new(exact.ip(), 3011), &[]));
    }
    Ok(())
}

#[test]
fn wildcard_dispatch_preserves_packet_and_only_consumes_matching_source()
-> Result<(), Box<dyn std::error::Error>> {
    for (any, concrete) in [
        ("0.0.0.0:3010", "127.0.0.1:3010"),
        ("[::]:3010", "[::1]:3010"),
    ] {
        let source: SocketAddr = concrete.parse()?;
        let mut engine = WebRtcEngine::new(Role::Client, Default::default(), source, None, vec![])?;
        let destination = SocketAddr::new(source.ip(), 3012);
        for candidate in [SocketAddr::new(source.ip(), 3011), source] {
            engine.outbound_datagrams.push_back(QueuedDatagram {
                packet: WebRtcDatagram {
                    session: SessionId::new(1, 1),
                    source: candidate,
                    destination,
                    payload: vec![42],
                },
                terminal_deadline: None,
                pending_local_close: false,
            });
        }
        let mut sent = 0;
        engine.pump_sends(Some((any.parse()?, &[])), |d| {
            sent += 1;
            assert_eq!(d.source, source);
            assert_eq!(d.destination, destination);
            assert_eq!(d.payload, [42]);
            Ok(1)
        })?;
        assert_eq!(sent, 1);
        assert_eq!(engine.poll_transmit().map(|d| d.source.port()), Some(3011));
        assert!(engine.poll_transmit().is_none());
    }
    Ok(())
}

// Some sandboxes accept send_to but discard even direct localhost traffic. Probe
// with separate concrete sockets so a driver routing failure cannot mask itself.
#[cfg(test)]
fn loopback_delivers(loopback: &str) -> io::Result<bool> {
    let tx = UdpSocket::bind(loopback)?;
    let rx = UdpSocket::bind(loopback)?;
    rx.set_read_timeout(Some(Duration::from_millis(250)))?;
    tx.send_to(&[1], rx.local_addr()?)?;
    match rx.recv_from(&mut [0; 1]) {
        Ok(_) => Ok(true),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

#[test]
fn wildcard_bound_sockets_transmit_concrete_candidate_packets()
-> Result<(), Box<dyn std::error::Error>> {
    for (any, loopback) in [("0.0.0.0:0", "127.0.0.1:0"), ("[::]:0", "[::1]:0")] {
        let check_delivery = loopback_delivers(loopback)?;
        if !check_delivery {
            eprintln!(
                "Direct UDP loopback unavailable for {loopback}. Verifying socket dispatch only."
            );
        }
        let socket = UdpSocket::bind(any)?;
        let receiver = UdpSocket::bind(loopback)?;
        receiver.set_read_timeout(Some(Duration::from_secs(1)))?;
        let destination = receiver.local_addr()?;
        let source = SocketAddr::new(destination.ip(), socket.local_addr()?.port());
        let mut engine = WebRtcEngine::new(Role::Client, Default::default(), source, None, vec![])?;
        for single in [true, false] {
            engine.outbound_datagrams.push_back(QueuedDatagram {
                packet: WebRtcDatagram {
                    session: SessionId::new(1, 1),
                    source,
                    destination,
                    payload: vec![42],
                },
                terminal_deadline: None,
                pending_local_close: false,
            });
            if single {
                engine.pump_udp_socket(&socket, Timestamp::ZERO)?;
            } else {
                engine.pump_udp_sockets(&[&socket], Timestamp::ZERO)?;
            }
            assert!(engine.outbound_datagrams.is_empty());
            if check_delivery {
                let mut buf = [0; 1];
                assert_eq!(receiver.recv_from(&mut buf)?, (1, source));
                assert_eq!(buf, [42]);
            }
        }
    }
    Ok(())
}
