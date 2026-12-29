//! ICE routing and bounded UDP I/O for the single engine owner.

use super::super::{MAX_UDP_PUMP_PACKETS, MAX_UDP_RECV_BYTES};
use super::*;
use std::{io, net::UdpSocket};
use str0m::net::Receive;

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
                disconnect_reason = Some(DisconnectReason::TransportFault(1));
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
        let mut result = Ok(());
        for socket in sockets {
            result = result.and(self.pump_udp_socket(socket, now));
        }
        result
    }

    pub(in crate::driver) fn pump_udp_socket(
        &mut self,
        socket: &UdpSocket,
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
        self.pump_sends(Some(local), |dgram| {
            socket.send_to(&dgram.payload, dgram.destination)
        })
    }

    pub(super) fn pump_sends(
        &mut self,
        local: Option<SocketAddr>,
        mut send: impl FnMut(&WebRtcDatagram) -> io::Result<usize>,
    ) -> Result<(), WebRtcError> {
        let mut result = Ok(());
        let mut index = 0;
        let mut sent = 0;
        while sent < MAX_UDP_PUMP_PACKETS
            && let Some(queued) = self.outbound_datagrams.get(index)
        {
            let dgram = &queued.packet;
            if local.is_some_and(|addr| dgram.source != addr) {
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
