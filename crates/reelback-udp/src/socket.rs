//! Non-blocking `std::net::UdpSocket` wrappers ([`UdpServerDriver`] and [`UdpClientDriver`])
//! plugging directly into [`reelback_core::TransportMux`] with zero `tokio` or background threads.

use crate::UdpDatagram;
use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};

use reelback_core::{
    AuthHook, DisconnectReason, OutboundMessage, PayloadLimits, PollBudget, PollOutcome,
    RejectedMessage, SessionId, Timestamp, TransportCapabilities, TransportDriver, TransportEvent,
    TransportTelemetry,
};

use crate::crypto::UdpPsk;
use crate::endpoint::{UdpClientCore, UdpConfig, UdpServerCore};
use crate::wire::{NONCE_ENTROPY_BYTES, UdpPeerAddr};

fn flush_datagrams(
    queue: &mut VecDeque<UdpDatagram>,
    mut send: impl FnMut(&[u8], SocketAddr) -> io::Result<usize>,
) {
    while let Some(packet) = queue.front() {
        if let Ok(dst) = SocketAddr::try_from(packet.peer)
            && let Err(err) = send(&packet.payload, dst)
            && matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            )
        {
            break;
        }
        queue.pop_front();
    }
}

fn os_random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|_| io::Error::other("OS CSPRNG unavailable"))?;
    Ok(buf)
}

/// Returns `true` for recoverable per-datagram `recv_from` errors (e.g. Windows `WSAEMSGSIZE`
/// 10040 on an oversized >2048 B datagram, Unix `EMSGSIZE`, ICMP `ConnectionReset`, `Interrupted`)
/// that must NOT terminate the bounded polling loop.
#[inline]
fn is_ignorable_recv_err(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
    ) {
        return true;
    }
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(10040 | 10052)) {
        // WSAEMSGSIZE (10040) on oversized datagram; WSAENETRESET (10052) on ICMP TTL/reset.
        return true;
    }
    false
}

/// Non-blocking OS UDP server driver wrapping [`UdpServerCore`] over `std::net::UdpSocket`.
pub struct UdpServerDriver<A: AuthHook> {
    socket: UdpSocket,
    core: UdpServerCore<A>,
    rx_buf: Vec<u8>,
    max_rx_per_poll: usize,
}

impl<A: AuthHook> UdpServerDriver<A> {
    /// Binds a non-blocking UDP socket on `bind_addr` using OS CSPRNG entropy for stateless cookies.
    pub fn bind<S: ToSocketAddrs>(
        bind_addr: S,
        psk: UdpPsk,
        auth_hook: A,
        config: UdpConfig,
        now: Timestamp,
    ) -> io::Result<Self> {
        let socket = UdpSocket::bind(bind_addr)?;
        socket.set_nonblocking(true)?;
        let cookie_seed = os_random_bytes::<32>()?;
        let rx_cap = config.max_wire_data_bytes().max(2048);
        let max_rx_per_poll = config.max_rx_datagrams_per_poll.max(1);
        let core = UdpServerCore::new(psk, cookie_seed, auth_hook, config, now);
        Ok(Self {
            socket,
            core,
            rx_buf: vec![0u8; rx_cap],
            max_rx_per_poll,
        })
    }

    /// Returns the local bound UDP socket address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Number of currently authenticated active sessions.
    #[inline]
    #[must_use]
    pub fn active_session_count(&self) -> usize {
        self.core.active_session_count()
    }

    fn pump_socket_rx(&mut self, now: Timestamp) -> bool {
        for _ in 0..self.max_rx_per_poll {
            match self.socket.recv_from(&mut self.rx_buf) {
                Ok((n, src)) => {
                    if let Some(slice) = self.rx_buf.get(..n) {
                        self.core
                            .receive_datagram(UdpPeerAddr::from(src), slice, now);
                    }
                }
                Err(err) if is_ignorable_recv_err(&err) => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return false,
                Err(_) => return false,
            }
        }
        true
    }

    fn pump_socket_tx(&mut self) {
        flush_datagrams(&mut self.core.outbound, |bytes, dst| {
            self.socket.send_to(bytes, dst)
        });
    }
}

impl<A: AuthHook> TransportDriver for UdpServerDriver<A> {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let rx_saturated = self.pump_socket_rx(now);
        let mut outcome = self.core.poll(now, events, budget);
        self.pump_socket_tx();
        if rx_saturated {
            outcome.merge(PollOutcome {
                next_wakeup: Some(now),
                has_pending_work: true,
                blocked_event_min_bytes: None,
            });
        }
        outcome
    }

    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
    ) -> Result<(), RejectedMessage> {
        self.core.try_send(session, message)
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        self.core.capabilities(session)
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        self.core.payload_limits(session)
    }

    fn telemetry(&self, session: SessionId) -> Option<TransportTelemetry> {
        self.core.telemetry(session)
    }

    fn flush(&mut self, now: Timestamp) {
        self.core.flush(now);
        self.pump_socket_tx();
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        self.core.disconnect(session, reason);
        self.pump_socket_tx();
    }
}

/// Non-blocking OS UDP client driver wrapping [`UdpClientCore`] over `std::net::UdpSocket`.
pub struct UdpClientDriver {
    socket: UdpSocket,
    core: UdpClientCore,
    rx_buf: Vec<u8>,
    max_rx_per_poll: usize,
}

impl UdpClientDriver {
    /// Binds an ephemeral local UDP socket and starts an authenticated handshake with `server_addr`.
    pub fn connect(
        server_addr: SocketAddr,
        psk: UdpPsk,
        auth_payload: Vec<u8>,
        config: UdpConfig,
        now: Timestamp,
    ) -> io::Result<Self> {
        let bind_addr: SocketAddr = match server_addr {
            SocketAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
            SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
        };
        let socket = UdpSocket::bind(bind_addr)?;
        socket.set_nonblocking(true)?;
        let client_nonce = os_random_bytes::<NONCE_ENTROPY_BYTES>()?;
        let rx_cap = config.max_wire_data_bytes().max(2048);
        let max_rx_per_poll = config.max_rx_datagrams_per_poll.max(1);
        let core = UdpClientCore::try_new(
            UdpPeerAddr::from(server_addr),
            psk,
            client_nonce,
            auth_payload,
            config,
            now,
        )
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "auth_payload exceeds MAX_AUTH_PAYLOAD_BYTES",
            )
        })?;
        let mut driver = Self {
            socket,
            core,
            rx_buf: vec![0u8; rx_cap],
            max_rx_per_poll,
        };
        driver.pump_socket_tx();
        Ok(driver)
    }

    /// Stable local [`SessionId`] of this client session.
    #[inline]
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.core.session_id()
    }

    /// Returns the local ephemeral UDP socket address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn pump_socket_rx(&mut self, now: Timestamp) -> bool {
        for _ in 0..self.max_rx_per_poll {
            match self.socket.recv_from(&mut self.rx_buf) {
                Ok((n, src)) => {
                    if let Some(slice) = self.rx_buf.get(..n) {
                        self.core
                            .receive_datagram(UdpPeerAddr::from(src), slice, now);
                    }
                }
                Err(err) if is_ignorable_recv_err(&err) => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return false,
                Err(_) => return false,
            }
        }
        true
    }

    fn pump_socket_tx(&mut self) {
        flush_datagrams(&mut self.core.outbound, |bytes, dst| {
            self.socket.send_to(bytes, dst)
        });
    }
}

impl TransportDriver for UdpClientDriver {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let rx_saturated = self.pump_socket_rx(now);
        let mut outcome = self.core.poll(now, events, budget);
        self.pump_socket_tx();
        if rx_saturated {
            outcome.merge(PollOutcome {
                next_wakeup: Some(now),
                has_pending_work: true,
                blocked_event_min_bytes: None,
            });
        }
        outcome
    }

    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
    ) -> Result<(), RejectedMessage> {
        self.core.try_send(session, message)
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        self.core.capabilities(session)
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        self.core.payload_limits(session)
    }

    fn telemetry(&self, session: SessionId) -> Option<TransportTelemetry> {
        self.core.telemetry(session)
    }

    fn flush(&mut self, now: Timestamp) {
        self.core.flush(now);
        self.pump_socket_tx();
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        self.core.disconnect(session, reason);
        self.pump_socket_tx();
    }
}

#[test]
fn transient_send_errors_preserve_fifo() {
    let peer = UdpPeerAddr::from(SocketAddr::from(([127, 0, 0, 1], 9000)));
    let mut queue = VecDeque::from([1, 2].map(|id| UdpDatagram {
        peer,
        payload: vec![id],
    }));
    for kind in [io::ErrorKind::Interrupted, io::ErrorKind::WouldBlock] {
        flush_datagrams(&mut queue, |_, _| Err(kind.into()));
        assert_eq!(queue.len(), 2);
    }
    let mut sent = Vec::new();
    flush_datagrams(&mut queue, |bytes, _| {
        sent.extend_from_slice(bytes);
        Ok(bytes.len())
    });
    assert_eq!(sent, [1, 2]);
    assert!(queue.is_empty());
}
