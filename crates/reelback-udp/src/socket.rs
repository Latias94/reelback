//! Non-blocking `std::net::UdpSocket` wrappers ([`UdpServerDriver`] and [`UdpClientDriver`])
//! plugging directly into [`reelback_core::TransportMux`] with zero `tokio` or background threads.

use crate::UdpDatagram;
use alloc::vec;
use alloc::vec::Vec;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use zeroize::Zeroizing;

use reelback_core::{
    AuthHook, ClientTransport, ClientTransportEvent, DisconnectReason, OutboundMessage,
    PayloadLimits, PeerId, PendingAuthId, PendingAuthRequest, PollBudget, PollOutcome,
    RejectedMessage, ServerTransport, SessionId, Timestamp, TransportCapabilities, TransportDriver,
    TransportEvent, TransportTelemetry,
};

use crate::crypto::{UdpPsk, UdpPublicKey, UdpServerKeypair};
use crate::endpoint::{DeferredAuthHook, UdpClientCore, UdpConfig, UdpServerCore};
use crate::wire::UdpPeerAddr;

pub(crate) const MAX_OUTBOUND_DATAGRAMS: usize = 1024;
pub(crate) const MAX_OUTBOUND_BYTES: usize = 4 * 1024 * 1024;

pub(crate) mod sealed {
    use super::*;

    /// Internal socket glue implemented by built-in Sans-IO UDP endpoints.
    pub trait Sealed {
        fn receive_datagram(&mut self, from: UdpPeerAddr, data: &[u8], now: Timestamp);
        fn set_outbound_limit(&mut self, limit: usize);
        fn flush_outbound_with(&mut self, send: impl FnMut(&UdpDatagram) -> bool);
        fn has_pending_outbound(&self) -> bool;
        fn is_ingress_saturated(&self) -> bool;
    }
}

/// Sealed marker trait implemented by the built-in Sans-IO UDP endpoints
/// ([`UdpServerCore`] and [`UdpClientCore`]) that can be mounted inside [`UdpSocketBridge`].
pub trait UdpEndpoint: sealed::Sealed {}
pub(crate) fn outbound_limit(max_wire_bytes: usize) -> usize {
    MAX_OUTBOUND_DATAGRAMS.min(MAX_OUTBOUND_BYTES / max_wire_bytes.max(2048))
}
pub(crate) fn schedule_retry(pending: bool, now: Timestamp, outcome: &mut PollOutcome) {
    if pending {
        outcome.merge(PollOutcome {
            has_pending_work: true,
            next_wakeup: Some(now.saturating_add_micros(1_000)),
            blocked_event_min_bytes: None,
        });
    }
}

pub(crate) fn send_packet(
    packet: &UdpDatagram,
    mut send: impl FnMut(&[u8], SocketAddr) -> io::Result<usize>,
) -> bool {
    if let Ok(dst) = SocketAddr::try_from(packet.peer)
        && let Err(err) = send(&packet.payload, dst)
    {
        return !matches!(
            err.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        );
    }
    true
}

fn os_random_bytes<const N: usize>() -> io::Result<Zeroizing<[u8; N]>> {
    let mut buf = Zeroizing::new([0u8; N]);
    getrandom::fill(&mut *buf).map_err(|_| io::Error::other("OS CSPRNG unavailable"))?;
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

/// Generic nonblocking socket mount for a built-in UDP endpoint.
pub struct UdpSocketBridge<C> {
    socket: UdpSocket,
    core: C,
    rx_buf: Vec<u8>,
    max_rx_per_poll: usize,
}
/// Authenticated UDP server socket.
pub type UdpServerDriver<A> = UdpSocketBridge<UdpServerCore<A>>;
/// Authenticated UDP client socket.
pub type UdpClientDriver = UdpSocketBridge<UdpClientCore>;
impl UdpServerDriver<DeferredAuthHook> {
    /// Binds a non-blocking UDP socket using non-blocking 2-phase deferred authentication
    /// ([`ServerTransport::poll_auth_requests`] / [`ServerTransport::complete_auth`]).
    pub fn bind_deferred_auth<S: ToSocketAddrs>(
        bind_addr: S,
        server_keypair: UdpServerKeypair,
        psk: UdpPsk,
        config: UdpConfig,
        now: Timestamp,
    ) -> io::Result<Self> {
        let socket = UdpSocket::bind(bind_addr)?;
        Self::from_socket_deferred_auth(socket, server_keypair, psk, config, now)
    }

    /// Mounts a caller-configured OS [`UdpSocket`] (for example with custom `SO_RCVBUF`,
    /// `SO_SNDBUF`, `IP_DONTFRAG`, or `SO_REUSEADDR` options) using 2-phase deferred
    /// authentication.
    ///
    /// Sets the socket to non-blocking mode before mounting.
    pub fn from_socket_deferred_auth(
        socket: UdpSocket,
        server_keypair: UdpServerKeypair,
        psk: UdpPsk,
        config: UdpConfig,
        now: Timestamp,
    ) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        let cookie_seed = os_random_bytes::<32>()?;
        let rx_cap = config.max_wire_data_bytes().max(2048);
        let core = UdpServerCore::new_deferred_auth(server_keypair, psk, *cookie_seed, config, now);
        Ok(Self::mount(socket, core, rx_cap))
    }
}

impl<A: AuthHook> UdpServerDriver<A> {
    /// Binds a non-blocking UDP socket on `bind_addr` using `server_keypair` and OS CSPRNG
    /// entropy for stateless cookies and ephemeral session keys.
    pub fn bind<S: ToSocketAddrs>(
        bind_addr: S,
        server_keypair: UdpServerKeypair,
        psk: UdpPsk,
        auth_hook: A,
        config: UdpConfig,
        now: Timestamp,
    ) -> io::Result<Self> {
        let socket = UdpSocket::bind(bind_addr)?;
        Self::from_socket(socket, server_keypair, psk, auth_hook, config, now)
    }

    /// Mounts a caller-configured OS [`UdpSocket`] (for example with custom buffer sizes,
    /// `IP_DONTFRAG`, or dual-stack flags) with `server_keypair` and OS CSPRNG entropy.
    ///
    /// Sets the socket to non-blocking mode before mounting.
    pub fn from_socket(
        socket: UdpSocket,
        server_keypair: UdpServerKeypair,
        psk: UdpPsk,
        auth_hook: A,
        config: UdpConfig,
        now: Timestamp,
    ) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        let cookie_seed = os_random_bytes::<32>()?;
        let rx_cap = config.max_wire_data_bytes().max(2048);
        let core = UdpServerCore::new(server_keypair, psk, *cookie_seed, auth_hook, config, now);
        Ok(Self::mount(socket, core, rx_cap))
    }

    /// Public static X25519 identity key that clients pin when dialing this server.
    #[inline]
    #[must_use]
    pub const fn public_key(&self) -> UdpPublicKey {
        self.core.public_key()
    }

    /// Number of currently authenticated active sessions.
    #[inline]
    #[must_use]
    pub fn active_session_count(&self) -> usize {
        self.core.active_session_count()
    }
}
impl UdpClientDriver {
    /// Binds an ephemeral local UDP socket and starts an authenticated Noise-NKpsk-style handshake
    /// against `server_public_key` at `server_addr`.
    pub fn connect(
        server_addr: SocketAddr,
        server_public_key: UdpPublicKey,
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
        Self::from_socket(
            socket,
            server_addr,
            server_public_key,
            psk,
            auth_payload,
            config,
            now,
        )
    }

    /// Mounts a caller-configured OS [`UdpSocket`] (for example with custom `IP_DONTFRAG`,
    /// local interface binding, or socket buffer sizes) and starts an authenticated handshake
    /// against `server_public_key` at `server_addr`.
    ///
    /// Sets the socket to non-blocking mode and immediately pumps the initial `ClientHello`.
    pub fn from_socket(
        socket: UdpSocket,
        server_addr: SocketAddr,
        server_public_key: UdpPublicKey,
        psk: UdpPsk,
        auth_payload: Vec<u8>,
        config: UdpConfig,
        now: Timestamp,
    ) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        let client_entropy = os_random_bytes::<32>()?;
        let rx_cap = config.max_wire_data_bytes().max(2048);
        let core = UdpClientCore::new(
            UdpPeerAddr::from(server_addr),
            server_public_key,
            psk,
            *client_entropy,
            auth_payload,
            config,
            now,
        )
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid UDP client handshake parameters (auth_payload too large or weak server_public_key)",
            )
        })?;
        let mut driver = Self::mount(socket, core, rx_cap);
        driver.pump_socket_tx();
        Ok(driver)
    }
}
impl<C> UdpSocketBridge<C> {
    /// Read-only access to the underlying Sans-IO protocol state machine.
    #[inline]
    #[must_use]
    pub const fn core(&self) -> &C {
        &self.core
    }
    /// Mutable access to the underlying Sans-IO protocol state machine.
    #[inline]
    #[must_use]
    pub fn core_mut(&mut self) -> &mut C {
        &mut self.core
    }
    /// Read-only access to the underlying OS `UdpSocket` (for socket option tuning or inspection).
    #[inline]
    #[must_use]
    pub const fn socket(&self) -> &UdpSocket {
        &self.socket
    }
    /// Bound socket work per poll (default 256, minimum 1).
    pub fn set_max_rx_datagrams_per_poll(&mut self, limit: usize) {
        self.max_rx_per_poll = limit.max(1);
    }
    /// Returns the local bound UDP socket address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}
impl<C: UdpEndpoint> UdpSocketBridge<C> {
    fn mount(socket: UdpSocket, mut core: C, rx_cap: usize) -> Self {
        core.set_outbound_limit(outbound_limit(rx_cap));
        Self {
            socket,
            core,
            rx_buf: vec![0; rx_cap],
            max_rx_per_poll: 256,
        }
    }

    fn pump_socket_rx(&mut self, now: Timestamp) -> bool {
        for _ in 0..self.max_rx_per_poll {
            if self.core.is_ingress_saturated() {
                return true;
            }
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
        self.core.flush_outbound_with(|packet| {
            send_packet(packet, |bytes, dst| self.socket.send_to(bytes, dst))
        });
    }
}

impl<C: UdpEndpoint + TransportDriver> TransportDriver for UdpSocketBridge<C> {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        self.pump_socket_tx();
        let rx_saturated = self.pump_socket_rx(now);
        let mut outcome = self.core.poll(now, events, budget);
        self.pump_socket_tx();
        schedule_retry(
            sealed::Sealed::has_pending_outbound(&self.core),
            now,
            &mut outcome,
        );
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
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        self.core.try_send(session, message, now)
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        self.core.capabilities(session)
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        self.core.payload_limits(session)
    }

    fn telemetry(&self, session: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        self.core.telemetry(session, now)
    }

    fn flush(&mut self, now: Timestamp) {
        self.pump_socket_tx();
        if !self.core.has_pending_outbound() {
            self.core.flush(now);
            self.pump_socket_tx();
        }
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        self.core.disconnect(session, reason);
        self.pump_socket_tx();
    }

    fn close_all_sessions(&mut self, reason: DisconnectReason) {
        self.core.close_all_sessions(reason);
        self.pump_socket_tx();
    }
}

impl<A: AuthHook> ServerTransport for UdpServerDriver<A> {
    fn peer_id(&self, session: SessionId) -> Option<PeerId> {
        self.core.peer_id(session)
    }

    fn active_session_count(&self) -> usize {
        self.core.active_session_count()
    }

    fn poll_auth_requests(&mut self, out: &mut Vec<PendingAuthRequest>) {
        self.core.poll_auth_requests(out);
    }

    fn complete_auth(&mut self, id: PendingAuthId, result: Result<PeerId, u16>) {
        self.core.complete_auth(id, result);
        self.pump_socket_tx();
    }
}

impl ClientTransport for UdpClientDriver {
    fn poll_client(
        &mut self,
        now: Timestamp,
        events: &mut Vec<ClientTransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        self.pump_socket_tx();
        let rx_saturated = self.pump_socket_rx(now);
        let mut outcome = self.core.poll_client(now, events, budget);
        self.pump_socket_tx();
        schedule_retry(
            sealed::Sealed::has_pending_outbound(&self.core),
            now,
            &mut outcome,
        );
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
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        ClientTransport::try_send(&mut self.core, message, now)
    }

    fn capabilities(&self) -> Option<TransportCapabilities> {
        ClientTransport::capabilities(&self.core)
    }

    fn payload_limits(&self) -> Option<PayloadLimits> {
        ClientTransport::payload_limits(&self.core)
    }

    fn telemetry(&self, now: Timestamp) -> Option<TransportTelemetry> {
        ClientTransport::telemetry(&self.core, now)
    }

    fn flush(&mut self, now: Timestamp) {
        self.pump_socket_tx();
        if !sealed::Sealed::has_pending_outbound(&self.core) {
            ClientTransport::flush(&mut self.core, now);
            self.pump_socket_tx();
        }
    }

    fn disconnect(&mut self, reason: DisconnectReason) {
        ClientTransport::disconnect(&mut self.core, reason);
        self.pump_socket_tx();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_socket_mounts_preconfigured_udp_sockets_end_to_end() {
        let server_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        server_sock.set_ttl(64).unwrap();
        let server_addr = server_sock.local_addr().unwrap();

        let client_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        client_sock.set_ttl(64).unwrap();

        let kp = UdpServerKeypair::from_secret_bytes([0x41; 32]);
        let pk = kp.public_key();
        let psk = UdpPsk::new([0x52; 32]);
        let mut now = Timestamp::from_millis(10);

        let mut server = UdpServerDriver::from_socket(
            server_sock,
            kp,
            psk.clone(),
            |tok: &[u8]| {
                if tok == b"sock-ok" {
                    Ok(PeerId(77))
                } else {
                    Err(401)
                }
            },
            UdpConfig::default(),
            now,
        )
        .unwrap();
        assert_eq!(server.socket().ttl().unwrap(), 64);

        let mut client = UdpClientDriver::from_socket(
            client_sock,
            server_addr,
            pk,
            psk,
            b"sock-ok".to_vec(),
            UdpConfig::default(),
            now,
        )
        .unwrap();
        assert_eq!(client.socket().ttl().unwrap(), 64);

        let (mut s_evs, mut c_evs) = (Vec::new(), Vec::new());
        let mut connected = false;
        for _ in 0..40 {
            now = now.saturating_add_micros(10_000);
            let _ = server.poll(now, &mut s_evs, PollBudget::default());
            let _ = client.poll_client(now, &mut c_evs, PollBudget::default());
            if s_evs.iter().any(|e| {
                matches!(
                    e,
                    TransportEvent::Connected {
                        peer_id: Some(PeerId(77)),
                        ..
                    }
                )
            }) && c_evs
                .iter()
                .any(|e| matches!(e, ClientTransportEvent::Connected { .. }))
            {
                connected = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(
            connected,
            "preconfigured UDP sockets failed to complete handshake"
        );
    }
}
