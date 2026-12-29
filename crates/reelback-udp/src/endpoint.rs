//! `#![no_std]` Sans-IO authenticated UDP server ([`UdpServerCore`], [`reelback_core::TransportDriver`])
//! and client ([`UdpClientCore`], [`reelback_core::ClientTransport`]).

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use reelback_core::ReassemblyBudget;
use reelback_core::{
    AuthHook, BoundedEventQueue, BulkCapability, DisconnectReason, InboundMessage, IngressError,
    Lane, LaneTelemetry, OutboundMessage, PayloadLimits, PeerId, PollBudget, PollOutcome,
    RejectedMessage, RttEstimator, SendError, SessionId, SessionIdAllocator, Timestamp,
    TransportCapabilities, TransportDriver, TransportEvent, TransportTelemetry,
    UnreliableCapability,
};

use crate::cc::{CongestionConfig, UdpCongestionControl};
use crate::crypto::{
    ClientEntropyRng, CookieSecret, DataDirection, EphemeralKeypair, HandshakeContext,
    HandshakeKeys, HandshakeTranscript, ReplayWindow, ServerEphemeralRng, SessionKeys, UdpPsk,
    UdpPublicKey, UdpServerKeypair,
};
use crate::fragment::{Credits, MIN_PMTU_PAYLOAD, ReassemblyLedger};
use crate::reliable::{
    IncomingChunk, ReliableLaneConfig, ReliableLaneState, TxChunkBudget,
    max_refragmentable_message_bytes,
};
use crate::wire::{
    AEAD_TAG_BYTES, CLIENT_CONNECT_HEADER_BYTES, ClientHelloView, CookieChallenge,
    DATA_HEADER_BYTES, DATA_OVERHEAD_BYTES, INNER_AUTH_ACCEPT_BYTES, INNER_DISCONNECT_BYTES,
    INNER_FAST_HEADER_BYTES, INNER_HANDSHAKE_CONFIRM_BYTES, INNER_PING_PONG_BYTES,
    INNER_RELIABLE_ACK_BYTES, InnerFrame, MAX_AUTH_PAYLOAD_BYTES, NONCE_ENTROPY_BYTES,
    SERVER_ACCEPT_HEADER_BYTES, TAG_CLIENT_CONNECT, TAG_CLIENT_HELLO, TAG_COOKIE_CHALLENGE,
    TAG_DATA, TAG_SERVER_ACCEPT, UdpPeerAddr, UdpTransportParams, WireError, X25519_KEY_BYTES,
    decode_client_connect, decode_client_hello, decode_cookie_challenge,
    decode_inner_frames_bounded, encode_client_hello, encode_cookie_challenge, encode_inner_frame,
    read_array, read_u64_le,
};

const CODE_SERVER_FULL: u16 = 503;
/// Maximum simultaneous pending handshakes across all ephemeral ports of a single host IP so
/// a rogue host possessing a shared room PSK cannot exhaust the global pending table.
const MAX_PENDING_PER_IP: usize = 16;

/// Configuration governing [`UdpServerCore`], [`UdpClientCore`], and socket drivers.
#[derive(Debug, Clone)]
pub struct UdpConfig {
    /// Maximum encrypted UDP datagram payload size on the wire (default `1200` bytes).
    pub max_datagram_bytes: usize,
    /// Maximum single reliable message size across all four reliable lanes (default `256 KiB`).
    ///
    /// Capped at 65,532 minimum-sized chunks to allow re-fragmentation after PMTU changes.
    /// This bounds a single transport frame to preserve DoS & latency isolation. Larger
    /// payloads (such as multi-megabyte `reelback-baryx` `RBBX` checkpoints up to `4 MiB`)
    /// should be chunked across `Lane::ReliableBulk` via `reelback_core::BulkChunkSender` and
    /// reassembled via `reelback_core::BulkReassembler` sized from `PayloadLimits`.
    pub max_reliable_message: usize,
    /// Maximum concurrent authenticated sessions on a server endpoint.
    pub max_sessions: usize,
    /// Shared ingress data slots (default 4096, minimum 1). Lifecycle slots are separate.
    /// Multi-peer servers limit each peer to half the pool, rounded up.
    pub max_pending_events: usize,
    /// Maximum simultaneous pending handshakes across all ephemeral ports of a single host IP
    /// (default `16`). Prevents one host possessing a shared room PSK from exhausting the server
    /// pending table, while allowing LAN / CGNAT / loopback deployments to raise the burst cap.
    pub max_pending_per_ip: usize,
    /// Shared outbound datagram count per session. Zero disables both unreliable lanes.
    pub max_fast_queued_messages: usize,
    /// Shared outbound datagram byte limit per session.
    pub max_fast_queued_bytes: usize,
    /// Maximum encrypted UDP packets emitted per session per `flush()` call (pacing burst cap).
    pub max_packets_per_flush: usize,
    /// Handshake retry interval for `ClientHello` / `ClientConnect` / `HandshakeConfirm` (microseconds).
    pub handshake_retry_us: u64,
    /// Maximum handshake duration before emitting `DisconnectReason::TimedOut` (microseconds).
    /// Zero disables expiry on both endpoints. Client retries remain enabled.
    pub handshake_timeout_us: u64,
    /// Keepalive ping interval when idle (microseconds).
    pub keepalive_interval_us: u64,
    /// Session idle timeout with zero authenticated packets received (microseconds).
    pub idle_timeout_us: u64,
    /// Server stateless cookie secret rotation period (microseconds).
    pub cookie_rotation_us: u64,
    /// Whether authenticated packets from a migrated source IP/port update the peer route.
    ///
    /// Defaults to `false` (strict source address pinning) to prevent reflection/redirection.
    pub allow_address_migration: bool,
    /// Reliable ARQ parameters shared by the four independent reliable lanes
    /// (`ReliableUnordered`, `ReliableBulk`, `ReliableOrdered`, `ReliableOrderedGameplay`).
    pub reliable: ReliableLaneConfig,
    /// Congestion control, GNS token-bucket pacing, and blackhole path-MTU fallback settings.
    pub congestion: CongestionConfig,
    /// Maximum frames per datagram negotiated with the peer.
    pub max_messages_per_packet: u16,
    /// Shared reassembly limits across reliable lanes. Out-of-order bulk reservations
    /// leave space for one maximum message at the cumulative ACK frontier.
    /// The negotiated size respects the per-message cap and one worst-case layout.
    pub reassembly_budget: ReassemblyBudget,
}

impl Default for UdpConfig {
    fn default() -> Self {
        Self {
            max_datagram_bytes: 1200,
            max_reliable_message: 256 * 1024,
            max_sessions: 128,
            max_pending_events: 4096,
            max_pending_per_ip: MAX_PENDING_PER_IP,
            max_fast_queued_messages: 128,
            max_fast_queued_bytes: 256 * 1024,
            max_packets_per_flush: 32,
            handshake_retry_us: 200_000,
            handshake_timeout_us: 5_000_000,
            keepalive_interval_us: 1_000_000,
            idle_timeout_us: 10_000_000,
            cookie_rotation_us: 30_000_000,
            allow_address_migration: false,
            reliable: ReliableLaneConfig::default(),
            congestion: CongestionConfig::default(),
            max_messages_per_packet: 64,
            reassembly_budget: ReassemblyBudget::default(),
        }
    }
}

impl UdpConfig {
    fn control_slots(&self) -> usize {
        self.max_sessions.saturating_mul(2).saturating_add(16)
    }

    fn event_queue(&self, peers: usize) -> BoundedEventQueue {
        let slots = self.max_pending_events.max(1);
        BoundedEventQueue::new(
            slots,
            slots.div_ceil(peers.clamp(1, 2)),
            self.control_slots(),
        )
    }

    /// Maximum plaintext bytes fitting inside one encrypted `Data` datagram.
    #[inline]
    #[must_use]
    pub fn max_plaintext_bytes(&self) -> usize {
        self.max_wire_data_bytes() - DATA_OVERHEAD_BYTES
    }

    /// Maximum accepted wire size of an inbound `TAG_DATA` packet (enforced before AEAD work).
    #[inline]
    #[must_use]
    pub fn max_wire_data_bytes(&self) -> usize {
        self.max_datagram_bytes.clamp(
            UdpTransportParams::MIN_DATAGRAM,
            UdpTransportParams::MAX_DATAGRAM,
        )
    }

    fn chunk_payload(wire_bytes: usize) -> usize {
        wire_bytes
            .saturating_sub(DATA_OVERHEAD_BYTES + crate::wire::INNER_RELIABLE_CHUNK_HEADER_BYTES)
    }
    fn params(&self) -> UdpTransportParams {
        UdpTransportParams {
            max_datagram_bytes: self.max_wire_data_bytes() as u16,
            max_reliable_message: if self.reliable.max_queued_messages == 0 {
                0
            } else {
                u32::try_from(
                    self.max_reliable_message
                        .min(self.reliable.max_queued_bytes)
                        .min(crate::fragment::message_ceiling(self.reassembly_budget))
                        .min(max_refragmentable_message_bytes(MIN_PMTU_PAYLOAD)),
                )
                .unwrap_or(u32::MAX)
            },
            max_messages_per_packet: self.max_messages_per_packet.max(1),
        }
    }

    /// Advertised `PayloadLimits` derived from this configuration.
    #[must_use]
    pub fn payload_limits(&self) -> PayloadLimits {
        self.limits_for(self.params())
    }

    fn limits_for(&self, params: UdpTransportParams) -> PayloadLimits {
        let plaintext = usize::from(params.max_datagram_bytes) - DATA_OVERHEAD_BYTES;
        PayloadLimits {
            max_unreliable_payload: if self.max_fast_queued_messages == 0 {
                0
            } else {
                (plaintext - INNER_FAST_HEADER_BYTES).min(self.max_fast_queued_bytes)
            },
            max_reliable_message: (params.max_reliable_message as usize)
                .min(max_refragmentable_message_bytes(MIN_PMTU_PAYLOAD)),
            preferred_bulk_chunk: Self::chunk_payload(usize::from(params.max_datagram_bytes)),
            revision: 1,
        }
    }

    /// Capabilities reported for every established `reelback-udp` session.
    #[must_use]
    pub fn capabilities(&self) -> TransportCapabilities {
        TransportCapabilities {
            unreliable: if self.max_fast_queued_messages == 0 {
                UnreliableCapability::Unsupported
            } else {
                UnreliableCapability::Datagram
            },
            bulk: BulkCapability::ReliableUnordered,
            reliability_owner: TransportCapabilities::software_reliable_owners(),
            encrypted: true,
            native_telemetry: true,
        }
    }
}

/// Outbound UDP datagram emitted by [`UdpServerCore`] or [`UdpClientCore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpDatagram {
    /// Destination address.
    pub peer: UdpPeerAddr,
    /// Complete wire-encoded UDP datagram payload.
    pub payload: Vec<u8>,
}

/// Socket mounts set a fixed slot limit using the worst-case allocation per datagram.
/// Sans-IO callers continue to own the drain policy.
#[derive(Default)]
struct OutboundDatagrams {
    packets: VecDeque<UdpDatagram>,
    slot_limit: Option<usize>,
    blocked: bool,
}
impl OutboundDatagrams {
    fn has_space(&self) -> bool {
        self.slot_limit.is_none_or(|cap| self.packets.len() < cap)
    }
    fn push_back(&mut self, packet: UdpDatagram) {
        // Handshake and close packets are retried independently of session payloads.
        if self.has_space() {
            self.packets.push_back(packet);
        }
    }
    fn pop_front(&mut self) -> Option<UdpDatagram> {
        self.packets.pop_front()
    }
    fn drain_all(&mut self) -> Vec<UdpDatagram> {
        self.packets.drain(..).collect()
    }

    #[cfg(all(feature = "std", not(target_arch = "wasm32")))]
    fn flush_with(&mut self, mut send: impl FnMut(&UdpDatagram) -> bool) {
        self.blocked = false;
        while let Some(packet) = self.packets.front() {
            if !send(packet) {
                self.blocked = true;
                break;
            }
            self.packets.pop_front();
        }
    }
}

// Implement the socket contract where the endpoint's private queue is accessible.
#[cfg(all(feature = "std", not(target_arch = "wasm32")))]
macro_rules! socket_endpoint_methods {
    () => {
        fn receive_datagram(&mut self, from: UdpPeerAddr, data: &[u8], now: Timestamp) {
            Self::receive_datagram(self, from, data, now)
        }
        fn set_outbound_limit(&mut self, limit: usize) {
            self.outbound.slot_limit = Some(limit);
        }
        fn flush_outbound_with(&mut self, send: impl FnMut(&UdpDatagram) -> bool) {
            self.outbound.flush_with(send);
        }
        fn is_ingress_saturated(&self) -> bool {
            self.events.data_len() >= self.config.max_pending_events.max(1)
        }
        fn has_pending_outbound(&self) -> bool {
            !self.outbound.packets.is_empty()
        }
    };
}
#[path = "client.rs"]
mod client;
#[path = "handshake_table.rs"]
mod handshake_table;
#[path = "server.rs"]
mod server;
#[path = "session.rs"]
mod session;
pub use client::UdpClientCore;
pub use server::{DeferredAuthHook, UdpServerCore};
use session::{DataPacketOutcome, UdpSessionState, encrypt_small_data_packet};
#[cfg(all(test, feature = "std", not(target_arch = "wasm32")))]
mod queue_tests {
    use super::*;
    use crate::socket::{
        MAX_OUTBOUND_BYTES, MAX_OUTBOUND_DATAGRAMS, outbound_limit, schedule_retry, send_packet,
    };
    use alloc::vec;
    use std::{io, net::SocketAddr};
    fn flush_datagrams(
        queue: &mut OutboundDatagrams,
        mut send: impl FnMut(&[u8], SocketAddr) -> io::Result<usize>,
    ) {
        queue.flush_with(|packet| send_packet(packet, &mut send));
    }
    #[test]
    fn transient_send_errors_preserve_fifo() {
        let peer = UdpPeerAddr::from(SocketAddr::from(([127, 0, 0, 1], 9000)));
        let mut queue = OutboundDatagrams {
            slot_limit: Some(outbound_limit(1200)),
            ..Default::default()
        };
        for id in [1, 2] {
            queue.push_back(UdpDatagram {
                peer,
                payload: vec![id],
            });
        }
        for kind in [io::ErrorKind::Interrupted, io::ErrorKind::WouldBlock] {
            flush_datagrams(&mut queue, |_, _| Err(kind.into()));
            assert_eq!(queue.packets.len(), 2);
        }
        let mut sent = Vec::new();
        flush_datagrams(&mut queue, |bytes, _| {
            sent.extend_from_slice(bytes);
            Ok(bytes.len())
        });
        assert_eq!(sent, [1, 2]);
        assert!(queue.packets.is_empty());
    }

    #[test]
    fn persistent_would_block_bounds_ciphertext_and_schedules_retry() {
        let peer = UdpPeerAddr::from(SocketAddr::from(([127, 0, 0, 1], 9000)));
        for mtu in [1200, 65507] {
            let mut queue = OutboundDatagrams {
                slot_limit: Some(outbound_limit(mtu)),
                ..Default::default()
            };
            for _ in 0..MAX_OUTBOUND_DATAGRAMS + 10 {
                queue.push_back(UdpDatagram {
                    peer,
                    payload: vec![0; mtu],
                });
                flush_datagrams(&mut queue, |_, _| Err(io::ErrorKind::WouldBlock.into()));
                assert!(queue.blocked);
            }
            let mut outcome = PollOutcome::default();
            schedule_retry(!queue.packets.is_empty(), Timestamp::ZERO, &mut outcome);
            assert!(outcome.has_pending_work && outcome.next_wakeup.is_some());
            assert!(queue.packets.len() <= MAX_OUTBOUND_DATAGRAMS);
            assert!(
                queue
                    .packets
                    .iter()
                    .map(|p| p.payload.capacity())
                    .sum::<usize>()
                    <= MAX_OUTBOUND_BYTES
            );
            flush_datagrams(&mut queue, |bytes, _| Ok(bytes.len()));
            assert!(!queue.blocked && queue.packets.is_empty());
            let mut outcome = PollOutcome::default();
            schedule_retry(!queue.packets.is_empty(), Timestamp::ZERO, &mut outcome);
            assert!(!outcome.has_pending_work && outcome.next_wakeup.is_none());
        }
    }
}
