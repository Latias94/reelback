//! `#![no_std]` Sans-IO authenticated UDP server ([`UdpServerCore`]) and client
//! ([`UdpClientCore`]) implementing [`reelback_core::TransportDriver`].

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use reelback_core::ReassemblyBudget;
use reelback_core::{
    AuthHook, BulkCapability, DisconnectReason, Lane, LaneTelemetry, OutboundMessage,
    PayloadLimits, PeerId, PollBudget, PollOutcome, RejectedMessage, ReliabilityOwner,
    RttEstimator, SendError, SessionId, SessionIdAllocator, Timestamp, TransportCapabilities,
    TransportDriver, TransportEvent, TransportTelemetry, UnreliableCapability,
    drain_session_fenced_events,
};

use crate::cc::{CongestionConfig, UdpCongestionControl};
use crate::crypto::{
    CookieSecret, Direction, HandshakeKeys, ReplayWindow, SaltGenerator, SessionKeys, UdpPsk,
    ratchet_client_nonce,
};
use crate::reliable::{
    IncomingChunk, MIN_PMTU_PAYLOAD, ReliableLaneConfig, ReliableLaneState, TxChunkBudget,
    max_refragmentable_message_bytes,
};
use crate::wire::{
    AEAD_TAG_BYTES, CLIENT_CONNECT_HEADER_BYTES, CookieChallenge, DATA_HEADER_BYTES,
    DATA_OVERHEAD_BYTES, INNER_AUTH_ACCEPT_BYTES, INNER_AUTH_REJECT_BYTES, INNER_DISCONNECT_BYTES,
    INNER_FAST_HEADER_BYTES, INNER_HANDSHAKE_CONFIRM_BYTES, INNER_PING_PONG_BYTES,
    INNER_RELIABLE_ACK_BYTES, InnerFrame, MAX_AUTH_PAYLOAD_BYTES, NONCE_ENTROPY_BYTES,
    SERVER_ACCEPT_HEADER_BYTES, TAG_CLIENT_CONNECT, TAG_CLIENT_HELLO, TAG_COOKIE_CHALLENGE,
    TAG_DATA, TAG_SERVER_ACCEPT, UdpPeerAddr, UdpTransportParams, WireError, decode_client_connect,
    decode_client_hello, decode_cookie_challenge, decode_inner_frames_bounded, encode_client_hello,
    encode_cookie_challenge, encode_inner_frame, read_array, read_u64_le,
};

const CODE_SERVER_FULL: u16 = 503;
const MAX_CONNECT_RETRIES_BEFORE_HELLO: u8 = 2;
const MAX_CONFIRMING_RETRIES_BEFORE_HELLO: u8 = 8;
/// Maximum simultaneous half-open or cached-rejected pending handshakes per remote address so
/// one misbehaving client cannot evict legitimate peers from the global pending table.
const MAX_PENDING_PER_ADDR: usize = 2;
/// Maximum simultaneous pending handshakes across all ephemeral ports of a single host IP so
/// a rogue host possessing a shared room PSK cannot exhaust the global pending table.
const MAX_PENDING_PER_IP: usize = 16;

/// Configuration governing [`UdpServerCore`], [`UdpClientCore`], and socket drivers.
#[derive(Debug, Clone)]
pub struct UdpConfig {
    /// Maximum encrypted UDP datagram payload size on the wire (default `1200` bytes).
    pub max_datagram_bytes: usize,
    /// Maximum single reliable message size across Lanes 1 & 2 (default `256 KiB`).
    ///
    /// Capped at 65,532 minimum-sized chunks to allow re-fragmentation after PMTU changes.
    /// This bounds a single transport frame to preserve DoS & latency isolation. Larger
    /// payloads (such as multi-megabyte `reelback-baryx` `RBBX` checkpoints up to `4 MiB`)
    /// should be chunked across `Lane::ReliableBulk` via `reelback_core::BulkChunkSender` and
    /// reassembled via `reelback_core::BulkReassembler` sized from `PayloadLimits`.
    pub max_reliable_message: usize,
    /// Maximum concurrent authenticated sessions on a server endpoint.
    pub max_sessions: usize,
    /// Maximum simultaneous pending handshakes across all ephemeral ports of a single host IP
    /// (default `16`). Prevents one host possessing a shared room PSK from exhausting the server
    /// pending table, while allowing LAN / CGNAT / loopback deployments to raise the burst cap.
    pub max_pending_per_ip: usize,
    /// Maximum queued outbound Fast messages per session. Zero disables Fast sends.
    pub max_fast_queued_messages: usize,
    /// Maximum queued outbound `Lane::UnreliableFast` bytes per session.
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
    /// Reliable ARQ parameters shared by `Lane::ReliableBulk` and `Lane::ReliableOrdered`.
    pub reliable: ReliableLaneConfig,
    /// Congestion control, GNS token-bucket pacing, and blackhole path-MTU fallback settings.
    pub congestion: CongestionConfig,
    /// Maximum frames per datagram negotiated with the peer.
    pub max_messages_per_packet: u16,
    /// Bulk reassembly memory limits.
    pub reassembly_budget: ReassemblyBudget,
    /// Maximum UDP datagrams drained from the OS socket per `poll()` call in `std` drivers.
    pub max_rx_datagrams_per_poll: usize,
}

impl Default for UdpConfig {
    fn default() -> Self {
        Self {
            max_datagram_bytes: 1200,
            max_reliable_message: 256 * 1024,
            max_sessions: 128,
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
            max_rx_datagrams_per_poll: 256,
        }
    }
}

impl UdpConfig {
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

    fn chunk_payload(&self, wire_bytes: usize) -> usize {
        self.reliable.max_chunk_payload.max(64).min(
            wire_bytes.saturating_sub(
                DATA_OVERHEAD_BYTES + crate::wire::INNER_RELIABLE_CHUNK_HEADER_BYTES,
            ),
        )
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
            preferred_bulk_chunk: self.chunk_payload(usize::from(params.max_datagram_bytes)),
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
            reliability_owner: [
                ReliabilityOwner::None,
                ReliabilityOwner::Software,
                ReliabilityOwner::Software,
            ],
            max_reliable_message: self.params().max_reliable_message as usize,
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
pub(crate) struct OutboundDatagrams {
    pub(crate) packets: VecDeque<UdpDatagram>,
    pub(crate) slot_limit: Option<usize>,
    pub(crate) blocked: bool,
}
impl OutboundDatagrams {
    fn has_space(&self) -> bool {
        self.slot_limit.is_none_or(|cap| self.packets.len() < cap)
    }
    pub(crate) fn push_back(&mut self, packet: UdpDatagram) {
        // Handshake and close packets are retried independently of session payloads.
        if self.has_space() {
            self.packets.push_back(packet);
        }
    }
    pub(crate) fn pop_front(&mut self) -> Option<UdpDatagram> {
        self.packets.pop_front()
    }
    fn drain_all(&mut self) -> Vec<UdpDatagram> {
        self.packets.drain(..).collect()
    }
}

/// Handshake/lifecycle signals extracted while decrypting an authenticated `TAG_DATA` packet.
#[derive(Debug, Default)]
struct DataPacketOutcome {
    remote_disconnect: Option<DisconnectReason>,
    saw_handshake_confirm: bool,
    auth_accept: Option<PeerId>,
    auth_reject: Option<u16>,
}

/// Shared encrypted 3-lane session state used by both server and client endpoints.
struct UdpSessionState {
    session_id: SessionId,
    hs_conn_id: u64,
    remote_addr: UdpPeerAddr,
    peer_id: Option<PeerId>,
    keys: SessionKeys,
    tx_dir: Direction,
    rx_dir: Direction,
    tx_seq: u64,
    replay: ReplayWindow,
    limits: PayloadLimits,
    caps: TransportCapabilities,
    /// Immutable negotiated ceilings. Local path discovery may further reduce TX size.
    params: UdpTransportParams,
    max_tx_plaintext: usize,
    fast_tx: VecDeque<OutboundMessage>,
    fast_tx_bytes: usize,
    bulk: ReliableLaneState,
    ordered: ReliableLaneState,
    rtt: RttEstimator,
    cc: UdpCongestionControl,
    bulk_first: bool,
    fast_first: bool,
    tx_bytes: u64,
    rx_bytes: u64,
    application_drops: u64,
    last_rx_at: Timestamp,
    last_ping_sent_at: Timestamp,
    pending_pong: Option<u64>,
    pending_handshake_confirm: bool,
    pending_auth_accept: Option<PeerId>,
    closed: bool,
    /// Reusable decryption buffer eliminating per-packet heap allocation on `receive_data_packet`.
    rx_scratch: Vec<u8>,
}

impl UdpSessionState {
    #[allow(clippy::too_many_arguments)]
    fn new(
        session_id: SessionId,
        hs_conn_id: u64,
        remote_addr: UdpPeerAddr,
        peer_id: Option<PeerId>,
        keys: SessionKeys,
        tx_dir: Direction,
        rx_dir: Direction,
        config: &UdpConfig,
        params: UdpTransportParams,
        now: Timestamp,
    ) -> Self {
        let max_tx_plaintext = usize::from(params.max_datagram_bytes) - DATA_OVERHEAD_BYTES;
        let limits = config.limits_for(params);
        let mut reliable_cfg = config.reliable;
        reliable_cfg.max_chunk_payload = limits.preferred_bulk_chunk;
        let mut caps = config.capabilities();
        caps.max_reliable_message = limits.max_reliable_message;
        let bulk = ReliableLaneState::new(
            Lane::ReliableBulk,
            false,
            reliable_cfg,
            limits.max_reliable_message,
            config.reassembly_budget,
        );
        let ordered = ReliableLaneState::new(
            Lane::ReliableOrdered,
            true,
            reliable_cfg,
            limits.max_reliable_message,
            config.reassembly_budget,
        );
        Self {
            session_id,
            hs_conn_id,
            remote_addr,
            peer_id,
            keys,
            tx_dir,
            rx_dir,
            tx_seq: 1,
            replay: ReplayWindow::new(),
            limits,
            caps,
            params,
            max_tx_plaintext,
            fast_tx: VecDeque::new(),
            fast_tx_bytes: 0,
            bulk,
            ordered,
            rtt: RttEstimator::default(),
            cc: UdpCongestionControl::new(
                config.congestion,
                DATA_OVERHEAD_BYTES.saturating_add(max_tx_plaintext),
                now,
            ),
            bulk_first: false,
            fast_first: true,
            tx_bytes: 0,
            rx_bytes: 0,
            application_drops: 0,
            last_rx_at: now,
            last_ping_sent_at: now,
            pending_pong: None,
            pending_handshake_confirm: false,
            pending_auth_accept: None,
            closed: false,
            rx_scratch: Vec::with_capacity(max_tx_plaintext),
        }
    }

    fn apply_blackhole_mtu_shrink(
        &mut self,
        new_wire_datagram_bytes: usize,
        out_events: &mut VecDeque<TransportEvent>,
    ) -> bool {
        let new_pt = new_wire_datagram_bytes
            .saturating_sub(DATA_OVERHEAD_BYTES)
            .max(crate::wire::INNER_RELIABLE_CHUNK_HEADER_BYTES + 64);
        if new_pt >= self.max_tx_plaintext {
            return false;
        }
        let new_unrel = new_pt.saturating_sub(INNER_FAST_HEADER_BYTES);
        let new_chunk = new_pt
            .saturating_sub(crate::wire::INNER_RELIABLE_CHUNK_HEADER_BYTES)
            .max(64);
        // Atomic pre-validation across both lanes before mutating MTU, CC, limits, or queues.
        if !self.bulk.can_refragment_for_max_chunk_payload(new_chunk)
            || !self.ordered.can_refragment_for_max_chunk_payload(new_chunk)
        {
            return false;
        }
        self.max_tx_plaintext = new_pt;
        self.cc
            .set_max_datagram_bytes(DATA_OVERHEAD_BYTES.saturating_add(new_pt));
        self.bulk.refragment_for_max_chunk_payload(new_chunk);
        self.ordered.refragment_for_max_chunk_payload(new_chunk);
        self.limits.max_unreliable_payload = self.limits.max_unreliable_payload.min(new_unrel);
        self.limits.preferred_bulk_chunk = self.limits.preferred_bulk_chunk.min(new_chunk);
        // The negotiated message ceiling already fits the minimum path payload.
        self.limits.revision = self.limits.revision.saturating_add(1);

        // Prune any already-queued Lane 0 datagrams that now exceed the narrowed MTU so
        // `fast_tx` can never wedge or spin `next_wakeup()`.
        let max_fast = self.limits.max_unreliable_payload;
        let mut retained = VecDeque::with_capacity(self.fast_tx.len());
        while let Some(msg) = self.fast_tx.pop_front() {
            if msg.payload.len() > max_fast {
                self.fast_tx_bytes = self.fast_tx_bytes.saturating_sub(msg.payload.len());
                self.application_drops = self.application_drops.saturating_add(1);
            } else {
                retained.push_back(msg);
            }
        }
        self.fast_tx = retained;

        out_events.push_back(TransportEvent::PayloadLimitsChanged {
            session: self.session_id,
            limits: self.limits,
        });
        true
    }

    #[inline]
    fn has_reliable_backlog(&self) -> bool {
        self.ordered.has_backlog() || self.bulk.has_backlog()
    }

    #[inline]
    fn cwnd_budget(&self) -> (usize, bool) {
        let cwnd = self.cc.cwnd_bytes(self.rtt.srtt_us());
        let total_unacked = self
            .ordered
            .unacked_bytes()
            .saturating_add(self.bulk.unacked_bytes());
        (cwnd.saturating_sub(total_unacked), total_unacked == 0)
    }

    #[inline]
    fn has_reliable_tx_work(&self, now: Timestamp) -> bool {
        let (cwnd_rem, allow_min) = self.cwnd_budget();
        self.ordered
            .next_tx_wakeup(now, cwnd_rem, allow_min, self.max_tx_plaintext)
            .is_some_and(|t| t <= now)
            || self
                .bulk
                .next_tx_wakeup(now, cwnd_rem, allow_min, self.max_tx_plaintext)
                .is_some_and(|t| t <= now)
    }

    fn try_send(
        &mut self,
        message: OutboundMessage,
        config: &UdpConfig,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        if self.closed || self.tx_seq == u64::MAX {
            return Err(RejectedMessage {
                message,
                error: SendError::Closed,
            });
        }
        match message.lane {
            Lane::UnreliableFast => {
                let len = message.payload.len();
                if config.max_fast_queued_messages == 0 {
                    return Err(RejectedMessage {
                        message,
                        error: SendError::UnsupportedLane,
                    });
                }
                if len > self.limits.max_unreliable_payload {
                    return Err(RejectedMessage {
                        message,
                        error: SendError::TooLarge {
                            actual: len,
                            maximum: self.limits.max_unreliable_payload,
                        },
                    });
                }
                if message.is_expired(now) {
                    self.application_drops = self.application_drops.saturating_add(1);
                    return Ok(());
                }
                if self.fast_tx.len() >= config.max_fast_queued_messages
                    || self.fast_tx_bytes.saturating_add(len) > config.max_fast_queued_bytes
                {
                    return Err(RejectedMessage {
                        message,
                        error: SendError::WouldBlock,
                    });
                }
                self.fast_tx_bytes = self.fast_tx_bytes.saturating_add(len);
                self.fast_tx.push_back(message);
                Ok(())
            }
            Lane::ReliableBulk => self.bulk.enqueue(message),
            Lane::ReliableOrdered => self.ordered.enqueue(message),
        }
    }

    /// Decrypts a `TAG_DATA` packet into `self.rx_scratch` with pre-AEAD size & replay gating.
    fn decrypt_into_scratch(
        &mut self,
        from: UdpPeerAddr,
        data: &[u8],
        config: &UdpConfig,
    ) -> Option<u64> {
        if self.closed {
            return None;
        }
        if !config.allow_address_migration && from != self.remote_addr {
            return None;
        }
        if data.len() < DATA_OVERHEAD_BYTES
            || data.len() > usize::from(self.params.max_datagram_bytes)
        {
            return None;
        }
        let seq = read_u64_le(data, 9).ok()?;
        if !self.replay.check(seq) {
            return None;
        }

        let ct_end = data.len() - AEAD_TAG_BYTES;
        let aad = data.get(..DATA_HEADER_BYTES)?;
        let ciphertext = data.get(DATA_HEADER_BYTES..ct_end)?;
        let tag = read_array::<AEAD_TAG_BYTES>(data, ct_end).ok()?;

        self.rx_scratch.clear();
        self.rx_scratch.extend_from_slice(ciphertext);
        if self
            .keys
            .decrypt_in_place_detached(self.rx_dir, seq, aad, &mut self.rx_scratch, &tag)
            .is_err()
        {
            self.rx_scratch.clear();
            return None;
        }
        Some(seq)
    }

    /// Processes an incoming `TAG_DATA` packet on an established session.
    fn receive_data_packet(
        &mut self,
        from: UdpPeerAddr,
        data: &[u8],
        now: Timestamp,
        config: &UdpConfig,
        out_events: &mut VecDeque<TransportEvent>,
    ) -> DataPacketOutcome {
        let mut outcome = DataPacketOutcome::default();
        let Some(seq) = self.decrypt_into_scratch(from, data, config) else {
            return outcome;
        };

        let prev_highest = self.replay.highest_seq();
        let Ok(_) = self.replay.accept(seq) else {
            return outcome;
        };
        if config.allow_address_migration && seq > prev_highest {
            self.remote_addr = from;
        }
        self.last_rx_at = now;
        self.cc.on_packet_received(now, data.len());

        let plaintext = core::mem::take(&mut self.rx_scratch);
        let mut frames = Vec::new();
        if decode_inner_frames_bounded(
            &plaintext,
            usize::from(self.params.max_messages_per_packet),
            &mut frames,
        )
        .is_ok()
        {
            self.process_decoded_frames(&frames, now, out_events, &mut outcome);
        }
        self.rx_scratch = plaintext;
        outcome
    }

    /// Processes an incoming `TAG_DATA` packet while the client is still in `ClientPhase::Confirming`.
    ///
    /// Ignores early reordered application packets without advancing `self.replay` or buffering
    /// unbounded early events, guaranteeing a delayed `seq = 1 AuthAccept` is never evicted by the
    /// 64-packet anti-replay window.
    fn receive_confirming_packet(
        &mut self,
        from: UdpPeerAddr,
        data: &[u8],
        now: Timestamp,
        config: &UdpConfig,
        out_post_connect_events: &mut VecDeque<TransportEvent>,
    ) -> DataPacketOutcome {
        let mut outcome = DataPacketOutcome::default();
        let Some(seq) = self.decrypt_into_scratch(from, data, config) else {
            return outcome;
        };

        let plaintext = core::mem::take(&mut self.rx_scratch);
        let mut frames = Vec::new();
        if decode_inner_frames_bounded(
            &plaintext,
            usize::from(self.params.max_messages_per_packet),
            &mut frames,
        )
        .is_ok()
        {
            for &frame in &frames {
                match frame {
                    InnerFrame::AuthAccept { peer_id, params } if params == self.params => {
                        outcome.auth_accept = Some(PeerId(peer_id));
                    }
                    InnerFrame::AuthReject(code) => {
                        outcome.auth_reject = Some(code);
                    }
                    InnerFrame::Disconnect(code) => {
                        outcome.remote_disconnect = Some(DisconnectReason::RemoteClose(code));
                    }
                    _ => {}
                }
            }

            if outcome.auth_accept.is_some()
                && outcome.auth_reject.is_none()
                && self.replay.accept(seq).is_ok()
            {
                if config.allow_address_migration {
                    self.remote_addr = from;
                }
                self.last_rx_at = now;
                self.peer_id = outcome.auth_accept;
                // Process any piggybacked frames in this same `AuthAccept` packet after applying limits.
                self.process_decoded_frames(&frames, now, out_post_connect_events, &mut outcome);
            }
        }
        self.rx_scratch = plaintext;
        outcome
    }

    fn process_decoded_frames(
        &mut self,
        frames: &[InnerFrame<'_>],
        now: Timestamp,
        out_events: &mut VecDeque<TransportEvent>,
        outcome: &mut DataPacketOutcome,
    ) {
        let mut inbound = Vec::new();
        for &frame in frames {
            match frame {
                InnerFrame::FastDatagram(payload) => {
                    inbound.push(reelback_core::InboundMessage {
                        session: self.session_id,
                        lane: Lane::UnreliableFast,
                        received_at: now,
                        payload: payload.to_vec(),
                    });
                }
                InnerFrame::ReliableChunk {
                    lane,
                    chunk_seq,
                    msg_id,
                    part_idx,
                    part_count,
                    declared_total_bytes,
                    data,
                } => {
                    let chunk = IncomingChunk {
                        chunk_seq,
                        msg_id,
                        part_idx,
                        part_count,
                        declared_total_bytes,
                        data,
                    };
                    match lane {
                        Lane::ReliableBulk => {
                            self.bulk
                                .on_chunk(self.session_id, chunk, now, &mut inbound)
                        }
                        Lane::ReliableOrdered => {
                            self.ordered
                                .on_chunk(self.session_id, chunk, now, &mut inbound)
                        }
                        Lane::UnreliableFast => {}
                    }
                }
                InnerFrame::ReliableAck {
                    lane,
                    una,
                    sack_bits,
                    echo_seq,
                } => {
                    let prog = match lane {
                        Lane::ReliableBulk => {
                            self.bulk
                                .on_ack(una, sack_bits, echo_seq, now, &mut self.rtt)
                        }
                        Lane::ReliableOrdered => {
                            self.ordered
                                .on_ack(una, sack_bits, echo_seq, now, &mut self.rtt)
                        }
                        Lane::UnreliableFast => crate::reliable::AckProgress::default(),
                    };
                    if prog.acked_bytes > 0 {
                        self.cc
                            .on_reliable_acked(now, prog.acked_bytes, prog.max_acked_wire_bytes);
                    }
                    if let Some(sample) = prog.rtt_sample_us {
                        self.cc.on_rtt_sample(
                            now,
                            sample,
                            self.rtt.srtt_us().unwrap_or(sample),
                            self.has_reliable_backlog(),
                        );
                    }
                }
                InnerFrame::Ping(ts) => {
                    self.pending_pong = Some(ts);
                }
                InnerFrame::Pong(echo_ts) => {
                    let sample = now.as_micros().saturating_sub(echo_ts);
                    self.rtt.observe(sample);
                    self.cc.on_rtt_sample(
                        now,
                        sample,
                        self.rtt.srtt_us().unwrap_or(sample),
                        self.has_reliable_backlog(),
                    );
                }
                InnerFrame::Disconnect(code) => {
                    outcome.remote_disconnect = Some(DisconnectReason::RemoteClose(code));
                }
                InnerFrame::HandshakeConfirm => {
                    if self.rx_dir == Direction::ClientToServer {
                        outcome.saw_handshake_confirm = true;
                    }
                }
                InnerFrame::AuthAccept { peer_id, params } => {
                    if params == self.params && self.rx_dir == Direction::ServerToClient {
                        outcome.auth_accept = Some(PeerId(peer_id));
                    }
                }
                InnerFrame::AuthReject(code) => {
                    // Only a server can reject an identity. A client can only close its session.
                    if self.rx_dir == Direction::ServerToClient {
                        outcome.auth_reject = Some(code);
                    } else {
                        outcome.remote_disconnect = Some(DisconnectReason::RemoteClose(code));
                    }
                }
                InnerFrame::ReliableSkip { lane, chunk_seq } => match lane {
                    Lane::ReliableBulk => self.bulk.on_skip(chunk_seq, now),
                    Lane::ReliableOrdered => self.ordered.on_skip(chunk_seq, now),
                    Lane::UnreliableFast => {}
                },
            }
        }

        for msg in inbound {
            self.rx_bytes = self.rx_bytes.saturating_add(msg.payload.len() as u64);
            out_events.push_back(TransportEvent::Message(msg));
        }

        if let Some(code) = outcome.auth_reject {
            outcome.remote_disconnect = Some(DisconnectReason::AuthRejected(code));
        }
        if outcome.remote_disconnect.is_some() {
            self.closed = true;
            self.bulk.clear_session(self.session_id);
            self.ordered.clear_session(self.session_id);
        }
    }

    fn send_close(&mut self, reason: DisconnectReason, out_datagrams: &mut OutboundDatagrams) {
        let frame = match reason {
            DisconnectReason::AuthRejected(code) if self.tx_dir == Direction::ServerToClient => {
                InnerFrame::AuthReject(code)
            }
            DisconnectReason::AuthRejected(code)
            | DisconnectReason::LocalClose(code)
            | DisconnectReason::RemoteClose(code)
            | DisconnectReason::TransportFault(code) => InnerFrame::Disconnect(code),
            DisconnectReason::TimedOut => InnerFrame::Disconnect(0),
        };
        // Close is unacknowledged. Give each copy its own packet sequence before retiring the session.
        for _ in 0..3 {
            let mut pkt = Vec::with_capacity(DATA_OVERHEAD_BYTES + INNER_DISCONNECT_BYTES);
            pkt.resize(DATA_HEADER_BYTES, 0);
            let _ = encode_inner_frame(&frame, &mut pkt);
            self.finalize_and_emit_packet(pkt, out_datagrams);
        }
    }

    fn flush(
        &mut self,
        now: Timestamp,
        config: &UdpConfig,
        out_datagrams: &mut OutboundDatagrams,
        out_events: &mut VecDeque<TransportEvent>,
    ) {
        let max_packets = config.max_packets_per_flush.max(1);
        let max_frames = usize::from(self.params.max_messages_per_packet);
        let mut packets_emitted = 0usize;

        if self.closed {
            return;
        }

        self.cc
            .accumulate_tokens(now, self.has_reliable_tx_work(now));

        // Reserve ciphertext space before taking ACKs, fast frames or ARQ chunks.
        while !out_datagrams.blocked && out_datagrams.has_space() && packets_emitted < max_packets {
            let max_pt = self.max_tx_plaintext;
            // Single-buffer TX construction: reserve header prefix at `0..DATA_HEADER_BYTES`,
            // encode frames directly after offset 17, encrypt in-place, and append 16B tag.
            let mut pkt = Vec::with_capacity(DATA_OVERHEAD_BYTES + max_pt);
            pkt.resize(DATA_HEADER_BYTES, 0);
            let mut frame_count = 0usize;
            let pt_len = |buf: &Vec<u8>| buf.len().saturating_sub(DATA_HEADER_BYTES);

            // 1. Handshake confirmation / approval & keepalive control frames (always unpaced).
            if self.pending_handshake_confirm
                && frame_count < max_frames
                && pt_len(&pkt) + INNER_HANDSHAKE_CONFIRM_BYTES <= max_pt
            {
                let _ = encode_inner_frame(&InnerFrame::HandshakeConfirm, &mut pkt);
                self.pending_handshake_confirm = false;
                frame_count += 1;
            }
            if let Some(pid) = self.pending_auth_accept
                && frame_count < max_frames
                && pt_len(&pkt) + INNER_AUTH_ACCEPT_BYTES <= max_pt
            {
                let _ = encode_inner_frame(
                    &InnerFrame::AuthAccept {
                        peer_id: pid.0,
                        params: self.params,
                    },
                    &mut pkt,
                );
                self.pending_auth_accept = None;
                frame_count += 1;
            }
            if let Some(pong_ts) = self.pending_pong
                && frame_count < max_frames
                && pt_len(&pkt) + INNER_PING_PONG_BYTES <= max_pt
            {
                let _ = encode_inner_frame(&InnerFrame::Pong(pong_ts), &mut pkt);
                self.pending_pong = None;
                frame_count += 1;
            }
            if config.keepalive_interval_us > 0
                && now.saturating_sub(self.last_ping_sent_at) >= config.keepalive_interval_us
                && frame_count < max_frames
                && pt_len(&pkt) + INNER_PING_PONG_BYTES <= max_pt
            {
                let _ = encode_inner_frame(&InnerFrame::Ping(now.as_micros()), &mut pkt);
                self.last_ping_sent_at = now;
                frame_count += 1;
            }

            if frame_count < max_frames
                && pt_len(&pkt) + INNER_RELIABLE_ACK_BYTES <= max_pt
                && let Some(ack) = self.ordered.take_ack_frame(now, false)
            {
                let _ = encode_inner_frame(&ack, &mut pkt);
                frame_count += 1;
            }
            if frame_count < max_frames
                && pt_len(&pkt) + INNER_RELIABLE_ACK_BYTES <= max_pt
                && let Some(ack) = self.bulk.take_ack_frame(now, false)
            {
                let _ = encode_inner_frame(&ack, &mut pkt);
                frame_count += 1;
            }

            // Alternate priority even for a one-packet flush with full-sized Fast datagrams.
            let mut payload_bytes = 0usize;
            let mut blackhole_shrunk = false;
            let mut emitted = [([0u32; 64], 0usize); 2];
            let paced = self.cc.can_send_paced();
            let fast_first = self.fast_first || !paced;
            for fast in [fast_first, !fast_first] {
                if fast {
                    let before = frame_count;
                    // 2. Lane 0 fast datagrams (never blocked by reliable pacer; drop expired deadlines).
                    while frame_count < max_frames {
                        let Some(front) = self.fast_tx.front() else {
                            break;
                        };
                        if front.is_expired(now) {
                            if let Some(expired) = self.fast_tx.pop_front() {
                                self.fast_tx_bytes =
                                    self.fast_tx_bytes.saturating_sub(expired.payload.len());
                                self.application_drops = self.application_drops.saturating_add(1);
                            }
                            continue;
                        }
                        let needed = INNER_FAST_HEADER_BYTES + front.payload.len();
                        if needed > max_pt {
                            if let Some(oversized) = self.fast_tx.pop_front() {
                                self.fast_tx_bytes =
                                    self.fast_tx_bytes.saturating_sub(oversized.payload.len());
                                self.application_drops = self.application_drops.saturating_add(1);
                            }
                            continue;
                        }
                        if pt_len(&pkt) + needed > max_pt {
                            break;
                        }
                        if let Some(msg) = self.fast_tx.pop_front() {
                            payload_bytes += msg.payload.len();
                            self.fast_tx_bytes =
                                self.fast_tx_bytes.saturating_sub(msg.payload.len());
                            let _ = encode_inner_frame(
                                &InnerFrame::FastDatagram(&msg.payload),
                                &mut pkt,
                            );
                            frame_count += 1;
                        }
                    }

                    if fast_first && paced && frame_count > before && self.has_reliable_tx_work(now)
                    {
                        self.fast_first = false;
                    }
                    continue;
                }
                if !paced {
                    continue;
                }
                let mut first_pick = true;
                for bulk in [self.bulk_first, !self.bulk_first] {
                    let Some((seqs, count)) = emitted.get_mut(usize::from(bulk)) else {
                        continue;
                    };
                    while frame_count < max_frames && *count < seqs.len() {
                        let (cwnd_remaining_bytes, allow_min_progress) = self.cwnd_budget();
                        let saved_len = pkt.len();
                        let lane = if bulk { &self.bulk } else { &self.ordered };
                        let tx = lane.write_tx_chunk_fitting(
                            now,
                            TxChunkBudget {
                                max_bytes: max_pt.saturating_sub(pt_len(&pkt)),
                                cwnd_remaining_bytes,
                                allow_min_progress,
                                // An RTO that could shrink the path must start a fresh packet.
                                allow_rto: frame_count == 0 || !self.cc.next_rto_would_shrink_mtu(),
                            },
                            &mut pkt,
                        );
                        let Some(seq) = tx.emitted_seq else {
                            break;
                        };
                        if let Some(info) = tx.retransmitted
                            && let Some(new_mtu) = self.cc.on_reliable_retransmit(
                                now,
                                self.rtt.srtt_us(),
                                info.is_rto,
                                info.last_tx_wire_bytes,
                                info.first_sent_at,
                            )
                            && self.apply_blackhole_mtu_shrink(new_mtu, out_events)
                        {
                            pkt.truncate(saved_len);
                            blackhole_shrunk = true;
                            break;
                        }
                        let lane = if bulk {
                            &mut self.bulk
                        } else {
                            &mut self.ordered
                        };
                        payload_bytes += lane.commit_tx(tx, now, &self.rtt);
                        if first_pick {
                            self.bulk_first = !bulk;
                            if !fast_first
                                && self.fast_tx.iter().any(|msg| {
                                    !msg.is_expired(now)
                                        && INNER_FAST_HEADER_BYTES + msg.payload.len() <= max_pt
                                })
                            {
                                self.fast_first = true;
                            }
                            first_pick = false;
                        }
                        if let Some(slot) = seqs.get_mut(*count) {
                            *slot = seq;
                            *count += 1;
                        }
                        frame_count += 1;
                    }
                    if blackhole_shrunk {
                        break;
                    }
                }
                if blackhole_shrunk {
                    break;
                }
            }

            if frame_count == 0 {
                if blackhole_shrunk {
                    continue;
                }
                break;
            }

            // Piggyback any pending delayed ACKs onto this outgoing packet for free!
            let active_max_pt = self.max_tx_plaintext;
            if frame_count < max_frames
                && pt_len(&pkt) + INNER_RELIABLE_ACK_BYTES <= active_max_pt
                && let Some(ack) = self.ordered.take_ack_frame(now, true)
            {
                let _ = encode_inner_frame(&ack, &mut pkt);
                frame_count += 1;
            }
            if frame_count < max_frames
                && pt_len(&pkt) + INNER_RELIABLE_ACK_BYTES <= active_max_pt
                && let Some(ack) = self.bulk.take_ack_frame(now, true)
            {
                let _ = encode_inner_frame(&ack, &mut pkt);
            }

            let Some(wire_len) = self.finalize_and_emit_packet(pkt, out_datagrams) else {
                self.closed = true;
                break;
            };
            self.tx_bytes = self.tx_bytes.saturating_add(payload_bytes as u64);
            if emitted.iter().any(|(_, count)| *count > 0) {
                self.cc.on_paced_packet_sent(now, wire_len);
            } else {
                self.cc.record_wire_bytes(now, wire_len);
            }
            for (lane, (seqs, count)) in
                [&mut self.ordered, &mut self.bulk].into_iter().zip(emitted)
            {
                lane.record_tx_packet_wire_bytes(seqs.get(..count).unwrap_or_default(), wire_len);
            }
            packets_emitted += 1;
        }
    }

    fn finalize_and_emit_packet(
        &mut self,
        mut packet: Vec<u8>,
        out_datagrams: &mut OutboundDatagrams,
    ) -> Option<usize> {
        if !out_datagrams.has_space() || self.tx_seq == u64::MAX || packet.len() < DATA_HEADER_BYTES
        {
            return None;
        }
        let seq = self.tx_seq;
        self.tx_seq = self.tx_seq.saturating_add(1);

        let aad = build_data_aad(self.keys.conn_id(), seq);
        if let Some(hdr) = packet.get_mut(..DATA_HEADER_BYTES) {
            hdr.copy_from_slice(&aad);
        }
        let plaintext = packet.get_mut(DATA_HEADER_BYTES..)?;
        let tag = self
            .keys
            .encrypt_in_place_detached(self.tx_dir, seq, &aad, plaintext)
            .ok()?;
        packet.extend_from_slice(&tag);
        let wire_len = packet.len();

        out_datagrams.push_back(UdpDatagram {
            peer: self.remote_addr,
            payload: packet,
        });
        Some(wire_len)
    }

    fn next_wakeup(&self, now: Timestamp, config: &UdpConfig) -> Option<Timestamp> {
        if self.closed {
            return None;
        }
        let mut earliest: Option<Timestamp> = None;
        let mut consider = |ts: Timestamp| {
            earliest = Some(match earliest {
                Some(cur) if cur < ts => cur,
                _ => ts,
            });
        };
        if !self.fast_tx.is_empty()
            || self.pending_pong.is_some()
            || self.pending_handshake_confirm
            || self.pending_auth_accept.is_some()
        {
            consider(now);
        }
        if let Some(ts) = self.ordered.next_ack_wakeup(now) {
            consider(ts);
        }
        if let Some(ts) = self.bulk.next_ack_wakeup(now) {
            consider(ts);
        }
        let pace_wake = self.cc.next_pacing_wakeup(now);
        let (cwnd_rem, allow_min) = self.cwnd_budget();
        for tx_ts in [
            self.ordered
                .next_tx_wakeup(now, cwnd_rem, allow_min, self.max_tx_plaintext),
            self.bulk
                .next_tx_wakeup(now, cwnd_rem, allow_min, self.max_tx_plaintext),
        ]
        .into_iter()
        .flatten()
        {
            // Spin-free pacing: if reliable TX is ready now but token bucket is negative, schedule
            // the exact microsecond wakeup when tokens refill.
            if tx_ts <= now {
                if let Some(pw) = pace_wake {
                    consider(pw);
                } else {
                    consider(now);
                }
            } else {
                consider(tx_ts);
            }
        }
        if config.keepalive_interval_us > 0 {
            consider(
                self.last_ping_sent_at
                    .saturating_add_micros(config.keepalive_interval_us),
            );
        }
        if config.idle_timeout_us > 0 {
            consider(
                self.last_rx_at
                    .saturating_add_micros(config.idle_timeout_us),
            );
        }
        earliest
    }

    fn telemetry(&self, now: Timestamp) -> TransportTelemetry {
        TransportTelemetry {
            sampled_at: now,
            smoothed_rtt_us: self.rtt.srtt_us(),
            jitter_us: self.rtt.jitter_us(),
            packet_loss_ppm: None,
            max_consecutive_lost_run: self.replay.longest_gap(),
            tx_bytes: self.tx_bytes,
            rx_bytes: self.rx_bytes,
            application_drops: self.application_drops,
            estimated_bandwidth_bps: self.cc.estimated_bandwidth_bps(),
            acked_bandwidth_bps: self.cc.acked_bandwidth_bps(now),
            queue_delay_us: self.cc.queue_delay_us(),
            lanes: [
                LaneTelemetry {
                    queued_messages: self.fast_tx.len(),
                    queued_bytes: self.fast_tx_bytes,
                    unacked_bytes: None,
                    software_retransmits: 0,
                },
                self.bulk.telemetry(),
                self.ordered.telemetry(),
            ],
        }
    }
}

#[inline]
fn build_data_aad(conn_id: u64, seq: u64) -> [u8; DATA_HEADER_BYTES] {
    let mut aad = [0u8; DATA_HEADER_BYTES];
    if let Some(t) = aad.first_mut() {
        *t = TAG_DATA;
    }
    if let Some(cid) = aad.get_mut(1..9) {
        cid.copy_from_slice(&conn_id.to_le_bytes());
    }
    if let Some(sq) = aad.get_mut(9..17) {
        sq.copy_from_slice(&seq.to_le_bytes());
    }
    aad
}

fn encrypt_small_data_packet(
    keys: &SessionKeys,
    dir: Direction,
    seq: u64,
    plaintext: &mut [u8],
) -> Option<Vec<u8>> {
    let aad = build_data_aad(keys.conn_id(), seq);
    let tag = keys
        .encrypt_in_place_detached(dir, seq, &aad, plaintext)
        .ok()?;
    let mut packet = Vec::with_capacity(DATA_HEADER_BYTES + plaintext.len() + AEAD_TAG_BYTES);
    packet.extend_from_slice(&aad);
    packet.extend_from_slice(plaintext);
    packet.extend_from_slice(&tag);
    Some(packet)
}

/// Half-open server handshake awaiting the client's 3-way `HandshakeConfirm` under fresh data keys.
struct PendingAccept {
    params: UdpTransportParams,
    hs_conn_id: u64,
    remote_addr: UdpPeerAddr,
    client_nonce: [u8; NONCE_ENTROPY_BYTES],
    data_keys: SessionKeys,
    auth_payload: Vec<u8>,
    accept_packet: Vec<u8>,
    created_at: Timestamp,
}

struct RejectedPending {
    remote_addr: UdpPeerAddr,
    data_keys: SessionKeys,
    reject_packet: Vec<u8>,
    created_at: Timestamp,
}

enum PendingEntry {
    AwaitingConfirm(Box<PendingAccept>),
    /// Brief cached rejection so a lost `AuthReject` UDP packet can be resent verbatim on retried
    /// authenticated `HandshakeConfirm` without re-invoking `AuthHook` or reusing a nonce.
    Rejected(Box<RejectedPending>),
}

impl PendingEntry {
    fn remote_addr(&self) -> UdpPeerAddr {
        match self {
            Self::AwaitingConfirm(p) => p.remote_addr,
            Self::Rejected(r) => r.remote_addr,
        }
    }

    fn created_at(&self) -> Timestamp {
        match self {
            Self::AwaitingConfirm(p) => p.created_at,
            Self::Rejected(r) => r.created_at,
        }
    }

    fn hs_conn_id(&self) -> Option<u64> {
        match self {
            Self::AwaitingConfirm(p) => Some(p.hs_conn_id),
            Self::Rejected(_) => None,
        }
    }
}

/// Pure `#![no_std]` Sans-IO authenticated UDP server implementing [`TransportDriver`].
pub struct UdpServerCore<A: AuthHook> {
    psk: UdpPsk,
    cookie_secret: CookieSecret,
    salt_gen: SaltGenerator,
    auth_hook: A,
    config: UdpConfig,
    id_alloc: SessionIdAllocator,
    sessions: BTreeMap<SessionId, UdpSessionState>,
    conn_id_to_session: BTreeMap<u64, SessionId>,
    active_hs_ids: BTreeMap<u64, SessionId>,
    pending_accepts: BTreeMap<u64, PendingEntry>,
    hs_to_pending: BTreeMap<u64, u64>,
    events: VecDeque<TransportEvent>,
    pub(crate) outbound: OutboundDatagrams,
    rx_scratch: Vec<u8>,
    last_now: Timestamp,
}

impl<A: AuthHook> UdpServerCore<A> {
    /// Creates a new Sans-IO UDP server core from a shared `psk` and 32-byte `cookie_seed`.
    #[must_use]
    pub fn new(
        psk: UdpPsk,
        cookie_seed: [u8; 32],
        auth_hook: A,
        config: UdpConfig,
        now: Timestamp,
    ) -> Self {
        let rx_cap = config.max_plaintext_bytes();
        Self {
            psk,
            cookie_secret: CookieSecret::new(cookie_seed, now.as_micros()),
            salt_gen: SaltGenerator::new(cookie_seed),
            auth_hook,
            config,
            id_alloc: SessionIdAllocator::new(),
            sessions: BTreeMap::new(),
            conn_id_to_session: BTreeMap::new(),
            active_hs_ids: BTreeMap::new(),
            pending_accepts: BTreeMap::new(),
            hs_to_pending: BTreeMap::new(),
            events: VecDeque::new(),
            outbound: OutboundDatagrams::default(),
            rx_scratch: Vec::with_capacity(rx_cap),
            last_now: now,
        }
    }

    /// Number of currently authenticated active sessions (0 prior to valid 3-way confirmation).
    #[inline]
    #[must_use]
    pub fn active_session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Number of half-open handshakes awaiting 3-way `HandshakeConfirm` (excludes cached rejects).
    #[inline]
    #[must_use]
    pub fn pending_handshake_count(&self) -> usize {
        self.pending_accepts
            .values()
            .filter(|e| matches!(e, PendingEntry::AwaitingConfirm(_)))
            .count()
    }

    /// Current stateless cookie epoch (useful for tests & observability).
    #[inline]
    #[must_use]
    pub const fn cookie_epoch(&self) -> u64 {
        self.cookie_secret.epoch()
    }

    /// Feeds one received UDP datagram into the Sans-IO server state machine.
    pub fn receive_datagram(&mut self, from: UdpPeerAddr, data: &[u8], now: Timestamp) {
        self.last_now = now;
        self.cookie_secret
            .maybe_rotate(now.as_micros(), self.config.cookie_rotation_us);
        self.prune_pending_accepts(now);

        let Some(&tag) = data.first() else {
            return;
        };
        match tag {
            TAG_CLIENT_HELLO => self.handle_client_hello(from, data),
            TAG_CLIENT_CONNECT => self.handle_client_connect(from, data, now),
            TAG_DATA => self.handle_data(from, data, now),
            _ => {}
        }
    }

    /// Pops the next queued outbound UDP datagram.
    pub fn pop_outbound(&mut self) -> Option<UdpDatagram> {
        self.outbound.pop_front()
    }

    /// Drains all queued outbound UDP datagrams.
    pub fn drain_outbound(&mut self) -> Vec<UdpDatagram> {
        self.outbound.drain_all()
    }

    fn handle_client_hello(&mut self, from: UdpPeerAddr, data: &[u8]) {
        let Ok(client_nonce) = decode_client_hello(data) else {
            return;
        };
        let cookie_nonce = self.cookie_secret.derive_server_nonce(from, &client_nonce);
        let cookie = self
            .cookie_secret
            .compute_current(from, &client_nonce, &cookie_nonce);
        let challenge = encode_cookie_challenge(
            self.cookie_secret.epoch(),
            &client_nonce,
            &cookie_nonce,
            &cookie,
        );
        self.outbound.push_back(UdpDatagram {
            peer: from,
            payload: challenge,
        });
    }

    fn handle_client_connect(&mut self, from: UdpPeerAddr, data: &[u8], now: Timestamp) {
        let Ok(view) = decode_client_connect(data) else {
            return;
        };
        if !self.cookie_secret.verify(
            view.epoch,
            from,
            &view.client_nonce,
            &view.server_nonce,
            &view.cookie,
        ) {
            return;
        }

        let hs_keys = HandshakeKeys::derive(
            &self.psk,
            view.epoch,
            &view.client_nonce,
            &view.server_nonce,
            &view.cookie,
        );
        self.rx_scratch.clear();
        self.rx_scratch.extend_from_slice(view.ciphertext);
        if hs_keys
            .decrypt_client_connect(view.aad, &mut self.rx_scratch, &view.tag)
            .is_err()
        {
            self.rx_scratch.clear();
            return;
        }
        let auth_payload = self.rx_scratch.clone();
        self.rx_scratch.clear();

        if self.active_hs_ids.contains_key(&hs_keys.hs_conn_id()) {
            return;
        }

        // Idempotent retry if `ServerAccept` was lost in transit.
        if let Some(&data_cid) = self.hs_to_pending.get(&hs_keys.hs_conn_id()) {
            if let Some(PendingEntry::AwaitingConfirm(existing)) =
                self.pending_accepts.get(&data_cid)
                && existing.remote_addr == from
                && existing.client_nonce == view.client_nonce
            {
                self.outbound.push_back(UdpDatagram {
                    peer: from,
                    payload: existing.accept_packet.clone(),
                });
            }
            return;
        }

        // Per-address and per-host pending caps: evict only this same address's or host IP's
        // oldest entry so one peer (even across ephemeral ports) cannot starve innocent peers.
        let max_pending = self.config.max_sessions.max(64);
        let max_per_ip = self
            .config
            .max_pending_per_ip
            .clamp(MAX_PENDING_PER_ADDR, max_pending);
        let mut same_addr_count = 0usize;
        let mut oldest_for_addr: Option<(u64, Option<u64>, Timestamp)> = None;
        let mut same_host_count = 0usize;
        let mut oldest_for_host: Option<(u64, Option<u64>, Timestamp)> = None;
        for (&cid, entry) in &self.pending_accepts {
            let entry_addr = entry.remote_addr();
            let ts = entry.created_at();
            if entry_addr == from {
                same_addr_count += 1;
                if oldest_for_addr.is_none_or(|(_, _, cur)| ts < cur) {
                    oldest_for_addr = Some((cid, entry.hs_conn_id(), ts));
                }
            }
            if entry_addr.same_host(&from) {
                same_host_count += 1;
                if oldest_for_host.is_none_or(|(_, _, cur)| ts < cur) {
                    oldest_for_host = Some((cid, entry.hs_conn_id(), ts));
                }
            }
        }
        if same_addr_count >= MAX_PENDING_PER_ADDR
            && let Some((old_cid, old_hs, _)) = oldest_for_addr
        {
            self.pending_accepts.remove(&old_cid);
            if let Some(hs) = old_hs {
                self.hs_to_pending.remove(&hs);
            }
            same_host_count = same_host_count.saturating_sub(1);
        }
        if same_host_count >= max_per_ip
            && let Some((old_cid, old_hs, _)) = oldest_for_host
            && self.pending_accepts.remove(&old_cid).is_some()
            && let Some(hs) = old_hs
        {
            self.hs_to_pending.remove(&hs);
        }

        // If the global cap is full of other peers' unexpired handshakes, drop instead of evicting them.
        if self.pending_accepts.len() >= max_pending {
            return;
        }

        // Draw a strictly fresh salt with explicit `data_cid` collision guard.
        let mut chosen = None;
        for _ in 0..8 {
            let salt = self.salt_gen.next_salt();
            let candidate_keys = SessionKeys::derive(
                &self.psk,
                &view.client_nonce,
                &view.server_nonce,
                &salt,
                &view.tag,
            );
            let cid = candidate_keys.conn_id();
            if !self.pending_accepts.contains_key(&cid)
                && !self.conn_id_to_session.contains_key(&cid)
            {
                chosen = Some((salt, candidate_keys));
                break;
            }
        }
        let Some((server_session_salt, data_keys)) = chosen else {
            return;
        };

        let params = self.config.params().negotiate(view.params);
        let Some(accept_packet) =
            build_server_accept_packet(&hs_keys, &server_session_salt, &view.tag, params)
        else {
            return;
        };

        let data_cid = data_keys.conn_id();
        let hs_cid = hs_keys.hs_conn_id();
        self.outbound.push_back(UdpDatagram {
            peer: from,
            payload: accept_packet.clone(),
        });
        self.hs_to_pending.insert(hs_cid, data_cid);
        self.pending_accepts.insert(
            data_cid,
            PendingEntry::AwaitingConfirm(Box::new(PendingAccept {
                params,
                hs_conn_id: hs_cid,
                remote_addr: from,
                client_nonce: view.client_nonce,
                data_keys,
                auth_payload,
                accept_packet,
                created_at: now,
            })),
        );
    }

    fn handle_data(&mut self, from: UdpPeerAddr, data: &[u8], now: Timestamp) {
        let Ok(conn_id) = read_u64_le(data, 1) else {
            return;
        };

        if let Some(&session_id) = self.conn_id_to_session.get(&conn_id) {
            let outcome = if let Some(sess) = self.sessions.get_mut(&session_id) {
                let outcome =
                    sess.receive_data_packet(from, data, now, &self.config, &mut self.events);
                if outcome.saw_handshake_confirm
                    && let Some(pid) = sess.peer_id
                {
                    sess.pending_auth_accept = Some(pid);
                    sess.flush(now, &self.config, &mut self.outbound, &mut self.events);
                }
                outcome
            } else {
                DataPacketOutcome::default()
            };
            if let Some(reason) = outcome.remote_disconnect {
                self.remove_session(session_id, reason);
            }
            return;
        }

        if self.pending_accepts.contains_key(&conn_id) {
            self.handle_pending_confirm(conn_id, from, data, now);
        }
    }

    fn handle_pending_confirm(
        &mut self,
        data_conn_id: u64,
        from: UdpPeerAddr,
        data: &[u8],
        now: Timestamp,
    ) {
        if data.len() < DATA_OVERHEAD_BYTES || data.len() > self.config.max_wire_data_bytes() {
            return;
        }
        let Ok(seq) = read_u64_le(data, 9) else {
            return;
        };
        if seq == 0 {
            return;
        }

        let ct_end = data.len() - AEAD_TAG_BYTES;
        let Some(aad) = data.get(..DATA_HEADER_BYTES) else {
            return;
        };
        let Some(ciphertext) = data.get(DATA_HEADER_BYTES..ct_end) else {
            return;
        };
        let Ok(tag) = read_array::<AEAD_TAG_BYTES>(data, ct_end) else {
            return;
        };

        // If this `data_conn_id` was already rejected recently, require valid AEAD proof under
        // `data_keys` before resending cached `AuthReject` verbatim (prevents reflection).
        if let Some(PendingEntry::Rejected(rejected)) = self.pending_accepts.get(&data_conn_id) {
            if !self.config.allow_address_migration && from != rejected.remote_addr {
                return;
            }
            self.rx_scratch.clear();
            self.rx_scratch.extend_from_slice(ciphertext);
            let verified = rejected
                .data_keys
                .decrypt_in_place_detached(
                    Direction::ClientToServer,
                    seq,
                    aad,
                    &mut self.rx_scratch,
                    &tag,
                )
                .is_ok();
            self.rx_scratch.clear();
            if verified {
                self.outbound.push_back(UdpDatagram {
                    peer: from,
                    payload: rejected.reject_packet.clone(),
                });
            }
            return;
        }

        self.rx_scratch.clear();
        self.rx_scratch.extend_from_slice(ciphertext);
        let max_frames;
        {
            let Some(PendingEntry::AwaitingConfirm(pending)) =
                self.pending_accepts.get(&data_conn_id)
            else {
                self.rx_scratch.clear();
                return;
            };
            max_frames = usize::from(pending.params.max_messages_per_packet);
            if data.len() > usize::from(pending.params.max_datagram_bytes)
                || (!self.config.allow_address_migration && from != pending.remote_addr)
            {
                self.rx_scratch.clear();
                return;
            }
            if pending
                .data_keys
                .decrypt_in_place_detached(
                    Direction::ClientToServer,
                    seq,
                    aad,
                    &mut self.rx_scratch,
                    &tag,
                )
                .is_err()
            {
                self.rx_scratch.clear();
                return;
            }
        }

        let plaintext = core::mem::take(&mut self.rx_scratch);
        let mut frames = Vec::new();
        let valid_confirm = decode_inner_frames_bounded(&plaintext, max_frames, &mut frames)
            .is_ok()
            && frames
                .iter()
                .any(|f| matches!(f, InnerFrame::HandshakeConfirm));
        if !valid_confirm {
            self.rx_scratch = plaintext;
            return;
        }

        let Some(PendingEntry::AwaitingConfirm(pending)) =
            self.pending_accepts.remove(&data_conn_id)
        else {
            self.rx_scratch = plaintext;
            return;
        };
        self.hs_to_pending.remove(&pending.hs_conn_id);

        // Client proved live possession of `psk` + `server_session_salt` + `client_connect_tag`.
        let peer_id = if self.sessions.len() >= self.config.max_sessions {
            self.reject_pending(data_conn_id, from, pending.data_keys, CODE_SERVER_FULL, now);
            self.rx_scratch = plaintext;
            return;
        } else {
            match self.auth_hook.authenticate(&pending.auth_payload) {
                Ok(pid) => pid,
                Err(code) => {
                    self.reject_pending(data_conn_id, from, pending.data_keys, code, now);
                    self.rx_scratch = plaintext;
                    return;
                }
            }
        };

        let active_sessions = &self.sessions;
        let Some(session_id) = self
            .id_alloc
            .alloc_unused(|idx| active_sessions.keys().any(|s| s.index == idx))
        else {
            self.reject_pending(data_conn_id, from, pending.data_keys, CODE_SERVER_FULL, now);
            self.rx_scratch = plaintext;
            return;
        };

        let peer_addr = if self.config.allow_address_migration {
            from
        } else {
            pending.remote_addr
        };
        let mut state = UdpSessionState::new(
            session_id,
            pending.hs_conn_id,
            peer_addr,
            Some(peer_id),
            pending.data_keys,
            Direction::ServerToClient,
            Direction::ClientToServer,
            &self.config,
            pending.params,
            now,
        );
        let _ = state.replay.accept(seq);

        state.last_rx_at = now;
        state.pending_auth_accept = Some(peer_id);

        self.events.push_back(TransportEvent::Connecting {
            session: session_id,
            auth_payload: pending.auth_payload,
        });
        self.events.push_back(TransportEvent::Connected {
            session: session_id,
            peer_id: Some(peer_id),
            capabilities: state.caps,
            limits: state.limits,
        });

        let mut outcome = DataPacketOutcome::default();
        state.process_decoded_frames(&frames, now, &mut self.events, &mut outcome);
        state.flush(now, &self.config, &mut self.outbound, &mut self.events);
        self.rx_scratch = plaintext;

        if let Some(reason) = outcome.remote_disconnect {
            self.events.push_back(TransportEvent::Disconnected {
                session: session_id,
                reason,
            });
            return;
        }

        self.conn_id_to_session.insert(data_conn_id, session_id);
        self.active_hs_ids.insert(pending.hs_conn_id, session_id);
        self.sessions.insert(session_id, state);
    }

    fn reject_pending(
        &mut self,
        data_conn_id: u64,
        to: UdpPeerAddr,
        data_keys: SessionKeys,
        code: u16,
        now: Timestamp,
    ) {
        let mut pt = [0u8; INNER_AUTH_REJECT_BYTES];
        pt[0] = crate::wire::INNER_AUTH_REJECT;
        let code_bytes = code.to_le_bytes();
        if let Some(dst) = pt.get_mut(1..3) {
            dst.copy_from_slice(&code_bytes);
        }
        if let Some(packet) =
            encrypt_small_data_packet(&data_keys, Direction::ServerToClient, 1, &mut pt)
        {
            self.outbound.push_back(UdpDatagram {
                peer: to,
                payload: packet.clone(),
            });
            self.pending_accepts.insert(
                data_conn_id,
                PendingEntry::Rejected(Box::new(RejectedPending {
                    remote_addr: to,
                    data_keys,
                    reject_packet: packet,
                    created_at: now,
                })),
            );
        }
    }

    fn prune_pending_accepts(&mut self, now: Timestamp) {
        let timeout = self.config.handshake_timeout_us;
        if timeout == 0 || self.pending_accepts.is_empty() {
            return;
        }
        let mut expired = Vec::new();
        for (&data_cid, entry) in &self.pending_accepts {
            if now.saturating_sub(entry.created_at()) >= timeout {
                expired.push((data_cid, entry.hs_conn_id()));
            }
        }
        for (data_cid, hs_cid) in expired {
            self.pending_accepts.remove(&data_cid);
            if let Some(hs) = hs_cid {
                self.hs_to_pending.remove(&hs);
            }
        }
    }

    fn remove_session(&mut self, session_id: SessionId, reason: DisconnectReason) {
        if let Some(mut sess) = self.sessions.remove(&session_id) {
            let conn_id = sess.keys.conn_id();
            self.conn_id_to_session.remove(&conn_id);
            self.active_hs_ids.remove(&sess.hs_conn_id);
            sess.bulk.clear_session(session_id);
            sess.ordered.clear_session(session_id);
            self.events.push_back(TransportEvent::Disconnected {
                session: session_id,
                reason,
            });
        }
    }

    fn check_idle_timeouts(&mut self, now: Timestamp) {
        if self.config.idle_timeout_us == 0 {
            return;
        }
        let mut to_remove = Vec::new();
        for (&sid, sess) in &self.sessions {
            if now.saturating_sub(sess.last_rx_at) >= self.config.idle_timeout_us {
                to_remove.push((sid, DisconnectReason::TimedOut));
            }
        }
        for (sid, reason) in to_remove {
            self.remove_session(sid, reason);
        }
    }
}

fn build_server_accept_packet(
    hs_keys: &HandshakeKeys,
    server_session_salt: &[u8; NONCE_ENTROPY_BYTES],
    client_connect_tag: &[u8; AEAD_TAG_BYTES],
    params: UdpTransportParams,
) -> Option<Vec<u8>> {
    let mut aad = [0u8; SERVER_ACCEPT_HEADER_BYTES];
    if let Some(t) = aad.first_mut() {
        *t = TAG_SERVER_ACCEPT;
    }
    if let Some(cid) = aad.get_mut(1..9) {
        cid.copy_from_slice(&hs_keys.hs_conn_id().to_le_bytes());
    }
    if let Some(salt) = aad.get_mut(9..SERVER_ACCEPT_HEADER_BYTES) {
        salt.copy_from_slice(server_session_salt);
    }
    let mut pt = params.encode();
    let tag = hs_keys
        .encrypt_server_accept(server_session_salt, client_connect_tag, &aad, &mut pt)
        .ok()?;
    let mut pkt = Vec::with_capacity(SERVER_ACCEPT_HEADER_BYTES + pt.len() + AEAD_TAG_BYTES);
    pkt.extend_from_slice(&aad);
    pkt.extend_from_slice(&pt);
    pkt.extend_from_slice(&tag);
    Some(pkt)
}

impl<A: AuthHook> TransportDriver for UdpServerCore<A> {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        self.last_now = now;
        self.cookie_secret
            .maybe_rotate(now.as_micros(), self.config.cookie_rotation_us);
        self.prune_pending_accepts(now);
        self.check_idle_timeouts(now);
        if !self.outbound.blocked {
            self.flush(now);
        }

        let mut outcome = drain_session_fenced_events(
            &mut self.events,
            budget,
            TransportEvent::session_id,
            TransportEvent::budget_bytes,
            |ev| events.push(ev),
        );
        for sess in self.sessions.values() {
            if let Some(ts) = sess.next_wakeup(now, &self.config) {
                outcome.merge(PollOutcome {
                    next_wakeup: Some(ts),
                    has_pending_work: false,
                    blocked_event_min_bytes: None,
                });
            }
        }
        if self.config.handshake_timeout_us > 0 {
            for entry in self.pending_accepts.values() {
                outcome.merge(PollOutcome {
                    next_wakeup: Some(
                        entry
                            .created_at()
                            .saturating_add_micros(self.config.handshake_timeout_us),
                    ),
                    has_pending_work: false,
                    blocked_event_min_bytes: None,
                });
            }
        }
        outcome
    }

    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
    ) -> Result<(), RejectedMessage> {
        let Some(sess) = self.sessions.get_mut(&session) else {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        };
        sess.try_send(message, &self.config, self.last_now)
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        self.sessions.get(&session).map(|s| s.caps)
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        self.sessions.get(&session).map(|s| s.limits)
    }

    fn telemetry(&self, session: SessionId) -> Option<TransportTelemetry> {
        self.sessions
            .get(&session)
            .map(|s| s.telemetry(self.last_now))
    }

    fn flush(&mut self, now: Timestamp) {
        self.last_now = now;
        for sess in self.sessions.values_mut() {
            sess.flush(now, &self.config, &mut self.outbound, &mut self.events);
        }
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        if let Some(sess) = self.sessions.get_mut(&session) {
            sess.send_close(reason, &mut self.outbound);
        }
        self.remove_session(session, reason);
    }
}

enum ClientPhase {
    HelloSent {
        started_at: Timestamp,
        last_sent_at: Timestamp,
    },
    ConnectSent {
        started_at: Timestamp,
        last_sent_at: Timestamp,
        retries: u8,
        cookie_nonce: [u8; NONCE_ENTROPY_BYTES],
        hs_keys: HandshakeKeys,
        connect_tag: [u8; AEAD_TAG_BYTES],
        connect_packet: Vec<u8>,
    },
    Confirming {
        retries: u8,
        started_at: Timestamp,
        last_sent_at: Timestamp,
        sess: Box<UdpSessionState>,
    },
    Connected(Box<UdpSessionState>),
    Closed,
}

/// Pure `#![no_std]` Sans-IO authenticated UDP client implementing [`TransportDriver`].
pub struct UdpClientCore {
    session_id: SessionId,
    server_addr: UdpPeerAddr,
    psk: UdpPsk,
    client_nonce: [u8; NONCE_ENTROPY_BYTES],
    auth_payload: Vec<u8>,
    config: UdpConfig,
    phase: ClientPhase,
    events: VecDeque<TransportEvent>,
    pub(crate) outbound: OutboundDatagrams,
    last_now: Timestamp,
}

impl UdpClientCore {
    /// Starts an authenticated UDP client handshake, returning `Err(WireError::OutOfBounds)` if
    /// `auth_payload` exceeds [`MAX_AUTH_PAYLOAD_BYTES`].
    pub fn try_new(
        server_addr: UdpPeerAddr,
        psk: UdpPsk,
        client_nonce: [u8; NONCE_ENTROPY_BYTES],
        auth_payload: Vec<u8>,
        config: UdpConfig,
        now: Timestamp,
    ) -> Result<Self, WireError> {
        if auth_payload.len() > MAX_AUTH_PAYLOAD_BYTES {
            return Err(WireError::OutOfBounds);
        }
        Ok(Self::new(
            server_addr,
            psk,
            client_nonce,
            auth_payload,
            config,
            now,
        ))
    }

    /// Starts an authenticated UDP client handshake. Oversized auth queues a local
    /// AuthRejected(413) without sending a packet. Use Self::try_new for a synchronous error.
    #[must_use]
    pub fn new(
        server_addr: UdpPeerAddr,
        psk: UdpPsk,
        client_nonce: [u8; NONCE_ENTROPY_BYTES],
        auth_payload: Vec<u8>,
        config: UdpConfig,
        now: Timestamp,
    ) -> Self {
        let mut outbound = OutboundDatagrams::default();
        let mut events = VecDeque::new();
        let session_id = SessionId::new(1, 1);
        let phase = if auth_payload.len() > MAX_AUTH_PAYLOAD_BYTES {
            events.push_back(TransportEvent::Disconnected {
                session: session_id,
                reason: DisconnectReason::AuthRejected(413),
            });
            ClientPhase::Closed
        } else {
            outbound.push_back(UdpDatagram {
                peer: server_addr,
                payload: encode_client_hello(&client_nonce),
            });
            ClientPhase::HelloSent {
                started_at: now,
                last_sent_at: now,
            }
        };
        Self {
            session_id,
            server_addr,
            psk,
            client_nonce,
            auth_payload,
            config,
            phase,
            events,
            outbound,
            last_now: now,
        }
    }

    /// Stable local [`SessionId`] of this client session (for `TransportMux::register_outbound_session`).
    #[inline]
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Feeds one received UDP datagram into the client state machine.
    pub fn receive_datagram(&mut self, from: UdpPeerAddr, data: &[u8], now: Timestamp) {
        self.last_now = now;
        let pre_auth = !matches!(self.phase, ClientPhase::Connected(_));
        if (pre_auth || !self.config.allow_address_migration) && from != self.server_addr {
            return;
        }
        let Some(&tag) = data.first() else {
            return;
        };
        match tag {
            TAG_COOKIE_CHALLENGE => self.handle_cookie_challenge(data, now),
            TAG_SERVER_ACCEPT => self.handle_server_accept(data, now),
            TAG_DATA => self.handle_data(from, data, now),
            _ => {}
        }
    }

    /// Pops the next queued outbound UDP datagram.
    pub fn pop_outbound(&mut self) -> Option<UdpDatagram> {
        self.outbound.pop_front()
    }

    /// Drains all queued outbound UDP datagrams.
    pub fn drain_outbound(&mut self) -> Vec<UdpDatagram> {
        self.outbound.drain_all()
    }

    fn handle_cookie_challenge(&mut self, data: &[u8], now: Timestamp) {
        let started_at = match self.phase {
            ClientPhase::HelloSent { started_at, .. } => started_at,
            _ => return,
        };
        let Ok(ch) = decode_cookie_challenge(data) else {
            return;
        };
        if ch.client_nonce != self.client_nonce {
            return;
        }
        let hs_keys = HandshakeKeys::derive(
            &self.psk,
            ch.epoch,
            &self.client_nonce,
            &ch.server_nonce,
            &ch.cookie,
        );
        let Some((connect_packet, connect_tag)) = self.build_client_connect(&ch, &hs_keys) else {
            return;
        };
        self.outbound.push_back(UdpDatagram {
            peer: self.server_addr,
            payload: connect_packet.clone(),
        });
        self.phase = ClientPhase::ConnectSent {
            started_at,
            last_sent_at: now,
            retries: 0,
            cookie_nonce: ch.server_nonce,
            hs_keys,
            connect_tag,
            connect_packet,
        };
    }

    fn build_client_connect(
        &self,
        ch: &CookieChallenge,
        hs_keys: &HandshakeKeys,
    ) -> Option<(Vec<u8>, [u8; AEAD_TAG_BYTES])> {
        let auth_len = u16::try_from(self.auth_payload.len()).ok()?;
        let mut aad = [0u8; CLIENT_CONNECT_HEADER_BYTES];
        aad[0] = TAG_CLIENT_CONNECT;
        if let Some(dst) = aad.get_mut(1..9) {
            dst.copy_from_slice(&ch.epoch.to_le_bytes());
        }
        if let Some(dst) = aad.get_mut(9..33) {
            dst.copy_from_slice(&ch.client_nonce);
        }
        if let Some(dst) = aad.get_mut(33..57) {
            dst.copy_from_slice(&ch.server_nonce);
        }
        if let Some(dst) = aad.get_mut(57..73) {
            dst.copy_from_slice(&ch.cookie);
        }
        if let Some(dst) = aad.get_mut(73..75) {
            dst.copy_from_slice(&auth_len.to_le_bytes());
        }

        aad.get_mut(75..)?
            .copy_from_slice(&self.config.params().encode());
        let mut pkt = Vec::with_capacity(
            CLIENT_CONNECT_HEADER_BYTES + self.auth_payload.len() + AEAD_TAG_BYTES,
        );
        pkt.extend_from_slice(&aad);
        pkt.extend_from_slice(&self.auth_payload);
        let ct_slice = pkt.get_mut(CLIENT_CONNECT_HEADER_BYTES..)?;
        let tag = hs_keys.encrypt_client_connect(&aad, ct_slice).ok()?;
        pkt.extend_from_slice(&tag);
        Some((pkt, tag))
    }

    fn handle_server_accept(&mut self, data: &[u8], now: Timestamp) {
        let (started_at, hs_keys, cookie_nonce, connect_tag) = match &self.phase {
            ClientPhase::ConnectSent {
                started_at,
                hs_keys,
                cookie_nonce,
                connect_tag,
                ..
            } => (*started_at, hs_keys.clone(), *cookie_nonce, *connect_tag),
            _ => return,
        };
        if data.len() != SERVER_ACCEPT_HEADER_BYTES + 8 + AEAD_TAG_BYTES {
            return;
        }
        let Ok(hs_conn_id) = read_u64_le(data, 1) else {
            return;
        };
        if hs_conn_id != hs_keys.hs_conn_id() {
            return;
        }
        let Ok(server_session_salt) = read_array::<NONCE_ENTROPY_BYTES>(data, 9) else {
            return;
        };
        let Some(aad) = data.get(..SERVER_ACCEPT_HEADER_BYTES) else {
            return;
        };
        let ct_end = SERVER_ACCEPT_HEADER_BYTES + 8;
        let Some(ciphertext) = data.get(SERVER_ACCEPT_HEADER_BYTES..ct_end) else {
            return;
        };
        let Ok(tag) = read_array::<AEAD_TAG_BYTES>(data, ct_end) else {
            return;
        };
        let mut pt = [0u8; 8];
        pt.copy_from_slice(ciphertext);
        if hs_keys
            .decrypt_server_accept(&server_session_salt, &connect_tag, aad, &mut pt, &tag)
            .is_err()
        {
            return;
        }
        let Ok(params) = UdpTransportParams::decode(&pt) else {
            return;
        };
        if params != self.config.params().negotiate(params) {
            return;
        }

        let data_keys = SessionKeys::derive(
            &self.psk,
            &self.client_nonce,
            &cookie_nonce,
            &server_session_salt,
            &connect_tag,
        );
        let mut sess = Box::new(UdpSessionState::new(
            self.session_id,
            hs_conn_id,
            self.server_addr,
            None,
            data_keys,
            Direction::ClientToServer,
            Direction::ServerToClient,
            &self.config,
            params,
            now,
        ));
        sess.pending_handshake_confirm = true;
        sess.flush(now, &self.config, &mut self.outbound, &mut self.events);

        self.phase = ClientPhase::Confirming {
            retries: 0,
            started_at,
            last_sent_at: now,
            sess,
        };
    }

    fn handle_data(&mut self, from: UdpPeerAddr, data: &[u8], now: Timestamp) {
        let Ok(conn_id) = read_u64_le(data, 1) else {
            return;
        };
        let phase = core::mem::replace(&mut self.phase, ClientPhase::Closed);
        match phase {
            ClientPhase::Confirming {
                retries,
                started_at,
                last_sent_at,
                mut sess,
            } => {
                if sess.keys.conn_id() != conn_id {
                    self.phase = ClientPhase::Confirming {
                        retries,
                        started_at,
                        last_sent_at,
                        sess,
                    };
                    return;
                }
                let mut post_connect = VecDeque::new();
                let outcome = sess.receive_confirming_packet(
                    from,
                    data,
                    now,
                    &self.config,
                    &mut post_connect,
                );
                if let Some(code) = outcome.auth_reject {
                    sess.bulk.clear_session(self.session_id);
                    sess.ordered.clear_session(self.session_id);
                    self.phase = ClientPhase::Closed;
                    self.events.push_back(TransportEvent::Disconnected {
                        session: self.session_id,
                        reason: DisconnectReason::AuthRejected(code),
                    });
                } else if outcome.auth_accept.is_some() {
                    self.events.push_back(TransportEvent::Connected {
                        session: self.session_id,
                        peer_id: None,
                        capabilities: sess.caps,
                        limits: sess.limits,
                    });
                    self.events.extend(post_connect);
                    if let Some(reason) = outcome.remote_disconnect {
                        self.phase = ClientPhase::Closed;
                        self.events.push_back(TransportEvent::Disconnected {
                            session: self.session_id,
                            reason,
                        });
                    } else {
                        self.phase = ClientPhase::Connected(sess);
                    }
                } else if let Some(reason) = outcome.remote_disconnect {
                    sess.bulk.clear_session(self.session_id);
                    sess.ordered.clear_session(self.session_id);
                    self.phase = ClientPhase::Closed;
                    self.events.push_back(TransportEvent::Disconnected {
                        session: self.session_id,
                        reason,
                    });
                } else {
                    self.phase = ClientPhase::Confirming {
                        retries,
                        started_at,
                        last_sent_at,
                        sess,
                    };
                }
            }
            ClientPhase::Connected(mut sess) => {
                if sess.keys.conn_id() == conn_id {
                    let outcome =
                        sess.receive_data_packet(from, data, now, &self.config, &mut self.events);
                    if let Some(reason) = outcome.remote_disconnect {
                        self.phase = ClientPhase::Closed;
                        self.events.push_back(TransportEvent::Disconnected {
                            session: self.session_id,
                            reason,
                        });
                        return;
                    }
                }
                self.phase = ClientPhase::Connected(sess);
            }
            other => {
                self.phase = other;
            }
        }
    }

    fn restart_hello(&mut self, started_at: Timestamp, now: Timestamp) {
        self.client_nonce = ratchet_client_nonce(&self.client_nonce);
        self.outbound.push_back(UdpDatagram {
            peer: self.server_addr,
            payload: encode_client_hello(&self.client_nonce),
        });
        self.phase = ClientPhase::HelloSent {
            started_at,
            last_sent_at: now,
        };
    }

    fn drive_timers(&mut self, now: Timestamp) {
        match &mut self.phase {
            ClientPhase::HelloSent {
                started_at,
                last_sent_at,
            } => {
                if self.config.handshake_timeout_us != 0
                    && now.saturating_sub(*started_at) >= self.config.handshake_timeout_us
                {
                    self.phase = ClientPhase::Closed;
                    self.events.push_back(TransportEvent::Disconnected {
                        session: self.session_id,
                        reason: DisconnectReason::TimedOut,
                    });
                } else if now.saturating_sub(*last_sent_at) >= self.config.handshake_retry_us {
                    *last_sent_at = now;
                    self.outbound.push_back(UdpDatagram {
                        peer: self.server_addr,
                        payload: encode_client_hello(&self.client_nonce),
                    });
                }
            }
            ClientPhase::ConnectSent {
                started_at,
                last_sent_at,
                retries,
                connect_packet,
                ..
            } => {
                if self.config.handshake_timeout_us != 0
                    && now.saturating_sub(*started_at) >= self.config.handshake_timeout_us
                {
                    self.phase = ClientPhase::Closed;
                    self.events.push_back(TransportEvent::Disconnected {
                        session: self.session_id,
                        reason: DisconnectReason::TimedOut,
                    });
                } else if now.saturating_sub(*last_sent_at) >= self.config.handshake_retry_us {
                    if *retries >= MAX_CONNECT_RETRIES_BEFORE_HELLO {
                        let origin = *started_at;
                        self.restart_hello(origin, now);
                    } else {
                        *retries = retries.saturating_add(1);
                        *last_sent_at = now;
                        self.outbound.push_back(UdpDatagram {
                            peer: self.server_addr,
                            payload: connect_packet.clone(),
                        });
                    }
                }
            }
            ClientPhase::Confirming {
                retries,
                started_at,
                last_sent_at,
                sess,
            } => {
                if self.config.handshake_timeout_us != 0
                    && now.saturating_sub(*started_at) >= self.config.handshake_timeout_us
                {
                    sess.bulk.clear_session(self.session_id);
                    sess.ordered.clear_session(self.session_id);
                    self.phase = ClientPhase::Closed;
                    self.events.push_back(TransportEvent::Disconnected {
                        session: self.session_id,
                        reason: DisconnectReason::TimedOut,
                    });
                } else if now.saturating_sub(*last_sent_at) >= self.config.handshake_retry_us {
                    // The server may have discarded this session while AuthAccept
                    // was lost. Retry a fresh attempt even without an overall timeout.
                    if *retries >= MAX_CONFIRMING_RETRIES_BEFORE_HELLO {
                        let origin = *started_at;
                        self.restart_hello(origin, now);
                        return;
                    }
                    *retries += 1;
                    *last_sent_at = now;
                    sess.pending_handshake_confirm = true;
                    sess.flush(now, &self.config, &mut self.outbound, &mut self.events);
                }
            }
            ClientPhase::Connected(sess) => {
                if self.config.idle_timeout_us > 0
                    && now.saturating_sub(sess.last_rx_at) >= self.config.idle_timeout_us
                {
                    sess.bulk.clear_session(self.session_id);
                    sess.ordered.clear_session(self.session_id);
                    self.phase = ClientPhase::Closed;
                    self.events.push_back(TransportEvent::Disconnected {
                        session: self.session_id,
                        reason: DisconnectReason::TimedOut,
                    });
                }
            }
            ClientPhase::Closed => {}
        }
    }
}

impl TransportDriver for UdpClientCore {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        self.last_now = now;
        self.drive_timers(now);
        if !self.outbound.blocked {
            self.flush(now);
        }

        let mut outcome = drain_session_fenced_events(
            &mut self.events,
            budget,
            TransportEvent::session_id,
            TransportEvent::budget_bytes,
            |ev| events.push(ev),
        );
        let wakeup = match &self.phase {
            ClientPhase::HelloSent {
                started_at,
                last_sent_at,
            }
            | ClientPhase::ConnectSent {
                started_at,
                last_sent_at,
                ..
            }
            | ClientPhase::Confirming {
                started_at,
                last_sent_at,
                ..
            } => {
                let retry_at = last_sent_at.saturating_add_micros(self.config.handshake_retry_us);
                let timeout_at = started_at.saturating_add_micros(self.config.handshake_timeout_us);
                Some(
                    if self.config.handshake_timeout_us == 0 || retry_at < timeout_at {
                        retry_at
                    } else {
                        timeout_at
                    },
                )
            }
            ClientPhase::Connected(sess) => sess.next_wakeup(now, &self.config),
            ClientPhase::Closed => None,
        };
        if let Some(ts) = wakeup {
            outcome.merge(PollOutcome {
                next_wakeup: Some(ts),
                has_pending_work: false,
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
        if session != self.session_id {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        }
        match &mut self.phase {
            ClientPhase::Connected(sess) => sess.try_send(message, &self.config, self.last_now),
            ClientPhase::Closed => Err(RejectedMessage {
                message,
                error: SendError::Closed,
            }),
            ClientPhase::HelloSent { .. }
            | ClientPhase::ConnectSent { .. }
            | ClientPhase::Confirming { .. } => Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            }),
        }
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        if session != self.session_id {
            return None;
        }
        match &self.phase {
            ClientPhase::Connected(sess) => Some(sess.caps),
            _ => None,
        }
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        if session != self.session_id {
            return None;
        }
        match &self.phase {
            ClientPhase::Connected(sess) => Some(sess.limits),
            _ => None,
        }
    }

    fn telemetry(&self, session: SessionId) -> Option<TransportTelemetry> {
        if session != self.session_id {
            return None;
        }
        match &self.phase {
            ClientPhase::Connected(sess) => Some(sess.telemetry(self.last_now)),
            _ => None,
        }
    }

    fn flush(&mut self, now: Timestamp) {
        self.last_now = now;
        if let ClientPhase::Connected(sess) = &mut self.phase {
            sess.flush(now, &self.config, &mut self.outbound, &mut self.events);
        }
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        if session != self.session_id || matches!(self.phase, ClientPhase::Closed) {
            return;
        }
        match &mut self.phase {
            ClientPhase::Connected(sess) | ClientPhase::Confirming { sess, .. } => {
                sess.send_close(reason, &mut self.outbound);
            }
            _ => {}
        }
        self.phase = ClientPhase::Closed;
        self.events.push_back(TransportEvent::Disconnected {
            session: self.session_id,
            reason,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connected_pair(
        cfg: UdpConfig,
    ) -> (
        UdpServerCore<reelback_core::SequentialAuthHook>,
        UdpClientCore,
    ) {
        let now = Timestamp::ZERO;
        let psk = UdpPsk::new([42; 32]);
        let server_addr = UdpPeerAddr::Virtual(1);
        let client_addr = UdpPeerAddr::Virtual(2);
        let mut server = UdpServerCore::new(
            psk.clone(),
            [1; 32],
            reelback_core::SequentialAuthHook::default(),
            cfg.clone(),
            now,
        );
        let mut client =
            UdpClientCore::new(server_addr, psk, [2; 24], Vec::new(), cfg.clone(), now);
        for _ in 0..3 {
            for packet in client.drain_outbound() {
                server.receive_datagram(client_addr, &packet.payload, now);
            }
            let _ = server.poll(now, &mut Vec::new(), PollBudget::default());
            for packet in server.drain_outbound() {
                client.receive_datagram(server_addr, &packet.payload, now);
            }
            let _ = client.poll(now, &mut Vec::new(), PollBudget::default());
        }
        (server, client)
    }
    #[test]
    fn largest_admitted_message_survives_downshift_to_minimum_mtu() -> Result<(), WireError> {
        let mut cfg = UdpConfig {
            max_reliable_message: 128 * 1024 * 1024,
            ..Default::default()
        };
        cfg.reliable.max_queued_bytes = cfg.max_reliable_message;
        let initial = cfg.payload_limits();
        assert_eq!(
            initial.max_reliable_message,
            max_refragmentable_message_bytes(MIN_PMTU_PAYLOAD)
        );
        let (mut server, client) = connected_pair(cfg);
        assert_eq!(client.payload_limits(client.session_id()), Some(initial));
        let sess = server
            .sessions
            .values_mut()
            .next()
            .ok_or(WireError::OutOfBounds)?;
        let mut events = VecDeque::new();
        sess.bulk
            .enqueue(OutboundMessage::reliable_bulk(
                alloc::vec![42; initial.max_reliable_message],
            ))
            .map_err(|_| WireError::OutOfBounds)?;
        assert!(sess.apply_blackhole_mtu_shrink(UdpTransportParams::MIN_DATAGRAM, &mut events));
        let tightened = sess.limits;
        assert_eq!(tightened.preferred_bulk_chunk, MIN_PMTU_PAYLOAD);
        assert_eq!(tightened.max_reliable_message, initial.max_reliable_message);
        assert!(sess.bulk.has_backlog());
        assert_eq!(
            sess.caps.max_reliable_message,
            tightened.max_reliable_message
        );
        assert!(
            matches!(events.pop_front(),Some(TransportEvent::PayloadLimitsChanged{limits,..}) if limits==tightened)
        );
        Ok(())
    }
    #[test]
    fn blocked_socket_does_not_consume_fast_queue_and_expiry_precedes_capacity()
    -> Result<(), WireError> {
        let (_, mut client) = connected_pair(UdpConfig {
            max_fast_queued_messages: 1,
            ..Default::default()
        });
        let id = client.session_id();
        let now = Timestamp::from_micros(10);
        client.flush(now);
        client.drain_outbound();
        client.outbound.blocked = true;
        client
            .try_send(
                id,
                OutboundMessage::fast_input(alloc::vec![1], Some(Timestamp::ZERO)),
            )
            .map_err(|_| WireError::OutOfBounds)?;
        client
            .try_send(id, OutboundMessage::fast_input(alloc::vec![2], None))
            .map_err(|_| WireError::OutOfBounds)?;
        for _ in 0..128 {
            let _ = client.poll(now, &mut Vec::new(), PollBudget::default());
            assert!(client.pop_outbound().is_none());
            assert!(matches!(
                client.try_send(id, OutboundMessage::fast_input(alloc::vec![3], None)),
                Err(RejectedMessage {
                    error: SendError::WouldBlock,
                    ..
                })
            ));
        }
        client.outbound.blocked = false;
        client.flush(now);
        assert_eq!(client.drain_outbound().len(), 1);
        Ok(())
    }
    #[test]
    fn client_auth_rejection_sends_only_disconnect_frames() -> Result<(), WireError> {
        let client_addr = UdpPeerAddr::Virtual(2);
        let cfg = UdpConfig::default();
        let (mut server, mut client) = connected_pair(cfg.clone());
        let session = client.session_id;
        let reason = DisconnectReason::AuthRejected(409);
        client.disconnect(session, reason);
        assert_eq!(
            client.events.pop_front(),
            Some(TransportEvent::Disconnected { session, reason })
        );
        let packets = client.drain_outbound();
        assert_eq!(packets.len(), 3);
        let peer = server
            .sessions
            .values_mut()
            .next()
            .ok_or(WireError::OutOfBounds)?;
        for packet in packets {
            assert!(
                peer.decrypt_into_scratch(client_addr, &packet.payload, &cfg)
                    .is_some()
            );
            let mut frames = Vec::new();
            crate::wire::decode_inner_frames(&peer.rx_scratch, &mut frames)?;
            assert!(matches!(frames.as_slice(), [InnerFrame::Disconnect(409)]));
        }
        Ok(())
    }
}
