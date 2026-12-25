//! `#![no_std]` Sans-IO authenticated UDP server ([`UdpServerCore`]) and client
//! ([`UdpClientCore`]) implementing [`reelback_core::TransportDriver`].

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use reelback_core::{
    AuthHook, BulkCapability, DisconnectReason, Lane, LaneTelemetry, LostRunTracker,
    OutboundMessage, PayloadLimits, PeerId, PollBudget, PollOutcome, RejectedMessage,
    ReliabilityOwner, RttEstimator, SendError, SessionId, SessionIdAllocator, Timestamp,
    TransportCapabilities, TransportDriver, TransportEvent, TransportTelemetry,
    UnreliableCapability, drain_session_fenced_events,
};
use reelback_wire::DecodeBudget;

use crate::crypto::{
    CookieSecret, Direction, HandshakeKeys, ReplayWindow, SaltGenerator, SessionKeys, UdpPsk,
};
use crate::reliable::{IncomingChunk, ReliableLaneConfig, ReliableLaneState};
use crate::wire::{
    AEAD_TAG_BYTES, CLIENT_CONNECT_HEADER_BYTES, CookieChallenge, DATA_HEADER_BYTES,
    DATA_OVERHEAD_BYTES, INNER_AUTH_ACCEPT_BYTES, INNER_AUTH_REJECT_BYTES, INNER_DISCONNECT_BYTES,
    INNER_FAST_HEADER_BYTES, INNER_HANDSHAKE_CONFIRM_BYTES, INNER_PING_PONG_BYTES,
    INNER_RELIABLE_ACK_BYTES, InnerFrame, MAX_AUTH_PAYLOAD_BYTES, NONCE_ENTROPY_BYTES,
    SERVER_ACCEPT_HEADER_BYTES, TAG_CLIENT_CONNECT, TAG_CLIENT_HELLO, TAG_COOKIE_CHALLENGE,
    TAG_DATA, TAG_SERVER_ACCEPT, UdpPeerAddr, decode_client_connect, decode_client_hello,
    decode_cookie_challenge, decode_inner_frames, encode_client_hello, encode_cookie_challenge,
    encode_inner_frame, read_array, read_u32_le, read_u64_le,
};

const CODE_SERVER_FULL: u16 = 503;
const MAX_CONNECT_RETRIES_BEFORE_HELLO: u8 = 2;

/// Configuration governing [`UdpServerCore`], [`UdpClientCore`], and socket drivers.
#[derive(Debug, Clone)]
pub struct UdpConfig {
    /// Maximum encrypted UDP datagram payload size on the wire (default `1200` bytes).
    pub max_datagram_bytes: usize,
    /// Maximum single reliable message size across Lanes 1 & 2 (default `256 KiB`).
    pub max_reliable_message: usize,
    /// Maximum concurrent authenticated sessions on a server endpoint.
    pub max_sessions: usize,
    /// Maximum queued outbound `Lane::UnreliableFast` messages per session.
    pub max_fast_queued_messages: usize,
    /// Maximum queued outbound `Lane::UnreliableFast` bytes per session.
    pub max_fast_queued_bytes: usize,
    /// Maximum encrypted UDP packets emitted per session per `flush()` call (pacing burst cap).
    pub max_packets_per_flush: usize,
    /// Handshake retry interval for `ClientHello` / `ClientConnect` / `HandshakeConfirm` (microseconds).
    pub handshake_retry_us: u64,
    /// Maximum handshake duration before emitting `DisconnectReason::TimedOut` (microseconds).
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
    /// Fragment reassembly memory budget passed to `LazyFragmentPool` on `Lane::ReliableBulk`.
    pub decode_budget: DecodeBudget,
    /// Maximum UDP datagrams drained from the OS socket per `poll()` call in `std` drivers.
    pub max_rx_datagrams_per_poll: usize,
}

impl Default for UdpConfig {
    fn default() -> Self {
        Self {
            max_datagram_bytes: 1200,
            max_reliable_message: 256 * 1024,
            max_sessions: 128,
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
            decode_budget: DecodeBudget::default(),
            max_rx_datagrams_per_poll: 256,
        }
    }
}

impl UdpConfig {
    /// Maximum plaintext bytes fitting inside one encrypted `Data` datagram.
    #[inline]
    #[must_use]
    pub fn max_plaintext_bytes(&self) -> usize {
        self.max_datagram_bytes
            .saturating_sub(DATA_OVERHEAD_BYTES)
            .max(crate::wire::INNER_RELIABLE_CHUNK_HEADER_BYTES + 64)
    }

    /// Advertised `PayloadLimits` derived from this configuration.
    #[must_use]
    pub fn payload_limits(&self) -> PayloadLimits {
        let max_unreliable = self
            .max_plaintext_bytes()
            .saturating_sub(INNER_FAST_HEADER_BYTES);
        PayloadLimits {
            max_unreliable_payload: max_unreliable,
            max_reliable_message: self.max_reliable_message,
            preferred_bulk_chunk: self.reliable.max_chunk_payload.min(
                self.max_plaintext_bytes()
                    .saturating_sub(crate::wire::INNER_RELIABLE_CHUNK_HEADER_BYTES)
                    .max(64),
            ),
            revision: 1,
        }
    }

    /// Capabilities reported for every established `reelback-udp` session.
    #[must_use]
    pub fn capabilities(&self) -> TransportCapabilities {
        TransportCapabilities {
            unreliable: UnreliableCapability::Datagram,
            bulk: BulkCapability::ReliableUnordered,
            reliability_owner: [
                ReliabilityOwner::None,
                ReliabilityOwner::Software,
                ReliabilityOwner::Software,
            ],
            max_reliable_message: self.max_reliable_message,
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

/// Handshake/lifecycle signals extracted while decrypting an authenticated `TAG_DATA` packet.
#[derive(Debug, Default)]
struct DataPacketOutcome {
    remote_disconnect: Option<DisconnectReason>,
    saw_handshake_confirm: bool,
    auth_accept: Option<(PeerId, u32, u32)>,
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
    fast_tx: VecDeque<OutboundMessage>,
    fast_tx_bytes: usize,
    bulk: ReliableLaneState,
    ordered: ReliableLaneState,
    rtt: RttEstimator,
    lost_run: LostRunTracker,
    tx_bytes: u64,
    rx_bytes: u64,
    application_drops: u64,
    last_rx_at: Timestamp,
    last_ping_sent_at: Timestamp,
    pending_pong: Option<u64>,
    pending_handshake_confirm: bool,
    pending_auth_accept: Option<(PeerId, PayloadLimits)>,
    disconnect_requested: Option<u16>,
    closed: bool,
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
        limits: PayloadLimits,
        now: Timestamp,
    ) -> Self {
        let mut reliable_cfg = config.reliable;
        let max_chunk_fit = config
            .max_plaintext_bytes()
            .saturating_sub(crate::wire::INNER_RELIABLE_CHUNK_HEADER_BYTES)
            .max(64);
        reliable_cfg.max_chunk_payload = reliable_cfg.max_chunk_payload.min(max_chunk_fit);
        let bulk = ReliableLaneState::new(
            Lane::ReliableBulk,
            false,
            reliable_cfg,
            limits.max_reliable_message,
            config.decode_budget,
        );
        let ordered = ReliableLaneState::new(
            Lane::ReliableOrdered,
            true,
            reliable_cfg,
            limits.max_reliable_message,
            config.decode_budget,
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
            caps: config.capabilities(),
            fast_tx: VecDeque::new(),
            fast_tx_bytes: 0,
            bulk,
            ordered,
            rtt: RttEstimator::default(),
            lost_run: LostRunTracker::new(),
            tx_bytes: 0,
            rx_bytes: 0,
            application_drops: 0,
            last_rx_at: now,
            last_ping_sent_at: now,
            pending_pong: None,
            pending_handshake_confirm: false,
            pending_auth_accept: None,
            disconnect_requested: None,
            closed: false,
        }
    }

    fn try_send(
        &mut self,
        message: OutboundMessage,
        config: &UdpConfig,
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
                if len > self.limits.max_unreliable_payload {
                    return Err(RejectedMessage {
                        message,
                        error: SendError::TooLarge {
                            actual: len,
                            maximum: self.limits.max_unreliable_payload,
                        },
                    });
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

    /// Processes an incoming `TAG_DATA` packet; returns lifecycle & handshake signals.
    fn receive_data_packet(
        &mut self,
        from: UdpPeerAddr,
        data: &[u8],
        now: Timestamp,
        config: &UdpConfig,
        out_events: &mut VecDeque<TransportEvent>,
    ) -> DataPacketOutcome {
        let mut outcome = DataPacketOutcome::default();
        if self.closed {
            return outcome;
        }
        if !config.allow_address_migration && from != self.remote_addr {
            return outcome;
        }
        if data.len() < DATA_OVERHEAD_BYTES {
            return outcome;
        }
        let Ok(seq) = read_u64_le(data, 9) else {
            return outcome;
        };
        // Fast pre-AEAD replay check: reject obvious replays before spending Poly1305/ChaCha CPU.
        if !self.replay.check(seq) {
            return outcome;
        }

        let ct_end = data.len() - AEAD_TAG_BYTES;
        let Some(aad) = data.get(..DATA_HEADER_BYTES) else {
            return outcome;
        };
        let Some(ciphertext) = data.get(DATA_HEADER_BYTES..ct_end) else {
            return outcome;
        };
        let Ok(tag) = read_array::<AEAD_TAG_BYTES>(data, ct_end) else {
            return outcome;
        };

        let mut plaintext = ciphertext.to_vec();
        if self
            .keys
            .decrypt_in_place_detached(self.rx_dir, seq, aad, &mut plaintext, &tag)
            .is_err()
        {
            // AEAD verification failed: do NOT advance replay window or update address!
            return outcome;
        }

        let Ok(skipped) = self.replay.accept(seq) else {
            return outcome;
        };
        if config.allow_address_migration {
            self.remote_addr = from;
        }
        for _ in 0..skipped.min(64) {
            self.lost_run.observe(false);
        }
        self.lost_run.observe(true);
        self.rx_bytes = self.rx_bytes.saturating_add(data.len() as u64);
        self.last_rx_at = now;

        let mut frames = Vec::new();
        if decode_inner_frames(&plaintext, &mut frames).is_err() {
            return outcome;
        }
        self.process_decoded_frames(&frames, now, out_events, &mut outcome);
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
        let mut remote_disconnect: Option<u16> = None;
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
                } => match lane {
                    Lane::ReliableBulk => {
                        self.bulk
                            .on_ack(una, sack_bits, echo_seq, now, &mut self.rtt);
                    }
                    Lane::ReliableOrdered => {
                        self.ordered
                            .on_ack(una, sack_bits, echo_seq, now, &mut self.rtt);
                    }
                    Lane::UnreliableFast => {}
                },
                InnerFrame::Ping(ts) => {
                    self.pending_pong = Some(ts);
                }
                InnerFrame::Pong(echo_ts) => {
                    let sample = now.as_micros().saturating_sub(echo_ts);
                    self.rtt.observe(sample);
                }
                InnerFrame::Disconnect(code) => {
                    remote_disconnect = Some(code);
                }
                InnerFrame::HandshakeConfirm => {
                    if self.rx_dir == Direction::ClientToServer {
                        outcome.saw_handshake_confirm = true;
                    }
                }
                InnerFrame::AuthAccept {
                    peer_id,
                    max_unreliable,
                    max_reliable,
                } => {
                    if self.rx_dir == Direction::ServerToClient {
                        outcome.auth_accept = Some((PeerId(peer_id), max_unreliable, max_reliable));
                    }
                }
                InnerFrame::AuthReject(code) => {
                    if self.rx_dir == Direction::ServerToClient {
                        outcome.auth_reject = Some(code);
                    }
                }
            }
        }

        for msg in inbound {
            out_events.push_back(TransportEvent::Message(msg));
        }

        if let Some(code) = remote_disconnect {
            self.closed = true;
            self.bulk.clear_session(self.session_id);
            self.ordered.clear_session(self.session_id);
            outcome.remote_disconnect = Some(DisconnectReason::RemoteClose(code));
        }
    }

    fn flush(
        &mut self,
        now: Timestamp,
        config: &UdpConfig,
        out_datagrams: &mut VecDeque<UdpDatagram>,
    ) {
        self.bulk.evict_expired(now);
        self.ordered.evict_expired(now);

        let max_pt = config.max_plaintext_bytes();
        let mut packets_emitted = 0usize;

        // If local disconnect was requested, emit one authenticated Disconnect packet and stop.
        if let Some(code) = self.disconnect_requested.take() {
            let mut pt = Vec::with_capacity(INNER_DISCONNECT_BYTES);
            let _ = encode_inner_frame(&InnerFrame::Disconnect(code), &mut pt);
            self.emit_encrypted_packet(&mut pt, out_datagrams);
            self.closed = true;
            self.bulk.clear_session(self.session_id);
            self.ordered.clear_session(self.session_id);
            return;
        }
        if self.closed {
            return;
        }

        while packets_emitted < config.max_packets_per_flush {
            let mut pt = Vec::new();

            // 1. Handshake confirmation / approval & keepalive control frames.
            if self.pending_handshake_confirm && pt.len() + INNER_HANDSHAKE_CONFIRM_BYTES <= max_pt
            {
                let _ = encode_inner_frame(&InnerFrame::HandshakeConfirm, &mut pt);
                self.pending_handshake_confirm = false;
            }
            if let Some((pid, lim)) = self.pending_auth_accept
                && pt.len() + INNER_AUTH_ACCEPT_BYTES <= max_pt
            {
                let _ = encode_inner_frame(
                    &InnerFrame::AuthAccept {
                        peer_id: pid.0,
                        max_unreliable: lim.max_unreliable_payload as u32,
                        max_reliable: lim.max_reliable_message as u32,
                    },
                    &mut pt,
                );
                self.pending_auth_accept = None;
            }
            if let Some(pong_ts) = self.pending_pong
                && pt.len() + INNER_PING_PONG_BYTES <= max_pt
            {
                let _ = encode_inner_frame(&InnerFrame::Pong(pong_ts), &mut pt);
                self.pending_pong = None;
            }
            if config.keepalive_interval_us > 0
                && now.saturating_sub(self.last_ping_sent_at) >= config.keepalive_interval_us
                && pt.len() + INNER_PING_PONG_BYTES <= max_pt
            {
                let _ = encode_inner_frame(&InnerFrame::Ping(now.as_micros()), &mut pt);
                self.last_ping_sent_at = now;
            }

            // First take any immediately-due ACKs before checking data.
            if pt.len() + INNER_RELIABLE_ACK_BYTES <= max_pt
                && let Some(ack) = self.ordered.take_ack_frame(now, false)
            {
                let _ = encode_inner_frame(&ack, &mut pt);
            }
            if pt.len() + INNER_RELIABLE_ACK_BYTES <= max_pt
                && let Some(ack) = self.bulk.take_ack_frame(now, false)
            {
                let _ = encode_inner_frame(&ack, &mut pt);
            }

            // 2. Lane 0 fast datagrams (drop expired deadlines cleanly).
            while let Some(front) = self.fast_tx.front() {
                if front.deadline.is_some_and(|d| now > d) {
                    if let Some(expired) = self.fast_tx.pop_front() {
                        self.fast_tx_bytes =
                            self.fast_tx_bytes.saturating_sub(expired.payload.len());
                        self.application_drops = self.application_drops.saturating_add(1);
                    }
                    continue;
                }
                let needed = INNER_FAST_HEADER_BYTES + front.payload.len();
                if pt.len() + needed > max_pt {
                    break;
                }
                if let Some(msg) = self.fast_tx.pop_front() {
                    self.fast_tx_bytes = self.fast_tx_bytes.saturating_sub(msg.payload.len());
                    let _ = encode_inner_frame(&InnerFrame::FastDatagram(&msg.payload), &mut pt);
                }
            }

            // 3. Lane 2 ordered reliable chunks (prioritized over bulk).
            loop {
                let rem = max_pt.saturating_sub(pt.len());
                let Some(chunk) = self.ordered.pop_tx_chunk_fitting(now, rem, &self.rtt) else {
                    break;
                };
                let _ = encode_inner_frame(&chunk.as_frame(), &mut pt);
            }

            // 4. Lane 1 unordered bulk chunks.
            loop {
                let rem = max_pt.saturating_sub(pt.len());
                let Some(chunk) = self.bulk.pop_tx_chunk_fitting(now, rem, &self.rtt) else {
                    break;
                };
                let _ = encode_inner_frame(&chunk.as_frame(), &mut pt);
            }

            if pt.is_empty() {
                break;
            }

            // Piggyback any pending delayed ACKs onto this outgoing packet for free!
            if pt.len() + INNER_RELIABLE_ACK_BYTES <= max_pt
                && let Some(ack) = self.ordered.take_ack_frame(now, true)
            {
                let _ = encode_inner_frame(&ack, &mut pt);
            }
            if pt.len() + INNER_RELIABLE_ACK_BYTES <= max_pt
                && let Some(ack) = self.bulk.take_ack_frame(now, true)
            {
                let _ = encode_inner_frame(&ack, &mut pt);
            }

            if !self.emit_encrypted_packet(&mut pt, out_datagrams) {
                self.closed = true;
                break;
            }
            packets_emitted += 1;
        }
    }

    fn emit_encrypted_packet(
        &mut self,
        plaintext: &mut [u8],
        out_datagrams: &mut VecDeque<UdpDatagram>,
    ) -> bool {
        if self.tx_seq == u64::MAX {
            return false;
        }
        let seq = self.tx_seq;
        self.tx_seq = self.tx_seq.saturating_add(1);

        let Some(packet) = encrypt_data_packet(&self.keys, self.tx_dir, seq, plaintext) else {
            return false;
        };
        self.tx_bytes = self.tx_bytes.saturating_add(packet.len() as u64);
        out_datagrams.push_back(UdpDatagram {
            peer: self.remote_addr,
            payload: packet,
        });
        true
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
            || self.disconnect_requested.is_some()
        {
            consider(now);
        }
        if let Some(ts) = self.ordered.next_wakeup(now) {
            consider(ts);
        }
        if let Some(ts) = self.bulk.next_wakeup(now) {
            consider(ts);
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
            max_consecutive_lost_run: self.lost_run.max_consecutive_lost_run(),
            tx_bytes: self.tx_bytes,
            rx_bytes: self.rx_bytes,
            application_drops: self.application_drops,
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

fn encrypt_data_packet(
    keys: &SessionKeys,
    dir: Direction,
    seq: u64,
    plaintext: &mut [u8],
) -> Option<Vec<u8>> {
    let mut aad = [0u8; DATA_HEADER_BYTES];
    if let Some(t) = aad.first_mut() {
        *t = TAG_DATA;
    }
    if let Some(cid) = aad.get_mut(1..9) {
        cid.copy_from_slice(&keys.conn_id().to_le_bytes());
    }
    if let Some(sq) = aad.get_mut(9..17) {
        sq.copy_from_slice(&seq.to_le_bytes());
    }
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
///
/// Never triggers `AuthHook` or allocates an active session slot until the client proves live
/// possession of `psk` + the unique `server_session_salt` emitted in `ServerAccept`.
struct PendingAccept {
    hs_conn_id: u64,
    remote_addr: UdpPeerAddr,
    client_nonce: [u8; NONCE_ENTROPY_BYTES],
    data_keys: SessionKeys,
    auth_payload: Vec<u8>,
    accept_packet: Vec<u8>,
    created_at: Timestamp,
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
    /// Half-open handshakes keyed by fresh `data_conn_id`, bounded and isolated from active sessions.
    pending_accepts: BTreeMap<u64, PendingAccept>,
    /// Index mapping `hs_conn_id -> data_conn_id` so `ClientConnect` retries resend cached `ServerAccept`.
    hs_to_pending: BTreeMap<u64, u64>,
    events: VecDeque<TransportEvent>,
    outbound: VecDeque<UdpDatagram>,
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
            outbound: VecDeque::new(),
            last_now: now,
        }
    }

    /// Number of currently authenticated active sessions (0 prior to valid 3-way confirmation).
    #[inline]
    #[must_use]
    pub fn active_session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Number of half-open handshakes awaiting 3-way `HandshakeConfirm` from live clients.
    #[inline]
    #[must_use]
    pub fn pending_handshake_count(&self) -> usize {
        self.pending_accepts.len()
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
        self.outbound.drain(..).collect()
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

        let hs_keys = HandshakeKeys::derive(&self.psk, &view.client_nonce, &view.server_nonce);
        let mut auth_payload = view.ciphertext.to_vec();
        if hs_keys
            .decrypt_client_connect(view.aad, &mut auth_payload, &view.tag)
            .is_err()
        {
            return;
        }

        // Ignore delayed duplicate `ClientConnect` for an already-confirmed active session.
        if self.active_hs_ids.contains_key(&hs_keys.hs_conn_id()) {
            return;
        }

        // Idempotent retry if `ServerAccept` was lost in transit: resend the exact cached bytes
        // with the same `server_session_salt` (zero extra state, zero nonce reuse).
        if let Some(&data_cid) = self.hs_to_pending.get(&hs_keys.hs_conn_id()) {
            if let Some(existing) = self.pending_accepts.get(&data_cid)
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

        // Keep half-open handshakes strictly bounded and isolated from active sessions.
        let max_pending = self.config.max_sessions.max(64);
        if self.pending_accepts.len() >= max_pending {
            self.evict_oldest_pending();
        }

        let server_session_salt = self.salt_gen.next_salt();
        let data_keys = SessionKeys::derive(
            &self.psk,
            &view.client_nonce,
            &view.server_nonce,
            &server_session_salt,
        );
        let limits = self.config.payload_limits();
        let Some(accept_packet) =
            build_server_accept_packet(&hs_keys, &server_session_salt, limits)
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
            PendingAccept {
                hs_conn_id: hs_cid,
                remote_addr: from,
                client_nonce: view.client_nonce,
                data_keys,
                auth_payload,
                accept_packet,
                created_at: now,
            },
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
                    sess.pending_auth_accept = Some((pid, sess.limits));
                    sess.flush(now, &self.config, &mut self.outbound);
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
        if data.len() < DATA_OVERHEAD_BYTES {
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

        // Verify source address & AEAD under the fresh `data_keys` BEFORE removing `PendingAccept`
        // so spoofed garbage can never cancel a legitimate client's in-progress handshake.
        let mut plaintext = ciphertext.to_vec();
        {
            let Some(pending) = self.pending_accepts.get(&data_conn_id) else {
                return;
            };
            if !self.config.allow_address_migration && from != pending.remote_addr {
                return;
            }
            if pending
                .data_keys
                .decrypt_in_place_detached(
                    Direction::ClientToServer,
                    seq,
                    aad,
                    &mut plaintext,
                    &tag,
                )
                .is_err()
            {
                return;
            }
        }

        let mut frames = Vec::new();
        if decode_inner_frames(&plaintext, &mut frames).is_err()
            || !frames
                .iter()
                .any(|f| matches!(f, InnerFrame::HandshakeConfirm))
        {
            return;
        }

        let Some(pending) = self.pending_accepts.remove(&data_conn_id) else {
            return;
        };
        self.hs_to_pending.remove(&pending.hs_conn_id);

        // Client proved live possession of `psk` + fresh `server_session_salt`: NOW run AuthHook.
        let peer_id = if self.sessions.len() >= self.config.max_sessions {
            self.emit_auth_reject(from, &pending.data_keys, CODE_SERVER_FULL);
            return;
        } else {
            match self.auth_hook.authenticate(&pending.auth_payload) {
                Ok(pid) => pid,
                Err(code) => {
                    self.emit_auth_reject(from, &pending.data_keys, code);
                    return;
                }
            }
        };

        let active_sessions = &self.sessions;
        let Some(session_id) = self
            .id_alloc
            .alloc_unused(|idx| active_sessions.keys().any(|s| s.index == idx))
        else {
            self.emit_auth_reject(from, &pending.data_keys, CODE_SERVER_FULL);
            return;
        };

        let limits = self.config.payload_limits();
        let caps = self.config.capabilities();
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
            limits,
            now,
        );
        let _ = state.replay.accept(seq);
        state.lost_run.observe(true);
        state.rx_bytes = state.rx_bytes.saturating_add(data.len() as u64);
        state.last_rx_at = now;
        state.pending_auth_accept = Some((peer_id, limits));

        self.events.push_back(TransportEvent::Connecting {
            session: session_id,
            auth_payload: pending.auth_payload,
        });
        self.events.push_back(TransportEvent::Connected {
            session: session_id,
            peer_id: Some(peer_id),
            capabilities: caps,
            limits,
        });

        let mut outcome = DataPacketOutcome::default();
        state.process_decoded_frames(&frames, now, &mut self.events, &mut outcome);
        state.flush(now, &self.config, &mut self.outbound);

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

    fn emit_auth_reject(&mut self, to: UdpPeerAddr, data_keys: &SessionKeys, code: u16) {
        let mut pt = Vec::with_capacity(INNER_AUTH_REJECT_BYTES);
        let _ = encode_inner_frame(&InnerFrame::AuthReject(code), &mut pt);
        if let Some(packet) = encrypt_data_packet(data_keys, Direction::ServerToClient, 1, &mut pt)
        {
            self.outbound.push_back(UdpDatagram {
                peer: to,
                payload: packet,
            });
        }
    }

    fn prune_pending_accepts(&mut self, now: Timestamp) {
        let timeout = self.config.handshake_timeout_us;
        if timeout == 0 || self.pending_accepts.is_empty() {
            return;
        }
        let mut expired = Vec::new();
        for (&data_cid, p) in &self.pending_accepts {
            if now.saturating_sub(p.created_at) >= timeout {
                expired.push((data_cid, p.hs_conn_id));
            }
        }
        for (data_cid, hs_cid) in expired {
            self.pending_accepts.remove(&data_cid);
            self.hs_to_pending.remove(&hs_cid);
        }
    }

    fn evict_oldest_pending(&mut self) {
        let oldest = self
            .pending_accepts
            .iter()
            .min_by_key(|(_, p)| p.created_at)
            .map(|(&data_cid, p)| (data_cid, p.hs_conn_id));
        if let Some((data_cid, hs_cid)) = oldest {
            self.pending_accepts.remove(&data_cid);
            self.hs_to_pending.remove(&hs_cid);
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
    limits: PayloadLimits,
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
    let mut pt = Vec::with_capacity(8);
    pt.extend_from_slice(&(limits.max_unreliable_payload as u32).to_le_bytes());
    pt.extend_from_slice(&(limits.max_reliable_message as u32).to_le_bytes());
    let tag = hs_keys
        .encrypt_server_accept(server_session_salt, &aad, &mut pt)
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
        self.flush(now);
        self.check_idle_timeouts(now);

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
            for p in self.pending_accepts.values() {
                outcome.merge(PollOutcome {
                    next_wakeup: Some(
                        p.created_at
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
        sess.try_send(message, &self.config)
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
            sess.flush(now, &self.config, &mut self.outbound);
        }
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        let code = match reason {
            DisconnectReason::LocalClose(c)
            | DisconnectReason::RemoteClose(c)
            | DisconnectReason::AuthRejected(c)
            | DisconnectReason::TransportFault(c) => c,
            DisconnectReason::TimedOut => 0,
        };
        if let Some(sess) = self.sessions.get_mut(&session) {
            sess.disconnect_requested = Some(code);
            sess.flush(self.last_now, &self.config, &mut self.outbound);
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
        connect_packet: Vec<u8>,
    },
    Confirming {
        started_at: Timestamp,
        last_sent_at: Timestamp,
        sess: Box<UdpSessionState>,
        buffered_events: VecDeque<TransportEvent>,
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
    outbound: VecDeque<UdpDatagram>,
    last_now: Timestamp,
}

impl UdpClientCore {
    /// Starts an authenticated UDP client handshake to `server_addr`.
    #[must_use]
    pub fn new(
        server_addr: UdpPeerAddr,
        psk: UdpPsk,
        client_nonce: [u8; NONCE_ENTROPY_BYTES],
        mut auth_payload: Vec<u8>,
        config: UdpConfig,
        now: Timestamp,
    ) -> Self {
        if auth_payload.len() > MAX_AUTH_PAYLOAD_BYTES {
            auth_payload.truncate(MAX_AUTH_PAYLOAD_BYTES);
        }
        let hello = encode_client_hello(&client_nonce);
        let mut outbound = VecDeque::new();
        outbound.push_back(UdpDatagram {
            peer: server_addr,
            payload: hello,
        });
        Self {
            session_id: SessionId::new(1, 1),
            server_addr,
            psk,
            client_nonce,
            auth_payload,
            config,
            phase: ClientPhase::HelloSent {
                started_at: now,
                last_sent_at: now,
            },
            events: VecDeque::new(),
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
        self.outbound.drain(..).collect()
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
        let hs_keys = HandshakeKeys::derive(&self.psk, &self.client_nonce, &ch.server_nonce);
        let Some(connect_packet) = self.build_client_connect(&ch, &hs_keys) else {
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
            connect_packet,
        };
    }

    fn build_client_connect(
        &self,
        ch: &CookieChallenge,
        hs_keys: &HandshakeKeys,
    ) -> Option<Vec<u8>> {
        let auth_len = u16::try_from(self.auth_payload.len()).ok()?;
        let mut aad = Vec::with_capacity(CLIENT_CONNECT_HEADER_BYTES);
        aad.push(TAG_CLIENT_CONNECT);
        aad.extend_from_slice(&ch.epoch.to_le_bytes());
        aad.extend_from_slice(&ch.client_nonce);
        aad.extend_from_slice(&ch.server_nonce);
        aad.extend_from_slice(&ch.cookie);
        aad.extend_from_slice(&auth_len.to_le_bytes());

        let mut ct = self.auth_payload.clone();
        let tag = hs_keys.encrypt_client_connect(&aad, &mut ct).ok()?;
        let mut pkt = Vec::with_capacity(aad.len() + ct.len() + AEAD_TAG_BYTES);
        pkt.extend_from_slice(&aad);
        pkt.extend_from_slice(&ct);
        pkt.extend_from_slice(&tag);
        Some(pkt)
    }

    fn handle_server_accept(&mut self, data: &[u8], now: Timestamp) {
        let (started_at, hs_keys, cookie_nonce) = match &self.phase {
            ClientPhase::ConnectSent {
                started_at,
                hs_keys,
                cookie_nonce,
                ..
            } => (*started_at, hs_keys.clone(), *cookie_nonce),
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
        let mut pt = ciphertext.to_vec();
        if hs_keys
            .decrypt_server_accept(&server_session_salt, aad, &mut pt, &tag)
            .is_err()
        {
            return;
        }
        let Ok(server_max_unreliable) = read_u32_le(&pt, 0) else {
            return;
        };
        let Ok(server_max_reliable) = read_u32_le(&pt, 4) else {
            return;
        };

        let mut limits = self.config.payload_limits();
        limits.max_unreliable_payload = limits
            .max_unreliable_payload
            .min(server_max_unreliable as usize)
            .max(64);
        limits.max_reliable_message = limits
            .max_reliable_message
            .min(server_max_reliable as usize)
            .max(1024);

        let data_keys = SessionKeys::derive(
            &self.psk,
            &self.client_nonce,
            &cookie_nonce,
            &server_session_salt,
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
            limits,
            now,
        ));
        sess.pending_handshake_confirm = true;
        sess.flush(now, &self.config, &mut self.outbound);

        self.phase = ClientPhase::Confirming {
            started_at,
            last_sent_at: now,
            sess,
            buffered_events: VecDeque::new(),
        };
    }

    fn handle_data(&mut self, from: UdpPeerAddr, data: &[u8], now: Timestamp) {
        let Ok(conn_id) = read_u64_le(data, 1) else {
            return;
        };
        let phase = core::mem::replace(&mut self.phase, ClientPhase::Closed);
        match phase {
            ClientPhase::Confirming {
                started_at,
                last_sent_at,
                mut sess,
                mut buffered_events,
            } => {
                if sess.keys.conn_id() != conn_id {
                    self.phase = ClientPhase::Confirming {
                        started_at,
                        last_sent_at,
                        sess,
                        buffered_events,
                    };
                    return;
                }
                let outcome =
                    sess.receive_data_packet(from, data, now, &self.config, &mut buffered_events);
                if let Some(code) = outcome.auth_reject {
                    sess.bulk.clear_session(self.session_id);
                    sess.ordered.clear_session(self.session_id);
                    self.phase = ClientPhase::Closed;
                    self.events.push_back(TransportEvent::Disconnected {
                        session: self.session_id,
                        reason: DisconnectReason::AuthRejected(code),
                    });
                } else if let Some((peer_id, server_unrel, server_rel)) = outcome.auth_accept {
                    sess.peer_id = Some(peer_id);
                    sess.limits.max_unreliable_payload = sess
                        .limits
                        .max_unreliable_payload
                        .min(server_unrel as usize)
                        .max(64);
                    sess.limits.max_reliable_message = sess
                        .limits
                        .max_reliable_message
                        .min(server_rel as usize)
                        .max(1024);
                    self.events.push_back(TransportEvent::Connected {
                        session: self.session_id,
                        peer_id: None,
                        capabilities: sess.caps,
                        limits: sess.limits,
                    });
                    self.events.extend(buffered_events);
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
                    self.phase = ClientPhase::Closed;
                    self.events.push_back(TransportEvent::Disconnected {
                        session: self.session_id,
                        reason,
                    });
                } else {
                    self.phase = ClientPhase::Confirming {
                        started_at,
                        last_sent_at,
                        sess,
                        buffered_events,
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

    fn drive_timers(&mut self, now: Timestamp) {
        match &mut self.phase {
            ClientPhase::HelloSent {
                started_at,
                last_sent_at,
            } => {
                if now.saturating_sub(*started_at) >= self.config.handshake_timeout_us {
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
                if now.saturating_sub(*started_at) >= self.config.handshake_timeout_us {
                    self.phase = ClientPhase::Closed;
                    self.events.push_back(TransportEvent::Disconnected {
                        session: self.session_id,
                        reason: DisconnectReason::TimedOut,
                    });
                } else if now.saturating_sub(*last_sent_at) >= self.config.handshake_retry_us {
                    if *retries >= MAX_CONNECT_RETRIES_BEFORE_HELLO {
                        let origin = *started_at;
                        self.outbound.push_back(UdpDatagram {
                            peer: self.server_addr,
                            payload: encode_client_hello(&self.client_nonce),
                        });
                        self.phase = ClientPhase::HelloSent {
                            started_at: origin,
                            last_sent_at: now,
                        };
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
                started_at,
                last_sent_at,
                sess,
                ..
            } => {
                if now.saturating_sub(*started_at) >= self.config.handshake_timeout_us {
                    sess.bulk.clear_session(self.session_id);
                    sess.ordered.clear_session(self.session_id);
                    self.phase = ClientPhase::Closed;
                    self.events.push_back(TransportEvent::Disconnected {
                        session: self.session_id,
                        reason: DisconnectReason::TimedOut,
                    });
                } else if now.saturating_sub(*last_sent_at) >= self.config.handshake_retry_us {
                    *last_sent_at = now;
                    sess.pending_handshake_confirm = true;
                    sess.flush(now, &self.config, &mut self.outbound);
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
        self.flush(now);
        self.drive_timers(now);

        let mut outcome = drain_session_fenced_events(
            &mut self.events,
            budget,
            TransportEvent::session_id,
            TransportEvent::budget_bytes,
            |ev| events.push(ev),
        );
        let wakeup = match &self.phase {
            ClientPhase::HelloSent { last_sent_at, .. }
            | ClientPhase::ConnectSent { last_sent_at, .. }
            | ClientPhase::Confirming { last_sent_at, .. } => {
                Some(last_sent_at.saturating_add_micros(self.config.handshake_retry_us))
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
            ClientPhase::Connected(sess) => sess.try_send(message, &self.config),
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
            sess.flush(now, &self.config, &mut self.outbound);
        }
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        if session != self.session_id || matches!(self.phase, ClientPhase::Closed) {
            return;
        }
        let code = match reason {
            DisconnectReason::LocalClose(c)
            | DisconnectReason::RemoteClose(c)
            | DisconnectReason::AuthRejected(c)
            | DisconnectReason::TransportFault(c) => c,
            DisconnectReason::TimedOut => 0,
        };
        if let ClientPhase::Connected(sess) = &mut self.phase {
            sess.disconnect_requested = Some(code);
            sess.flush(self.last_now, &self.config, &mut self.outbound);
        } else if let ClientPhase::Confirming { sess, .. } = &mut self.phase {
            sess.bulk.clear_session(self.session_id);
            sess.ordered.clear_session(self.session_id);
        }
        self.phase = ClientPhase::Closed;
        self.events.push_back(TransportEvent::Disconnected {
            session: self.session_id,
            reason,
        });
    }
}
