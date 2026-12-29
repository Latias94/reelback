//! Shared data plane for both roles.
use super::*;
use reelback_core::{OutboundSendDisposition, validate_outbound_send};

const RELIABLE_LANE_COUNT: usize = 4;

const RELIABLE_LANES: [Lane; RELIABLE_LANE_COUNT] = [
    Lane::ReliableUnordered,
    Lane::ReliableBulk,
    Lane::ReliableOrdered,
    Lane::ReliableOrderedGameplay,
];

#[inline]
const fn reliable_slot(lane: Lane) -> Option<usize> {
    match lane {
        Lane::ReliableUnordered => Some(0),
        Lane::ReliableBulk => Some(1),
        Lane::ReliableOrdered => Some(2),
        Lane::ReliableOrderedGameplay => Some(3),
        Lane::UnreliableFast | Lane::UnreliableLatest => None,
    }
}

struct TxPacketBuilder {
    packet: Vec<u8>,
    max_len: usize,
    frames_left: u16,
    payload_bytes: usize,
    retransmitted_data_chunks: u32,
    emitted: [([u32; 64], usize); RELIABLE_LANE_COUNT],
}
impl TxPacketBuilder {
    fn new(max_plaintext: usize, frames: u16) -> Self {
        let mut packet = Vec::with_capacity(DATA_OVERHEAD_BYTES + max_plaintext);
        packet.resize(DATA_HEADER_BYTES, 0);
        Self {
            packet,
            max_len: DATA_HEADER_BYTES + max_plaintext,
            frames_left: frames,
            payload_bytes: 0,
            retransmitted_data_chunks: 0,
            emitted: [([0; 64], 0); RELIABLE_LANE_COUNT],
        }
    }
    fn remaining(&self) -> usize {
        if self.frames_left == 0 {
            0
        } else {
            self.max_len.saturating_sub(self.packet.len())
        }
    }
    fn empty(&self) -> bool {
        self.packet.len() == DATA_HEADER_BYTES
    }
    fn append(&mut self, frame: InnerFrame<'_>, size: usize) -> bool {
        if size > self.remaining() || encode_inner_frame(&frame, &mut self.packet).is_err() {
            return false;
        }
        self.frames_left -= 1;
        true
    }
    fn ack(&mut self, lane: &mut ReliableLaneState, now: Timestamp, piggyback: bool) -> bool {
        if self.remaining() >= INNER_RELIABLE_ACK_BYTES
            && let Some(frame) = lane.rx.take_ack_frame(now, piggyback)
        {
            return self.append(frame, INNER_RELIABLE_ACK_BYTES);
        }
        false
    }
    fn reliable(
        &mut self,
        lane: &mut ReliableLaneState,
        slot_idx: usize,
        now: Timestamp,
        rtt: &RttEstimator,
        cwnd: (usize, bool),
        cap_unadmitted_probe: bool,
    ) -> bool {
        let budget = TxChunkBudget {
            max_bytes: self.remaining(),
            cwnd_remaining_bytes: cwnd.0,
            allow_min_progress: cwnd.1,
            cap_unadmitted_probe,
        };
        let Some((seqs, count)) = self.emitted.get_mut(slot_idx) else {
            return false;
        };
        let Some(slot) = seqs.get_mut(*count) else {
            return false;
        };
        let Some((seq, bytes, retransmitted_chunk)) =
            lane.tx.emit(now, budget, &mut self.packet, rtt)
        else {
            return false;
        };
        *slot = seq;
        *count += 1;
        self.payload_bytes += bytes;
        if retransmitted_chunk {
            self.retransmitted_data_chunks = self.retransmitted_data_chunks.saturating_add(1);
        }
        self.frames_left -= 1;
        true
    }
    fn seal(mut self, keys: &SessionKeys, dir: DataDirection, seq: u64) -> Option<Vec<u8>> {
        let aad = build_data_aad(keys.conn_id(), seq);
        self.packet
            .get_mut(..DATA_HEADER_BYTES)?
            .copy_from_slice(&aad);
        let plaintext = self.packet.get_mut(DATA_HEADER_BYTES..)?;
        let tag = keys
            .encrypt_in_place_detached(dir, seq, &aad, plaintext)
            .ok()?;
        self.packet.extend_from_slice(&tag);
        Some(self.packet)
    }
}
/// Handshake/lifecycle signals extracted while decrypting an authenticated `TAG_DATA` packet.
#[derive(Debug, Default)]
pub(super) struct DataPacketOutcome {
    inbound: Vec<InboundMessage>,
    pub(super) remote_disconnect: Option<DisconnectReason>,
    pub(super) saw_handshake_confirm: bool,
    pub(super) auth_pending_seq: Option<u64>,
    pub(super) auth_accept: Option<PeerId>,
    pub(super) auth_reject: Option<u16>,
}

impl DataPacketOutcome {
    // A single datagram can complete several messages. Admit them only after
    // Connected, and account evictions against the original sender.
    pub(super) fn admit_messages(
        &mut self,
        events: &mut BoundedEventQueue,
        mut dropped: impl FnMut(SessionId),
    ) -> Result<(), SessionId> {
        for msg in self.inbound.drain(..) {
            let sid = msg.session;
            match events.push(TransportEvent::Message(msg)) {
                Ok(None) => {}
                Ok(Some(evicted)) => dropped(evicted.session),
                Err((IngressError::FastDropped, _)) => dropped(sid),
                Err((IngressError::CloseSession(id), _)) => return Err(id),
                // Message admission never uses lifecycle credits.
                Err((IngressError::ControlFull, _)) => return Err(sid),
            }
        }
        Ok(())
    }
}

/// Shared encrypted six-lane session state used by both server and client endpoints.
pub(super) struct UdpSessionState {
    peer_budget: ReassemblyLedger,
    pub(super) session_id: SessionId,
    pub(super) hs_conn_id: u64,
    remote_addr: UdpPeerAddr,
    pub(super) peer_id: Option<PeerId>,
    pub(super) keys: SessionKeys,
    tx_dir: DataDirection,
    rx_dir: DataDirection,
    pub(super) tx_seq: u64,
    pub(super) replay: ReplayWindow,
    pub(super) limits: PayloadLimits,
    pub(super) caps: TransportCapabilities,
    /// Immutable negotiated ceilings. Local path discovery may further reduce TX size.
    params: UdpTransportParams,
    max_tx_plaintext: usize,
    fast_tx: VecDeque<OutboundMessage>,
    fast_tx_bytes: usize,
    latest_tx: VecDeque<OutboundMessage>,
    latest_tx_bytes: usize,
    pub(super) reliable: [ReliableLaneState; RELIABLE_LANE_COUNT],
    pub(super) rtt: RttEstimator,
    pub(super) cc: UdpCongestionControl,
    reliable_cursor: usize,
    ack_cursor: usize,
    fast_first: bool,
    tx_bytes: u64,
    rx_bytes: u64,
    application_drops: u64,
    pub(super) last_rx_at: Timestamp,
    last_ping_sent_at: Timestamp,
    pending_pong: Option<u64>,
    pub(super) pending_handshake_confirm: bool,
    pub(super) pending_auth_accept: Option<PeerId>,
    closed: bool,
    /// Reusable decryption buffer eliminating per-packet heap allocation on `receive_data_packet`.
    /// Wrapped in `Zeroizing` and scrubbed on every packet exit so plaintext never lingers in RAM.
    pub(super) rx_scratch: zeroize::Zeroizing<Vec<u8>>,
}

impl UdpSessionState {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        session_id: SessionId,
        hs_conn_id: u64,
        remote_addr: UdpPeerAddr,
        peer_id: Option<PeerId>,
        keys: SessionKeys,
        tx_dir: DataDirection,
        rx_dir: DataDirection,
        config: &UdpConfig,
        params: UdpTransportParams,
        now: Timestamp,
    ) -> Self {
        let max_tx_plaintext = usize::from(params.max_datagram_bytes) - DATA_OVERHEAD_BYTES;
        let limits = config.limits_for(params);
        let caps = config.capabilities();
        let make_lane = |lane| {
            ReliableLaneState::new(
                lane,
                config.reliable,
                limits.max_reliable_message,
                limits.preferred_bulk_chunk,
            )
        };
        let reliable = RELIABLE_LANES.map(make_lane);
        Self {
            peer_budget: ReassemblyLedger::new(
                config.reassembly_budget.max_per_peer_reassembly_bytes,
            ),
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
            latest_tx: VecDeque::new(),
            latest_tx_bytes: 0,
            reliable,
            rtt: RttEstimator::default(),
            cc: UdpCongestionControl::new(
                config.congestion,
                DATA_OVERHEAD_BYTES.saturating_add(max_tx_plaintext),
                now,
            ),
            reliable_cursor: 2, // Start on ReliableOrdered
            ack_cursor: 0,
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
            rx_scratch: zeroize::Zeroizing::new(Vec::with_capacity(max_tx_plaintext)),
        }
    }

    pub(super) fn apply_blackhole_mtu_shrink(
        &mut self,
        new_wire_datagram_bytes: usize,
        events: &mut BoundedEventQueue,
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
        // Atomic pre-validation across all reliable lanes before mutating MTU, CC, limits, or queues.
        if !self
            .reliable
            .iter()
            .all(|l| l.tx.can_refragment_for_max_chunk_payload(new_chunk))
        {
            return false;
        }
        self.max_tx_plaintext = new_pt;
        self.cc
            .set_max_datagram_bytes(DATA_OVERHEAD_BYTES.saturating_add(new_pt));
        for lane in &mut self.reliable {
            lane.tx.refragment_for_max_chunk_payload(new_chunk);
        }
        self.limits.max_unreliable_payload = self.limits.max_unreliable_payload.min(new_unrel);
        self.limits.preferred_bulk_chunk = self.limits.preferred_bulk_chunk.min(new_chunk);
        // The negotiated message ceiling already fits the minimum path payload.
        self.limits.revision = self.limits.revision.saturating_add(1);

        // Prune any already-queued unreliable datagrams that now exceed the narrowed MTU so
        // unreliable queues can never wedge or spin `next_wakeup()`.
        let max_fast = self.limits.max_unreliable_payload;
        let mut drops = 0u64;
        for (queue, bytes) in [
            (&mut self.fast_tx, &mut self.fast_tx_bytes),
            (&mut self.latest_tx, &mut self.latest_tx_bytes),
        ] {
            let mut retained = VecDeque::with_capacity(queue.len());
            while let Some(msg) = queue.pop_front() {
                if msg.payload.len() > max_fast {
                    *bytes = bytes.saturating_sub(msg.payload.len());
                    drops = drops.saturating_add(1);
                } else {
                    retained.push_back(msg);
                }
            }
            *queue = retained;
        }
        self.application_drops = self.application_drops.saturating_add(drops);

        let _ = events.push(TransportEvent::PayloadLimitsChanged {
            session: self.session_id,
            limits: self.limits,
        });
        true
    }

    pub(super) fn record_drop(&mut self) {
        self.application_drops = self.application_drops.saturating_add(1);
    }

    #[inline]
    fn has_reliable_backlog(&self) -> bool {
        self.reliable.iter().any(|l| l.tx.has_backlog())
    }

    #[inline]
    fn cap_unadmitted_probe(&self) -> bool {
        self.reliable
            .iter()
            .filter(|l| l.tx.has_multi_frag_work())
            .count()
            > 1
    }

    #[inline]
    fn cwnd_budget_for(&self, lane_idx: usize) -> (usize, bool) {
        let cwnd = self.cc.cwnd_bytes(self.rtt.srtt_us());
        let total_unacked: usize = self
            .reliable
            .iter()
            .map(|l| l.tx.unacked_bytes())
            .fold(0, usize::saturating_add);
        let cwnd_rem = cwnd.saturating_sub(total_unacked);
        let allow_min = if total_unacked == 0 {
            true
        } else if let Some(lane) = self.reliable.get(lane_idx)
            && lane.tx.has_admitted_multi_frag_work()
        {
            // Every receiver-admitted multi-fragment message (`acked_parts > 0`) holds active
            // receiver reassembly budget and MUST always be allowed one in-flight progress chunk,
            // independent of unadmitted single-chunk or probe traffic on sibling lanes.
            lane.tx.admitted_multi_frag_unacked_bytes() == 0
        } else {
            false
        };
        (cwnd_rem, allow_min)
    }

    #[inline]
    fn has_reliable_tx_work(&self, now: Timestamp) -> bool {
        let cap_probe = self.cap_unadmitted_probe();
        (0..RELIABLE_LANE_COUNT).any(|idx| {
            let (cwnd_rem, allow_min) = self.cwnd_budget_for(idx);
            self.reliable.get(idx).is_some_and(|l| {
                l.tx.next_tx_wakeup(now, cwnd_rem, allow_min, cap_probe, self.max_tx_plaintext)
                    .is_some_and(|t| t <= now)
            })
        })
    }

    fn evict_latest_for_room(&mut self, config: &UdpConfig, incoming_len: usize) {
        while let Some(front) = self.latest_tx.front() {
            let total_msgs = self.fast_tx.len() + self.latest_tx.len();
            let total_bytes = self
                .fast_tx_bytes
                .saturating_add(self.latest_tx_bytes)
                .saturating_add(incoming_len);
            if total_msgs < config.max_fast_queued_messages
                && total_bytes <= config.max_fast_queued_bytes
            {
                break;
            }
            let drop_len = front.payload.len();
            self.latest_tx.pop_front();
            self.latest_tx_bytes = self.latest_tx_bytes.saturating_sub(drop_len);
            self.application_drops = self.application_drops.saturating_add(1);
        }
    }

    pub(super) fn try_send(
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

        let OutboundSendDisposition::Send(message) =
            validate_outbound_send(self.limits, message, now)?
        else {
            self.application_drops = self.application_drops.saturating_add(1);
            return Ok(());
        };
        match message.lane {
            Lane::UnreliableFast => {
                let len = message.payload.len();
                // Pre-check capacity BEFORE evicting any `UnreliableLatest` snapshot so a rejected
                // `WouldBlock` send is strictly atomic and destroys zero snapshots.
                if self.fast_tx.len() >= config.max_fast_queued_messages
                    || self.fast_tx_bytes.saturating_add(len) > config.max_fast_queued_bytes
                {
                    return Err(RejectedMessage {
                        message,
                        error: SendError::WouldBlock,
                    });
                }
                // Stale UnreliableLatest snapshots NEVER starve UnreliableFast inputs/ACKs.
                self.evict_latest_for_room(config, len);
                self.fast_tx_bytes = self.fast_tx_bytes.saturating_add(len);
                self.fast_tx.push_back(message);
                Ok(())
            }
            Lane::UnreliableLatest => {
                let len = message.payload.len();
                // Atomic pre-check BEFORE evicting existing snapshots: if non-replaceable fast
                // traffic alone leaves no room for this snapshot, drop the incoming snapshot
                // without destroying an already-queued valid snapshot.
                if self.fast_tx.len() >= config.max_fast_queued_messages
                    || self.fast_tx_bytes.saturating_add(len) > config.max_fast_queued_bytes
                {
                    self.application_drops = self.application_drops.saturating_add(1);
                    return Ok(());
                }
                self.evict_latest_for_room(config, len);
                self.latest_tx_bytes = self.latest_tx_bytes.saturating_add(len);
                self.latest_tx.push_back(message);
                Ok(())
            }
            lane => {
                let Some(idx) = reliable_slot(lane) else {
                    return Err(RejectedMessage {
                        message,
                        error: SendError::UnsupportedLane,
                    });
                };
                if let Some(state) = self.reliable.get_mut(idx) {
                    state.tx.enqueue(message)
                } else {
                    Err(RejectedMessage {
                        message,
                        error: SendError::UnsupportedLane,
                    })
                }
            }
        }
    }

    /// Decrypts a `TAG_DATA` packet into `self.rx_scratch` with pre-AEAD size & replay gating.
    pub(super) fn decrypt_into_scratch(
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

        crate::crypto::scrub_vec_preserve_capacity(&mut self.rx_scratch);
        self.rx_scratch.extend_from_slice(ciphertext);
        if self
            .keys
            .decrypt_in_place_detached(self.rx_dir, seq, aad, self.rx_scratch.as_mut_slice(), &tag)
            .is_err()
        {
            crate::crypto::scrub_vec_preserve_capacity(&mut self.rx_scratch);
            return None;
        }
        Some(seq)
    }

    /// Processes an incoming `TAG_DATA` packet on an established session.
    pub(super) fn receive_data_packet(
        &mut self,
        from: UdpPeerAddr,
        data: &[u8],
        now: Timestamp,
        config: &UdpConfig,
        global: &mut ReassemblyLedger,
    ) -> DataPacketOutcome {
        let mut outcome = DataPacketOutcome::default();
        let Some(seq) = self.decrypt_into_scratch(from, data, config) else {
            return outcome;
        };

        let prev_highest = self.replay.highest_seq();
        let Ok(_) = self.replay.accept(seq) else {
            crate::crypto::scrub_vec_preserve_capacity(&mut self.rx_scratch);
            return outcome;
        };
        if config.allow_address_migration && seq > prev_highest {
            self.remote_addr = from;
        }
        self.last_rx_at = now;
        self.cc.on_packet_received(now, seq, data.len());

        let mut plaintext = core::mem::take(&mut self.rx_scratch);
        let mut frames = Vec::new();
        if decode_inner_frames_bounded(
            plaintext.as_slice(),
            usize::from(self.params.max_messages_per_packet),
            &mut frames,
        )
        .is_ok()
        {
            self.process_decoded_frames(&frames, now, &mut outcome, global);
        }
        drop(frames);
        crate::crypto::scrub_vec_preserve_capacity(&mut plaintext);
        self.rx_scratch = plaintext;
        outcome
    }

    /// Processes an incoming `TAG_DATA` packet while the client is still in `ClientPhase::Confirming`.
    ///
    /// Ignores early reordered application packets without advancing `self.replay` or buffering
    /// unbounded early events, guaranteeing a delayed `seq = 1 AuthAccept` is never evicted by the
    /// 64-packet anti-replay window.
    pub(super) fn receive_confirming_packet(
        &mut self,
        from: UdpPeerAddr,
        data: &[u8],
        now: Timestamp,
        config: &UdpConfig,
        global: &mut ReassemblyLedger,
    ) -> DataPacketOutcome {
        let mut outcome = DataPacketOutcome::default();
        let Some(seq) = self.decrypt_into_scratch(from, data, config) else {
            return outcome;
        };

        let mut plaintext = core::mem::take(&mut self.rx_scratch);
        let mut frames = Vec::new();
        if decode_inner_frames_bounded(
            plaintext.as_slice(),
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
                    InnerFrame::ServerFull => {
                        outcome.remote_disconnect = Some(DisconnectReason::ServerFull);
                    }
                    InnerFrame::AuthPending => {
                        outcome.auth_pending_seq = Some(seq);
                    }
                    InnerFrame::AuthTimeout => {
                        outcome.remote_disconnect = Some(DisconnectReason::TimedOut);
                    }
                    InnerFrame::Disconnect(code) => {
                        outcome.remote_disconnect = Some(DisconnectReason::RemoteClose(code));
                    }
                    _ => {}
                }
            }

            if outcome.auth_accept.is_some()
                && outcome.auth_reject.is_none()
                && self.replay.accept_initial(seq).is_ok()
            {
                if config.allow_address_migration {
                    self.remote_addr = from;
                }
                self.last_rx_at = now;
                self.cc.on_packet_received(now, seq, data.len());
                self.peer_id = outcome.auth_accept;
                // Process any piggybacked frames in this same `AuthAccept` packet after applying limits.
                self.process_decoded_frames(&frames, now, &mut outcome, global);
            }
        }
        drop(frames);
        crate::crypto::scrub_vec_preserve_capacity(&mut plaintext);
        self.rx_scratch = plaintext;
        outcome
    }

    pub(super) fn process_decoded_frames(
        &mut self,
        frames: &[InnerFrame<'_>],
        now: Timestamp,
        outcome: &mut DataPacketOutcome,
        global: &mut ReassemblyLedger,
    ) {
        let inbound = &mut outcome.inbound;
        for &frame in frames {
            match frame {
                InnerFrame::FastDatagram(payload) | InnerFrame::LatestDatagram(payload) => {
                    inbound.push(reelback_core::InboundMessage {
                        session: self.session_id,
                        lane: if matches!(frame, InnerFrame::LatestDatagram(_)) {
                            Lane::UnreliableLatest
                        } else {
                            Lane::UnreliableFast
                        },
                        received_at: now,
                        payload: reelback_core::Payload::copy_from_slice(payload),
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
                        lane,
                        chunk_seq,
                        msg_id,
                        part_idx,
                        part_count,
                        declared_total_bytes,
                        data,
                    };
                    if let Some(idx) = reliable_slot(lane)
                        && let Some(state) = self.reliable.get_mut(idx)
                    {
                        state.on_chunk(
                            self.session_id,
                            chunk,
                            now,
                            inbound,
                            &mut Credits {
                                peer: &mut self.peer_budget,
                                global,
                            },
                        );
                    }
                }
                InnerFrame::ReliableAck {
                    lane,
                    una,
                    sack_bits,
                    echo_seq,
                } => {
                    let prog = if let Some(idx) = reliable_slot(lane)
                        && let Some(state) = self.reliable.get_mut(idx)
                    {
                        state
                            .tx
                            .on_ack(una, sack_bits, echo_seq, now, &mut self.rtt)
                    } else {
                        crate::reliable::AckProgress::default()
                    };
                    if prog.acked_bytes > 0 || prog.acked_chunks > 0 {
                        self.cc.on_reliable_acked(
                            now,
                            prog.acked_bytes,
                            prog.acked_chunks,
                            prog.max_acked_wire_bytes,
                        );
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
                    if self.rx_dir == DataDirection::ClientToServer {
                        outcome.saw_handshake_confirm = true;
                    }
                }
                InnerFrame::AuthAccept { peer_id, params } => {
                    if params == self.params && self.rx_dir == DataDirection::ServerToClient {
                        outcome.auth_accept = Some(PeerId(peer_id));
                    }
                }
                InnerFrame::AuthReject(code) => {
                    // Only a server can reject an identity. A client can only close its session.
                    if self.rx_dir == DataDirection::ServerToClient {
                        outcome.auth_reject = Some(code);
                    } else {
                        outcome.remote_disconnect = Some(DisconnectReason::RemoteClose(code));
                    }
                }
                InnerFrame::ServerFull => {
                    if self.rx_dir == DataDirection::ServerToClient {
                        outcome.remote_disconnect = Some(DisconnectReason::ServerFull);
                    } else {
                        outcome.remote_disconnect = Some(DisconnectReason::RemoteClose(503));
                    }
                }
                InnerFrame::AuthPending => {}
                InnerFrame::AuthTimeout => {
                    if self.rx_dir == DataDirection::ServerToClient {
                        outcome.remote_disconnect = Some(DisconnectReason::TimedOut);
                    }
                }
                InnerFrame::ReliableSkip { lane, chunk_seq } => {
                    if let Some(idx) = reliable_slot(lane)
                        && let Some(state) = self.reliable.get_mut(idx)
                    {
                        state.rx.on_skip(chunk_seq, now);
                    }
                }
            }
        }

        for msg in inbound {
            self.rx_bytes = self.rx_bytes.saturating_add(msg.payload.len() as u64);
        }

        if let Some(code) = outcome.auth_reject {
            outcome.remote_disconnect = Some(DisconnectReason::AuthRejected(code));
        }
        if outcome.remote_disconnect.is_some() {
            self.closed = true;
            self.release_reassembly(global);
        }
    }

    pub(super) fn send_close(
        &mut self,
        reason: DisconnectReason,
        out_datagrams: &mut OutboundDatagrams,
    ) {
        let frame = match reason {
            DisconnectReason::AuthRejected(code)
                if self.tx_dir == DataDirection::ServerToClient =>
            {
                InnerFrame::AuthReject(code)
            }
            DisconnectReason::ServerFull if self.tx_dir == DataDirection::ServerToClient => {
                InnerFrame::ServerFull
            }
            DisconnectReason::ServerFull => InnerFrame::Disconnect(503),
            DisconnectReason::AuthRejected(code)
            | DisconnectReason::LocalClose(code)
            | DisconnectReason::RemoteClose(code)
            | DisconnectReason::TransportFault(code) => InnerFrame::Disconnect(code),
            DisconnectReason::TimedOut => InnerFrame::Disconnect(0),
        };
        // Close is unacknowledged. Give each copy its own packet sequence before retiring the session.
        for _ in 0..3 {
            if !out_datagrams.has_space() {
                break;
            }
            let mut builder = TxPacketBuilder::new(INNER_DISCONNECT_BYTES, 1);
            if !builder.append(frame, INNER_DISCONNECT_BYTES)
                || !self.emit_packet(builder, out_datagrams)
            {
                break;
            }
        }
    }
    pub(super) fn release_reassembly(&mut self, global: &mut ReassemblyLedger) {
        self.peer_budget.close(global);
    }
    fn drive_pmtu_and_timers(&mut self, now: Timestamp, events: &mut BoundedEventQueue) {
        let srtt = self.rtt.srtt_us();
        let mut shrink = None;
        for lane in &mut self.reliable {
            lane.tx.drive_timers(now, |timeout, wire, sent| {
                if shrink.is_none() {
                    shrink = self
                        .cc
                        .on_reliable_retransmit(now, srtt, timeout, wire, sent);
                } else {
                    let _ = self
                        .cc
                        .on_reliable_retransmit(now, srtt, timeout, wire, sent);
                }
            });
        }
        if let Some(mtu) = shrink {
            self.apply_blackhole_mtu_shrink(mtu, events);
        }
        self.cc
            .accumulate_tokens(now, self.has_reliable_tx_work(now));
    }
    pub(super) fn flush(
        &mut self,
        now: Timestamp,
        config: &UdpConfig,
        out_datagrams: &mut OutboundDatagrams,
        events: &mut BoundedEventQueue,
    ) {
        if self.closed {
            return;
        }
        self.drive_pmtu_and_timers(now, events);
        for _ in 0..config.max_packets_per_flush.max(1) {
            if out_datagrams.blocked || !out_datagrams.has_space() || self.tx_seq == u64::MAX {
                break;
            }
            let mut builder =
                TxPacketBuilder::new(self.max_tx_plaintext, self.params.max_messages_per_packet);
            self.pack_packet(&mut builder, now, config);
            if builder.empty() {
                break;
            }
            let emitted = builder.emitted;
            let bytes = builder.payload_bytes;
            let retx_chunks = builder.retransmitted_data_chunks;
            let wire_len = builder.packet.len() + AEAD_TAG_BYTES;
            if !self.emit_packet(builder, out_datagrams) {
                self.closed = true;
                break;
            }
            self.tx_bytes = self.tx_bytes.saturating_add(bytes as u64);
            for _ in 0..retx_chunks {
                self.cc.on_reliable_chunk_retransmitted(now);
            }
            if emitted.iter().any(|(_, n)| *n > 0) {
                self.cc.on_paced_packet_sent(now, wire_len);
            } else {
                self.cc.record_wire_bytes(now, wire_len);
            }
            for (lane, (seqs, n)) in self.reliable.iter_mut().zip(emitted) {
                if n > 0 {
                    lane.tx
                        .record_tx_packet_wire_bytes(seqs.get(..n).unwrap_or_default(), wire_len);
                }
            }
        }
    }
    fn pack_packet(&mut self, b: &mut TxPacketBuilder, now: Timestamp, config: &UdpConfig) {
        if self.pending_handshake_confirm
            && b.append(InnerFrame::HandshakeConfirm, INNER_HANDSHAKE_CONFIRM_BYTES)
        {
            self.pending_handshake_confirm = false;
        }
        if let Some(pid) = self.pending_auth_accept
            && b.append(
                InnerFrame::AuthAccept {
                    peer_id: pid.0,
                    params: self.params,
                },
                INNER_AUTH_ACCEPT_BYTES,
            )
        {
            self.pending_auth_accept = None;
        }
        if let Some(ts) = self.pending_pong
            && b.append(InnerFrame::Pong(ts), INNER_PING_PONG_BYTES)
        {
            self.pending_pong = None;
        }
        if config.keepalive_interval_us > 0
            && now.saturating_sub(self.last_ping_sent_at) >= config.keepalive_interval_us
            && b.append(InnerFrame::Ping(now.as_micros()), INNER_PING_PONG_BYTES)
        {
            self.last_ping_sent_at = now;
        }
        // Due ACKs are control traffic; rotate across lanes so tight send budgets never starve
        // higher-index reliable lanes (Ordered / Gameplay).
        let ack_start = self.ack_cursor % RELIABLE_LANE_COUNT;
        for offset in 0..RELIABLE_LANE_COUNT {
            let idx = (ack_start + offset) % RELIABLE_LANE_COUNT;
            if let Some(lane) = self.reliable.get_mut(idx)
                && b.ack(lane, now, false)
            {
                self.ack_cursor = (idx + 1) % RELIABLE_LANE_COUNT;
            }
        }
        let paced = self.cc.can_send_paced();
        let fast_first = self.fast_first || !paced;
        let start_lane = self.reliable_cursor % RELIABLE_LANE_COUNT;
        let mut first_reliable = true;
        while b.frames_left > 0 {
            let before = b.frames_left;
            if fast_first && self.pack_fast(b, now) && paced && self.has_reliable_tx_work(now) {
                self.fast_first = false;
            }
            if paced {
                let cap_probe = self.cap_unadmitted_probe();
                // Two-pass priority scheduling:
                // - Pass 1 (`want_priority = true`): receiver-admitted multi-fragment completions
                //   and retransmit/skip recovery so admitted reassembly memory drains first.
                // - Pass 2 (`want_priority = false`): fair round-robin across BOTH single-chunk
                //   messages and probe-capped unadmitted multi-fragment starts so continuous
                //   single-chunk streams can never starve a Bulk transfer from starting.
                for want_priority in [true, false] {
                    for offset in 0..RELIABLE_LANE_COUNT {
                        let idx = (start_lane + offset) % RELIABLE_LANE_COUNT;
                        let is_priority = self
                            .reliable
                            .get(idx)
                            .is_some_and(|l| l.tx.has_priority_work());
                        if is_priority != want_priority {
                            continue;
                        }
                        let cwnd = self.cwnd_budget_for(idx);
                        let Some(lane) = self.reliable.get_mut(idx) else {
                            continue;
                        };
                        if b.reliable(lane, idx, now, &self.rtt, cwnd, cap_probe) && first_reliable
                        {
                            self.reliable_cursor = (idx + 1) % RELIABLE_LANE_COUNT;
                            first_reliable = false;
                            if !fast_first && self.has_unexpired_unreliable(now) {
                                self.fast_first = true;
                            }
                        }
                    }
                }
            }
            if !fast_first {
                self.pack_fast(b, now);
            }
            if before == b.frames_left {
                break;
            }
        }
        if !b.empty() {
            let pig_start = self.ack_cursor % RELIABLE_LANE_COUNT;
            for offset in 0..RELIABLE_LANE_COUNT {
                let idx = (pig_start + offset) % RELIABLE_LANE_COUNT;
                if let Some(lane) = self.reliable.get_mut(idx)
                    && b.ack(lane, now, true)
                {
                    self.ack_cursor = (idx + 1) % RELIABLE_LANE_COUNT;
                }
            }
        }
    }
    fn has_unexpired_unreliable(&self, now: Timestamp) -> bool {
        self.fast_tx.iter().any(|m| !m.is_expired(now))
            || self.latest_tx.iter().any(|m| !m.is_expired(now))
    }
    fn pack_fast(&mut self, b: &mut TxPacketBuilder, now: Timestamp) -> bool {
        // Prioritize UnreliableFast inputs/ACKs strictly ahead of UnreliableLatest snapshots.
        for (queue, bytes) in [
            (&mut self.fast_tx, &mut self.fast_tx_bytes),
            (&mut self.latest_tx, &mut self.latest_tx_bytes),
        ] {
            while let Some(msg) = queue.front() {
                let len = msg.payload.len();
                let expired = msg.is_expired(now);
                if !expired
                    && !b.append(
                        if msg.is_replaceable() {
                            InnerFrame::LatestDatagram(&msg.payload)
                        } else {
                            InnerFrame::FastDatagram(&msg.payload)
                        },
                        INNER_FAST_HEADER_BYTES + len,
                    )
                {
                    return false;
                }
                *bytes = bytes.saturating_sub(len);
                queue.pop_front();
                if expired {
                    self.application_drops = self.application_drops.saturating_add(1);
                    continue;
                }
                b.payload_bytes += len;
                return true;
            }
        }
        false
    }
    fn emit_packet(&mut self, b: TxPacketBuilder, out: &mut OutboundDatagrams) -> bool {
        let Some(next) = self.tx_seq.checked_add(1) else {
            return false;
        };
        let Some(payload) = b.seal(&self.keys, self.tx_dir, self.tx_seq) else {
            return false;
        };
        self.tx_seq = next;
        out.push_back(UdpDatagram {
            peer: self.remote_addr,
            payload,
        });
        true
    }
    pub(super) fn next_wakeup(&self, now: Timestamp, config: &UdpConfig) -> Option<Timestamp> {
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
            || !self.latest_tx.is_empty()
            || self.pending_pong.is_some()
            || self.pending_handshake_confirm
            || self.pending_auth_accept.is_some()
        {
            consider(now);
        }
        for lane in &self.reliable {
            if let Some(ts) = lane.rx.next_ack_wakeup(now) {
                consider(ts);
            }
        }
        let pace_wake = self.cc.next_pacing_wakeup(now);
        let cap_probe = self.cap_unadmitted_probe();
        for idx in 0..RELIABLE_LANE_COUNT {
            let (cwnd_rem, allow_min) = self.cwnd_budget_for(idx);
            let Some(tx_ts) = self.reliable.get(idx).and_then(|lane| {
                lane.tx
                    .next_tx_wakeup(now, cwnd_rem, allow_min, cap_probe, self.max_tx_plaintext)
            }) else {
                continue;
            };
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

    pub(super) fn telemetry(&self, now: Timestamp) -> TransportTelemetry {
        let [unordered, bulk, ordered, gameplay] = &self.reliable;
        TransportTelemetry {
            sampled_at: now,
            smoothed_rtt_us: self.rtt.srtt_us(),
            jitter_us: self.rtt.jitter_us(),
            packet_loss_ppm: self.cc.packet_loss_ppm(now),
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
                LaneTelemetry {
                    queued_messages: self.latest_tx.len(),
                    queued_bytes: self.latest_tx_bytes,
                    unacked_bytes: None,
                    software_retransmits: 0,
                },
                unordered.tx.telemetry(),
                bulk.tx.telemetry(),
                ordered.tx.telemetry(),
                gameplay.tx.telemetry(),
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

pub(super) fn encrypt_small_data_packet(
    keys: &SessionKeys,
    dir: DataDirection,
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
