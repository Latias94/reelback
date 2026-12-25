//! Mode A rollback over the fast lane. Every header identifies the *sender's*
//! player slot. Bind transport sessions explicitly before accepting peer data.
use crate::{
    AdvanceOutcome, BeforeFrame, CompletedTick, DesyncPolicy, DesyncReport, DisconnectReason,
    FastAckMessage, InputBundleLimits, InputPredictor, Lane, NoopTelemetrySink, OutboundMessage,
    PeerInputAckState, PollBudget, PollOutcome, RollbackAbort, RollbackBackend, RollbackSession,
    SendError, SessionId, SessionMode, SessionStatus, SubmitInputError, Timestamp, TransportDriver,
    TransportEvent, UnreliableCapability, pack_adaptive_input_bundle,
};
use alloc::{collections::BTreeMap, vec, vec::Vec};
use reelback_wire::{DecodeError, EncodeError};

/// Fast-lane input bundle.
pub const WIRE_TAG_ARENA_INPUT_BUNDLE: u8 = 0x61;
/// Fast-lane receipt bitmap.
pub const WIRE_TAG_ARENA_INPUT_ACK: u8 = 0x62;
/// Fast-lane cumulative settled prefix.
pub const WIRE_TAG_ARENA_DIGEST: u8 = 0x63;
const MEMBERSHIP_EPOCH: u32 = 1;

/// Implement on the backend input type. Decoders must consume the entire payload.
pub trait InputCodec<I> {
    /// Appends one deterministic input.
    fn encode_input(input: &I, out: &mut Vec<u8>) -> Result<(), EncodeError>;
    /// Decodes exactly one input.
    fn decode_input(bytes: &[u8]) -> Result<I, DecodeError>;
}

impl<const N: usize> InputCodec<[u8; N]> for [u8; N] {
    fn encode_input(input: &Self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        out.try_reserve(N).map_err(|_| EncodeError::BufferFull)?;
        out.extend_from_slice(input);
        Ok(())
    }

    fn decode_input(bytes: &[u8]) -> Result<Self, DecodeError> {
        bytes.try_into().map_err(|_| DecodeError::ValueOutOfRange)
    }
}

macro_rules! integer_codec {
    ($t:ty) => {
        impl InputCodec<$t> for $t {
            fn encode_input(input: &Self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
                <[u8; core::mem::size_of::<$t>()]>::encode_input(&input.to_le_bytes(), out)
            }
            fn decode_input(bytes: &[u8]) -> Result<Self, DecodeError> {
                Ok(Self::from_le_bytes(
                    bytes.try_into().map_err(|_| DecodeError::ValueOutOfRange)?,
                ))
            }
        }
    };
}

integer_codec!(u32);
integer_codec!(u64);

/// Host-visible network and rollback notifications.
#[derive(Debug)]
pub enum ArenaRoomEvent<E> {
    /// The host can now bind this connection to a remote player.
    PeerConnected {
        /// Generational transport handle.
        session_id: SessionId,
    },
    /// Any binding and pending samples for this session were discarded.
    PeerDisconnected {
        /// Retired handle.
        session_id: SessionId,
        /// Transport reason.
        reason: DisconnectReason,
    },
    /// Decoded remote input, including redundant retransmissions.
    RemoteInputReceived {
        /// Bound sender slot.
        player_idx: usize,
        /// Pre-step frame.
        frame: BeforeFrame,
        /// Whether this input triggered reconciliation.
        mispredicted: bool,
    },
    /// The report digests are cumulative prefixes at the sampled tick.
    DesyncDetected(DesyncReport),
    /// Transactional error returned by the backend on the previous advance.
    RollbackAborted(RollbackAbort<E>),
}

/// Synchronous failure to bind or advance a room.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArenaRoomError {
    /// Invalid, occupied or local player slot.
    InvalidBinding,
    /// Only initialized deterministic rollback sessions can advance.
    InvalidSession,
    /// Failed to submit the requested local input.
    Submit(SubmitInputError),
    /// Input could not be serialized.
    Encode(EncodeError),
    /// Input bundle could not be enqueued. Retry with the same input.
    Send(SendError),
    /// Poll for the complete backend abort and recovery disposition.
    RollbackAborted,
    /// The configured desync policy stopped simulation.
    Desync(DesyncPolicy),
}

struct Peer {
    player: usize,
    ack: PeerInputAckState,
    last_digest: Option<CompletedTick>,
    samples: BTreeMap<CompletedTick, (u64, [u8; 32])>,
}

/// A deterministic room. The host retains the live world. Initialize the session
/// from that world before polling and use a common checksum basis on all peers.
pub struct ArenaRoom<D, B: RollbackBackend, P> {
    driver: D,
    session: RollbackSession<B::Snapshot, B::Input>,
    predictor: P,
    default_input: B::Input,
    desired_redundancy: u8,
    peers: BTreeMap<SessionId, Peer>,
    abort: Option<RollbackAbort<B::Error>>,
    stopped: Option<DesyncPolicy>,
}

impl<D: TransportDriver, B: RollbackBackend, P: InputPredictor<B::Input>> ArenaRoom<D, B, P>
where
    B::Input: InputCodec<B::Input>,
{
    /// Wraps an initialized session and a predictor. Redundancy includes the live frame.
    pub fn new(
        driver: D,
        session: RollbackSession<B::Snapshot, B::Input>,
        predictor: P,
        default_input: B::Input,
        desired_redundancy: u8,
    ) -> Self {
        Self {
            driver,
            session,
            predictor,
            default_input,
            desired_redundancy,
            peers: BTreeMap::new(),
            abort: None,
            stopped: None,
        }
    }

    /// Read-only access to frontiers, snapshot metadata and diagnostics.
    pub fn session(&self) -> &RollbackSession<B::Snapshot, B::Input> {
        &self.session
    }

    /// Returns the session for checkpoint recovery or explicit backend cleanup.
    pub fn into_session(self) -> RollbackSession<B::Snapshot, B::Input> {
        self.session
    }

    /// Connection management and driver-specific operations.
    pub fn driver_mut(&mut self) -> &mut D {
        &mut self.driver
    }

    /// Increases input delay, using the configured default to fill new gaps.
    pub fn increase_input_delay(&mut self, delay: u8) {
        self.session
            .increase_input_delay(delay, &self.default_input);
    }

    /// Associates a connection with one remote slot until disconnect.
    pub fn bind_peer_player(
        &mut self,
        session_id: SessionId,
        player_idx: usize,
    ) -> Result<(), ArenaRoomError> {
        let cfg = self.session.config();
        if let Some(peer) = self.peers.get(&session_id) {
            return if peer.player == player_idx {
                Ok(())
            } else {
                Err(ArenaRoomError::InvalidBinding)
            };
        }
        if player_idx >= cfg.player_count
            || player_idx == cfg.local_player
            || self.peers.values().any(|p| p.player == player_idx)
        {
            return Err(ArenaRoomError::InvalidBinding);
        }
        self.peers.insert(
            session_id,
            Peer {
                player: player_idx,
                ack: PeerInputAckState::default(),
                last_digest: None,
                samples: BTreeMap::new(),
            },
        );
        Ok(())
    }

    /// Latest input receipt state for a bound peer.
    pub fn peer_ack(&self, id: SessionId) -> Option<&PeerInputAckState> {
        self.peers.get(&id).map(|p| &p.ack)
    }

    /// Processes incoming traffic, emits pending aborts and immediately flushes ACKs.
    pub fn poll(
        &mut self,
        now: Timestamp,
        budget: PollBudget,
        out: &mut Vec<ArenaRoomEvent<B::Error>>,
    ) -> PollOutcome {
        if let Some(abort) = self.abort.take() {
            out.push(ArenaRoomEvent::RollbackAborted(abort));
        }
        self.compare_samples(out);
        let mut events = Vec::new();
        let outcome = self.driver.poll(now, &mut events, budget);
        for event in events {
            match event {
                TransportEvent::Connected { session, .. } => {
                    out.push(ArenaRoomEvent::PeerConnected {
                        session_id: session,
                    })
                }
                TransportEvent::Disconnected { session, reason } => {
                    self.peers.remove(&session);
                    out.push(ArenaRoomEvent::PeerDisconnected {
                        session_id: session,
                        reason,
                    });
                }
                TransportEvent::Message(m) if m.lane == Lane::UnreliableFast => {
                    self.receive(m.session, &m.payload, out)
                }
                _ => {}
            }
        }
        self.compare_samples(out);
        self.driver.flush(now);
        outcome
    }

    fn receive(&mut self, id: SessionId, packet: &[u8], out: &mut Vec<ArenaRoomEvent<B::Error>>) {
        if self.stopped.is_some() {
            return;
        }
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        let [tag, sender, rest @ ..] = packet else {
            return;
        };
        if usize::from(*sender) != peer.player {
            return;
        }
        match *tag {
            WIRE_TAG_ARENA_INPUT_BUNDLE => {
                let Ok(inputs) = decode_bundle::<B::Input>(rest) else {
                    return;
                };
                for (frame, input) in inputs {
                    let mispredicted = self.session.receive_remote_input(peer.player, frame, input);
                    out.push(ArenaRoomEvent::RemoteInputReceived {
                        player_idx: peer.player,
                        frame,
                        mispredicted,
                    });
                }
                if let Some(ack) = self
                    .session
                    .build_input_ack_for(peer.player, MEMBERSHIP_EPOCH)
                    && let Ok(msg) = ack.into_fast_message()
                {
                    let mut bytes = vec![
                        WIRE_TAG_ARENA_INPUT_ACK,
                        self.session.config().local_player as u8,
                    ];
                    bytes.extend_from_slice(&msg.payload);
                    let _ = self
                        .driver
                        .try_send(id, OutboundMessage::fast_input(bytes, None));
                }
            }
            WIRE_TAG_ARENA_INPUT_ACK => {
                if let Ok(
                    ack @ FastAckMessage::InputAck {
                        membership_epoch: MEMBERSHIP_EPOCH,
                        contiguous_through,
                        ..
                    },
                ) = FastAckMessage::decode(rest)
                    && contiguous_through.is_none_or(|frame| {
                        self.session
                            .local_sent_history()
                            .last_key_value()
                            .is_some_and(|(&last, _)| frame <= last)
                    })
                {
                    peer.ack.apply_ack(ack);
                }
            }
            WIRE_TAG_ARENA_DIGEST => {
                if let Some((tick, rest)) = rest.split_first_chunk()
                    && let Some((basis, bytes)) = rest.split_first_chunk()
                    && let Ok(digest) = bytes.try_into()
                {
                    let tick = CompletedTick(u64::from_le_bytes(*tick));
                    let basis_token = u64::from_le_bytes(*basis);
                    if tick.get()
                        <= self
                            .session
                            .current_frame()
                            .get()
                            .saturating_add(self.session.config().input_capacity as u64)
                    {
                        peer.samples.insert(tick, (basis_token, digest));
                        if peer.samples.len() > 64 {
                            peer.samples.pop_last();
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn compare_samples(&mut self, out: &mut Vec<ArenaRoomEvent<B::Error>>) {
        if self.stopped.is_some() {
            return;
        }
        let Some(committed) = self.session.frontier().committed else {
            return;
        };
        for peer in self.peers.values_mut() {
            while let Some((&tick, &(remote_basis, remote_digest))) = peer.samples.first_key_value()
            {
                if tick > committed {
                    break;
                }
                peer.samples.pop_first();
                let Some(entry) = self.session.settled_log().get(tick) else {
                    continue;
                };
                if entry.basis_token != remote_basis {
                    continue;
                }
                if entry.cumulative_prefix != remote_digest {
                    out.push(ArenaRoomEvent::DesyncDetected(DesyncReport {
                        detected_tick: tick,
                        first_divergent_tick: None,
                        local_digest: entry.cumulative_prefix,
                        remote_digest,
                        basis_token: entry.basis_token,
                        first_divergent_stage: None,
                    }));
                    let policy = self.session.config().desync_policy;
                    if policy != DesyncPolicy::DetectAndReport {
                        self.stopped = Some(policy);
                        return;
                    }
                }
            }
        }
    }

    /// Submits and broadcasts input, reconciles, then advances one simulation step.
    /// On a waiting frame the original sample stays frozen until that frame advances.
    pub fn advance_local_frame(
        &mut self,
        backend: &mut B,
        local_input: B::Input,
        now: Timestamp,
    ) -> Result<AdvanceOutcome, ArenaRoomError> {
        let result = self.advance(backend, local_input);
        self.driver.flush(now);
        result
    }

    fn advance(
        &mut self,
        backend: &mut B,
        local_input: B::Input,
    ) -> Result<AdvanceOutcome, ArenaRoomError> {
        if let Some(policy) = self.stopped {
            return Err(ArenaRoomError::Desync(policy));
        }
        if self.abort.is_some() {
            return Err(ArenaRoomError::RollbackAborted);
        }
        if self.session.config().mode != SessionMode::DeterministicRollback
            || !matches!(
                self.session.status(),
                SessionStatus::Running | SessionStatus::WaitingForInputs
            )
        {
            return Err(ArenaRoomError::InvalidSession);
        }
        let target = self
            .session
            .current_frame()
            .checked_add(u64::from(self.session.input_delay()))
            .ok_or(ArenaRoomError::Submit(SubmitInputError::FrameOverflow))?;
        if !self.session.local_sent_history().contains_key(&target) {
            // A codec rejection must leave the slot free for a corrected input.
            encode_input(&local_input, &mut Vec::new())?;
            self.session
                .submit_local_input(local_input)
                .map_err(ArenaRoomError::Submit)?;
        }
        let sender = self.session.config().local_player as u8;
        for (&id, peer) in &mut self.peers {
            let caps = self
                .driver
                .capabilities(id)
                .ok_or(ArenaRoomError::Send(SendError::NotConnected))?;
            let mtu = self
                .driver
                .payload_limits(id)
                .ok_or(ArenaRoomError::Send(SendError::NotConnected))?
                .max_unreliable_payload;
            if mtu < 13 {
                return Err(ArenaRoomError::Send(SendError::TooLarge {
                    actual: 13,
                    maximum: mtu,
                }));
            }
            // On `ReliableFallback`, drain all unsent frames (including seeded `initial_input_delay`
            // / `increase_input_delay` frames) so TCP peers never lag permanently by `input_delay`.
            let is_reliable_fallback = caps.unreliable == UnreliableCapability::ReliableFallback;
            loop {
                // The frame prefix is the lower bound for variable-length codecs. Check actual lengths below.
                let frames = pack_adaptive_input_bundle(
                    self.session.local_sent_history(),
                    self.session.basis().origin_frame,
                    &peer.ack,
                    &caps,
                    InputBundleLimits {
                        desired_redundancy: self.desired_redundancy,
                        max_payload_bytes: mtu,
                        per_frame_bytes: 10,
                        header_bytes: 3,
                    },
                );
                if frames.is_empty() {
                    break;
                }
                let (packet, last) = encode_bundle(sender, frames, mtu)?;
                self.driver
                    .try_send(id, OutboundMessage::fast_input(packet, None))
                    .map_err(|r| ArenaRoomError::Send(r.error))?;
                if is_reliable_fallback {
                    peer.ack.mark_reliable_sent(last);
                } else {
                    break;
                }
            }
        }
        // execute_advance invokes execute_reconcile first and preserves its replay count.
        let outcome = self
            .session
            .execute_advance(backend, &self.predictor, &mut NoopTelemetrySink)
            .map_err(|abort| {
                self.abort = Some(abort);
                ArenaRoomError::RollbackAborted
            })?;
        if let Some(entry) = self.session.settled_log().latest() {
            for (&id, peer) in &mut self.peers {
                if peer.last_digest == Some(entry.tick) {
                    continue;
                }
                let mut bytes = vec![WIRE_TAG_ARENA_DIGEST, sender];
                bytes.extend_from_slice(&entry.tick.get().to_le_bytes());
                bytes.extend_from_slice(&entry.basis_token.to_le_bytes());
                bytes.extend_from_slice(&entry.cumulative_prefix);
                if self
                    .driver
                    .try_send(id, OutboundMessage::fast_input(bytes, None))
                    .is_ok()
                {
                    peer.last_digest = Some(entry.tick);
                }
            }
        }
        Ok(outcome)
    }
}

fn decode_bundle<I: InputCodec<I>>(bytes: &[u8]) -> Result<Vec<(BeforeFrame, I)>, DecodeError> {
    let (&count, mut rest) = bytes.split_first().ok_or(DecodeError::UnexpectedEof)?;
    if count == 0 {
        return Err(DecodeError::ValueOutOfRange);
    }
    let mut frames = Vec::new();
    for _ in 0..count {
        let (frame, tail) = rest.split_first_chunk().ok_or(DecodeError::UnexpectedEof)?;
        let (len, tail) = tail.split_first_chunk().ok_or(DecodeError::UnexpectedEof)?;
        let (payload, tail) = tail
            .split_at_checked(usize::from(u16::from_le_bytes(*len)))
            .ok_or(DecodeError::UnexpectedEof)?;
        let frame = BeforeFrame(u64::from_le_bytes(*frame));
        if frames.last().is_some_and(|(prev, _)| *prev >= frame) {
            return Err(DecodeError::ValueOutOfRange);
        }
        frames.push((frame, I::decode_input(payload)?));
        rest = tail;
    }
    if !rest.is_empty() {
        return Err(DecodeError::TrailingData);
    }
    Ok(frames)
}

fn encode_input<I: InputCodec<I>>(input: &I, bytes: &mut Vec<u8>) -> Result<u16, ArenaRoomError> {
    bytes.clear();
    I::encode_input(input, bytes).map_err(ArenaRoomError::Encode)?;
    u16::try_from(bytes.len()).map_err(|_| ArenaRoomError::Encode(EncodeError::ValueOutOfRange))
}

fn encode_bundle<I: InputCodec<I>>(
    sender: u8,
    mut frames: Vec<(BeforeFrame, I)>,
    mtu: usize,
) -> Result<(Vec<u8>, BeforeFrame), ArenaRoomError> {
    // Reserve space for the live frame before adding redundant gaps. If only
    // one fits, prefer the oldest missing input so lockstep can make progress.
    let (newest, input) = frames
        .pop()
        .ok_or(ArenaRoomError::Encode(EncodeError::ValueOutOfRange))?;
    let mut live = Vec::new();
    let live_len = encode_input(&input, &mut live)?;
    let mut bytes = vec![WIRE_TAG_ARENA_INPUT_BUNDLE, sender, 0];
    let mut count = 0u8;
    let mut encoded = Vec::new();
    let mut last = newest;
    for (frame, input) in frames {
        let len = encode_input(&input, &mut encoded)?;
        let actual = bytes.len() + 10 + encoded.len();
        if count > 0 && actual + 10 + live.len() > mtu {
            break;
        }
        if actual > mtu {
            return Err(ArenaRoomError::Send(SendError::TooLarge {
                actual,
                maximum: mtu,
            }));
        }
        bytes.extend_from_slice(&frame.get().to_le_bytes());
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(&encoded);
        count = count.saturating_add(1);
        last = frame;
    }
    let actual = bytes.len() + 10 + live.len();
    if actual <= mtu {
        bytes.extend_from_slice(&newest.get().to_le_bytes());
        bytes.extend_from_slice(&live_len.to_le_bytes());
        bytes.extend_from_slice(&live);
        count = count.saturating_add(1);
        last = newest;
    } else if count == 0 {
        return Err(ArenaRoomError::Send(SendError::TooLarge {
            actual,
            maximum: mtu,
        }));
    }
    if let Some(n) = bytes.get_mut(2) {
        *n = count;
    }
    Ok((bytes, last))
}
