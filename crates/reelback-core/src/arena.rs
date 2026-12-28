//! Mode A rollback over the fast lane. Every header identifies the *sender's*
//! player slot. Bind transport sessions explicitly before accepting peer data.
use crate::{
    AdvanceOutcome, BeforeFrame, CompletedTick, DesyncPolicy, DesyncReport, DisconnectReason,
    FastAckMessage, InputBundleLimits, InputPredictor, InsertInputOutcome, Lane, NoopTelemetrySink,
    OutboundMessage, PeerInputAckState, PollBudget, PollOutcome, RemoteInputError, RollbackAbort,
    RollbackBackend, RollbackSession, SendError, SessionId, SessionMode, SessionStatus,
    SubmitInputError, Timestamp, TransportDriver, TransportEvent, UnreliableCapability,
    pack_adaptive_input_bundle_into,
};
use alloc::{collections::BTreeMap, vec, vec::Vec};
use reelback_wire::{DecodeError, EncodeError};

/// Fast-lane input bundle. The tag and sender are followed by the little-endian
/// timeline epoch (u32), frame count (u8), and length-prefixed frame records.
pub const WIRE_TAG_ARENA_INPUT_BUNDLE: u8 = 0x61;
/// Fast-lane receipt bitmap. The tag and sender are followed by the little-endian
/// input window origin (u64) and an InputAck stamped with the timeline epoch.
pub const WIRE_TAG_ARENA_INPUT_ACK: u8 = 0x62;
/// Fast-lane cumulative settled prefix.
pub const WIRE_TAG_ARENA_DIGEST: u8 = 0x63;
/// Requests a fresh input ACK for this sender and timeline epoch.
pub const WIRE_TAG_ARENA_ACK_PING: u8 = 0x64;
const BUNDLE_HEADER: usize = 2 + 4 + 1; // tag, sender, epoch, count
const MAX_EARLY_PACKETS: usize = 32;
const MAX_MTU_PROBES: u8 = 4;
// The digest is larger than even the largest (163-bit) InputAck.
const ARENA_MIN_MTU: usize = 2 + 8 + 8 + 32; // digest tag, sender, tick, basis, prefix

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
    /// Application data delivered immediately, including during player negotiation.
    AppMessageReceived {
        /// Connected transport session.
        session_id: SessionId,
        /// Original delivery lane.
        lane: Lane,
        /// Message body without the room tag.
        payload: Vec<u8>,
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
    /// Fast-lane acknowledgement rejected by the transport.
    AckRejected(SessionId, SendError),
}

/// Synchronous failure to bind or advance a room.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArenaRoomError {
    /// Invalid, occupied or local player slot.
    InvalidBinding,
    /// A required input was trimmed or cannot be retransmitted at the current MTU.
    NeedsResync,
    /// Only initialized deterministic rollback sessions can advance.
    InvalidSession,
    /// Failed to submit the requested local input.
    Submit(SubmitInputError),
    /// Input could not be serialized.
    Encode(EncodeError),
    /// Input bundle could not be enqueued. A failed MTU preflight leaves new inputs
    /// editable. Once submitted, retries reuse the original sample.
    Send(SendError),
    /// Poll for the complete backend abort and recovery disposition.
    RollbackAborted,
    /// The configured desync policy stopped simulation.
    Desync(DesyncPolicy),
}

enum PeerState<I> {
    AwaitingBinding(Vec<Vec<u8>>),
    Bound(Peer<I>),
}
struct Peer<I> {
    // Oldest unsendable frame and number of unanswered ACK probes.
    mtu_probe: Option<(BeforeFrame, u8)>,
    future: BTreeMap<BeforeFrame, I>,
    recovery_inputs: Vec<Vec<u8>>,
    player: usize,
    ack: PeerInputAckState,
    last_digest: Option<CompletedTick>,
    samples: BTreeMap<CompletedTick, (u64, [u8; 32])>,
}

/// A deterministic room. The host retains the live world. Initialize the session
/// from that world before polling and use a common checksum basis on all peers.
/// For rematches on live connections, use [`RollbackSession::reinitialize_with_seed`]
/// with a fresh shared seed. A fresh reset that repeats the basis closes existing
/// connections with [`DisconnectReason::LocalClose`] code 409.
pub struct ArenaRoom<D, B: RollbackBackend, P, E = (), T = NoopTelemetrySink> {
    frame_time: Timestamp,
    driver: D,
    session: RollbackSession<B::Snapshot, B::Input, E>,
    synced_timeline_gen: u64,
    synced_basis: crate::ChecksumBasis,
    predictor: P,
    default_input: B::Input,
    desired_redundancy: u8,
    telemetry: T,
    peers: BTreeMap<SessionId, PeerState<B::Input>>,
    abort: Option<RollbackAbort<B::Error>>,
    deferred: Vec<ArenaRoomEvent<B::Error>>,
    encoded: BTreeMap<BeforeFrame, Vec<u8>>,
    decoded: Vec<(BeforeFrame, B::Input)>,
    events: Vec<TransportEvent>,
}

impl<D: TransportDriver, B: RollbackBackend, P: InputPredictor<B::Input>, E>
    ArenaRoom<D, B, P, E, NoopTelemetrySink>
where
    B::Input: InputCodec<B::Input>,
{
    /// Wraps an initialized session and a predictor with [`NoopTelemetrySink`].
    /// Redundancy includes the live frame.
    pub fn new(
        driver: D,
        session: RollbackSession<B::Snapshot, B::Input, E>,
        predictor: P,
        default_input: B::Input,
        desired_redundancy: u8,
    ) -> Self {
        Self::with_telemetry(
            driver,
            session,
            predictor,
            default_input,
            desired_redundancy,
            NoopTelemetrySink,
        )
    }
}

impl<
    D: TransportDriver,
    B: RollbackBackend,
    P: InputPredictor<B::Input>,
    E,
    T: crate::TelemetrySink,
> ArenaRoom<D, B, P, E, T>
where
    B::Input: InputCodec<B::Input>,
{
    /// Wraps an initialized session, predictor, and custom [`crate::TelemetrySink`] so every
    /// rollback, advance, and checkpoint operation automatically emits telemetry.
    pub fn with_telemetry(
        driver: D,
        session: RollbackSession<B::Snapshot, B::Input, E>,
        predictor: P,
        default_input: B::Input,
        desired_redundancy: u8,
        telemetry: T,
    ) -> Self {
        let synced_timeline_gen = session.timeline_generation();
        let synced_basis = session.basis();
        Self {
            frame_time: Timestamp::ZERO,
            driver,
            session,
            synced_timeline_gen,
            synced_basis,
            predictor,
            default_input,
            desired_redundancy,
            telemetry,
            peers: BTreeMap::new(),
            abort: None,
            deferred: Vec::new(),
            encoded: BTreeMap::new(),
            decoded: Vec::new(),
            events: Vec::new(),
        }
    }

    /// Read-only access to the room's telemetry sink.
    #[must_use]
    pub const fn telemetry(&self) -> &T {
        &self.telemetry
    }

    /// Mutable access to the room's telemetry sink (for example to drain a `TraceRecorder`).
    pub fn telemetry_mut(&mut self) -> &mut T {
        &mut self.telemetry
    }

    /// Read-only access to frontiers, snapshot metadata and diagnostics.
    #[must_use]
    pub fn session(&self) -> &RollbackSession<B::Snapshot, B::Input, E> {
        &self.session
    }

    /// Direct access for advanced host operations. Prefer [`Self::resume_from_checkpoint`]
    /// and [`Self::advance_local_frame`] to keep peer ACKs and history synchronized.
    pub fn session_mut(&mut self) -> &mut RollbackSession<B::Snapshot, B::Input, E> {
        &mut self.session
    }

    /// Exports the confirmed boundary while preserving the live speculative world.
    pub fn export_confirmed_portable_checkpoint<Err>(
        &mut self,
        backend: &mut B,
        out: &mut Vec<u8>,
    ) -> Result<(BeforeFrame, crate::CheckpointAnchor), RollbackAbort<Err>>
    where
        B: crate::PortableCheckpoint<Error = Err> + RollbackBackend<Error = Err>,
    {
        self.session
            .export_confirmed_portable_checkpoint(backend, out, &mut self.telemetry)
    }

    /// Sends application data to a connected session even before player binding.
    pub fn send_app_message(
        &mut self,
        session_id: SessionId,
        lane: Lane,
        payload: &[u8],
    ) -> Result<(), SendError> {
        self.sync_session_timeline();
        if !self.peers.contains_key(&session_id) {
            return Err(SendError::NotConnected);
        }
        self.driver
            .try_send(
                session_id,
                crate::room::build_app_outbound_message(lane, payload),
                self.frame_time,
            )
            .map_err(|r| r.error)
    }

    /// Sends a typed application message on its declared lane.
    pub fn send_typed_app_message<M: crate::AppMessage>(
        &mut self,
        session_id: SessionId,
        message: &M,
    ) -> Result<(), crate::AppMessageError> {
        let bytes = crate::room::encode_app(message)?;
        self.send_app_message(session_id, M::LANE, &bytes)
            .map_err(crate::AppMessageError::Send)
    }

    /// Reports delivery attempts to all connected sessions except the optional exclusion.
    pub fn broadcast_app_message(
        &mut self,
        lane: Lane,
        payload: &[u8],
        exclude: Option<SessionId>,
        mut report: impl FnMut(SessionId, Result<(), SendError>),
    ) {
        self.sync_session_timeline();
        for &id in self.peers.keys() {
            if Some(id) != exclude {
                report(
                    id,
                    self.driver
                        .try_send(
                            id,
                            crate::room::build_app_outbound_message(lane, payload),
                            self.frame_time,
                        )
                        .map_err(|r| r.error),
                );
            }
        }
    }

    /// Returns the session for checkpoint recovery or explicit backend cleanup.
    pub fn into_session(self) -> RollbackSession<B::Snapshot, B::Input, E> {
        self.session
    }

    /// Connection management and driver-specific operations.
    pub fn driver_mut(&mut self) -> &mut D {
        &mut self.driver
    }

    /// Drains confirmed host effects, keeping the session inside the room.
    pub fn drain_confirmed_effects(&mut self) -> Vec<(crate::EffectId, E)> {
        let Some(tick) = self.session.confirmed_effect_horizon() else {
            return Vec::new();
        };
        self.session.effects_mut().drain_confirmed(tick)
    }
    /// Nonzero wire epoch derived from the currently installed checksum basis.
    #[must_use]
    pub fn timeline_epoch(&self) -> u32 {
        Self::wire_epoch(self.session.basis())
    }

    fn wire_epoch(basis: crate::ChecksumBasis) -> u32 {
        let token = basis.token;
        ((token as u32) ^ ((token >> 32) as u32)).max(1)
    }

    fn sync_session_timeline(&mut self) {
        let current_gen = self.session.timeline_generation();
        if current_gen == self.synced_timeline_gen {
            return;
        }
        let previously_initialized = self.synced_timeline_gen != 0;
        let previous_basis = self.synced_basis;
        let current_basis = self.session.basis();
        let frame = self.session.input_window_origin();
        let adjacent = current_gen == self.synced_timeline_gen.wrapping_add(1);
        self.synced_timeline_gen = current_gen;
        self.encoded.clear();
        self.synced_basis = current_basis;
        let same_basis =
            adjacent && self.session.last_reset_same_epoch() && previous_basis == current_basis;
        // No packet on these connections can distinguish two fresh matches
        // sharing an epoch. Drop bindings and queued inputs together.
        if previously_initialized
            && !same_basis
            && Self::wire_epoch(previous_basis) == Self::wire_epoch(current_basis)
        {
            for id in core::mem::take(&mut self.peers).into_keys() {
                self.driver
                    .disconnect(id, DisconnectReason::LocalClose(409));
            }
        }
        let mut recovery = Vec::new();
        for (&id, p) in &mut self.peers {
            match p {
                PeerState::Bound(p) => {
                    if same_basis || previous_basis != current_basis {
                        recovery.extend(p.recovery_inputs.drain(..).map(|packet| (id, packet)));
                    } else {
                        p.recovery_inputs.clear();
                    }
                    p.mtu_probe = None;
                    p.samples.clear();
                    p.future.retain(|&f, _| same_basis && f >= frame);
                    let cursor = p.ack.last_sent_reliable;
                    p.ack = PeerInputAckState::default();
                    if same_basis
                        && self
                            .driver
                            .capabilities(id)
                            .is_some_and(|c| c.unreliable == UnreliableCapability::ReliableFallback)
                    {
                        p.ack.last_sent_reliable = cursor;
                    }
                    p.last_digest = None;
                }
                PeerState::AwaitingBinding(packets) => {
                    packets.retain(|packet| packet.first() == Some(&WIRE_TAG_ARENA_INPUT_BUNDLE));
                }
            }
        }
        let mut events = core::mem::take(&mut self.deferred);
        events.clear();
        for (id, packet) in recovery {
            // Revalidate sender, timeline and frame window against the installed snapshot.
            self.receive(id, &packet, &mut events);
        }
        self.deferred = events;
        self.retry_future();
        self.decoded.clear();
        self.abort = None;
    }

    /// Installs a checkpoint atomically. Transport bindings survive, old ACKs and samples do not.
    /// Same-basis recovery retains confirmed inputs for all players at and beyond the checkpoint.
    pub fn resume_from_checkpoint<Err>(
        &mut self,
        backend: &mut B,
        bytes: &[u8],
        anchor: Option<crate::CheckpointAnchor>,
        delay: crate::CheckpointDelayPolicy<'_, B::Input>,
    ) -> Result<BeforeFrame, RollbackAbort<Err>>
    where
        B: crate::PortableCheckpoint<Error = Err> + RollbackBackend<Error = Err>,
    {
        self.sync_session_timeline();
        let frame = self.session.apply_portable_checkpoint(
            backend,
            bytes,
            anchor,
            delay,
            &mut self.telemetry,
        )?;
        self.sync_session_timeline();
        Ok(frame)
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
        self.sync_session_timeline();
        let cfg = self.session.config();
        if let Some(PeerState::Bound(peer)) = self.peers.get(&session_id) {
            return if peer.player == player_idx {
                Ok(())
            } else {
                Err(ArenaRoomError::InvalidBinding)
            };
        }
        if player_idx >= cfg.player_count
            || player_idx == cfg.local_player
            || self
                .peers
                .values()
                .any(|p| matches!(p, PeerState::Bound(peer) if peer.player == player_idx))
        {
            return Err(ArenaRoomError::InvalidBinding);
        }
        if self
            .driver
            .capabilities(session_id)
            .is_some_and(|c| c.unreliable == UnreliableCapability::ReliableFallback)
            && self
                .session
                .was_local_frame_trimmed(self.session.input_window_origin())
        {
            return Err(ArenaRoomError::NeedsResync);
        }
        let prior = self.peers.insert(
            session_id,
            PeerState::Bound(Peer {
                mtu_probe: None,
                future: BTreeMap::new(),
                recovery_inputs: Vec::new(),
                player: player_idx,
                ack: PeerInputAckState::default(),
                last_digest: None,
                samples: BTreeMap::new(),
            }),
        );
        if let Some(PeerState::AwaitingBinding(packets)) = prior {
            let mut events = core::mem::take(&mut self.deferred);
            for packet in packets {
                self.receive(session_id, &packet, &mut events);
            }
            self.compare_samples(&mut events);
            self.deferred = events;
        }
        Ok(())
    }

    /// Latest input receipt state for a bound peer.
    #[must_use]
    pub fn peer_ack(&self, id: SessionId) -> Option<&PeerInputAckState> {
        match self.peers.get(&id)? {
            PeerState::Bound(p) => Some(&p.ack),
            PeerState::AwaitingBinding(_) => None,
        }
    }

    /// Processes incoming traffic, emits pending aborts and immediately flushes ACKs.
    pub fn poll(
        &mut self,
        now: Timestamp,
        budget: PollBudget,
        out: &mut Vec<ArenaRoomEvent<B::Error>>,
    ) -> PollOutcome {
        self.frame_time = now;
        self.sync_session_timeline();
        self.retry_future();
        out.append(&mut self.deferred);
        if let Some(abort) = self.abort.take() {
            out.push(ArenaRoomEvent::RollbackAborted(abort));
        }
        self.compare_samples(out);
        let mut events = core::mem::take(&mut self.events);
        let outcome = self.driver.poll(now, &mut events, budget);
        for event in events.drain(..) {
            match event {
                TransportEvent::Connected { session, .. } => {
                    self.peers
                        .entry(session)
                        .or_insert_with(|| PeerState::AwaitingBinding(Vec::new()));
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
                TransportEvent::Message(mut m)
                    if self.peers.contains_key(&m.session)
                        && m.payload.first() == Some(&crate::WIRE_TAG_APP_MESSAGE) =>
                {
                    m.payload.remove(0);
                    out.push(ArenaRoomEvent::AppMessageReceived {
                        session_id: m.session,
                        lane: m.lane,
                        payload: m.payload,
                    });
                }
                TransportEvent::Message(m) if m.lane == Lane::UnreliableFast => {
                    if let Some(PeerState::AwaitingBinding(packets)) =
                        self.peers.get_mut(&m.session)
                    {
                        if packets.len() < MAX_EARLY_PACKETS {
                            packets.push(m.payload);
                        } else {
                            self.peers.remove(&m.session);
                            self.driver
                                .disconnect(m.session, DisconnectReason::TransportFault(413));
                        }
                    } else {
                        self.receive(m.session, &m.payload, out)
                    }
                }
                _ => {}
            }
        }
        self.events = events;
        self.compare_samples(out);
        self.driver.flush(now);
        outcome
    }

    fn send_ack(
        now: Timestamp,
        session: &RollbackSession<B::Snapshot, B::Input, E>,
        driver: &mut D,
        id: SessionId,
        player: usize,
        epoch: u32,
        out: &mut Vec<ArenaRoomEvent<B::Error>>,
    ) {
        if let Some(ack) = session.build_input_ack_for(player, epoch)
            && let Ok(msg) = ack.into_fast_message()
        {
            let mut bytes = vec![
                WIRE_TAG_ARENA_INPUT_ACK,
                session.config().local_player as u8,
            ];
            bytes.extend_from_slice(&session.input_window_origin().get().to_le_bytes());
            bytes.extend_from_slice(&msg.payload);
            if let Err(rejected) =
                driver.try_send(id, OutboundMessage::fast_input(bytes, None), now)
            {
                out.push(ArenaRoomEvent::AckRejected(id, rejected.error));
            }
        }
    }

    // Retry in frame order. The first future miss fences all later frames.
    fn retry_future(&mut self) {
        if !matches!(
            self.session.status(),
            SessionStatus::Running | SessionStatus::WaitingForInputs
        ) {
            return;
        }
        let epoch = self.timeline_epoch();
        self.peers.retain(|&id, state| {
            let PeerState::Bound(peer) = state else {
                return true;
            };
            let mut inserted = false;
            while let Some((&frame, input)) = peer.future.first_key_value() {
                match self
                    .session
                    .try_receive_remote_input(peer.player, frame, input.clone())
                {
                    Ok(InsertInputOutcome::Inserted { mispredicted }) => {
                        inserted = true;
                        self.deferred.push(ArenaRoomEvent::RemoteInputReceived {
                            player_idx: peer.player,
                            frame,
                            mispredicted,
                        });
                    }
                    Err(RemoteInputError::OutOfWindow) => break,
                    Err(RemoteInputError::ConflictingDuplicate) => {
                        self.driver
                            .disconnect(id, DisconnectReason::TransportFault(409));
                        return false;
                    }
                    _ => {}
                }
                peer.future.pop_first();
            }
            if inserted {
                Self::send_ack(
                    self.frame_time,
                    &self.session,
                    &mut self.driver,
                    id,
                    peer.player,
                    epoch,
                    &mut self.deferred,
                );
            }
            true
        });
    }

    fn receive(&mut self, id: SessionId, packet: &[u8], out: &mut Vec<ArenaRoomEvent<B::Error>>) {
        if matches!(
            self.session.status(),
            SessionStatus::Resynchronizing | SessionStatus::Synchronizing | SessionStatus::Poisoned
        ) && packet.first() == Some(&WIRE_TAG_ARENA_INPUT_BUNDLE)
            && self
                .driver
                .capabilities(id)
                .is_some_and(|caps| caps.unreliable == UnreliableCapability::ReliableFallback)
            && let Some(PeerState::Bound(peer)) = self.peers.get_mut(&id)
        {
            // Ordered transports hand off a frame only once. Keep it across failed restores.
            if peer.recovery_inputs.len() < MAX_EARLY_PACKETS {
                peer.recovery_inputs.push(packet.to_vec());
            } else {
                self.peers.remove(&id);
                self.driver
                    .disconnect(id, DisconnectReason::TransportFault(413));
            }
            return;
        }
        if !matches!(
            self.session.status(),
            SessionStatus::Running | SessionStatus::WaitingForInputs
        ) {
            return;
        }
        let epoch = self.timeline_epoch();
        let Some(PeerState::Bound(peer)) = self.peers.get_mut(&id) else {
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
                let Some((wire_epoch, bundle)) = rest.split_first_chunk() else {
                    return;
                };
                if u32::from_le_bytes(*wire_epoch) != epoch
                    || decode_bundle(bundle, &mut self.decoded).is_err()
                {
                    return;
                };
                let reliable = self
                    .driver
                    .capabilities(id)
                    .is_some_and(|c| c.unreliable == UnreliableCapability::ReliableFallback);
                let player = peer.player;
                for (frame, input) in self.decoded.drain(..) {
                    let fault = if let Some(prior) = peer.future.get(&frame) {
                        if prior == &input {
                            continue;
                        }
                        409
                    } else {
                        // Only stream inputs may need a second delivery attempt.
                        let retry = (reliable && frame >= self.session.current_frame())
                            .then(|| input.clone());
                        match self.session.try_receive_remote_input(player, frame, input) {
                            Ok(InsertInputOutcome::Inserted { mispredicted }) => {
                                out.push(ArenaRoomEvent::RemoteInputReceived {
                                    player_idx: player,
                                    frame,
                                    mispredicted,
                                });
                                continue;
                            }
                            Err(RemoteInputError::OutOfWindow) => {
                                let Some(input) = retry else {
                                    continue;
                                };
                                if peer.future.len() < MAX_EARLY_PACKETS {
                                    peer.future.insert(frame, input);
                                    continue;
                                }
                                413
                            }
                            Err(RemoteInputError::ConflictingDuplicate) => 409,
                            _ => continue,
                        }
                    };
                    self.peers.remove(&id);
                    self.driver
                        .disconnect(id, DisconnectReason::TransportFault(fault));
                    return;
                }
                Self::send_ack(
                    self.frame_time,
                    &self.session,
                    &mut self.driver,
                    id,
                    player,
                    epoch,
                    out,
                );
            }
            WIRE_TAG_ARENA_ACK_PING if rest == epoch.to_le_bytes() => {
                Self::send_ack(
                    self.frame_time,
                    &self.session,
                    &mut self.driver,
                    id,
                    peer.player,
                    epoch,
                    out,
                );
            }
            WIRE_TAG_ARENA_INPUT_ACK => {
                let Some((origin, rest)) = rest.split_first_chunk() else {
                    return;
                };
                let origin = BeforeFrame(u64::from_le_bytes(*origin));
                if let Ok(
                    ack @ FastAckMessage::InputAck {
                        membership_epoch,
                        contiguous_through,
                        ..
                    },
                ) = FastAckMessage::decode(rest)
                    && membership_epoch == epoch
                    && let Some((&last, _)) = self.session.local_sent_history().last_key_value()
                    && origin.get() <= last.get().saturating_add(1)
                    && contiguous_through.is_none_or(|frame| frame >= origin && frame <= last)
                {
                    peer.ack
                        .apply_window_ack(self.session.input_window_origin(), origin, ack);
                    if let Some((frame, _)) = peer.mtu_probe
                        && peer.ack.window_origin == Some(origin)
                    {
                        // Surface a confirmed gap on the next fallible advance. A
                        // later covering ACK before then still cancels the probe.
                        peer.mtu_probe =
                            (!peer.ack.is_acked(self.session.input_window_origin(), frame))
                                .then_some((frame, MAX_MTU_PROBES));
                    }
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
        if !matches!(
            self.session.status(),
            SessionStatus::Running | SessionStatus::WaitingForInputs
        ) {
            return;
        }
        let Some(committed) = self.session.frontier().committed else {
            return;
        };
        for state in self.peers.values_mut() {
            let PeerState::Bound(peer) = state else {
                continue;
            };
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
                    self.session.record_desync_detected();
                    if self.session.config().desync_policy != DesyncPolicy::DetectAndReport {
                        return;
                    }
                }
            }
        }
    }

    /// Submits and broadcasts input, reconciles, then advances one simulation step, forwarding
    /// rollback telemetry to the room's sink. On a waiting frame the original sample stays frozen
    /// until that frame advances.
    pub fn advance_local_frame(
        &mut self,
        backend: &mut B,
        local_input: B::Input,
        now: Timestamp,
    ) -> Result<AdvanceOutcome, ArenaRoomError> {
        self.sync_session_timeline();
        if let Err(abort) = self.session.require_plain_api() {
            self.abort.get_or_insert(abort);
            return Err(ArenaRoomError::RollbackAborted);
        }
        self.frame_time = now;
        let result = self.advance(backend, local_input, RollbackSession::execute_advance);
        self.driver.flush(now);
        result
    }

    /// Advances a frame using the backend's transactional effect writer, forwarding rollback
    /// telemetry to the room's sink.
    pub fn advance_local_frame_effectful(
        &mut self,
        backend: &mut B,
        local_input: B::Input,
        now: Timestamp,
    ) -> Result<AdvanceOutcome, ArenaRoomError>
    where
        B: crate::EffectfulBackend<E>,
    {
        self.frame_time = now;
        let result = self.advance(
            backend,
            local_input,
            RollbackSession::execute_advance_effectful,
        );
        self.driver.flush(now);
        result
    }
    fn advance(
        &mut self,
        backend: &mut B,
        local_input: B::Input,
        execute: impl FnOnce(
            &mut RollbackSession<B::Snapshot, B::Input, E>,
            &mut B,
            &P,
            &mut T,
        ) -> Result<AdvanceOutcome, RollbackAbort<B::Error>>,
    ) -> Result<AdvanceOutcome, ArenaRoomError> {
        self.sync_session_timeline();
        match self.session.status() {
            SessionStatus::Halted => return Err(ArenaRoomError::Desync(DesyncPolicy::Halt)),
            SessionStatus::Resynchronizing => {
                return Err(ArenaRoomError::Desync(DesyncPolicy::TriggerResync));
            }
            _ => {}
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
        self.retry_future();
        let target = self
            .session
            .current_frame()
            .checked_add(u64::from(self.session.input_delay()))
            .ok_or(ArenaRoomError::Submit(SubmitInputError::FrameOverflow))?;
        let history = self.session.local_sent_history();
        let existing = history.get(&target);
        // Only frozen frames enter the cache. Failed preflight leaves new samples editable.
        self.encoded.retain(|frame, _| history.contains_key(frame));
        for (&frame, input) in history {
            if let alloc::collections::btree_map::Entry::Vacant(slot) = self.encoded.entry(frame) {
                let mut bytes = Vec::new();
                encode_input(input, &mut bytes)?;
                slot.insert(bytes);
            }
        }
        let mut live = Vec::new();
        let live_len = if let Some(bytes) = self.encoded.get(&target) {
            bytes.len()
        } else {
            encode_input(&local_input, &mut live)?;
            live.len()
        };
        let epoch = self.timeline_epoch();
        let origin = self.session.input_window_origin();
        let mut destinations = Vec::new();
        // Snapshot every peer's limits before freezing a sample or sending to any peer.
        for (&id, state) in &mut self.peers {
            let PeerState::Bound(peer) = state else {
                continue;
            };
            let caps = self
                .driver
                .capabilities(id)
                .ok_or(ArenaRoomError::Send(SendError::NotConnected))?;
            let mtu = self
                .driver
                .payload_limits(id)
                .ok_or(ArenaRoomError::Send(SendError::NotConnected))?
                .max_unreliable_payload;
            check_mtu(ARENA_MIN_MTU, mtu)?;
            let floor = origin.max(peer.ack.window_origin.unwrap_or_default());
            let is_reliable_fallback = caps.unreliable == UnreliableCapability::ReliableFallback;
            let start = if is_reliable_fallback {
                let Some(next) = peer.ack.next_reliable_frame(floor) else {
                    continue;
                };
                if self.session.was_local_frame_trimmed(next) {
                    return Err(ArenaRoomError::NeedsResync);
                }
                next
            } else if let Some(through) = peer.ack.contiguous_through {
                floor.max(through.checked_add(1).unwrap_or(through))
            } else {
                floor
            };
            let target_needs_send = if is_reliable_fallback {
                target >= start
            } else {
                target >= floor && !peer.ack.is_acked(floor, target)
            };
            let mut has_unacked = target_needs_send;
            if target_needs_send {
                check_mtu(BUNDLE_HEADER + 10 + live_len, mtu)?;
            }
            let mut probe = None;
            for (&frame, bytes) in self.encoded.range(start..) {
                if frame != target && !peer.ack.is_acked(floor, frame) {
                    has_unacked = true;
                    let required = BUNDLE_HEADER + 10 + bytes.len();
                    if is_reliable_fallback {
                        check_mtu(required, mtu)?
                    } else if required > mtu {
                        let attempts = peer
                            .mtu_probe
                            .filter(|(f, _)| *f == frame)
                            .map_or(0, |(_, n)| n);
                        if attempts >= MAX_MTU_PROBES {
                            return Err(ArenaRoomError::NeedsResync);
                        }
                        probe = Some((frame, attempts));
                        break;
                    }
                }
            }
            if probe.is_none() {
                peer.mtu_probe = None;
            }
            if !is_reliable_fallback && !has_unacked {
                continue;
            }
            destinations.push((id, peer, caps, mtu, probe));
        }
        if existing.is_none() {
            self.session
                .submit_local_input(local_input)
                .map_err(ArenaRoomError::Submit)?;
            self.encoded.insert(target, live);
            self.encoded
                .retain(|f, _| self.session.local_sent_history().contains_key(f));
        }
        let mut frames = Vec::new();
        let sender = self.session.config().local_player as u8;
        for (id, peer, caps, mtu, probe) in destinations {
            // On `ReliableFallback`, drain all unsent frames (including seeded `initial_input_delay`
            // / `increase_input_delay` frames) so TCP peers never lag permanently by `input_delay`.
            let is_reliable_fallback = caps.unreliable == UnreliableCapability::ReliableFallback;
            loop {
                // The frame prefix is the lower bound for variable-length codecs. Check actual lengths below.
                pack_adaptive_input_bundle_into(
                    &self.encoded,
                    self.session.input_window_origin(),
                    &peer.ack,
                    &caps,
                    InputBundleLimits {
                        desired_redundancy: self.desired_redundancy,
                        max_payload_bytes: mtu,
                        per_frame_bytes: 10,
                        header_bytes: BUNDLE_HEADER,
                    },
                    &mut frames,
                );
                frames.retain(|(_, bytes)| BUNDLE_HEADER + 10 + bytes.len() <= mtu);
                if frames.is_empty() {
                    break;
                }
                let (packet, last) = encode_bundle(sender, epoch, &frames, mtu)?;
                self.driver
                    .try_send(
                        id,
                        OutboundMessage::fast_input(packet, None),
                        self.frame_time,
                    )
                    .map_err(|r| ArenaRoomError::Send(r.error))?;
                if is_reliable_fallback {
                    peer.ack.mark_reliable_sent(last);
                } else {
                    break;
                }
            }
            if let Some((frame, attempts)) = probe {
                // Send live data first so a full queue cannot starve short inputs.
                let mut ping = vec![WIRE_TAG_ARENA_ACK_PING, sender];
                ping.extend_from_slice(&epoch.to_le_bytes());
                if self
                    .driver
                    .try_send(id, OutboundMessage::fast_input(ping, None), self.frame_time)
                    .is_ok()
                {
                    peer.mtu_probe = Some((frame, attempts + 1));
                }
            }
        }
        // execute_advance invokes execute_reconcile first and preserves its replay count.
        let outcome = execute(
            &mut self.session,
            backend,
            &self.predictor,
            &mut self.telemetry,
        )
        .map_err(|abort| {
            self.abort = Some(abort);
            ArenaRoomError::RollbackAborted
        })?;
        if let Some(entry) = self.session.settled_log().latest() {
            for (&id, state) in &mut self.peers {
                let PeerState::Bound(peer) = state else {
                    continue;
                };
                if peer.last_digest == Some(entry.tick) {
                    continue;
                }
                let mut bytes = vec![WIRE_TAG_ARENA_DIGEST, sender];
                bytes.extend_from_slice(&entry.tick.get().to_le_bytes());
                bytes.extend_from_slice(&entry.basis_token.to_le_bytes());
                bytes.extend_from_slice(&entry.cumulative_prefix);
                if self
                    .driver
                    .try_send(
                        id,
                        OutboundMessage::fast_input(bytes, None),
                        self.frame_time,
                    )
                    .is_ok()
                {
                    peer.last_digest = Some(entry.tick);
                }
            }
        }
        Ok(outcome)
    }
}

fn decode_bundle<I: InputCodec<I>>(
    bytes: &[u8],
    frames: &mut Vec<(BeforeFrame, I)>,
) -> Result<(), DecodeError> {
    frames.clear();
    let (&count, mut rest) = bytes.split_first().ok_or(DecodeError::UnexpectedEof)?;
    if count == 0 {
        return Err(DecodeError::ValueOutOfRange);
    }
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
    Ok(())
}

fn encode_input<I: InputCodec<I>>(input: &I, bytes: &mut Vec<u8>) -> Result<u16, ArenaRoomError> {
    bytes.clear();
    I::encode_input(input, bytes).map_err(ArenaRoomError::Encode)?;
    u16::try_from(bytes.len()).map_err(|_| ArenaRoomError::Encode(EncodeError::ValueOutOfRange))
}

fn check_mtu(actual: usize, maximum: usize) -> Result<(), ArenaRoomError> {
    if actual > maximum {
        return Err(ArenaRoomError::Send(SendError::TooLarge {
            actual,
            maximum,
        }));
    }
    Ok(())
}

fn encode_bundle(
    sender: u8,
    epoch: u32,
    frames: &[(BeforeFrame, &Vec<u8>)],
    mtu: usize,
) -> Result<(Vec<u8>, BeforeFrame), ArenaRoomError> {
    // Reserve space for the live frame before adding redundant gaps. If only
    // one fits, prefer the oldest missing input so lockstep can make progress.
    let (&(newest, live), frames) = frames
        .split_last()
        .ok_or(ArenaRoomError::Encode(EncodeError::ValueOutOfRange))?;
    let live_len = live.len() as u16;
    check_mtu(BUNDLE_HEADER + 10 + live.len(), mtu)?;
    let mut bytes =
        Vec::with_capacity(mtu.min(BUNDLE_HEADER + (frames.len() + 1) * (10 + live.len())));
    bytes.extend_from_slice(&[WIRE_TAG_ARENA_INPUT_BUNDLE, sender]);
    bytes.extend_from_slice(&epoch.to_le_bytes());
    bytes.push(0);
    let mut count = 0u8;

    let mut last = newest;
    for &(frame, encoded) in frames {
        let len = encoded.len() as u16;
        let actual = bytes.len() + 10 + encoded.len();
        if count > 0 && actual + 10 + live.len() > mtu {
            break;
        }
        check_mtu(actual, mtu)?;
        bytes.extend_from_slice(&frame.get().to_le_bytes());
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(encoded);
        count = count.saturating_add(1);
        last = frame;
    }
    let actual = bytes.len() + 10 + live.len();
    if actual <= mtu {
        bytes.extend_from_slice(&newest.get().to_le_bytes());
        bytes.extend_from_slice(&live_len.to_le_bytes());
        bytes.extend_from_slice(live);
        count = count.saturating_add(1);
        last = newest;
    }
    if let Some(n) = bytes.get_mut(BUNDLE_HEADER - 1) {
        *n = count;
    }
    Ok((bytes, last))
}
