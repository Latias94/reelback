use super::{peer::*, wire::*};
use crate::{
    AdvanceOutcome, BeforeFrame, CompletedTick, DesyncPolicy, DesyncReport, DeterministicSession,
    DisconnectReason, FastAckMessage, InputPredictor, InsertInputOutcome, Lane, NoopTelemetrySink,
    OutboundMessage, PeerInputAckState, PollBudget, PollOutcome, RemoteInputError, RollbackAbort,
    RollbackBackend, SendError, SessionId, SessionStatus, SubmitInputError, Timestamp,
    TransportDriver, TransportEvent, UnreliableCapability,
};
use crate::{
    DigestKind, DigestVerifyOutcome, RemoteDigestSample, RepeatLastInputPredictor, ResyncReason,
    TransportCapabilities,
};
use alloc::{
    collections::{BTreeMap, VecDeque},
    vec,
    vec::Vec,
};

use reelback_wire::EncodeError;
/// Host-visible network and rollback notifications.
#[derive(Debug)]
pub enum ArenaRoomEvent {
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
    /// Fast-lane acknowledgement rejected by the transport.
    AckRejected(SessionId, SendError),
}

/// Synchronous failure to bind or advance a room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArenaRoomError<E> {
    /// Invalid, occupied or local player slot.
    InvalidBinding,
    /// A required input was trimmed or cannot be retransmitted at the current MTU.
    NeedsResync(ResyncReason),
    /// Only initialized deterministic rollback sessions can advance.
    InvalidSession,
    /// Failed to submit the requested local input.
    Submit(SubmitInputError),
    /// Input could not be serialized.
    Encode(EncodeError),
    /// Input bundle could not be enqueued. A failed MTU preflight leaves new inputs
    /// editable. Once submitted, retries reuse the original sample.
    Send(SendError),
    /// Complete backend abort and recovery disposition.
    RollbackAborted(RollbackAbort<E>),
    /// The configured desync policy stopped simulation.
    Desync(DesyncPolicy),
}

impl<E: core::fmt::Debug> core::fmt::Display for ArenaRoomError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "arena operation failed ({self:?})")
    }
}
impl<E: core::fmt::Debug> core::error::Error for ArenaRoomError<E> {}

struct DiagnosticStep {
    tick: CompletedTick,
    stages: Vec<crate::StageDigestEntry>,
    parity: [u8; 32],
}
impl crate::DeterminismDiagnostics for DiagnosticStep {
    fn stage_digests(&self) -> &[crate::StageDigestEntry] {
        &self.stages
    }
    fn parity_digest(&self) -> [u8; 32] {
        self.parity
    }
}
/// A deterministic room. The host retains the live world. Initialize the session
/// from that world before polling and use a common checksum basis on all peers.
/// For rematches on live connections, use [`Self::reinitialize_with_seed`]
/// with a fresh shared seed. A fresh reset that repeats the basis closes existing
/// connections with [`DisconnectReason::LocalClose`] code 409.
pub struct ArenaRoom<D, B: RollbackBackend, P = RepeatLastInputPredictor, T = NoopTelemetrySink> {
    frame_time: Timestamp,
    diagnostics: Option<fn(&B) -> &dyn crate::DeterminismDiagnostics>,
    steps: VecDeque<DiagnosticStep>,
    driver: D,
    session: DeterministicSession<B::Snapshot, B::Input, B::Effect>,
    predictor: P,
    desired_redundancy: u8,
    telemetry: T,
    peers: BTreeMap<SessionId, PeerState<B::Input>>,
    deferred: Vec<ArenaRoomEvent>,
    encoded: EncodedInputRing,
    needs_backfill: bool,
    live: Vec<u8>,
    frames: Vec<BeforeFrame>,
    destinations: Vec<(SessionId, TransportCapabilities, usize, Option<BeforeFrame>)>,
    decoded: Vec<(BeforeFrame, B::Input)>,
    events: Vec<TransportEvent>,
}

impl<D: TransportDriver, B: RollbackBackend, P: InputPredictor<B::Input>>
    ArenaRoom<D, B, P, NoopTelemetrySink>
where
    B::Input: InputCodec,
{
    /// Wraps an initialized session and a predictor with [`NoopTelemetrySink`].
    /// Redundancy includes the live frame. For an advanced session the first bind or
    /// advance reports an input gap if the original window can no longer be rebuilt.
    pub fn new(
        driver: D,
        session: DeterministicSession<B::Snapshot, B::Input, B::Effect>,
        predictor: P,
        desired_redundancy: u8,
    ) -> Self {
        Self::with_telemetry(
            driver,
            session,
            predictor,
            desired_redundancy,
            NoopTelemetrySink,
        )
    }
}

impl<D: TransportDriver, B: RollbackBackend, P: InputPredictor<B::Input>, T: crate::TelemetrySink>
    ArenaRoom<D, B, P, T>
where
    B::Input: InputCodec,
{
    /// Wraps an initialized session, predictor, and custom [`crate::TelemetrySink`] so every
    /// rollback, advance, and checkpoint operation automatically emits telemetry.
    pub fn with_telemetry(
        driver: D,
        session: DeterministicSession<B::Snapshot, B::Input, B::Effect>,
        predictor: P,
        desired_redundancy: u8,
        telemetry: T,
    ) -> Self {
        Self {
            frame_time: Timestamp::ZERO,
            diagnostics: None,
            steps: VecDeque::new(),
            driver,
            // An advanced session may commit and prune its retained inputs before
            // the first peer binds. Backfill on the first fallible operation.
            needs_backfill: session.config().player_count > 1
                && session.current_frame() > session.input_window_origin(),
            encoded: EncodedInputRing::new(session.local_input_floor()),
            session,
            predictor,
            desired_redundancy,
            telemetry,
            peers: BTreeMap::new(),
            deferred: Vec::new(),

            live: Vec::new(),
            frames: Vec::new(),
            destinations: Vec::new(),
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
    pub fn session(&self) -> &DeterministicSession<B::Snapshot, B::Input, B::Effect> {
        &self.session
    }

    /// Exports the confirmed boundary while preserving the live speculative world.
    pub fn export_portable_checkpoint<Err>(
        &mut self,
        backend: &mut B,
        out: &mut Vec<u8>,
    ) -> Result<(BeforeFrame, crate::CheckpointAnchor), RollbackAbort<Err>>
    where
        B: crate::PortableCheckpoint<Error = Err> + RollbackBackend<Error = Err>,
    {
        self.session
            .export_portable_checkpoint(backend, out, &mut self.telemetry)
    }

    /// Sends application data to a connected session even before player binding.
    pub fn send_app_message(
        &mut self,
        session_id: SessionId,
        lane: Lane,
        payload: &[u8],
    ) -> Result<(), SendError> {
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
    pub fn into_session(self) -> DeterministicSession<B::Snapshot, B::Input, B::Effect> {
        self.session
    }

    /// Connection management and driver-specific operations.
    pub fn driver_mut(&mut self) -> &mut D {
        &mut self.driver
    }

    /// Drains confirmed host effects, keeping the session inside the room.
    pub fn drain_confirmed_effects(
        &mut self,
    ) -> impl Iterator<Item = (crate::EffectId, B::Effect)> {
        self.session.drain_confirmed_effects()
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

    /// Inject a remote input from a host-managed transport.
    pub fn receive_remote_input(
        &mut self,
        player: usize,
        frame: BeforeFrame,
        input: B::Input,
    ) -> Result<InsertInputOutcome, RemoteInputError> {
        self.session.receive_remote_input(player, frame, input)
    }
    /// Start a match, preserving lobby bindings. A rematch that reuses the epoch closes peers.
    pub fn reinitialize_with_seed(
        &mut self,
        b: &mut B,
        seed: u64,
    ) -> Result<BeforeFrame, crate::SessionError<B::Error>> {
        let epoch = self.timeline_epoch();
        let was_initialized = self.session.timeline_initialized();
        let frame = self.session.initialize(b, seed)?;
        if was_initialized && epoch == self.timeline_epoch() {
            while let Some((id, _)) = self.peers.pop_first() {
                self.driver
                    .disconnect(id, DisconnectReason::LocalClose(409));
            }
        }
        self.transition(false, frame);
        Ok(frame)
    }
    fn transition(&mut self, same: bool, frame: BeforeFrame) {
        self.steps.clear();
        self.needs_backfill = false;
        if !same || self.encoded.last().is_none() {
            self.encoded = EncodedInputRing::new(frame);
        }
        let mut recovery = Vec::new();
        for (&id, state) in &mut self.peers {
            if let PeerState::Bound(peer) = state {
                peer.reset(same, frame, self.encoded.last().is_some());
                for item in core::mem::take(&mut peer.ingress) {
                    match item {
                        Ingress::Packet(p) => recovery.push((id, p)),
                        future => peer.ingress.push(future),
                    }
                }
            }
        }
        let mut events = core::mem::take(&mut self.deferred);
        events.clear();
        for (id, packet) in recovery {
            self.receive(id, &packet, &mut events);
        }
        self.deferred = events;
        self.retry_future();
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
        let same = self.session.matches_timeline(anchor);
        let frame = self.session.apply_portable_checkpoint(
            backend,
            bytes,
            anchor,
            delay,
            &mut self.telemetry,
        )?;
        self.transition(same, frame);
        Ok(frame)
    }
    /// Increases input delay, using the configured default to fill new gaps.
    pub fn increase_input_delay(&mut self, delay: u8) {
        self.session
            .increase_input_delay(delay, &self.session.default_input().clone());
    }

    fn ensure_binding_history(&mut self) -> Result<(), ArenaRoomError<B::Error>> {
        let origin = self.session.input_window_origin();
        let current = self.session.current_frame();
        let cap = (self.session.config().input_capacity * 2).max(64);
        if current.get().saturating_sub(origin.get()) > cap as u64
            || (self.needs_backfill && self.encoded.floor > origin)
        {
            return Err(ArenaRoomError::NeedsResync(ResyncReason::InputGap));
        }
        // ACKs from existing peers cannot prove a new peer has these inputs.
        for raw in origin.get()..current.get() {
            let frame = BeforeFrame(raw);
            if self.encoded.get(frame).is_none() {
                let input = self
                    .session
                    .local_input(frame)
                    .ok_or(ArenaRoomError::NeedsResync(ResyncReason::InputGap))?;
                let mut data = self.encoded.buffer();
                encode_input(input, &mut data)?;
                self.encoded.floor = self.encoded.floor.min(frame);
                self.encoded.insert(frame, data);
            }
        }
        self.encoded.floor = self.encoded.floor.min(origin);
        self.needs_backfill = false;
        Ok(())
    }

    /// Associates a connection with one remote slot until disconnect.
    pub fn bind_peer_player(
        &mut self,
        session_id: SessionId,
        player_idx: usize,
    ) -> Result<(), ArenaRoomError<B::Error>> {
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
        self.ensure_binding_history()?;
        let prior = self.peers.insert(
            session_id,
            PeerState::Bound(ArenaPeer {
                mtu_probe: None,
                ingress: Vec::new(),
                player: player_idx,
                send_origin: self.session.input_window_origin(),
                ack: PeerInputAckState::default(),
                last_digest: None,
                samples: BTreeMap::new(),
            }),
        );
        if let Some(PeerState::AwaitingBinding(packets)) = prior {
            let mut events = core::mem::take(&mut self.deferred);
            for packet in packets {
                if let Ingress::Packet(packet) = packet {
                    self.receive(session_id, &packet, &mut events);
                }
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

    /// Processes incoming traffic, immediately flushes ACKs.
    pub fn poll(
        &mut self,
        now: Timestamp,
        budget: PollBudget,
        out: &mut Vec<ArenaRoomEvent>,
    ) -> PollOutcome {
        self.frame_time = now;
        self.retry_future();
        out.append(&mut self.deferred);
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
                        && m.payload.first() == Some(&crate::wire_tags::WIRE_TAG_APP_MESSAGE) =>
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
                            packets.push(Ingress::Packet(m.payload));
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
        session: &DeterministicSession<B::Snapshot, B::Input, B::Effect>,
        driver: &mut D,
        id: SessionId,
        player: usize,
        epoch: u32,
        out: &mut Vec<ArenaRoomEvent>,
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
            while let Some((i, frame, input)) = peer
                .ingress
                .iter()
                .enumerate()
                .filter_map(|(i, item)| match item {
                    Ingress::Future(f, v) => Some((i, *f, v)),
                    _ => None,
                })
                .min_by_key(|(_, f, _)| *f)
            {
                match self
                    .session
                    .receive_remote_input(peer.player, frame, input.clone())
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
                peer.ingress.remove(i);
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

    fn receive(&mut self, id: SessionId, packet: &[u8], out: &mut Vec<ArenaRoomEvent>) {
        if matches!(
            self.session.status(),
            SessionStatus::Resynchronizing(_)
                | SessionStatus::Synchronizing
                | SessionStatus::Poisoned
        ) && packet.first() == Some(&WIRE_TAG_ARENA_INPUT_BUNDLE)
            && self
                .driver
                .capabilities(id)
                .is_some_and(|caps| caps.unreliable == UnreliableCapability::ReliableFallback)
            && let Some(PeerState::Bound(peer)) = self.peers.get_mut(&id)
        {
            // Ordered transports hand off a frame only once. Keep it across failed restores.
            if peer.ingress.len() < MAX_EARLY_PACKETS {
                peer.ingress.push(Ingress::Packet(packet.to_vec()));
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
        let Ok(message) = decode_packet(packet, peer.player) else {
            return;
        };
        match message {
            Inbound::Bundle(wire_epoch, bundle) => {
                if wire_epoch != epoch || decode_bundle(bundle, &mut self.decoded).is_err() {
                    return;
                }
                let reliable = self
                    .driver
                    .capabilities(id)
                    .is_some_and(|c| c.unreliable == UnreliableCapability::ReliableFallback);
                let player = peer.player;
                for (frame, input) in self.decoded.drain(..) {
                    let fault = if let Some(prior) = peer.ingress.iter().find_map(|item| match item
                    {
                        Ingress::Future(f, v) if *f == frame => Some(v),
                        _ => None,
                    }) {
                        if prior == &input {
                            continue;
                        }
                        409
                    } else {
                        // Only stream inputs may need a second delivery attempt.
                        let retry = (reliable && frame >= self.session.current_frame())
                            .then(|| input.clone());
                        match self.session.receive_remote_input(player, frame, input) {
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
                                if peer.ingress.len() < MAX_EARLY_PACKETS {
                                    peer.ingress.push(Ingress::Future(frame, input));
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
            Inbound::Ping(e) if e == epoch => {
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
            Inbound::Ack(origin, ack) => {
                // A forward checkpoint can move the window beyond the retained send history.
                let checkpoint = self.session.input_window_origin();
                let last = self.encoded.last();
                let max_origin = last.map_or(checkpoint, |frame| {
                    checkpoint.max(BeforeFrame(frame.get().saturating_add(1)))
                });
                if let FastAckMessage::InputAck {
                    membership_epoch,
                    contiguous_through,
                    ..
                } = ack
                    && membership_epoch == epoch
                    && origin <= max_origin
                    && contiguous_through.is_none_or(|frame| {
                        frame >= origin && last.is_some_and(|last| frame <= last)
                    })
                {
                    peer.acknowledge(origin, ack);
                }
            }
            Inbound::Digest(tick, digest)
                if tick.get()
                    <= self
                        .session
                        .current_frame()
                        .get()
                        .saturating_add(self.session.config().input_capacity as u64)
                    && digest.basis == self.session.basis().token =>
            {
                peer.samples.insert(tick, digest);
                if peer.samples.len() > 64 {
                    peer.samples.pop_last();
                }
            }
            _ => {}
        }
    }

    /// Exchange optional per-stage records when a complete sample fits the fast lane.
    pub fn enable_diagnostics(&mut self)
    where
        B: crate::DeterminismDiagnostics,
    {
        self.diagnostics = Some(|b| b);
    }
    /// Verify a diagnostic sample with optional per-stage data supplied by the host.
    pub fn verify_remote_digest(
        &mut self,
        sample: RemoteDigestSample<'_>,
        diagnostics: Option<&dyn crate::DeterminismDiagnostics>,
    ) -> DigestVerifyOutcome {
        self.session
            .verify_remote_digest(sample, diagnostics, &mut self.telemetry)
    }
    fn compare_samples(&mut self, out: &mut Vec<ArenaRoomEvent>) {
        if !matches!(
            self.session.status(),
            SessionStatus::Running | SessionStatus::WaitingForInputs
        ) {
            return;
        }
        let Some(committed) = self.session.frontier().committed() else {
            return;
        };
        for state in self.peers.values_mut() {
            let PeerState::Bound(peer) = state else {
                continue;
            };
            while peer
                .samples
                .first_key_value()
                .is_some_and(|(&tick, _)| tick <= committed)
            {
                let Some((tick, digest)) = peer.samples.pop_first() else {
                    break;
                };
                let local = self
                    .steps
                    .iter()
                    .find(|step| step.tick == tick)
                    .map(|s| s as &dyn crate::DeterminismDiagnostics);
                let sample = RemoteDigestSample {
                    peer: crate::PeerId(peer.player as u32),
                    tick,
                    basis_token: digest.basis,
                    digest: DigestKind::CumulativePrefix(digest.prefix),
                    stage_digests: Some(&digest.stages),
                };
                if let DigestVerifyOutcome::Diverged(report) =
                    self.session
                        .verify_remote_digest(sample, local, &mut self.telemetry)
                {
                    out.push(ArenaRoomEvent::DesyncDetected(report));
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
    ) -> Result<AdvanceOutcome, ArenaRoomError<B::Error>> {
        self.frame_time = now;
        let result = self.advance(backend, local_input);
        self.driver.flush(now);
        result
    }

    fn advance(
        &mut self,
        backend: &mut B,
        local_input: B::Input,
    ) -> Result<AdvanceOutcome, ArenaRoomError<B::Error>> {
        match self.session.status() {
            SessionStatus::Halted => return Err(ArenaRoomError::Desync(DesyncPolicy::Halt)),
            SessionStatus::Resynchronizing(reason) => {
                return Err(ArenaRoomError::NeedsResync(reason));
            }
            _ => {}
        }
        if !matches!(
            self.session.status(),
            SessionStatus::Running | SessionStatus::WaitingForInputs
        ) {
            return Err(ArenaRoomError::InvalidSession);
        }
        if self.needs_backfill {
            self.ensure_binding_history()?;
        }
        self.retry_future();
        let target = self
            .session
            .current_frame()
            .checked_add(u64::from(self.session.input_delay()))
            .ok_or(ArenaRoomError::Submit(SubmitInputError::FrameOverflow))?;
        let cap = (self.session.config().input_capacity * 2).max(64);
        let checkpoint = self.session.input_window_origin();
        let mut bound = 0;
        let mut floor = target;
        for (&id, state) in &mut self.peers {
            if let PeerState::Bound(peer) = state {
                bound += 1;
                if peer.send_origin < checkpoint
                    && self.driver.capabilities(id).is_some_and(|caps| {
                        caps.unreliable == UnreliableCapability::ReliableFallback
                    })
                {
                    peer.resume_reliable(&self.encoded, checkpoint);
                }
                floor = floor.min(peer.first_missing());
            }
        }
        if bound + 1 < self.session.config().player_count {
            let retained = BeforeFrame(target.get().saturating_sub(cap as u64 - 1));
            floor = floor.min(checkpoint.max(retained));
        }
        self.encoded.prune(floor);
        // A forward checkpoint can separate two small runs by arbitrarily many ticks.
        // Bound stored inputs, not the distance across that discontinuity.
        let missing = (self.session.current_frame().get()..=target.get())
            .filter(|&raw| {
                BeforeFrame(raw) >= floor && self.encoded.get(BeforeFrame(raw)).is_none()
            })
            .count();
        if self.encoded.len() + missing > cap {
            return Err(ArenaRoomError::NeedsResync(ResyncReason::InputGap));
        }
        for raw in self.session.current_frame().get()..target.get() {
            let frame = BeforeFrame(raw);
            if frame >= floor
                && self.encoded.get(frame).is_none()
                && let Some(input) = self.session.local_input(frame)
            {
                let mut data = self.encoded.buffer();
                encode_input(input, &mut data)?;
                self.encoded.insert(frame, data);
            }
        }
        let existing = self.session.local_input(target);
        let live_len = if let Some(bytes) = self.encoded.get(target) {
            bytes.len()
        } else {
            if self.live.capacity() == 0 {
                self.live = self.encoded.buffer();
            }
            encode_input(existing.unwrap_or(&local_input), &mut self.live)?;
            self.live.len()
        };
        let epoch = self.timeline_epoch();
        self.destinations.clear();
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
            let floor = peer
                .send_origin
                .max(peer.ack.window_origin.unwrap_or_default());
            let is_reliable_fallback = caps.unreliable == UnreliableCapability::ReliableFallback;
            let start = if is_reliable_fallback {
                let Some(next) = peer.ack.next_reliable_frame(floor) else {
                    continue;
                };
                if next < self.encoded.floor {
                    return Err(ArenaRoomError::NeedsResync(ResyncReason::InputGap));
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
            for (&frame, bytes) in self.encoded.iter().filter(|(f, _)| **f >= start) {
                if frame != target && !peer.ack.is_acked(floor, frame) {
                    has_unacked = true;
                    let required = BUNDLE_HEADER + 10 + bytes.len();
                    if is_reliable_fallback {
                        check_mtu(required, mtu)?
                    } else if required > mtu {
                        if peer.probe_expired(frame, self.frame_time) {
                            return Err(ArenaRoomError::NeedsResync(ResyncReason::InputGap));
                        }
                        probe = Some(frame);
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
            self.destinations.push((id, caps, mtu, probe));
        }
        if existing.is_none() {
            self.session
                .submit_local_input(local_input)
                .map_err(ArenaRoomError::Submit)?;
        }
        if self.encoded.get(target).is_none() {
            self.encoded.insert(target, core::mem::take(&mut self.live));
        }
        let sender = self.session.config().local_player as u8;
        for (id, caps, mtu, probe) in self.destinations.drain(..) {
            let Some(PeerState::Bound(peer)) = self.peers.get_mut(&id) else {
                continue;
            };
            // On `ReliableFallback`, drain all unsent frames (including seeded `initial_input_delay`
            // / `increase_input_delay` frames) so TCP peers never lag permanently by `input_delay`.
            let is_reliable_fallback = caps.unreliable == UnreliableCapability::ReliableFallback;
            loop {
                if is_reliable_fallback {
                    peer.resume_reliable(&self.encoded, checkpoint);
                }
                pack_adaptive_input_bundle_into(
                    self.encoded.iter(),
                    peer.send_origin,
                    &peer.ack,
                    &caps,
                    InputBundleLimits {
                        desired_redundancy: self.desired_redundancy,
                        max_payload_bytes: mtu,
                        header_bytes: BUNDLE_HEADER,
                    },
                    |bytes| 10 + bytes.len(),
                    &mut self.frames,
                );
                let Some(&last) = self.frames.last() else {
                    break;
                };
                let packet = encode_bundle(sender, epoch, &self.frames, &self.encoded)?;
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
            if probe.is_some() {
                let mut ping = vec![WIRE_TAG_ARENA_ACK_PING, sender];
                ping.extend_from_slice(&epoch.to_le_bytes());
                let _ = self.driver.try_send(
                    id,
                    OutboundMessage::fast_input(ping, None),
                    self.frame_time,
                );
            }
        }
        if let Some(bad) = self.session.pending_rollback_frame() {
            self.steps.retain(|s| s.tick.get() < bad.get());
        }
        let outcome = self
            .session
            .execute_advance(backend, &self.predictor, &mut self.telemetry)
            .map_err(ArenaRoomError::RollbackAborted)?;
        if let Some(get) = self.diagnostics
            && let AdvanceOutcome::Advanced {
                stepped_frame,
                digest: Some(_),
                ..
            } = outcome
        {
            let d = get(backend);
            let tick = stepped_frame.after_step();
            if self.steps.len() >= 64 {
                self.steps.pop_front();
            }
            self.steps.push_back(DiagnosticStep {
                tick,
                stages: match d.stage_digests() {
                    stages if stages.len() <= MAX_STAGES => stages.to_vec(),
                    _ => Vec::new(),
                },
                parity: d.parity_digest(),
            });
        }
        if let Some(entry) = self.session.settled_log().latest() {
            let stages = self
                .steps
                .iter()
                .find(|s| s.tick == entry.tick)
                .map_or(&[] as &[crate::StageDigestEntry], |s| s.stages.as_slice());
            for (&id, state) in &mut self.peers {
                let PeerState::Bound(peer) = state else {
                    continue;
                };
                if peer.last_digest == Some(entry.tick) {
                    continue;
                }
                let mtu = self
                    .driver
                    .payload_limits(id)
                    .map_or(0, |l| l.max_unreliable_payload);
                let bytes = encode_digest(sender, entry, stages, mtu);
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
