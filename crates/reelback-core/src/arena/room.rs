use super::{ArenaPacing, ArenaRoomConfig, PeerTimeSync};
use super::{peer::*, wire::*};
use crate::{
    AdvanceOutcome, BeforeFrame, CompletedTick, DesyncPolicy, DesyncReport, DeterministicSession,
    DisconnectReason, FastAckMessage, InputPredictor, InsertInputOutcome, Lane, NoopTelemetrySink,
    OutboundMessage, PeerInputAckState, PollBudget, PollOutcome, RemoteInputError, RollbackAbort,
    RollbackBackend, SendError, SessionId, SessionStatus, SubmitInputError, Timestamp,
    TransportDriver, TransportEvent, UnreliableCapability,
};
use crate::{
    ClockDilationController, InputDelayController, PayloadLimits, PeerId, PlayerDisposition,
    PlayerDispositionError, ReconcileOutcome, ReplacementInput, RetireOutcome,
};
use crate::{
    DigestKind, DigestVerifyOutcome, RemoteDigestSample, RepeatLastInputPredictor, ResyncReason,
    TransportCapabilities,
};
use alloc::{collections::BTreeMap, vec, vec::Vec};

use reelback_wire::EncodeError;
/// Zero-based player slot, distinct from a transport identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PlayerSlot(pub u8);
impl TryFrom<usize> for PlayerSlot {
    type Error = core::num::TryFromIntError;
    fn try_from(value: usize) -> Result<Self, Self::Error> {
        u8::try_from(value).map(Self)
    }
}
impl From<PlayerSlot> for usize {
    fn from(slot: PlayerSlot) -> Self {
        usize::from(slot.0)
    }
}
/// Host-visible network and rollback notifications.
#[derive(Debug)]
pub enum ArenaRoomEvent {
    /// The host can now bind this connection to a remote player.
    PeerConnected {
        /// Generational transport handle.
        session_id: SessionId,
        /// Authenticated identity when supplied by the driver.
        peer_id: Option<PeerId>,
    },
    /// The session closed. Its player retains input history for reconnection.
    PeerDisconnected {
        /// Retired handle.
        session_id: SessionId,
        /// Authenticated identity when supplied by the driver.
        peer_id: Option<PeerId>,
        /// Bound player, if negotiation had completed.
        player_slot: Option<PlayerSlot>,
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
        payload: crate::Payload,
    },
    /// Decoded remote input, including redundant retransmissions.
    RemoteInputReceived {
        /// Bound sender slot.
        player_slot: PlayerSlot,
        /// Pre-step frame.
        frame: BeforeFrame,
        /// Whether this input triggered reconciliation.
        mispredicted: bool,
    },
    /// The report digests are cumulative prefixes at the sampled tick.
    DesyncDetected(DesyncReport),
    /// Bounded online prefix/stage bisection converged on the earliest provable divergent tick
    /// (`first_divergent_tick`, `last_matched_tick`, and optional `first_divergent_stage`).
    DesyncLocalized(DesyncReport),
    /// Fast-lane acknowledgement rejected by the transport.
    AckRejected(SessionId, SendError),
}

/// Synchronous failure to bind or advance a room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArenaRoomError<E = core::convert::Infallible> {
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

/// A deterministic room. The host retains the live world. Initialize the session
/// from that world before polling and use a common checksum basis on all peers.
/// For rematches on live connections, use [`Self::reinitialize_with_seed`]
/// with a fresh shared seed. A fresh reset that repeats the basis closes existing
/// connections with [`DisconnectReason::LocalClose`] code 409.
pub struct ArenaRoom<D, S, I, E = (), P = RepeatLastInputPredictor, T = NoopTelemetrySink> {
    frame_time: Timestamp,
    config: ArenaRoomConfig,
    clock: ClockDilationController,
    delay: InputDelayController,
    pacing: ArenaPacing,
    reconnect_ids: BTreeMap<PlayerSlot, PeerId>,
    driver: D,
    session: DeterministicSession<S, I, E>,
    predictor: P,

    telemetry: T,
    peers: BTreeMap<SessionId, PeerState<I>>,
    closing_sessions: Vec<SessionId>,
    deferred: Vec<ArenaRoomEvent>,
    encoded: EncodedInputRing,
    needs_backfill: bool,
    next_destination: usize,
    live: Vec<u8>,
    frames: Vec<BeforeFrame>,
    destinations: Vec<SessionId>,
    decoded: Vec<(BeforeFrame, I)>,
    events: Vec<TransportEvent>,
}

impl<D: TransportDriver, S, I, E, P: InputPredictor<I>> ArenaRoom<D, S, I, E, P, NoopTelemetrySink>
where
    I: InputCodec + Clone + PartialEq,
{
    /// Reject invalid link timing or controller settings before constructing the room.
    pub fn try_new(
        driver: D,
        session: DeterministicSession<S, I, E>,
        predictor: P,
        config: ArenaRoomConfig,
    ) -> Result<Self, crate::SessionConfigError> {
        config.validate()?;
        Ok(Self::new(driver, session, predictor, config))
    }
    /// Wraps an initialized session and a predictor with [`NoopTelemetrySink`].
    /// Invalid timing settings select the default policy. Use [`Self::try_new`] for strict validation.
    /// Redundancy includes the live frame. For an advanced session the first bind or
    /// advance reports an input gap if the original window can no longer be rebuilt.
    pub fn new(
        driver: D,
        session: DeterministicSession<S, I, E>,
        predictor: P,
        config: impl Into<ArenaRoomConfig>,
    ) -> Self {
        Self::with_telemetry(driver, session, predictor, config, NoopTelemetrySink)
    }
}

impl<D: TransportDriver, S, I, E, P: InputPredictor<I>, T: crate::TelemetrySink>
    ArenaRoom<D, S, I, E, P, T>
where
    I: InputCodec + Clone + PartialEq,
{
    /// Wraps an initialized session, predictor, and custom [`crate::TelemetrySink`] so every
    /// rollback, advance, and checkpoint operation automatically emits telemetry.
    /// Invalid timing settings select the default policy. Call [`ArenaRoomConfig::validate`]
    /// first when configuration errors must be reported to the host.
    pub fn with_telemetry(
        driver: D,
        session: DeterministicSession<S, I, E>,
        predictor: P,
        config: impl Into<ArenaRoomConfig>,
        telemetry: T,
    ) -> Self {
        let config = config.into();
        let config = if config.validate().is_ok() {
            config
        } else {
            ArenaRoomConfig::from(config.desired_redundancy)
        };
        // Reserve two full rosters. A pending close belongs to its transport handle
        // until the driver reports it, even if another rematch intervenes.
        let closing_capacity = session.config().player_count.max(64).saturating_mul(2);
        let mut room = Self {
            frame_time: Timestamp::ZERO,
            config,
            clock: ClockDilationController::new(config.clock).unwrap_or_default(),
            delay: InputDelayController::from_validated(config.delay, session.input_delay()),
            pacing: Default::default(),
            reconnect_ids: BTreeMap::new(),
            next_destination: 0,
            driver,
            // An advanced session may commit and prune its retained inputs before
            // the first peer binds. Backfill on the first fallible operation.
            needs_backfill: Self::remote_count(&session) > 0
                && session.current_frame() > session.input_window_origin(),
            encoded: EncodedInputRing::new(session.local_input_floor()),
            session,
            predictor,

            telemetry,
            peers: BTreeMap::new(),
            closing_sessions: Vec::with_capacity(closing_capacity),
            deferred: Vec::new(),

            live: Vec::new(),
            frames: Vec::new(),
            destinations: Vec::new(),
            decoded: Vec::new(),
            events: Vec::new(),
        };
        // A codec failure is retried and surfaced by the first fallible operation.
        room.seed_history();
        room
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
    pub fn session(&self) -> &DeterministicSession<S, I, E> {
        &self.session
    }

    /// Consume the room's committed input stream without giving up the live session.
    pub fn drain_settled_frames(&mut self) -> impl Iterator<Item = crate::SettledFrame<I>> + '_ {
        self.session.drain_settled_frames()
    }
    /// Zero-allocation streaming drain of committed arena frames oldest first.
    pub fn drain_settled_frames_with(
        &mut self,
        f: impl FnMut(CompletedTick, &[I], Option<[u8; 32]>),
    ) {
        self.session.drain_settled_frames_with(f);
    }

    /// Set the maximum number of unread committed frames. Zero disables capture.
    pub fn set_settled_frame_capacity(
        &mut self,
        capacity: usize,
    ) -> Result<(), crate::SessionConfigError> {
        self.session.set_settled_frame_capacity(capacity)
    }

    /// Configures long-window forensics rollup cadence (`stride` in ticks, `0` disables)
    /// and bounded retention capacity (`0` disables) on the room's settled prefix log.
    pub fn set_forensics_rollup_config(&mut self, stride: u32, capacity: usize) {
        self.session.set_forensics_rollup_config(stride, capacity);
    }

    /// Exports the confirmed boundary while preserving the live speculative world.
    pub fn export_portable_checkpoint<B, Err>(
        &mut self,
        backend: &mut B,
        out: &mut Vec<u8>,
    ) -> Result<(BeforeFrame, crate::CheckpointAnchor), RollbackAbort<Err>>
    where
        B: crate::PortableCheckpoint<Error = Err>
            + RollbackBackend<Snapshot = S, Input = I, Effect = E, Error = Err>,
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
        let msg = crate::room::build_app_outbound_message(lane, payload);
        for &id in self.peers.keys() {
            if Some(id) != exclude {
                report(
                    id,
                    self.driver
                        .try_send(id, msg.clone(), self.frame_time)
                        .map_err(|r| r.error),
                );
            }
        }
    }

    /// Recover both the driver and the session without discarding either.
    pub fn into_parts(self) -> (D, DeterministicSession<S, I, E>) {
        (self.driver, self.session)
    }
    /// Returns the session for checkpoint recovery or explicit backend cleanup.
    pub fn into_session(self) -> DeterministicSession<S, I, E> {
        self.session
    }

    /// Connection management and driver-specific operations.
    pub fn driver_mut(&mut self) -> &mut D {
        &mut self.driver
    }

    /// Drains confirmed host effects, keeping the session inside the room.
    pub fn drain_confirmed_effects(&mut self) -> impl Iterator<Item = (crate::EffectId, E)> {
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
        player: impl TryInto<PlayerSlot>,
        frame: BeforeFrame,
        input: I,
    ) -> Result<InsertInputOutcome, RemoteInputError> {
        self.session.receive_remote_input(
            usize::from(
                player
                    .try_into()
                    .map_err(|_| RemoteInputError::InvalidPlayer)?,
            ),
            frame,
            input,
        )
    }
    /// Start a match, preserving lobby bindings. A rematch that reuses the epoch closes peers.
    pub fn reinitialize_with_seed<B: RollbackBackend<Snapshot = S, Input = I, Effect = E>>(
        &mut self,
        b: &mut B,
        seed: u64,
    ) -> Result<BeforeFrame, crate::SessionError<B::Error>> {
        let epoch = self.timeline_epoch();
        let was_initialized = self.session.timeline_initialized();
        let frame = self.session.initialize(b, seed)?;
        let mut closed = Vec::new();
        if was_initialized && epoch == self.timeline_epoch() {
            while let Some((&id, _)) = self.peers.first_key_value() {
                let reason = DisconnectReason::LocalClose(409);
                self.record_closing(id);
                self.driver.disconnect(id, reason);
                self.disconnected(id, reason, false, &mut closed);
            }
        }
        self.transition(false, frame);
        self.deferred.extend(closed);
        Ok(frame)
    }
    fn transition(&mut self, same: bool, frame: BeforeFrame) {
        self.clock = ClockDilationController::new(self.config.clock).unwrap_or_default();
        self.pacing = ArenaPacing::default();
        self.delay.synchronize(self.session.input_delay());
        if !same {
            self.reconnect_ids.clear();
        }
        self.needs_backfill = false;
        if !same || self.encoded.last().is_none() {
            self.encoded = EncodedInputRing::new(frame);
        }
        let mut recovery = Vec::new();
        for (&id, state) in &mut self.peers {
            if let PeerState::Bound(peer) = state {
                if same {
                    peer.sync.reset_timeline_samples();
                } else {
                    peer.sync = PeerTimeSync::new(self.frame_time);
                }
                peer.reset(same, frame, self.encoded.last().is_some());
                for item in core::mem::take(&mut peer.ingress) {
                    match item {
                        Ingress::Packet(p, at) => recovery.push((id, p, at)),
                        future => peer.ingress.push(future),
                    }
                }
            }
        }
        self.seed_history();
        let mut events = core::mem::take(&mut self.deferred);
        // A transport close is connection state, even if the checkpoint invalidates
        // queued input and diagnostic notifications from the previous timeline.
        events.retain(|event| matches!(event, ArenaRoomEvent::PeerDisconnected { .. }));
        for (id, packet, at) in recovery {
            self.receive(id, &packet, at, &mut events);
        }
        self.deferred = events;
        self.retry_future();
    }
    /// Installs a checkpoint atomically. Transport bindings survive, old ACKs and samples do not.
    /// Same-basis recovery retains confirmed inputs for all players at and beyond the checkpoint.
    pub fn resume_from_checkpoint<B, Err>(
        &mut self,
        backend: &mut B,
        bytes: &[u8],
        anchor: Option<crate::CheckpointAnchor>,
        delay: crate::CheckpointDelayPolicy<'_, I>,
    ) -> Result<BeforeFrame, RollbackAbort<Err>>
    where
        B: crate::PortableCheckpoint<Error = Err>
            + RollbackBackend<Snapshot = S, Input = I, Effect = E, Error = Err>,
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
    /// Restore a host-agreed roster together with its checkpoint, retaining live connections.
    pub fn resume_from_checkpoint_with_membership<B, Err>(
        &mut self,
        backend: &mut B,
        bytes: &[u8],
        membership: &crate::SessionMembership<I>,
        delay: crate::CheckpointDelayPolicy<'_, I>,
    ) -> Result<BeforeFrame, RollbackAbort<Err>>
    where
        B: crate::PortableCheckpoint<Error = Err>
            + RollbackBackend<Snapshot = S, Input = I, Effect = E, Error = Err>,
    {
        let same = self.session.matches_timeline(Some(membership.anchor));
        let frame = self.session.install_portable_checkpoint_with_membership(
            backend,
            bytes,
            membership,
            delay,
            &mut self.telemetry,
        )?;
        self.transition(same, frame);
        Ok(frame)
    }
    /// Increases input delay, using the configured default to fill new gaps.
    pub fn increase_input_delay(&mut self, delay: u8) {
        self.prune_history();
        self.session
            .increase_input_delay(delay, &self.session.default_input().clone());
        if self.delay.current_delay() != self.session.input_delay() {
            self.delay.synchronize(self.session.input_delay());
        }
        self.seed_history();
    }

    fn remote_count(session: &DeterministicSession<S, I, E>) -> usize {
        let cfg = session.config();
        (0..cfg.player_count)
            .filter(|&player| {
                player != cfg.local_player
                    && !matches!(
                        session.player_disposition(player),
                        Some(PlayerDisposition::Retired { .. })
                    )
            })
            .count()
    }
    fn history_capacity(&self) -> usize {
        (self.session.config().input_capacity * 2).max(64)
    }
    fn prune_history(&mut self) {
        let checkpoint = self.session.input_window_origin();
        let mut bound = 0;
        let mut floor = self.session.current_frame();
        for (&id, state) in &mut self.peers {
            if let PeerState::Bound(peer) = state {
                if matches!(
                    self.session.player_disposition(peer.player),
                    Some(PlayerDisposition::Retired { .. })
                ) {
                    continue;
                }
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
        let remotes = Self::remote_count(&self.session);
        if remotes == 0 {
            self.needs_backfill = false;
        }
        if bound < remotes {
            let cap = self.history_capacity();
            let target = self
                .session
                .current_frame()
                .get()
                .saturating_add(u64::from(self.session.input_delay()));
            let retained = BeforeFrame(target.saturating_sub(cap as u64 - 1));
            floor = floor.min(checkpoint.max(retained));
        }
        self.encoded.prune(floor);
    }
    fn seed_history(&mut self) {
        if self.session.timeline_initialized() {
            // Infallible transitions retry encoding on the next flush, bind or step.
            // A seed failure says nothing about the availability of first-bind history.
            let _ = self.encode_delay_window::<core::convert::Infallible>();
        }
    }
    fn encode_delay_window<Err>(&mut self) -> Result<(), ArenaRoomError<Err>> {
        // A checkpoint bridge can extend past the configured delay, even at zero delay.
        let mut frame = self.session.current_frame();
        while let Some(input) = self.session.local_input(frame) {
            if frame >= self.encoded.floor && self.encoded.get(frame).is_none() {
                if self.encoded.len() >= self.history_capacity() {
                    return Err(ArenaRoomError::NeedsResync(ResyncReason::InputGap));
                }
                let mut bytes = self.encoded.buffer();
                encode_input(input, &mut bytes)?;
                self.encoded.insert(frame, bytes);
            }
            let Some(next) = frame.checked_add(1) else {
                break;
            };
            frame = next;
        }
        Ok(())
    }
    fn ensure_binding_history<Err>(&mut self) -> Result<(), ArenaRoomError<Err>> {
        let origin = self.session.input_window_origin();
        let current = self.session.current_frame();
        let cap = self.history_capacity();
        if current.get().saturating_sub(origin.get()) > cap as u64
            || (self.needs_backfill && self.encoded.floor > origin)
        {
            return Err(ArenaRoomError::NeedsResync(ResyncReason::InputGap));
        }
        // ACKs from existing peers cannot prove a new peer has these inputs.
        for raw in origin.get()..current.get() {
            let frame = BeforeFrame(raw);
            if self.encoded.get(frame).is_none() {
                if self.encoded.len() >= cap {
                    return Err(ArenaRoomError::NeedsResync(ResyncReason::InputGap));
                }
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
        self.encode_delay_window()?;
        self.needs_backfill = false;
        Ok(())
    }

    /// Associates a connection with one remote slot until disconnect.
    pub fn bind_peer_player(
        &mut self,
        session_id: SessionId,
        slot: impl TryInto<PlayerSlot>,
    ) -> Result<(), ArenaRoomError> {
        self.bind(
            session_id,
            slot.try_into()
                .map_err(|_| ArenaRoomError::InvalidBinding)?,
            None,
        )
    }
    /// Resume only with a matching authenticated identity and a host-verified first missing frame.
    /// Without proof of progress this performs a full fresh bind.
    pub fn rebind_reconnecting_peer(
        &mut self,
        session_id: SessionId,
        slot: PlayerSlot,
        verified_remote_origin: Option<BeforeFrame>,
    ) -> Result<(), ArenaRoomError> {
        self.bind(session_id, slot, verified_remote_origin)
    }
    fn bind(
        &mut self,
        session_id: SessionId,
        slot: PlayerSlot,
        verified: Option<BeforeFrame>,
    ) -> Result<(), ArenaRoomError> {
        let player_idx = usize::from(slot);
        let cfg = self.session.config();
        if self.closing_sessions.contains(&session_id) {
            return Err(ArenaRoomError::InvalidBinding);
        }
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
        if matches!(
            self.session.player_disposition(player_idx),
            Some(PlayerDisposition::Retired { .. })
        ) {
            return Err(ArenaRoomError::InvalidBinding);
        }
        let (peer_id, limits) = match self.peers.get(&session_id) {
            Some(PeerState::AwaitingBinding(_, id, limits)) => (*id, Some(*limits)),
            _ => (None, self.driver.payload_limits(session_id)),
        };
        let send_origin = if let Some(origin) = verified {
            if peer_id.is_none()
                || self.reconnect_ids.get(&slot).copied() != peer_id
                || !matches!(
                    self.session.player_disposition(player_idx),
                    Some(PlayerDisposition::Reconnecting)
                )
                || origin < self.session.input_window_origin()
                || origin
                    > self
                        .encoded
                        .last()
                        .and_then(|f| f.checked_add(1))
                        .unwrap_or(self.session.current_frame())
            {
                return Err(ArenaRoomError::InvalidBinding);
            }
            if origin < self.encoded.floor {
                return Err(ArenaRoomError::NeedsResync(ResyncReason::InputGap));
            }
            origin
        } else {
            self.ensure_binding_history()?;
            self.session.input_window_origin()
        };
        self.session
            .reactivate_player(player_idx)
            .map_err(|_| ArenaRoomError::InvalidBinding)?;
        self.reconnect_ids.remove(&slot);
        let prior = self.peers.insert(
            session_id,
            PeerState::Bound(alloc::boxed::Box::new(ArenaPeer {
                peer_id,
                limits,
                sync: PeerTimeSync::new(self.frame_time),
                mtu_probe: None,
                ingress: Vec::new(),
                player: player_idx,
                send_origin,
                ack: PeerInputAckState::default(),
                last_digest: None,
                last_matched_digest: None,
                desync_localized_basis: None,
                bisect: None,
                desync_responder: DesyncResponderState::default(),
                samples: BTreeMap::new(),
            })),
        );
        if let Some(PeerState::AwaitingBinding(packets, ..)) = prior {
            let mut events = core::mem::take(&mut self.deferred);
            for packet in packets {
                if let Ingress::Packet(packet, at) = packet {
                    self.receive(session_id, &packet, at, &mut events);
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
            PeerState::AwaitingBinding(..) => None,
        }
    }

    fn disconnected(
        &mut self,
        id: SessionId,
        reason: DisconnectReason,
        reconnect: bool,
        out: &mut Vec<ArenaRoomEvent>,
    ) {
        let (peer_id, player_slot) = match self.peers.remove(&id) {
            Some(PeerState::Bound(peer)) => {
                let slot = PlayerSlot(peer.player as u8);
                if reconnect
                    && self.session.set_player_reconnecting(peer.player).is_ok()
                    && let Some(identity) = peer.peer_id
                {
                    self.reconnect_ids.insert(slot, identity);
                }
                (peer.peer_id, Some(slot))
            }
            Some(PeerState::AwaitingBinding(_, identity, _)) => (identity, None),
            None => (None, None),
        };
        out.push(ArenaRoomEvent::PeerDisconnected {
            session_id: id,
            peer_id,
            player_slot,
            reason,
        });
    }
    fn record_closing(&mut self, id: SessionId) {
        if !self.closing_sessions.contains(&id) {
            self.closing_sessions.push(id);
        }
    }
    fn protocol_fault(
        &mut self,
        id: SessionId,
        fault: crate::TransportFaultKind,
        out: &mut Vec<ArenaRoomEvent>,
    ) {
        let reason = DisconnectReason::TransportFault(fault);
        self.record_closing(id);
        self.driver.disconnect(id, reason);
        self.disconnected(id, reason, true, out);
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
                TransportEvent::Connected {
                    session,
                    peer_id,
                    limits,
                    ..
                } => {
                    if self.closing_sessions.contains(&session) {
                        continue;
                    }
                    match self
                        .peers
                        .entry(session)
                        .or_insert_with(|| PeerState::AwaitingBinding(Vec::new(), peer_id, limits))
                    {
                        PeerState::Bound(peer) => {
                            peer.peer_id = peer_id;
                            peer.update_limits(limits);
                        }
                        PeerState::AwaitingBinding(_, id, old) => {
                            *id = peer_id;
                            *old = limits;
                        }
                    }
                    out.push(ArenaRoomEvent::PeerConnected {
                        session_id: session,
                        peer_id,
                    });
                }
                TransportEvent::PayloadLimitsChanged { session, limits } => {
                    if self.closing_sessions.contains(&session) {
                        continue;
                    }
                    match self.peers.get_mut(&session) {
                        Some(PeerState::Bound(peer))
                            if peer.limits.is_none_or(|l| limits.revision >= l.revision) =>
                        {
                            peer.update_limits(limits);
                        }
                        Some(PeerState::AwaitingBinding(_, _, old))
                            if limits.revision >= old.revision =>
                        {
                            *old = limits
                        }
                        _ => {}
                    }
                }
                TransportEvent::Disconnected { session, reason } => {
                    if let Some(index) = self.closing_sessions.iter().position(|&id| id == session)
                    {
                        self.closing_sessions.swap_remove(index);
                    } else {
                        self.disconnected(session, reason, true, out);
                    }
                }
                TransportEvent::Message(m)
                    if self.peers.contains_key(&m.session)
                        && m.payload.first() == Some(&crate::wire_tags::WIRE_TAG_APP_MESSAGE) =>
                {
                    let Some((_, payload)) = m.payload.strip_prefix_byte() else {
                        continue;
                    };
                    out.push(ArenaRoomEvent::AppMessageReceived {
                        session_id: m.session,
                        lane: m.lane,
                        payload,
                    });
                }
                TransportEvent::Message(m) if m.lane == Lane::UnreliableFast => {
                    if let Some(PeerState::AwaitingBinding(packets, ..)) =
                        self.peers.get_mut(&m.session)
                    {
                        if matches!(
                            m.payload.first(),
                            Some(
                                &WIRE_TAG_ARENA_CLOCK_SYNC
                                    | &WIRE_TAG_ARENA_DESYNC_PROBE
                                    | &WIRE_TAG_ARENA_DESYNC_REPLY
                            )
                        ) {
                            continue;
                        }
                        let limit = MAX_EARLY_PACKETS.max(
                            usize::from(self.session.config().max_input_delay).saturating_add(4),
                        );
                        if packets.len() < limit {
                            packets.push(Ingress::Packet(m.payload, m.received_at.min(now)));
                        } else {
                            self.protocol_fault(
                                m.session,
                                crate::TransportFaultKind::IngressOverflow,
                                out,
                            );
                        }
                    } else {
                        self.receive(m.session, &m.payload, m.received_at.min(now), out)
                    }
                }
                _ => {}
            }
        }
        self.events = events;
        self.send_clocks(now);
        self.update_pacing(now);
        self.compare_samples(out);
        self.drive_desync_bisection(now, out);
        self.driver.flush(now);
        outcome
    }

    fn send_ack(
        now: Timestamp,
        session: &DeterministicSession<S, I, E>,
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
        let mut faults = Vec::new();
        for (&id, state) in &mut self.peers {
            let PeerState::Bound(peer) = state else {
                continue;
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
                            player_slot: PlayerSlot(peer.player as u8),
                            frame,
                            mispredicted,
                        });
                    }
                    Err(RemoteInputError::OutOfWindow) => break,
                    Err(RemoteInputError::ConflictingDuplicate) => {
                        faults.push(id);
                        inserted = false;
                        break;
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
        }
        if !faults.is_empty() {
            let mut events = core::mem::take(&mut self.deferred);
            for id in faults {
                self.protocol_fault(
                    id,
                    crate::TransportFaultKind::ProtocolViolation,
                    &mut events,
                );
            }
            self.deferred = events;
        }
    }

    fn receive(
        &mut self,
        id: SessionId,
        packet: &crate::Payload,
        received_at: Timestamp,
        out: &mut Vec<ArenaRoomEvent>,
    ) {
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
                peer.ingress
                    .push(Ingress::Packet(packet.clone(), received_at));
            } else {
                self.protocol_fault(id, crate::TransportFaultKind::IngressOverflow, out);
            }
            return;
        }
        let is_desync_bisect_msg = matches!(
            packet.first(),
            Some(&WIRE_TAG_ARENA_DESYNC_PROBE | &WIRE_TAG_ARENA_DESYNC_REPLY)
        );
        let can_process = if is_desync_bisect_msg {
            matches!(
                self.session.status(),
                SessionStatus::Running
                    | SessionStatus::WaitingForInputs
                    | SessionStatus::Halted
                    | SessionStatus::Resynchronizing(ResyncReason::Desync)
            )
        } else {
            matches!(
                self.session.status(),
                SessionStatus::Running | SessionStatus::WaitingForInputs
            )
        };
        if !can_process {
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
            Inbound::Clock(e, packet) if e == epoch => {
                peer.sync.observe(
                    packet,
                    self.session.current_frame(),
                    received_at,
                    &self.config,
                );
            }
            Inbound::Bundle(wire_epoch, bundle) => {
                if wire_epoch != epoch || decode_bundle(bundle, &mut self.decoded).is_err() {
                    return;
                }
                let reliable = self
                    .driver
                    .capabilities(id)
                    .is_some_and(|c| c.unreliable == UnreliableCapability::ReliableFallback);
                let player = peer.player;
                let mut error = None;
                for (frame, input) in self.decoded.drain(..) {
                    let fault = if let Some(prior) = peer.ingress.iter().find_map(|item| match item
                    {
                        Ingress::Future(f, v) if *f == frame => Some(v),
                        _ => None,
                    }) {
                        if prior == &input {
                            continue;
                        }
                        crate::TransportFaultKind::ProtocolViolation
                    } else {
                        // Only stream inputs may need a second delivery attempt.
                        let retry = (reliable && frame >= self.session.current_frame())
                            .then(|| input.clone());
                        match self.session.receive_remote_input(player, frame, input) {
                            Ok(InsertInputOutcome::Inserted { mispredicted }) => {
                                out.push(ArenaRoomEvent::RemoteInputReceived {
                                    player_slot: PlayerSlot(player as u8),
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
                                crate::TransportFaultKind::IngressOverflow
                            }
                            Err(RemoteInputError::ConflictingDuplicate) => {
                                crate::TransportFaultKind::ProtocolViolation
                            }
                            _ => continue,
                        }
                    };
                    error = Some(fault);
                    break;
                }
                if let Some(fault) = error {
                    self.protocol_fault(id, fault, out);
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
                    && digest.basis == self.session.basis().token
                    && Self::digest_eligible(&self.session, peer.player, tick) =>
            {
                peer.samples.insert(tick, digest);
                if peer.samples.len() > 64 {
                    peer.samples.pop_last();
                }
            }
            Inbound::DesyncProbe(probe) => {
                self.handle_desync_probe(id, probe);
            }
            Inbound::DesyncReply(reply) => {
                self.handle_desync_reply(id, reply, out);
            }
            _ => {}
        }
    }

    /// Apply a coordinator decision locally. The host distributes it to all survivors.
    pub fn retire_player(
        &mut self,
        slot: PlayerSlot,
        effective_frame: BeforeFrame,
        replacement: ReplacementInput<I>,
    ) -> Result<RetireOutcome, PlayerDispositionError> {
        let player = usize::from(slot);
        let outcome = self
            .session
            .retire_player(player, effective_frame, replacement)?;
        self.reconnect_ids.remove(&slot);
        for state in self.peers.values_mut() {
            if let PeerState::Bound(peer) = state
                && peer.player == player
            {
                peer.samples
                    .retain(|tick, _| *tick < effective_frame.after_step());
                peer.bisect = None;
                peer.ingress.retain(
                    |item| !matches!(item,Ingress::Future(frame,_) if *frame>=effective_frame),
                );
            }
        }
        self.prune_history();
        self.update_pacing(self.frame_time);
        Ok(outcome)
    }
    /// Most recent limits from the transport or a newer change notification.
    pub fn peer_limits(&self, id: SessionId) -> Option<PayloadLimits> {
        match self.peers.get(&id)? {
            PeerState::Bound(p) => p.limits_for(self.driver.payload_limits(id)),
            PeerState::AwaitingBinding(_, _, limits) => Some(*limits),
        }
    }
    /// Latest per-peer clock estimator for observability.
    pub fn peer_time_sync(&self, id: SessionId) -> Option<&PeerTimeSync> {
        match self.peers.get(&id)? {
            PeerState::Bound(p) => Some(&p.sync),
            _ => None,
        }
    }
    /// Evaluate a host measurement window. Mid-match decreases are disabled.
    pub fn evaluate_input_delay(&mut self, late_permille: u16, loss_run: u16) -> u8 {
        if self.session.input_delay() >= self.session.config().max_input_delay {
            return self.session.input_delay();
        }
        if let Some(delay) = self.delay.evaluate(late_permille, loss_run, false) {
            self.increase_input_delay(delay);
        }
        self.session.input_delay()
    }
    fn send_clocks(&mut self, now: Timestamp) {
        if !matches!(
            self.session.status(),
            SessionStatus::Running | SessionStatus::WaitingForInputs
        ) {
            return;
        }
        let epoch = self.timeline_epoch();
        for (&id, state) in &mut self.peers {
            let PeerState::Bound(p) = state else { continue };
            if !matches!(
                self.session.player_disposition(p.player),
                Some(PlayerDisposition::Active)
            ) {
                continue;
            }
            if let Some(packet) = p
                .sync
                .packet(now, &self.config, self.session.current_frame())
            {
                let bytes = packet.encode(self.session.config().local_player as u8, epoch);
                if p.limits_for(self.driver.payload_limits(id))
                    .is_some_and(|l| l.max_unreliable_payload >= bytes.len())
                    && self
                        .driver
                        .try_send(id, OutboundMessage::fast_input(bytes, None), now)
                        .is_ok()
                {
                    p.sync.sent();
                }
            }
        }
    }
    /// Last advice computed by polling or explicitly updating pacing.
    pub fn pacing(&self) -> ArenaPacing {
        self.pacing
    }
    /// Expire stale samples and feed the controller once per new limiting observation.
    pub fn update_pacing(&mut self, now: Timestamp) -> ArenaPacing {
        let mut advice = ArenaPacing::default();
        let mut limiting = None;
        for state in self.peers.values_mut() {
            let PeerState::Bound(p) = state else { continue };
            if !matches!(
                self.session.player_disposition(p.player),
                Some(PlayerDisposition::Active)
            ) {
                continue;
            }
            p.sync.expire(now, self.config.stale_sample_timeout_us);
            let Some((lead, age)) = p.sync.estimate(now) else {
                continue;
            };
            advice.diverged |=
                lead.unsigned_abs() >= u32::from(self.config.divergence_threshold_ticks) * 1000;
            if advice.limiting_peer.is_none() || lead > advice.lead_milli_ticks {
                advice.lead_milli_ticks = lead;
                advice.limiting_peer = Some(p.identity());
                advice.sample_age_us = age;
                limiting = Some(&mut p.sync);
            }
        }
        if let Some(sync) = limiting {
            if sync.obs_seq != sync.fed_seq {
                sync.fed_seq = sync.obs_seq;
                self.clock.update(advice.lead_milli_ticks.saturating_neg());
            }
            advice.speed_permille = self.clock.speed_permille();
            let excess = advice
                .lead_milli_ticks
                .saturating_sub(i32::from(self.config.stall_threshold_ticks) * 1000);
            advice.wait_ticks = (excess.max(0) as u32)
                .div_ceil(1000)
                .min(u32::from(self.config.max_wait_ticks)) as u8;
        } else if self.pacing.limiting_peer.is_some() {
            self.clock = ClockDilationController::new(self.config.clock).unwrap_or_default();
        }
        self.pacing = advice;
        advice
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
    fn digest_eligible(
        session: &DeterministicSession<S, I, E>,
        player: usize,
        tick: CompletedTick,
    ) -> bool {
        !matches!(session.player_disposition(player), Some(PlayerDisposition::Retired {effective_frame, ..}) if tick >= effective_frame.after_step())
    }
    fn is_exact_first_divergent(
        origin_frame: BeforeFrame,
        digest_interval: Option<core::num::NonZeroU32>,
        last_matched: Option<CompletedTick>,
        tick: CompletedTick,
    ) -> bool {
        let Some(interval) = digest_interval else {
            return false;
        };
        let step = u64::from(interval.get());
        match last_matched {
            Some(m) => m < tick && tick.get().saturating_sub(m.get()) <= step,
            None => {
                let origin = origin_frame.get();
                if tick.get() < origin {
                    return false;
                }
                let first_sampled = if step == 1 || origin.is_multiple_of(step) {
                    origin
                } else {
                    match origin.checked_add(step - (origin % step)) {
                        Some(t) => t,
                        None => return false,
                    }
                };
                tick.get() == first_sampled
            }
        }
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
        let origin_frame = self.session.basis().origin_frame;
        let digest_interval = self.session.config().digest_interval;
        for (&id, state) in &mut self.peers {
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
                if !Self::digest_eligible(&self.session, peer.player, tick) {
                    continue;
                }
                let sample = RemoteDigestSample {
                    peer: peer.identity(),
                    tick,
                    basis_token: digest.basis,
                    digest: DigestKind::CumulativePrefix(digest.prefix),
                    stage_digests: if digest.stages.is_empty() {
                        None
                    } else {
                        Some(&digest.stages)
                    },
                };
                match self
                    .session
                    .verify_remote_stages(sample, None, &mut self.telemetry)
                {
                    DigestVerifyOutcome::Match => {
                        let update = match peer.last_matched_digest {
                            Some((prev_basis, prev_tick)) if prev_basis == digest.basis => {
                                tick > prev_tick
                            }
                            _ => true,
                        };
                        if update {
                            peer.last_matched_digest = Some((digest.basis, tick));
                        }
                    }
                    DigestVerifyOutcome::Diverged(mut report) => {
                        let last_matched = peer
                            .last_matched_digest
                            .filter(|&(b, t)| b == digest.basis && t < tick)
                            .map(|(_, t)| t);
                        report.last_matched_tick = last_matched;
                        let exact_first = Self::is_exact_first_divergent(
                            origin_frame,
                            digest_interval,
                            last_matched,
                            tick,
                        );
                        if exact_first {
                            report.first_divergent_tick = Some(tick);
                        }
                        out.push(ArenaRoomEvent::DesyncDetected(report));

                        if self.config.enable_online_desync_bisection
                            && peer.bisect.is_none()
                            && peer.desync_localized_basis != Some(digest.basis)
                        {
                            let has_candidates = self
                                .session
                                .settled_log()
                                .has_probe_candidates_between(digest.basis, last_matched, tick);
                            let mtu = peer
                                .limits_for(self.driver.payload_limits(id))
                                .map_or(0, |l| l.max_unreliable_payload);
                            let local_stages = self.session.settled_log().stage_digests(tick);
                            let want_stage_only = exact_first
                                && report.first_divergent_stage.is_none()
                                && digest.stages.is_empty()
                                && local_stages.is_some_and(|s| {
                                    !s.is_empty()
                                        && DESYNC_REPLY_HEADER_BYTES + 40 + 41 * s.len() <= mtu
                                });
                            if !exact_first && has_candidates && max_desync_probes_for_mtu(mtu) > 0
                            {
                                peer.bisect = Some(DesyncBisectState {
                                    basis_token: digest.basis,
                                    detected_tick: tick,
                                    detected_local_digest: report.local_digest,
                                    detected_remote_digest: report.remote_digest,
                                    last_matched,
                                    probe_floor: None,
                                    first_divergent: tick,
                                    first_divergent_local_digest: report.local_digest,
                                    first_divergent_remote_digest: report.remote_digest,
                                    first_divergent_stage: report.first_divergent_stage,
                                    stage_probe_sent: false,
                                    probe_id: 0,
                                    rounds_completed: 0,
                                    retries_in_round: 0,
                                    last_sent_at: None,
                                    awaiting_reply: false,
                                    active_probes: Vec::new(),
                                    active_probe_wants_stages: false,
                                });
                            } else if want_stage_only {
                                peer.bisect = Some(DesyncBisectState {
                                    basis_token: digest.basis,
                                    detected_tick: tick,
                                    detected_local_digest: report.local_digest,
                                    detected_remote_digest: report.remote_digest,
                                    last_matched,
                                    probe_floor: None,
                                    first_divergent: tick,
                                    first_divergent_local_digest: report.local_digest,
                                    first_divergent_remote_digest: report.remote_digest,
                                    first_divergent_stage: None,
                                    stage_probe_sent: true,
                                    probe_id: 0,
                                    rounds_completed: 0,
                                    retries_in_round: 0,
                                    last_sent_at: None,
                                    awaiting_reply: false,
                                    active_probes: vec![(tick, report.local_digest)],
                                    active_probe_wants_stages: true,
                                });
                            } else if exact_first {
                                peer.desync_localized_basis = Some(digest.basis);
                            }
                        }

                        if self.session.config().desync_policy != DesyncPolicy::DetectAndReport {
                            return;
                        }
                    }
                    DigestVerifyOutcome::BasisMismatch { .. }
                    | DigestVerifyOutcome::MissingLocalEntry => {}
                }
            }
        }
    }

    fn handle_desync_probe(&mut self, id: SessionId, probe: DesyncProbePacket) {
        if probe.basis != self.session.basis().token {
            return;
        }
        let sender = self.session.config().local_player as u8;
        let now = self.frame_time;
        let Some(PeerState::Bound(peer)) = self.peers.get_mut(&id) else {
            return;
        };
        if !peer
            .desync_responder
            .allow_reply(probe.basis, probe.probe_id, now)
        {
            return;
        }
        let mtu = peer
            .limits_for(self.driver.payload_limits(id))
            .map_or(0, |l| l.max_unreliable_payload);
        let mut entries = Vec::with_capacity(probe.ticks.len());
        for &tick in &probe.ticks {
            if !Self::digest_eligible(&self.session, peer.player, tick) {
                continue;
            }
            if let Some((local_basis, prefix)) = self.session.settled_log().prefix_at(tick)
                && local_basis == probe.basis
            {
                entries.push((tick, prefix));
            }
        }
        let stages = if probe.want_stages
            && probe.ticks.len() == 1
            && let Some(&tick) = probe.ticks.first()
            && Self::digest_eligible(&self.session, peer.player, tick)
        {
            self.session
                .settled_log()
                .stage_digests(tick)
                .unwrap_or(&[])
        } else {
            &[]
        };
        if let Some(bytes) =
            encode_desync_reply(sender, probe.basis, probe.probe_id, &entries, stages, mtu)
        {
            let _ = self
                .driver
                .try_send(id, OutboundMessage::fast_input(bytes, None), now);
        }
    }

    fn finalize_bisect_report(
        peer: &mut ArenaPeer<I>,
        state: DesyncBisectState,
        proven_tick: bool,
        out: &mut Vec<ArenaRoomEvent>,
    ) {
        peer.desync_localized_basis = Some(state.basis_token);
        let (local_digest, remote_digest, first_divergent_stage) = if proven_tick {
            (
                state.first_divergent_local_digest,
                state.first_divergent_remote_digest,
                state.first_divergent_stage,
            )
        } else {
            (
                state.detected_local_digest,
                state.detected_remote_digest,
                None,
            )
        };
        out.push(ArenaRoomEvent::DesyncLocalized(DesyncReport {
            peer: peer.identity(),
            detected_tick: state.detected_tick,
            last_matched_tick: state.last_matched,
            first_divergent_tick: proven_tick.then_some(state.first_divergent),
            local_digest,
            remote_digest,
            basis_token: state.basis_token,
            first_divergent_stage,
        }));
    }

    fn handle_desync_reply(
        &mut self,
        id: SessionId,
        reply: DesyncReplyPacket,
        out: &mut Vec<ArenaRoomEvent>,
    ) {
        if reply.basis != self.session.basis().token {
            return;
        }
        let origin_frame = self.session.basis().origin_frame;
        let digest_interval = self.session.config().digest_interval;
        let Some(PeerState::Bound(peer)) = self.peers.get_mut(&id) else {
            return;
        };
        let mtu = peer
            .limits_for(self.driver.payload_limits(id))
            .map_or(0, |l| l.max_unreliable_payload);
        let Some(state) = peer.bisect.as_mut() else {
            return;
        };
        if !state.awaiting_reply
            || state.basis_token != reply.basis
            || state.probe_id != reply.probe_id
        {
            return;
        }

        let old_bounds = (state.last_matched, state.probe_floor, state.first_divergent);
        let reply_had_entries = !reply.entries.is_empty();
        for (tick, remote_prefix) in reply.entries {
            let Ok(idx) = state.active_probes.binary_search_by_key(&tick, |&(t, _)| t) else {
                continue;
            };
            let Some(&(_, local_prefix)) = state.active_probes.get(idx) else {
                continue;
            };
            if local_prefix == remote_prefix {
                if tick < state.first_divergent && state.last_matched.is_none_or(|prev| tick > prev)
                {
                    state.last_matched = Some(tick);
                }
            } else if tick < state.first_divergent {
                state.first_divergent = tick;
                state.first_divergent_local_digest = local_prefix;
                state.first_divergent_remote_digest = remote_prefix;
                state.first_divergent_stage = None;
            }
        }
        // If remote evicted the older probed ticks and returned zero entries, shift only
        // `probe_floor` (never `last_matched`) so bisection still narrows newer overlapping ticks
        // to the right of the gap without fabricating a match.
        if !reply_had_entries
            && !state.active_probe_wants_stages
            && let Some(&(last_probed, _)) = state.active_probes.last()
            && last_probed < state.first_divergent
            && state.probe_floor.is_none_or(|prev| last_probed > prev)
        {
            state.probe_floor = Some(last_probed);
        }

        if state.active_probe_wants_stages
            && state.active_probes.len() == 1
            && state
                .active_probes
                .first()
                .is_some_and(|&(t, _)| t == state.first_divergent)
            && !reply.stages.is_empty()
            && let Some(local_stages) = self
                .session
                .settled_log()
                .stage_digests(state.first_divergent)
        {
            state.first_divergent_stage = crate::first_divergent_stage(local_stages, &reply.stages);
        }

        state.awaiting_reply = false;
        state.retries_in_round = 0;
        state.rounds_completed = state.rounds_completed.saturating_add(1);

        let exact_first = Self::is_exact_first_divergent(
            origin_frame,
            digest_interval,
            state.last_matched,
            state.first_divergent,
        );
        let made_progress =
            (state.last_matched, state.probe_floor, state.first_divergent) != old_bounds;
        let has_more_ticks = !state.stage_probe_sent
            && !exact_first
            && made_progress
            && state.rounds_completed < MAX_DESYNC_BISECT_ROUNDS
            && self.session.settled_log().has_probe_candidates_between(
                state.basis_token,
                state.search_lower_bound(),
                state.first_divergent,
            );
        if has_more_ticks {
            return;
        }
        // Only issue a single-tick stage query when `first_divergent` is mathematically proven to
        // be the earliest divergent sampled tick (never attribute stages on an unproven cascade tick).
        if exact_first
            && !state.stage_probe_sent
            && state.first_divergent_stage.is_none()
            && state.rounds_completed < MAX_DESYNC_BISECT_ROUNDS
            && let Some(local_stages) = self
                .session
                .settled_log()
                .stage_digests(state.first_divergent)
            && !local_stages.is_empty()
            && DESYNC_REPLY_HEADER_BYTES + 40 + 41 * local_stages.len() <= mtu
        {
            state.stage_probe_sent = true;
            state.active_probe_wants_stages = true;
            state.active_probes.clear();
            state
                .active_probes
                .push((state.first_divergent, state.first_divergent_local_digest));
            return;
        }
        if let Some(finished) = peer.bisect.take() {
            Self::finalize_bisect_report(peer, finished, exact_first, out);
        }
    }

    fn drive_desync_bisection(&mut self, now: Timestamp, out: &mut Vec<ArenaRoomEvent>) {
        if !matches!(
            self.session.status(),
            SessionStatus::Running
                | SessionStatus::WaitingForInputs
                | SessionStatus::Halted
                | SessionStatus::Resynchronizing(ResyncReason::Desync)
        ) {
            return;
        }
        let sender = self.session.config().local_player as u8;
        let basis = self.session.basis().token;
        let origin_frame = self.session.basis().origin_frame;
        let digest_interval = self.session.config().digest_interval;
        let mut selected_ticks = Vec::new();
        for (&id, peer_state) in &mut self.peers {
            let PeerState::Bound(peer) = peer_state else {
                continue;
            };
            let mtu = peer
                .limits_for(self.driver.payload_limits(id))
                .map_or(0, |l| l.max_unreliable_payload);
            let is_reliable_fallback = self
                .driver
                .capabilities(id)
                .is_some_and(|c| c.unreliable == UnreliableCapability::ReliableFallback);
            let retry_interval_us =
                peer.sync
                    .rtt()
                    .srtt_us()
                    .map_or(DESYNC_PROBE_MIN_RETRY_US, |srtt| {
                        srtt.saturating_mul(2)
                            .clamp(DESYNC_PROBE_MIN_RETRY_US, DESYNC_PROBE_MAX_RETRY_US)
                    });
            let Some(mut state) = peer.bisect.take() else {
                continue;
            };
            if state.basis_token != basis {
                continue;
            }

            // If dynamic path MTU shrank mid-round on a multi-tick probe, re-select probes at
            // the new smaller MTU immediately instead of burning retries.
            if state.awaiting_reply
                && !state.active_probe_wants_stages
                && DESYNC_PROBE_HEADER_BYTES + 8 * state.active_probes.len() > mtu
            {
                state.awaiting_reply = false;
                state.retries_in_round = 0;
            }

            if !state.awaiting_reply {
                let proven = Self::is_exact_first_divergent(
                    origin_frame,
                    digest_interval,
                    state.last_matched,
                    state.first_divergent,
                );
                if !state.stage_probe_sent {
                    let max_probes = max_desync_probes_for_mtu(mtu);
                    self.session.settled_log().select_probe_ticks(
                        basis,
                        state.search_lower_bound(),
                        state.first_divergent,
                        max_probes,
                        &mut selected_ticks,
                    );
                    state.active_probes.clear();
                    for &t in &selected_ticks {
                        if let Some((b, prefix)) = self.session.settled_log().prefix_at(t)
                            && b == basis
                        {
                            state.active_probes.push((t, prefix));
                        }
                    }
                    state.active_probe_wants_stages = false;
                    if state.active_probes.is_empty() {
                        let can_probe_stages = proven
                            && state.first_divergent_stage.is_none()
                            && self
                                .session
                                .settled_log()
                                .stage_digests(state.first_divergent)
                                .is_some_and(|s| {
                                    !s.is_empty()
                                        && DESYNC_REPLY_HEADER_BYTES + 40 + 41 * s.len() <= mtu
                                });
                        if can_probe_stages {
                            state.stage_probe_sent = true;
                            state.active_probe_wants_stages = true;
                            state
                                .active_probes
                                .push((state.first_divergent, state.first_divergent_local_digest));
                        } else {
                            Self::finalize_bisect_report(peer, state, proven, out);
                            continue;
                        }
                    }
                }
                state.probe_id = state.probe_id.wrapping_add(1).max(1);
                let bytes = encode_desync_probe(
                    sender,
                    basis,
                    state.probe_id,
                    state.active_probe_wants_stages,
                    &state.active_probes,
                );
                if bytes.len() > mtu {
                    Self::finalize_bisect_report(peer, state, proven, out);
                    continue;
                }
                let _ = self
                    .driver
                    .try_send(id, OutboundMessage::fast_input(bytes, None), now);
                state.awaiting_reply = true;
                state.last_sent_at = Some(now);
            } else if is_reliable_fallback {
                // Zero double-ARQ on ReliableFallback: TCP/WebSocket already guarantees delivery,
                // so only apply a generous dead-peer timeout.
                if state
                    .last_sent_at
                    .is_some_and(|at| now.saturating_sub(at) >= DESYNC_RELIABLE_TIMEOUT_US)
                {
                    let proven = Self::is_exact_first_divergent(
                        origin_frame,
                        digest_interval,
                        state.last_matched,
                        state.first_divergent,
                    );
                    Self::finalize_bisect_report(peer, state, proven, out);
                    continue;
                }
            } else if state
                .last_sent_at
                .is_some_and(|at| now.saturating_sub(at) >= retry_interval_us)
            {
                if state.retries_in_round >= MAX_DESYNC_PROBE_RETRIES {
                    let proven = Self::is_exact_first_divergent(
                        origin_frame,
                        digest_interval,
                        state.last_matched,
                        state.first_divergent,
                    );
                    Self::finalize_bisect_report(peer, state, proven, out);
                    continue;
                }
                state.retries_in_round = state.retries_in_round.saturating_add(1);
                state.last_sent_at = Some(now);
                let bytes = encode_desync_probe(
                    sender,
                    basis,
                    state.probe_id,
                    state.active_probe_wants_stages,
                    &state.active_probes,
                );
                if bytes.len() <= mtu {
                    let _ = self
                        .driver
                        .try_send(id, OutboundMessage::fast_input(bytes, None), now);
                }
            }
            peer.bisect = Some(state);
        }
    }

    /// Compare environment digests once at startup or join, outside the digest packet stream.
    pub fn verify_environment_parity<B: crate::DeterminismDiagnostics>(
        &self,
        backend: &B,
        expected_parity: [u8; 32],
    ) -> Result<(), crate::ParityMismatch> {
        let actual = backend.parity_digest();
        if actual == expected_parity {
            Ok(())
        } else {
            Err(crate::ParityMismatch {
                expected: expected_parity,
                actual,
            })
        }
    }
    /// Retained diagnostics for a speculative or settled step captured via `*_diagnosed`.
    pub fn stage_digests_at(&self, tick: CompletedTick) -> Option<&[crate::StageDigestEntry]> {
        self.session.stage_digests_at(tick)
    }
    /// Reconcile inbound corrections without sending or advancing live time.
    pub fn reconcile_pending<B: RollbackBackend<Snapshot = S, Input = I, Effect = E>>(
        &mut self,
        backend: &mut B,
    ) -> Result<ReconcileOutcome, ArenaRoomError<B::Error>> {
        self.reconcile_with_stages(backend, |_| None)
    }
    /// Reconcile inbound corrections while capturing per-stage [`crate::DeterminismDiagnostics`].
    pub fn reconcile_pending_diagnosed<
        B: RollbackBackend<Snapshot = S, Input = I, Effect = E> + crate::DeterminismDiagnostics,
    >(
        &mut self,
        backend: &mut B,
    ) -> Result<ReconcileOutcome, ArenaRoomError<B::Error>> {
        self.reconcile_with_stages(backend, |b| Some(b.stage_digests()))
    }
    fn reconcile_with_stages<B: RollbackBackend<Snapshot = S, Input = I, Effect = E>>(
        &mut self,
        backend: &mut B,
        stages: fn(&B) -> Option<&[crate::StageDigestEntry]>,
    ) -> Result<ReconcileOutcome, ArenaRoomError<B::Error>> {
        self.check_running()?;
        if self.needs_backfill {
            self.ensure_binding_history()?;
        }
        self.retry_future();
        self.session
            .reconcile_with_stages(backend, &self.predictor, &mut self.telemetry, stages)
            .map_err(ArenaRoomError::RollbackAborted)
    }
    /// Freeze the current delay-adjusted input without sending. Retries reuse the first value.
    pub fn submit_local_input(&mut self, input: I) -> Result<BeforeFrame, ArenaRoomError> {
        self.stage_local(input)
    }
    /// Reconcile and step once after local submission, independent of transport capacity.
    pub fn try_advance<B: RollbackBackend<Snapshot = S, Input = I, Effect = E>>(
        &mut self,
        backend: &mut B,
    ) -> Result<AdvanceOutcome, ArenaRoomError<B::Error>> {
        self.try_advance_with_stages(backend, |_| None)
    }
    /// Reconcile and step once after local submission while capturing per-stage
    /// [`crate::DeterminismDiagnostics`].
    pub fn try_advance_diagnosed<
        B: RollbackBackend<Snapshot = S, Input = I, Effect = E> + crate::DeterminismDiagnostics,
    >(
        &mut self,
        backend: &mut B,
    ) -> Result<AdvanceOutcome, ArenaRoomError<B::Error>> {
        self.try_advance_with_stages(backend, |b| Some(b.stage_digests()))
    }
    fn try_advance_with_stages<B: RollbackBackend<Snapshot = S, Input = I, Effect = E>>(
        &mut self,
        backend: &mut B,
        stages: fn(&B) -> Option<&[crate::StageDigestEntry]>,
    ) -> Result<AdvanceOutcome, ArenaRoomError<B::Error>> {
        let reconciled = self.reconcile_with_stages(backend, stages)?;
        self.prune_history();
        self.encode_delay_window()?;
        self.finish_step(backend, reconciled, stages)
    }
    /// Send retained inputs and settled diagnostics, including while paused.
    pub fn flush_outbound(&mut self, now: Timestamp) -> Result<(), ArenaRoomError> {
        self.frame_time = now;
        if self.needs_backfill {
            self.ensure_binding_history()?;
        }
        self.prune_history();
        self.encode_delay_window()?;
        let result = self.send_inputs();
        if result.is_ok() {
            self.send_digest();
        }
        self.send_clocks(now);
        self.driver.flush(now);
        result
    }
    /// Reconcile before attempting to broadcast. A blocked send freezes the original
    /// input for retry and leaves the corrected live world at the same frame.
    pub fn advance_local_frame<B: RollbackBackend<Snapshot = S, Input = I, Effect = E>>(
        &mut self,
        backend: &mut B,
        local_input: I,
        now: Timestamp,
    ) -> Result<AdvanceOutcome, ArenaRoomError<B::Error>> {
        self.run_frame(backend, local_input, now, |_| None)
    }
    /// Advance with optional stage diagnostics captured from this step's backend.
    pub fn advance_local_frame_diagnosed<
        B: RollbackBackend<Snapshot = S, Input = I, Effect = E> + crate::DeterminismDiagnostics,
    >(
        &mut self,
        backend: &mut B,
        local_input: I,
        now: Timestamp,
    ) -> Result<AdvanceOutcome, ArenaRoomError<B::Error>> {
        self.run_frame(backend, local_input, now, |b| Some(b.stage_digests()))
    }
    fn run_frame<B: RollbackBackend<Snapshot = S, Input = I, Effect = E>>(
        &mut self,
        backend: &mut B,
        input: I,
        now: Timestamp,
        stages: fn(&B) -> Option<&[crate::StageDigestEntry]>,
    ) -> Result<AdvanceOutcome, ArenaRoomError<B::Error>> {
        self.frame_time = now;
        let result = (|| {
            let reconciled = self.reconcile_with_stages(backend, stages)?;
            self.stage_local(input)?;
            self.send_inputs()?;
            let outcome = self.finish_step(backend, reconciled, stages)?;
            self.send_digest();
            Ok(outcome)
        })();
        self.send_clocks(now);
        self.driver.flush(now);
        result
    }
    fn finish_step<B: RollbackBackend<Snapshot = S, Input = I, Effect = E>>(
        &mut self,
        backend: &mut B,
        reconciled: ReconcileOutcome,
        stages: fn(&B) -> Option<&[crate::StageDigestEntry]>,
    ) -> Result<AdvanceOutcome, ArenaRoomError<B::Error>> {
        let current = self.session.current_frame();
        let target = current
            .checked_add(u64::from(self.session.input_delay()))
            .ok_or(ArenaRoomError::Submit(SubmitInputError::FrameOverflow))?;
        if self.session.local_input(current).is_none() || self.session.local_input(target).is_none()
        {
            return Err(ArenaRoomError::InvalidSession);
        }
        self.session
            .advance_reconciled_with_stages(
                backend,
                &self.predictor,
                &mut self.telemetry,
                reconciled,
                stages,
            )
            .map_err(ArenaRoomError::RollbackAborted)
    }
    fn check_running<Err>(&self) -> Result<(), ArenaRoomError<Err>> {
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
        Ok(())
    }
    fn stage_local<Err>(&mut self, local_input: I) -> Result<BeforeFrame, ArenaRoomError<Err>> {
        self.check_running()?;
        if self.needs_backfill {
            self.ensure_binding_history()?;
        }
        let target = self
            .session
            .current_frame()
            .checked_add(u64::from(self.session.input_delay()))
            .ok_or(ArenaRoomError::Submit(SubmitInputError::FrameOverflow))?;
        self.prune_history();
        self.encode_delay_window()?;
        if self.session.local_input(target).is_none() {
            if self.encoded.len() >= self.history_capacity() {
                return Err(ArenaRoomError::NeedsResync(ResyncReason::InputGap));
            }
            if self.live.capacity() == 0 {
                self.live = self.encoded.buffer();
            }
            encode_input(&local_input, &mut self.live)?;
            // Only a new sample needs an all-peer veto before it becomes immutable.
            self.collect_destinations();
            for &id in &self.destinations {
                if let Some(PeerState::Bound(peer)) = self.peers.get_mut(&id) {
                    Self::preflight_peer(
                        &self.driver,
                        &self.encoded,
                        self.frame_time,
                        id,
                        peer,
                        Some((target, self.live.len())),
                    )?;
                }
            }
            self.session
                .submit_local_input(local_input)
                .map_err(ArenaRoomError::Submit)?;
            self.encoded.insert(target, core::mem::take(&mut self.live));
        }
        Ok(target)
    }
    fn collect_destinations(&mut self) {
        self.destinations.clear();
        for (&id, state) in &self.peers {
            if let PeerState::Bound(peer) = state
                && !matches!(
                    self.session.player_disposition(peer.player),
                    Some(PlayerDisposition::Retired { .. })
                )
            {
                self.destinations.push(id);
            }
        }
    }
    fn preflight_peer<Err>(
        driver: &D,
        history: &EncodedInputRing,
        now: Timestamp,
        id: SessionId,
        peer: &mut ArenaPeer<I>,
        live: Option<(BeforeFrame, usize)>,
    ) -> Result<Option<(TransportCapabilities, usize, bool)>, ArenaRoomError<Err>> {
        let caps = driver
            .capabilities(id)
            .ok_or(ArenaRoomError::Send(SendError::NotConnected))?;
        let limits = peer
            .limits_for(driver.payload_limits(id))
            .ok_or(ArenaRoomError::Send(SendError::NotConnected))?;
        peer.update_limits(limits);
        let mtu = limits.max_unreliable_payload;
        if mtu < ARENA_MIN_MTU {
            if let Some((&frame, _)) = history.iter().find(|(f, bytes)| {
                !peer.ack.is_acked(peer.send_origin, **f) && BUNDLE_HEADER + 10 + bytes.len() > mtu
            }) && peer.probe_expired(frame, now)
            {
                return Err(ArenaRoomError::NeedsResync(ResyncReason::MtuExceeded));
            }
            check_mtu(ARENA_MIN_MTU, mtu)?;
        }
        let floor = peer
            .send_origin
            .max(peer.ack.window_origin.unwrap_or_default());
        let is_reliable_fallback = caps.unreliable == UnreliableCapability::ReliableFallback;
        let start = if is_reliable_fallback {
            let Some(next) = peer.ack.next_reliable_frame(floor) else {
                return Ok(None);
            };
            if next < history.floor {
                return Err(ArenaRoomError::NeedsResync(ResyncReason::InputGap));
            }
            next
        } else if let Some(through) = peer.ack.contiguous_through {
            floor.max(through.checked_add(1).unwrap_or(through))
        } else {
            floor
        };
        let mut has_unacked = false;
        if let Some((target, live_len)) = live
            && target >= start
            && !peer.ack.is_acked(floor, target)
        {
            check_mtu(BUNDLE_HEADER + 10 + live_len, mtu)?;
            has_unacked = true;
        }
        let mut probe = false;
        for (&frame, bytes) in history.iter().filter(|(f, _)| **f >= start) {
            if live.is_none_or(|(target, _)| frame != target) && !peer.ack.is_acked(floor, frame) {
                has_unacked = true;
                let required = BUNDLE_HEADER + 10 + bytes.len();
                if required > mtu {
                    if peer.probe_expired(frame, now) {
                        return Err(ArenaRoomError::NeedsResync(ResyncReason::MtuExceeded));
                    }
                    probe = true;
                    break;
                }
            }
        }
        if !probe {
            peer.mtu_probe = None;
        }
        if !is_reliable_fallback && !has_unacked {
            return Ok(None);
        }
        Ok(Some((caps, mtu, probe)))
    }
    fn send_inputs<Err>(&mut self) -> Result<(), ArenaRoomError<Err>> {
        self.collect_destinations();
        let epoch = self.timeline_epoch();
        let checkpoint = self.session.input_window_origin();
        let sender = self.session.config().local_player as u8;
        let count = self.destinations.len();
        if count != 0 {
            self.destinations.rotate_left(self.next_destination % count);
            self.next_destination = (self.next_destination + 1) % count;
        }
        let mut failure = None;
        for &id in &self.destinations {
            let Some(PeerState::Bound(peer)) = self.peers.get_mut(&id) else {
                continue;
            };
            let result = (|| {
                let Some((caps, mtu, probe)) = Self::preflight_peer(
                    &self.driver,
                    &self.encoded,
                    self.frame_time,
                    id,
                    peer,
                    None,
                )?
                else {
                    return Ok(());
                };
                // On `ReliableFallback`, drain all unsent frames (including seeded `initial_input_delay`
                // / `increase_input_delay` frames) so TCP peers never lag permanently by `input_delay`.
                let is_reliable_fallback =
                    caps.unreliable == UnreliableCapability::ReliableFallback;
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
                            desired_redundancy: self.config.desired_redundancy,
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
                if probe {
                    let mut ping = vec![WIRE_TAG_ARENA_ACK_PING, sender];
                    ping.extend_from_slice(&epoch.to_le_bytes());
                    self.driver
                        .try_send(id, OutboundMessage::fast_input(ping, None), self.frame_time)
                        .map_err(|r| ArenaRoomError::Send(r.error))?;
                }
                Ok(())
            })();
            if let Err(error) = result
                && failure
                    .as_ref()
                    .is_none_or(|prior| Self::send_severity(&error) > Self::send_severity(prior))
            {
                failure = Some(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }
    fn send_severity<Err>(error: &ArenaRoomError<Err>) -> u8 {
        match error {
            ArenaRoomError::NeedsResync(_) => 3,
            ArenaRoomError::Send(SendError::TooLarge { .. }) => 2,
            ArenaRoomError::Send(SendError::WouldBlock) => 0,
            _ => 1,
        }
    }
    fn send_digest(&mut self) {
        let sender = self.session.config().local_player as u8;
        if let Some(entry) = self.session.settled_log().latest() {
            let stages = self
                .session
                .settled_log()
                .stage_digests(entry.tick)
                .unwrap_or(&[]);
            for (&id, state) in &mut self.peers {
                let PeerState::Bound(peer) = state else {
                    continue;
                };
                if peer.last_digest == Some(entry.tick) {
                    continue;
                }
                let mtu = peer
                    .limits_for(self.driver.payload_limits(id))
                    .map_or(0, |l| l.max_unreliable_payload);
                if mtu < ARENA_MIN_MTU
                    || matches!(
                        self.session.player_disposition(peer.player),
                        Some(PlayerDisposition::Retired { .. })
                    )
                {
                    continue;
                }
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
    }
}
