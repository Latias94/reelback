//! High-level Sans-IO `ServerRoom` and `ClientRoom` session runtime with explicit
//! `Loading -> InGame` readiness fence, BLAKE3 schema fingerprint verification,
//! ACK-confirmed Spawn/Despawn lifecycle, MTU-budgeted priority packing, and automatic
//! Lane 0 `StateAck` / `BaselineMissing` / RTT loops (M4.4).

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec;
use alloc::vec::Vec;

use reelback_wire::{
    BudgetTracker, ComponentId, ComponentSchema, DecodeBudget, DecodeError, EncodeError,
    ReplicateShadow, SchemaFingerprint, SchemaTable, StateEncoding, ViewMask,
};

use crate::diagnostics::{TelemetryEvent, TelemetrySink};
use crate::identity::{EntityKey, NetworkEntityId, PeerId, SessionId};
use crate::interp::{InterpConfig, SnapshotInterpolationBuffer};
use crate::priority::{
    DecodedRecordAction, MtuStateDatagramPacker, PriorityAccumulator, PriorityCandidate,
    RecordApplyOutcome, ScopeLifecycleCmd, ScopedEntities, ScopedEntityPhase,
    StateBatchDecodeScratch, StateBatchSink, WIRE_TAG_STATE_BATCH, decode_state_batch_datagram,
};
use crate::replication::{PeerReplicationState, ReplicationError, ShadowTable};
use crate::timeline::{ClockDilationController, CompletedTick, RttEstimator, Timestamp};
use crate::transport::{
    DisconnectReason, FastAckMessage, Lane, OutboundMessage, PayloadLimits, PollBudget,
    PollOutcome, SendError, TransportCapabilities, TransportDriver, TransportEvent, TransportMux,
    TransportTelemetry,
};

/// Wire tag on `Lane::ReliableOrdered` carrying client readiness + 32-byte schema fingerprint.
pub const WIRE_TAG_CLIENT_IN_GAME: u8 = 0x47; // 'G'
/// Wire tag on `Lane::ReliableOrdered` carrying batched `Spawn` / `Despawn` commands.
pub const WIRE_TAG_SCOPE_LIFECYCLE: u8 = 0x4C; // 'L'
/// Wire tag on `Lane::ReliableOrdered` acknowledging applied `Spawn` / `Despawn` generations.
pub const WIRE_TAG_SCOPE_ACK: u8 = 0x4B; // 'K'
/// Wire tag on `Lane::UnreliableFast` wrapping [`FastAckMessage`] (`InputAck`/`StateAck`/`BaselineMissing`).
pub const WIRE_TAG_FAST_ACK: u8 = 0x41; // 'A'
/// Wire tag on `Lane::UnreliableFast` carrying tick-stamped opaque client input bytes.
pub const WIRE_TAG_CLIENT_INPUT: u8 = 0x49; // 'I'
/// Wire tag on `Lane::UnreliableFast` carrying client clock ping timestamp (`u64` microseconds).
pub const WIRE_TAG_CLOCK_PING: u8 = 0x50; // 'P'
/// Wire tag on `Lane::UnreliableFast` carrying server clock pong `(client_sent_us, server_tick)`.
pub const WIRE_TAG_CLOCK_PONG: u8 = 0x51; // 'Q'
/// Wire tag on any [`Lane`] carrying opaque host-application RPCs or `Lane::ReliableBulk`
/// checkpoints (`BARYXWLD v1`, join blobs) cleanly isolated from internal room protocol frames.
pub const WIRE_TAG_APP_MESSAGE: u8 = 0x58; // 'X'

/// Disconnect reason code passed to [`DisconnectReason::AuthRejected`] when a client presents a
/// mismatched [`SchemaFingerprint`] during the `Loading -> InGame` handshake.
pub const SCHEMA_MISMATCH_DISCONNECT_CODE: u16 = 0x5343;

/// Maximum lifecycle records accepted in one `WIRE_TAG_SCOPE_LIFECYCLE` or `WIRE_TAG_SCOPE_ACK` frame.
const MAX_SCOPE_RECORDS_PER_MSG: usize = 256;
/// Fixed header bytes for lifecycle batch messages (`tag + u16 count`).
const SCOPE_BATCH_HEADER_BYTES: usize = 3;
/// Wire bytes for one `Spawn` command (`kind + net_id + inc + spawn_gen + view`).
const SCOPE_SPAWN_RECORD_BYTES: usize = 22;
/// Wire bytes for one `Despawn` or `ScopeAck` command (`kind + net_id + inc + spawn_gen`).
const SCOPE_DESPAWN_OR_ACK_RECORD_BYTES: usize = 21;
/// Maximum opaque client input payload length in one `WIRE_TAG_CLIENT_INPUT` datagram.
const MAX_CLIENT_INPUT_PAYLOAD_BYTES: usize = 1024;
/// Default safety ceiling on packed state datagram payload bytes.
const DEFAULT_MAX_DATAGRAM_BYTES: usize = 1200;
/// Bounded client tombstone retention for despawned entities so long sessions stay O(1) bounded.
const MAX_DESPAWN_TOMBSTONES: usize = 1024;
/// Bounded server tombstone retention preventing stale host AOI lists from undoing global despawns.
const MAX_GLOBAL_DESPAWN_TOMBSTONES: usize = 4096;
/// Maximum deduplicated pending `BaselineMissing` recovery hints queued on `ClientRoom`.
const MAX_PENDING_BASELINE_MISSING: usize = 256;
/// Minimum retry backoff for unhealed Lane 0 `BaselineMissing` recovery requests (100 ms).
const MIN_BASELINE_RESYNC_RETRY_US: u64 = 100_000;
/// Maximum retry backoff for unhealed Lane 0 `BaselineMissing` recovery requests (1 s).
const MAX_BASELINE_RESYNC_RETRY_US: u64 = 1_000_000;
/// Bounded tracking cap for extra rejected sessions on muxed `ClientRoom` drivers.
const MAX_REJECTED_SESSIONS: usize = 64;

/// Peer lifecycle readiness stage gating AOI & state replication (Unity DOTS `NetworkStreamInGame`
/// / Mirror `Ready` fence equivalent, M4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerStage {
    /// Transport authenticated/connected, waiting for client assets to load and schema check to pass.
    /// Zero `ScopeLifecycle` or `StateBatch` packets are sent while in `Loading`.
    Loading,
    /// Client schema fingerprint verified and `InGame` signaled; eligible for replication.
    InGame,
}

/// Configuration governing [`ServerRoom`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerRoomConfig {
    /// Maximum state datagram size budget (clamped per peer to `PayloadLimits::max_unreliable_payload`).
    pub max_datagram_bytes: usize,
    /// Maximum `Spawn` / `Despawn` commands emitted per peer per tick (clamped to 256).
    pub max_lifecycle_cmds_per_tick: usize,
    /// When `true` (recommended default), state records for an entity are only sent after the
    /// client acknowledges its `Spawn` command (`EntitySpawned` strictly precedes `ComponentUpdated`).
    pub require_spawn_ack_before_state: bool,
    /// Pre-reserved `SentBatchRing` per-slot record capacity for zero-alloc steady-state packing.
    pub batch_ring_record_capacity: usize,
}

impl Default for ServerRoomConfig {
    fn default() -> Self {
        Self {
            max_datagram_bytes: DEFAULT_MAX_DATAGRAM_BYTES,
            max_lifecycle_cmds_per_tick: 64,
            require_spawn_ack_before_state: true,
            batch_ring_record_capacity: 64,
        }
    }
}

/// Events surfaced by [`ServerRoom::poll`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerRoomEvent {
    /// Transport session connected and entered [`PeerStage::Loading`].
    PeerConnected {
        /// Multiplexed transport session handle.
        session: SessionId,
        /// Assigned non-zero room peer ID.
        peer: PeerId,
        /// Initial dynamic payload limits.
        limits: PayloadLimits,
    },
    /// Peer passed BLAKE3 schema fingerprint verification and entered [`PeerStage::InGame`].
    PeerInGame {
        /// Multiplexed transport session handle.
        session: SessionId,
        /// Authenticated peer ID.
        peer: PeerId,
    },
    /// Peer presented a mismatched [`SchemaFingerprint`] and was disconnected fail-closed.
    SchemaMismatchRejected {
        /// Rejected session handle.
        session: SessionId,
        /// Rejected peer ID.
        peer: PeerId,
    },
    /// Peer disconnected and all per-peer replication/AOI state was cleaned up.
    PeerDisconnected {
        /// Closed session handle.
        session: SessionId,
        /// Peer ID that departed.
        peer: PeerId,
        /// Structured disconnect cause.
        reason: DisconnectReason,
    },
    /// Tick-stamped opaque client input arrived on `Lane::UnreliableFast`.
    ClientInputReceived {
        /// Sender session handle.
        session: SessionId,
        /// Sender peer ID.
        peer: PeerId,
        /// Client-tagged simulation tick.
        tick: CompletedTick,
        /// Opaque encoded input bytes.
        payload: Vec<u8>,
    },
    /// Opaque host application message (reliable RPC, bulk checkpoint, or custom cue) arrived
    /// from an `InGame` peer via [`ClientRoom::send_app_message`].
    AppMessageReceived {
        /// Sender session handle.
        session: SessionId,
        /// Sender peer ID.
        peer: PeerId,
        /// Semantic delivery lane on which the message arrived.
        lane: Lane,
        /// Opaque host payload bytes (with internal wire tag stripped).
        payload: Vec<u8>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SentLifecycleMark {
    spawn_gen: u64,
    is_despawn: bool,
}

struct ServerPeerState {
    peer: PeerId,
    stage: PeerStage,
    /// Set immediately on fail-closed rejection (e.g. schema mismatch) so buffered messages
    /// already fetched in the same `poll()` batch can never promote or deliver input.
    disconnecting: bool,
    limits: PayloadLimits,
    replication: PeerReplicationState,
    scoped: ScopedEntities,
    priority: PriorityAccumulator,
    /// Tracks which `(spawn_gen, is_despawn)` was already enqueued on reliable Lane 2 to prevent
    /// redundant reliable resends while waiting for `WIRE_TAG_SCOPE_ACK`.
    sent_lifecycle: BTreeMap<EntityKey, SentLifecycleMark>,
    /// Round-robin cursor preventing low-key AOI flapping from starving higher-key lifecycle cmds.
    lifecycle_cursor: Option<EntityKey>,
}

/// Authoritative Sans-IO server room orchestrating [`TransportMux`], [`ShadowTable`],
/// per-peer [`ScopedEntities`], [`PriorityAccumulator`], [`MtuStateDatagramPacker`], and the
/// `Loading -> InGame` readiness + schema fingerprint fence (M4.4).
pub struct ServerRoom {
    config: ServerRoomConfig,
    mux: TransportMux,
    schemas: SchemaTable,
    shadow: ShadowTable,
    globally_despawned: BTreeSet<EntityKey>,
    globally_despawned_order: VecDeque<EntityKey>,
    peers: BTreeMap<SessionId, ServerPeerState>,
    peer_to_session: BTreeMap<PeerId, SessionId>,
    packer: MtuStateDatagramPacker,
    last_broadcast_tick: CompletedTick,
    next_peer_id: u32,
    transport_events_scratch: Vec<TransportEvent>,
    visible_scratch: Vec<(EntityKey, ViewMask)>,
    candidates_scratch: Vec<PriorityCandidate>,
    filtered_candidates_scratch: Vec<PriorityCandidate>,
    to_send_cmds_scratch: Vec<ScopeLifecycleCmd>,
    unsent_despawns_scratch: Vec<EntityKey>,
    replicated_words_scratch: Vec<u32>,
    datagram_buf: Vec<u8>,
}

impl ServerRoom {
    /// Creates an authoritative server room for `schemas` governed by `config`.
    #[must_use]
    pub fn new(schemas: SchemaTable, config: ServerRoomConfig) -> Self {
        let buf = vec![0u8; config.max_datagram_bytes.max(DEFAULT_MAX_DATAGRAM_BYTES)];
        let max_words = schemas
            .schemas()
            .iter()
            .map(|s| s.word_count())
            .max()
            .unwrap_or(16);
        Self {
            config,
            mux: TransportMux::new(),
            schemas,
            shadow: ShadowTable::new(),
            globally_despawned: BTreeSet::new(),
            globally_despawned_order: VecDeque::new(),
            peers: BTreeMap::new(),
            peer_to_session: BTreeMap::new(),
            packer: MtuStateDatagramPacker::new(),
            last_broadcast_tick: CompletedTick(0),
            next_peer_id: 1,
            transport_events_scratch: Vec::new(),
            visible_scratch: Vec::new(),
            candidates_scratch: Vec::new(),
            filtered_candidates_scratch: Vec::new(),
            to_send_cmds_scratch: Vec::new(),
            unsent_despawns_scratch: Vec::new(),
            replicated_words_scratch: Vec::with_capacity(max_words),
            datagram_buf: buf,
        }
    }

    /// Mounts a [`TransportDriver`] (e.g., `InMemoryServerDriver`, WebTransport, WebRTC, Steam)
    /// into this room's internal [`TransportMux`].
    pub fn add_driver(&mut self, driver: Box<dyn TransportDriver>) -> usize {
        self.mux.add_driver(driver)
    }

    /// Read-only access to the underlying [`TransportMux`].
    #[inline]
    #[must_use]
    pub const fn mux(&self) -> &TransportMux {
        &self.mux
    }

    /// Mutable access to the underlying [`TransportMux`].
    #[inline]
    pub fn mux_mut(&mut self) -> &mut TransportMux {
        &mut self.mux
    }

    /// Read-only access to the room's [`SchemaTable`].
    #[inline]
    #[must_use]
    pub const fn schemas(&self) -> &SchemaTable {
        &self.schemas
    }

    /// Read-only access to the authoritative shared [`ShadowTable`].
    #[inline]
    #[must_use]
    pub const fn shadow(&self) -> &ShadowTable {
        &self.shadow
    }

    /// Mutable access to the authoritative shared [`ShadowTable`].
    #[inline]
    pub fn shadow_mut(&mut self) -> &mut ShadowTable {
        &mut self.shadow
    }

    /// Current readiness stage of `session`, if connected and not disconnecting.
    #[must_use]
    pub fn peer_stage(&self, session: SessionId) -> Option<PeerStage> {
        self.peers
            .get(&session)
            .filter(|p| !p.disconnecting)
            .map(|p| p.stage)
    }

    /// Authenticated [`PeerId`] assigned to `session`, if connected.
    #[must_use]
    pub fn peer_id(&self, session: SessionId) -> Option<PeerId> {
        self.peers.get(&session).map(|p| p.peer)
    }

    /// Current number of connected sessions (both `Loading` and `InGame`).
    #[inline]
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Number of peers currently in [`PeerStage::InGame`].
    #[must_use]
    pub fn in_game_peer_count(&self) -> usize {
        self.peers
            .values()
            .filter(|p| !p.disconnecting && p.stage == PeerStage::InGame)
            .count()
    }

    /// Iterates over all active `(SessionId, PeerId)` pairs currently in [`PeerStage::InGame`]
    /// in deterministic `SessionId` order (useful for broadcasting host RPCs or bulk checkpoints).
    pub fn in_game_peers(&self) -> impl Iterator<Item = (SessionId, PeerId)> + '_ {
        self.peers
            .iter()
            .filter(|(_, p)| !p.disconnecting && p.stage == PeerStage::InGame)
            .map(|(&sid, p)| (sid, p.peer))
    }

    /// Looks up the active [`SessionId`] assigned to `peer`, if connected and not disconnecting.
    #[must_use]
    pub fn session_for_peer(&self, peer: PeerId) -> Option<SessionId> {
        let &sid = self.peer_to_session.get(&peer)?;
        self.peers
            .get(&sid)
            .filter(|p| !p.disconnecting)
            .map(|_| sid)
    }

    /// Live transport telemetry (RTT, jitter, loss, lane queues) for `session`, if connected.
    #[must_use]
    pub fn peer_telemetry(&self, session: SessionId) -> Option<TransportTelemetry> {
        self.mux.telemetry(session)
    }

    /// Current dynamic [`PayloadLimits`] (path MTU & reliable message cap) for `session`.
    #[must_use]
    pub fn peer_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        self.peers
            .get(&session)
            .filter(|p| !p.disconnecting)
            .map(|p| p.limits)
    }

    /// Immediately marks `session` disconnecting (blocking further inbound inputs/RPCs and
    /// outbound broadcasts fail-closed) and initiates transport teardown with `reason`.
    pub fn disconnect_peer(&mut self, session: SessionId, reason: DisconnectReason) -> bool {
        let Some(p) = self.peers.get_mut(&session) else {
            return false;
        };
        if p.disconnecting {
            return false;
        }
        p.disconnecting = true;
        p.stage = PeerStage::Loading;
        self.mux.disconnect(session, reason);
        true
    }

    /// Pre-warms a peer's [`PriorityAccumulator`] map entry for `(entity, component)` so tight-MTU
    /// deferred ticks perform strictly zero heap allocations even on the first deferral.
    pub fn warm_peer_priority(
        &mut self,
        session: SessionId,
        entity: EntityKey,
        component: ComponentId,
    ) -> bool {
        let Some(p) = self.peers.get_mut(&session).filter(|p| !p.disconnecting) else {
            return false;
        };
        p.priority.warm_entity(entity, component);
        true
    }

    /// Sends an opaque host application payload (game RPC on `Lane::ReliableOrdered`,
    /// `PortableCheckpoint` / hot-join blob on `Lane::ReliableBulk`, or custom unreliable cue on
    /// `Lane::UnreliableFast`) to an `InGame` peer.
    ///
    /// Fails closed with [`SendError::NotConnected`] if `session` is still in [`PeerStage::Loading`],
    /// disconnecting, or unknown.
    pub fn send_app_message(
        &mut self,
        session: SessionId,
        lane: Lane,
        payload: &[u8],
    ) -> Result<(), SendError> {
        let Some(p) = self.peers.get(&session) else {
            return Err(SendError::NotConnected);
        };
        if p.disconnecting || p.stage != PeerStage::InGame {
            return Err(SendError::NotConnected);
        }
        let msg = build_app_outbound_message(lane, payload);
        self.mux.try_send(session, msg).map_err(|r| r.error)
    }

    /// Encodes a typed `#[derive(Replicate)]` / [`ReplicateShadow`] component directly into a
    /// reused scratch buffer (zero heap allocations once warmed) and upserts it into the shared
    /// [`ShadowTable`].
    pub fn upsert_replicated<T: ReplicateShadow>(
        &mut self,
        entity: EntityKey,
        component: ComponentId,
        tick: CompletedTick,
        value: &T,
        is_sleeping: bool,
    ) -> Result<u64, ReplicationError> {
        let word_len = T::word_count()?;
        self.replicated_words_scratch.clear();
        self.replicated_words_scratch.resize(word_len, 0);
        value.encode_shadow(&mut self.replicated_words_scratch)?;
        let rev = self.shadow.upsert(
            &self.schemas,
            entity,
            component,
            tick,
            &self.replicated_words_scratch,
            is_sleeping,
        )?;
        self.globally_despawned.remove(&entity);
        Ok(rev)
    }

    /// Upserts pre-quantized words for `(entity, component)` into the shared [`ShadowTable`].
    ///
    /// Clears any global despawn tombstone for `entity` ONLY if `ShadowTable::upsert` succeeds.
    pub fn upsert_component(
        &mut self,
        entity: EntityKey,
        component: ComponentId,
        tick: CompletedTick,
        raw_words: &[u32],
        is_sleeping: bool,
    ) -> Result<u64, ReplicationError> {
        let rev = self.shadow.upsert(
            &self.schemas,
            entity,
            component,
            tick,
            raw_words,
            is_sleeping,
        )?;
        self.globally_despawned.remove(&entity);
        Ok(rev)
    }

    /// Despawns `entity` globally: removes its shadow entries, records it in FIFO order so stale
    /// host AOI lists cannot accidentally re-spawn it, and transitions every peer that had it in
    /// scope to `PendingDespawn` (or immediately cancels unsent `PendingSpawn` entries).
    pub fn despawn_entity(&mut self, entity: EntityKey) {
        self.shadow.remove_entity(entity);
        if self.globally_despawned.insert(entity) {
            self.globally_despawned_order.push_back(entity);
            while self.globally_despawned.len() > MAX_GLOBAL_DESPAWN_TOMBSTONES {
                let Some(oldest) = self.globally_despawned_order.pop_front() else {
                    break;
                };
                self.globally_despawned.remove(&oldest);
            }
            // Compact stale queue entries (entities later re-upserted) if queue grew over 2x cap.
            if self.globally_despawned_order.len() > MAX_GLOBAL_DESPAWN_TOMBSTONES * 2 {
                self.globally_despawned_order
                    .retain(|e| self.globally_despawned.contains(e));
            }
        }
        for peer in self.peers.values_mut() {
            if peer.scoped.on_exit(entity).is_some() {
                if !peer.sent_lifecycle.contains_key(&entity) {
                    let _ = peer.scoped.cancel_unsent_despawn(entity);
                }
                peer.replication.clear_entity(entity);
                peer.priority.clear_entity(entity);
            }
        }
    }

    /// Polls all mounted transports, handles handshake readiness, schema verification, Lane 0
    /// `StateAck`/`BaselineMissing`/`ClockPing`/`ClientInput`, and Lane 2 `ScopeAck`.
    pub fn poll(
        &mut self,
        now: Timestamp,
        budget: PollBudget,
        out_events: &mut Vec<ServerRoomEvent>,
    ) -> PollOutcome {
        let mut events = core::mem::take(&mut self.transport_events_scratch);
        events.clear();
        let outcome = self.mux.poll(now, &mut events, budget);

        for ev in events.drain(..) {
            match ev {
                TransportEvent::Connecting { .. } => {}
                TransportEvent::Connected {
                    session, limits, ..
                } => {
                    if !self.peers.contains_key(&session)
                        && let Some(peer) = self.alloc_peer_id()
                    {
                        let mut repl = PeerReplicationState::new(peer);
                        repl.reserve_batch_ring_capacity(self.config.batch_ring_record_capacity);
                        self.peers.insert(
                            session,
                            ServerPeerState {
                                peer,
                                stage: PeerStage::Loading,
                                disconnecting: false,
                                limits,
                                replication: repl,
                                scoped: ScopedEntities::new(),
                                priority: PriorityAccumulator::new(),
                                sent_lifecycle: BTreeMap::new(),
                                lifecycle_cursor: None,
                            },
                        );
                        self.peer_to_session.insert(peer, session);
                        out_events.push(ServerRoomEvent::PeerConnected {
                            session,
                            peer,
                            limits,
                        });
                    }
                }
                TransportEvent::PayloadLimitsChanged { session, limits } => {
                    if let Some(p) = self.peers.get_mut(&session) {
                        p.limits = limits;
                    }
                }
                TransportEvent::Disconnected { session, reason } => {
                    if let Some(removed) = self.peers.remove(&session) {
                        self.peer_to_session.remove(&removed.peer);
                        out_events.push(ServerRoomEvent::PeerDisconnected {
                            session,
                            peer: removed.peer,
                            reason,
                        });
                    }
                }
                TransportEvent::Message(msg) => {
                    self.handle_inbound_message(msg.session, msg.lane, &msg.payload, out_events);
                }
            }
        }
        self.transport_events_scratch = events;
        outcome
    }

    /// Reconciles AOI scopes, emits pending `Spawn`/`Despawn` commands on `Lane::ReliableOrdered`
    /// respecting per-peer `PayloadLimits::max_reliable_message`, packs MTU-bounded prioritized
    /// dirty deltas on `Lane::UnreliableFast` (two-phase send-then-commit so `WouldBlock` preserves
    /// priority debt), and flushes all mounted transports.
    ///
    /// Peers still in [`PeerStage::Loading`] are skipped completely (zero packets sent before
    /// schema-verified `InGame`).
    pub fn broadcast_tick<F>(
        &mut self,
        tick: CompletedTick,
        now: Timestamp,
        mut interest_and_candidates: F,
        telemetry: &mut impl TelemetrySink,
    ) -> Result<usize, ReplicationError>
    where
        F: FnMut(SessionId, PeerId, &mut Vec<(EntityKey, ViewMask)>, &mut Vec<PriorityCandidate>),
    {
        self.last_broadcast_tick = tick;
        let mut batches_sent = 0usize;
        let max_cmds_cfg = self
            .config
            .max_lifecycle_cmds_per_tick
            .min(MAX_SCOPE_RECORDS_PER_MSG);

        for (&session, peer_state) in &mut self.peers {
            if peer_state.disconnecting || peer_state.stage != PeerStage::InGame {
                continue;
            }

            // 1. Gather current visible scope & dirty candidate relevance scores from host engine.
            self.visible_scratch.clear();
            self.candidates_scratch.clear();
            interest_and_candidates(
                session,
                peer_state.peer,
                &mut self.visible_scratch,
                &mut self.candidates_scratch,
            );
            // Guard against stale host AOI lists re-entering globally despawned entities.
            if !self.globally_despawned.is_empty() {
                self.visible_scratch
                    .retain(|(e, _)| !self.globally_despawned.contains(e));
            }

            // 2. Reconcile `ScopedEntities`, immediately cancelling any `PendingDespawn` whose
            //    `Spawn` was never transmitted to the peer (avoids spurious reliable Despawns and
            //    unbounded churn under backpressure/flapping).
            peer_state.scoped.sync_visible(&self.visible_scratch);
            self.unsent_despawns_scratch.clear();
            for cmd in peer_state.scoped.iter_pending_commands() {
                if let ScopeLifecycleCmd::Despawn { entity, .. } = cmd
                    && !peer_state.sent_lifecycle.contains_key(&entity)
                {
                    self.unsent_despawns_scratch.push(entity);
                }
            }
            for &entity in &self.unsent_despawns_scratch {
                if peer_state.scoped.cancel_unsent_despawn(entity) {
                    peer_state.replication.clear_entity(entity);
                    peer_state.priority.clear_entity(entity);
                }
            }

            // Collect unsent lifecycle commands starting from `lifecycle_cursor` (round-robin
            // fairness prevents low-key AOI flapping from starving higher-key entities), chunked
            // strictly within `max_reliable_message` and `max_cmds_cfg`.
            self.to_send_cmds_scratch.clear();
            let reliable_limit = peer_state.limits.max_reliable_message;
            let mut batch_bytes = SCOPE_BATCH_HEADER_BYTES;

            for cmd in peer_state
                .scoped
                .iter_pending_commands_from(peer_state.lifecycle_cursor)
            {
                let (entity, mark, rec_bytes) = match cmd {
                    ScopeLifecycleCmd::Spawn {
                        entity, spawn_gen, ..
                    } => (
                        entity,
                        SentLifecycleMark {
                            spawn_gen,
                            is_despawn: false,
                        },
                        SCOPE_SPAWN_RECORD_BYTES,
                    ),
                    ScopeLifecycleCmd::Despawn { entity, spawn_gen } => (
                        entity,
                        SentLifecycleMark {
                            spawn_gen,
                            is_despawn: true,
                        },
                        SCOPE_DESPAWN_OR_ACK_RECORD_BYTES,
                    ),
                };

                // Skip already-sent commands FIRST before mutating replication/priority state
                // (prevents redundant O(64) `clear_entity` churn every tick while waiting for ACK).
                if peer_state.sent_lifecycle.get(&entity).copied() == Some(mark) {
                    continue;
                }
                match cmd {
                    ScopeLifecycleCmd::Spawn {
                        entity, spawn_gen, ..
                    } => {
                        if peer_state
                            .sent_lifecycle
                            .get(&entity)
                            .is_some_and(|m| m.spawn_gen != spawn_gen)
                        {
                            peer_state.replication.clear_entity(entity);
                            peer_state.priority.clear_entity(entity);
                        }
                    }
                    ScopeLifecycleCmd::Despawn { entity, .. } => {
                        peer_state.replication.clear_entity(entity);
                        peer_state.priority.clear_entity(entity);
                    }
                }
                if self.to_send_cmds_scratch.len() >= max_cmds_cfg {
                    break;
                }
                if batch_bytes.saturating_add(rec_bytes) > reliable_limit {
                    if self.to_send_cmds_scratch.is_empty() {
                        telemetry.on_event(TelemetryEvent::BudgetDrop {
                            lane: Lane::ReliableOrdered as u8,
                            bytes: SCOPE_BATCH_HEADER_BYTES + rec_bytes,
                        });
                    }
                    break;
                }
                batch_bytes += rec_bytes;
                self.to_send_cmds_scratch.push(cmd);
            }

            if !self.to_send_cmds_scratch.is_empty()
                && let Ok(payload) = encode_scope_lifecycle_batch(&self.to_send_cmds_scratch)
            {
                let msg = OutboundMessage::reliable_ordered(payload);
                match self.mux.try_send(session, msg) {
                    Ok(()) => {
                        let mut last_entity = None;
                        for cmd in &self.to_send_cmds_scratch {
                            match *cmd {
                                ScopeLifecycleCmd::Spawn {
                                    entity, spawn_gen, ..
                                } => {
                                    last_entity = Some(entity);
                                    peer_state.sent_lifecycle.insert(
                                        entity,
                                        SentLifecycleMark {
                                            spawn_gen,
                                            is_despawn: false,
                                        },
                                    );
                                }
                                ScopeLifecycleCmd::Despawn { entity, spawn_gen } => {
                                    last_entity = Some(entity);
                                    peer_state.sent_lifecycle.insert(
                                        entity,
                                        SentLifecycleMark {
                                            spawn_gen,
                                            is_despawn: true,
                                        },
                                    );
                                }
                            }
                        }
                        if last_entity.is_some() {
                            peer_state.lifecycle_cursor = last_entity;
                        }
                    }
                    Err(rej) => {
                        telemetry.on_event(TelemetryEvent::BudgetDrop {
                            lane: Lane::ReliableOrdered as u8,
                            bytes: rej.message.payload.len(),
                        });
                    }
                }
            }

            // 3. Filter candidates by scope readiness, bind exact `spawn_gen`, and clamp
            //    `cand.view` against the peer's authorized AOI `ViewMask`.
            self.filtered_candidates_scratch.clear();
            for &cand in &self.candidates_scratch {
                let authorized = match peer_state.scoped.phase(cand.entity) {
                    Some(ScopedEntityPhase::Active { spawn_gen, view }) => Some((spawn_gen, view)),
                    Some(ScopedEntityPhase::PendingSpawn { spawn_gen, view })
                        if !self.config.require_spawn_ack_before_state =>
                    {
                        Some((spawn_gen, view))
                    }
                    _ => None,
                };
                if let Some((spawn_gen, scoped_view)) = authorized {
                    let effective_view = ViewMask(cand.view.0 & scoped_view.0);
                    if effective_view == ViewMask::NONE {
                        continue;
                    }
                    peer_state.replication.refresh_sleeping_debt(
                        &self.shadow,
                        cand.entity,
                        cand.component,
                    );
                    self.filtered_candidates_scratch.push(PriorityCandidate {
                        view: effective_view,
                        spawn_gen,
                        ..cand
                    });
                }
            }

            if self.filtered_candidates_scratch.is_empty() {
                continue;
            }

            // 4. Two-phase pack -> try_send -> commit (preserves starvation debt on WouldBlock).
            let peer_mtu = peer_state
                .limits
                .max_unreliable_payload
                .min(self.config.max_datagram_bytes);
            if self.datagram_buf.len() < peer_mtu {
                self.datagram_buf.resize(peer_mtu, 0);
            }
            let summary = self.packer.prepare_for_peer(
                &self.shadow,
                &self.schemas,
                &peer_state.replication,
                &mut peer_state.priority,
                &self.filtered_candidates_scratch,
                tick,
                peer_mtu,
                &mut self.datagram_buf,
            )?;

            if summary.oversized_count > 0 {
                telemetry.on_event(TelemetryEvent::BudgetDrop {
                    lane: Lane::UnreliableFast as u8,
                    bytes: peer_mtu,
                });
            }

            if summary.record_count > 0
                && let Some(slice) = self.datagram_buf.get(..summary.bytes_written)
            {
                let msg = OutboundMessage::fast_snapshot(slice.to_vec(), None);
                match self.mux.try_send(session, msg) {
                    Ok(()) => {
                        let _ = self.packer.commit_prepared(
                            &mut peer_state.replication,
                            &mut peer_state.priority,
                        )?;
                        for t in self.packer.prepared_telemetry() {
                            telemetry.on_event(TelemetryEvent::ComponentEncoded {
                                component: t.component,
                                encoding: t.encoding as u8,
                                bits: t.bits_written,
                            });
                        }
                        batches_sent += 1;
                    }
                    Err(rej) => {
                        self.packer.discard_prepared();
                        telemetry.on_event(TelemetryEvent::BudgetDrop {
                            lane: Lane::UnreliableFast as u8,
                            bytes: rej.message.payload.len(),
                        });
                    }
                }
            } else if summary.deferred_count > 0 {
                // Accumulate priority debt across zero-record oversized ticks without burning a batch slot.
                self.packer.commit_deferred_only(&mut peer_state.priority);
            }
        }

        self.mux.flush(now);
        Ok(batches_sent)
    }

    fn handle_inbound_message(
        &mut self,
        session: SessionId,
        lane: Lane,
        payload: &[u8],
        out_events: &mut Vec<ServerRoomEvent>,
    ) {
        let Some(&tag) = payload.first() else {
            return;
        };
        // Fail closed immediately on any peer already marked disconnecting (blocks buffered
        // follow-up messages fetched in the same `poll()` batch after schema rejection!).
        if self.peers.get(&session).is_some_and(|p| p.disconnecting) {
            return;
        }
        match (lane, tag) {
            (Lane::ReliableOrdered, WIRE_TAG_CLIENT_IN_GAME) => {
                let Some(fp_bytes) = payload.get(1..33) else {
                    return;
                };
                if payload.len() != 33 {
                    return;
                }
                let expected = self.schemas.fingerprint().0;
                if fp_bytes != expected.as_slice() {
                    if let Some(p) = self.peers.get_mut(&session) {
                        p.disconnecting = true;
                        p.stage = PeerStage::Loading;
                        out_events.push(ServerRoomEvent::SchemaMismatchRejected {
                            session,
                            peer: p.peer,
                        });
                    }
                    self.mux.disconnect(
                        session,
                        DisconnectReason::AuthRejected(SCHEMA_MISMATCH_DISCONNECT_CODE),
                    );
                    return;
                }
                if let Some(p) = self.peers.get_mut(&session)
                    && p.stage == PeerStage::Loading
                {
                    p.stage = PeerStage::InGame;
                    out_events.push(ServerRoomEvent::PeerInGame {
                        session,
                        peer: p.peer,
                    });
                }
            }
            (Lane::ReliableOrdered, WIRE_TAG_SCOPE_ACK) => {
                let Some(p) = self.peers.get_mut(&session) else {
                    return;
                };
                if p.stage != PeerStage::InGame {
                    return;
                }
                if let Ok(acks) = decode_scope_ack_batch(payload) {
                    for (is_spawn, entity, spawn_gen) in acks {
                        if is_spawn {
                            let _ = p.scoped.confirm_spawn_acked(entity, spawn_gen);
                        } else if p.scoped.confirm_despawn_acked(entity, spawn_gen) {
                            p.sent_lifecycle.remove(&entity);
                        }
                    }
                }
            }
            (Lane::UnreliableFast, WIRE_TAG_FAST_ACK) => {
                let Some(p) = self.peers.get_mut(&session) else {
                    return;
                };
                if p.stage != PeerStage::InGame {
                    return;
                }
                let Some(body) = payload.get(1..) else {
                    return;
                };
                if let Ok(ack) = FastAckMessage::decode(body) {
                    match ack {
                        FastAckMessage::StateAck {
                            batch_id,
                            applied_mask,
                        } => {
                            let _ = p.replication.on_state_ack(batch_id, applied_mask);
                        }
                        FastAckMessage::BaselineMissing { entity, component } => {
                            p.replication.on_baseline_missing(entity, component);
                        }
                        FastAckMessage::InputAck { .. } => {}
                    }
                }
            }
            (Lane::UnreliableFast, WIRE_TAG_CLIENT_INPUT) => {
                let Some(p) = self.peers.get(&session) else {
                    return;
                };
                if p.stage != PeerStage::InGame {
                    return;
                }
                if let Ok((tick, data)) = decode_client_input(payload) {
                    out_events.push(ServerRoomEvent::ClientInputReceived {
                        session,
                        peer: p.peer,
                        tick,
                        payload: data.to_vec(),
                    });
                }
            }
            (Lane::UnreliableFast, WIRE_TAG_CLOCK_PING) => {
                if payload.len() != 9 || !self.peers.contains_key(&session) {
                    return;
                }
                if let Ok(client_sent_us) = read_u64_le(payload, 1) {
                    let mut pong = Vec::with_capacity(17);
                    pong.push(WIRE_TAG_CLOCK_PONG);
                    pong.extend_from_slice(&client_sent_us.to_le_bytes());
                    pong.extend_from_slice(&self.last_broadcast_tick.get().to_le_bytes());
                    let _ = self
                        .mux
                        .try_send(session, OutboundMessage::fast_input(pong, None));
                }
            }
            (lane, WIRE_TAG_APP_MESSAGE) => {
                let Some(p) = self.peers.get(&session) else {
                    return;
                };
                if p.stage != PeerStage::InGame {
                    return;
                }
                if let Some(body) = payload.get(1..) {
                    out_events.push(ServerRoomEvent::AppMessageReceived {
                        session,
                        peer: p.peer,
                        lane,
                        payload: body.to_vec(),
                    });
                }
            }
            // Enforce strict lane purity: ignore misplaced tags fail-closed.
            _ => {}
        }
    }

    fn alloc_peer_id(&mut self) -> Option<PeerId> {
        let start = self.next_peer_id.max(1);
        let mut candidate = start;
        loop {
            let pid = PeerId(candidate);
            if !self.peer_to_session.contains_key(&pid) {
                self.next_peer_id = candidate.wrapping_add(1).max(1);
                return Some(pid);
            }
            candidate = candidate.wrapping_add(1).max(1);
            if candidate == start {
                return None;
            }
        }
    }
}

/// Configuration governing [`ClientRoom`].
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct ClientRoomConfig {
    /// Decode budget bounding untrusted state datagrams.
    pub decode_budget: DecodeBudget,
    /// Remote entity interpolation policy (`SmoothingAction`, delay, `MaxSmoothingDistance`).
    pub interp: InterpConfig,
}

/// Events surfaced by [`ClientRoom::poll`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientRoomEvent {
    /// Underlying transport connected; caller may now load level assets and call `signal_in_game`.
    Connected {
        /// Active client session handle.
        session: SessionId,
        /// Initial dynamic payload limits.
        limits: PayloadLimits,
    },
    /// Transport disconnected (including `AuthRejected(SCHEMA_MISMATCH_DISCONNECT_CODE)`).
    Disconnected {
        /// Structured disconnect cause.
        reason: DisconnectReason,
    },
    /// Authoritative entity entered scope at `spawn_gen` under `view`.
    EntitySpawned {
        /// Spawned entity identity.
        entity: EntityKey,
        /// Monotonic per-peer lifecycle generation.
        spawn_gen: u64,
        /// Observer view mask.
        view: ViewMask,
    },
    /// Authoritative entity exited scope or despawned; local baselines and interpolation track cleared.
    EntityDespawned {
        /// Despawned entity identity.
        entity: EntityKey,
        /// Lifecycle generation torn down.
        spawn_gen: u64,
    },
    /// Component baseline materialized from an authoritative state batch (read exact revision words
    /// via [`ClientRoom::component_words_at_rev`] or latest via [`ClientRoom::latest_component_words`]).
    ComponentUpdated {
        /// Target entity.
        entity: EntityKey,
        /// Updated component ID.
        component: ComponentId,
        /// Authoritative shadow revision materialized by this record.
        rev: u64,
        /// Observer view mask encoded by the server.
        view: ViewMask,
        /// Authoritative simulation tick of the batch.
        tick: CompletedTick,
        /// Wire encoding mode applied (`Full` / `FieldMask` / `Residual`).
        encoding: StateEncoding,
    },
    /// Client actually transmitted a `BaselineMissing` recovery hint on Lane 0 (`try_send == Ok`).
    BaselineMissingSent {
        /// Entity missing a local baseline.
        entity: EntityKey,
        /// Component missing a local baseline.
        component: ComponentId,
    },
    /// Server responded to a clock ping with measured RTT and latest server tick.
    ClockPongReceived {
        /// Measured round-trip time in microseconds.
        rtt_us: u64,
        /// Latest broadcast tick reported by the server.
        server_tick: CompletedTick,
    },
    /// Opaque host application message (reliable RPC, `Lane::ReliableBulk` hot-join checkpoint,
    /// or custom cue) arrived from the server via [`ServerRoom::send_app_message`].
    AppMessageReceived {
        /// Semantic delivery lane on which the message arrived.
        lane: Lane,
        /// Opaque host payload bytes (with internal wire tag stripped).
        payload: Vec<u8>,
    },
}

/// Bounded per-`(EntityKey, ComponentId)` revision history ring capacity on [`ClientRoom`].
const CLIENT_BASELINE_RING_SLOTS: usize = 32;

#[derive(Debug, Clone, Copy)]
struct ClientBaselineSlotMeta {
    rev: u64,
    view: ViewMask,
    batch_id: u32,
}

impl Default for ClientBaselineSlotMeta {
    fn default() -> Self {
        Self {
            rev: 0,
            view: ViewMask::NONE,
            batch_id: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BaselineInsertOutcome {
    Applied {
        emit_updated: bool,
    },
    AlreadyMaterialized,
    Rejected,
    /// Post-eviction same-revision `Full` arrived narrower than previously ACKed view before
    /// server processed `BaselineMissing`: reject and trigger recovery without ACKing.
    NeedsBaselineResync,
}

#[derive(Debug, Clone)]
struct ClientBaselineRing {
    word_len: usize,
    cursor: usize,
    /// Monotonic revision high-watermark preserved across `evict_words()` so delayed older
    /// `Full` packets can never roll back state after eviction.
    high_water_rev: u64,
    /// Newest accepted `batch_id` observed at `high_water_rev` (preserved across `evict_words()`).
    high_water_batch_id: u32,
    /// Monotonic union of views accepted at `high_water_rev` (guards against pre-`BaselineMissing`
    /// narrower `Full` recovery races).
    high_water_view: ViewMask,
    /// Set when `evict_words()` clears resident slots while `high_water_rev > 0`.
    evicted_at_high_water: bool,
    latest_slot: Option<usize>,
    meta: [ClientBaselineSlotMeta; CLIENT_BASELINE_RING_SLOTS],
    words: Vec<u32>,
}

#[inline]
fn batch_id_is_newer(new_id: u32, old_id: u32) -> bool {
    old_id == 0 || (new_id.wrapping_sub(old_id) as i32) > 0
}

impl ClientBaselineRing {
    fn new(word_len: usize) -> Self {
        Self {
            word_len,
            cursor: 0,
            high_water_rev: 0,
            high_water_batch_id: 0,
            high_water_view: ViewMask::NONE,
            evicted_at_high_water: false,
            latest_slot: None,
            meta: [ClientBaselineSlotMeta::default(); CLIENT_BASELINE_RING_SLOTS],
            words: vec![0u32; CLIENT_BASELINE_RING_SLOTS.saturating_mul(word_len)],
        }
    }

    /// Evicts cached word slots while preserving `(high_water_rev, high_water_batch_id,
    /// high_water_view)` against stale rollback and pre-resync narrow `Full` races.
    fn evict_words(&mut self) -> bool {
        let had_any = self.latest_slot.is_some() || self.meta.iter().any(|m| m.rev != 0);
        for m in &mut self.meta {
            *m = ClientBaselineSlotMeta::default();
        }
        self.latest_slot = None;
        if self.high_water_rev != 0 {
            self.evicted_at_high_water = true;
        }
        had_any
    }

    /// Marks that a `BaselineMissing` recovery hint has actually been transmitted after eviction,
    /// allowing a legitimately demoted post-recovery `Full` at `high_water_rev` once its
    /// `batch_id` strictly exceeds `high_water_batch_id`.
    fn on_resync_sent(&mut self) {
        if self.evicted_at_high_water {
            self.high_water_view = ViewMask::NONE;
        }
    }

    fn lookup_rev(&self, rev: u64) -> Option<&[u32]> {
        if rev == 0 {
            return None;
        }
        let wl = self.word_len;
        for (idx, m) in self.meta.iter().enumerate() {
            if m.rev == rev {
                let start = idx * wl;
                return self.words.get(start..start + wl);
            }
        }
        None
    }

    fn latest_words(&self) -> Option<&[u32]> {
        let idx = self.latest_slot?;
        let start = idx * self.word_len;
        self.words.get(start..start + self.word_len)
    }

    /// Inserts or merges `(batch_id, rev, view, src_words)`.
    ///
    /// Preserves the invariant `server.acked_view_mask <= client.slot[rev].view` by merging
    /// same-revision fields monotonically across both `Full` and delta packets (so a newer narrow
    /// `Full` whose ACK is lost can never zero fields already acknowledged at `rev`), and enforces
    /// strict `batch_id` + view monotonicity after `evict_words()`.
    fn insert(
        &mut self,
        schema: &ComponentSchema,
        batch_id: u32,
        rev: u64,
        view: ViewMask,
        is_full: bool,
        src_words: &[u32],
    ) -> BaselineInsertOutcome {
        if src_words.len() != self.word_len || rev == 0 || batch_id == 0 {
            return BaselineInsertOutcome::Rejected;
        }
        // Reject stale older revisions strictly behind the accepted high-watermark.
        if rev < self.high_water_rev {
            return BaselineInsertOutcome::Rejected;
        }
        // After local eviction, reject any same-rev packet whose `batch_id` is not strictly newer
        // than `high_water_batch_id`, and reject pre-`BaselineMissing` narrower `Full` packets so
        // server & client never diverge on previously ACKed wide baselines.
        if rev == self.high_water_rev && self.evicted_at_high_water {
            if !is_full || !batch_id_is_newer(batch_id, self.high_water_batch_id) {
                return BaselineInsertOutcome::Rejected;
            }
            if (self.high_water_view.0 & !view.0) != 0 {
                self.high_water_batch_id = batch_id;
                return BaselineInsertOutcome::NeedsBaselineResync;
            }
        }
        let wl = self.word_len;

        // Check if `rev` is already resident (duplicate datagram, same-rev Full, or view merge).
        for idx in 0..CLIENT_BASELINE_RING_SLOTS {
            if let Some(m) = self.meta.get_mut(idx)
                && m.rev == rev
            {
                let view_expanded = (view.0 & !m.view.0) != 0;
                let newer_batch = batch_id_is_newer(batch_id, m.batch_id);
                if is_full && !view_expanded && !newer_batch {
                    if batch_id == m.batch_id {
                        return BaselineInsertOutcome::AlreadyMaterialized;
                    }
                    return BaselineInsertOutcome::Rejected;
                }
                if view_expanded || newer_batch {
                    let start = idx * wl;
                    if let Some(dst) = self.words.get_mut(start..start + wl) {
                        // Monotonic per-field merge for BOTH Full and delta at identical `rev`:
                        // never zeroes previously materialized fields if a narrow Full's ACK drops.
                        copy_view_fields(schema, view, src_words, dst);
                    }
                    m.view = m.view.union(view);
                    if newer_batch {
                        m.batch_id = batch_id;
                    }
                    if rev == self.high_water_rev {
                        self.high_water_view = self.high_water_view.union(view);
                        if batch_id_is_newer(batch_id, self.high_water_batch_id) {
                            self.high_water_batch_id = batch_id;
                        }
                        self.evicted_at_high_water = false;
                    }
                    self.latest_slot = Some(idx);
                    return BaselineInsertOutcome::Applied {
                        emit_updated: view_expanded,
                    };
                }
                return BaselineInsertOutcome::AlreadyMaterialized;
            }
        }

        // Allocate next ring slot (skipping `latest_slot` if cursor wrapped directly onto it).
        let mut slot = self.cursor % CLIENT_BASELINE_RING_SLOTS;
        if self.latest_slot == Some(slot) {
            slot = (slot + 1) % CLIENT_BASELINE_RING_SLOTS;
        }
        self.cursor = (slot + 1) % CLIENT_BASELINE_RING_SLOTS;

        if let Some(m) = self.meta.get_mut(slot) {
            m.rev = rev;
            m.view = view;
            m.batch_id = batch_id;
        }
        let start = slot * wl;
        if let Some(dst) = self.words.get_mut(start..start + wl) {
            dst.copy_from_slice(src_words);
        }

        if rev > self.high_water_rev {
            self.high_water_rev = rev;
            self.high_water_batch_id = batch_id;
            self.high_water_view = view;
            self.evicted_at_high_water = false;
            self.latest_slot = Some(slot);
        } else if rev == self.high_water_rev {
            self.high_water_batch_id = batch_id;
            self.high_water_view = self.high_water_view.union(view);
            self.evicted_at_high_water = false;
            self.latest_slot = Some(slot);
        }
        BaselineInsertOutcome::Applied { emit_updated: true }
    }
}

fn copy_view_fields(schema: &ComponentSchema, view: ViewMask, src: &[u32], dst: &mut [u32]) {
    let mut rem = schema.fields_for_view(view);
    while rem != 0 {
        let idx = rem.trailing_zeros() as usize;
        rem &= rem - 1;
        let Some(field) = schema.fields().get(idx) else {
            continue;
        };
        let Some(off) = schema.field_word_offset(idx) else {
            continue;
        };
        if let (Some(d0), Some(&s0)) = (dst.get_mut(off), src.get(off)) {
            *d0 = s0;
        }
        if field.kind.word_count() == 2
            && let (Some(d1), Some(&s1)) = (dst.get_mut(off + 1), src.get(off + 1))
        {
            *d1 = s1;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ClientEntityScope {
    spawn_gen: u64,
    view: ViewMask,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BaselineRecoveryState {
    next_send_at: Option<Timestamp>,
    retry_delay_us: u64,
}

/// High-level Sans-IO single-session client room runtime pairing any [`TransportDriver`]
/// (including [`crate::InMemoryClientDriver`] for Listen-Server Host Player 0, WebTransport,
/// WebRTC, or `SimNetwork`) with schema-checked `InGame` readiness, `spawn_gen`-verified
/// revision-keyed local baseline history, prioritized `BaselineMissing` recovery, automatic
/// Lane 0 `StateAck` replies, RTT/clock controllers, and [`SnapshotInterpolationBuffer`] (M4.4).
pub struct ClientRoom<D: TransportDriver> {
    driver: D,
    schemas: SchemaTable,
    config: ClientRoomConfig,
    session: Option<SessionId>,
    /// Extra sessions proactively disconnected to enforce single-session isolation so their
    /// delayed `Disconnected` events never trigger spurious duplicate disconnects.
    rejected_sessions: BTreeSet<SessionId>,
    capabilities: Option<TransportCapabilities>,
    limits: Option<PayloadLimits>,
    stage: PeerStage,
    last_server_tick: Option<CompletedTick>,
    spawned: BTreeMap<EntityKey, ClientEntityScope>,
    max_despawn_gen: BTreeMap<EntityKey, u64>,
    baselines: BTreeMap<(EntityKey, ComponentId), ClientBaselineRing>,
    interpolation: SnapshotInterpolationBuffer,
    rtt: RttEstimator,
    clock: ClockDilationController,
    /// Coalesced per-entity reliable `ScopeAck` table dynamically chunked by `max_reliable_message`.
    pending_scope_acks: BTreeMap<EntityKey, (bool, u64)>,
    /// Retryable `BaselineMissing` recovery table retained with exponential backoff until the
    /// component actually materializes a valid baseline or exits scope.
    pending_baseline_missing: BTreeMap<(EntityKey, ComponentId), BaselineRecoveryState>,
    transport_events_scratch: Vec<TransportEvent>,
    decode_scratch: StateBatchDecodeScratch,
    missing_baselines_scratch: Vec<(EntityKey, ComponentId)>,
}

impl<D: TransportDriver> ClientRoom<D> {
    /// Creates a new client room wrapping `driver` and `schemas`.
    #[must_use]
    pub fn new(driver: D, schemas: SchemaTable, config: ClientRoomConfig) -> Self {
        let max_words = schemas
            .schemas()
            .iter()
            .map(|s| s.word_count())
            .max()
            .unwrap_or(16);
        Self {
            driver,
            schemas,
            config,
            session: None,
            rejected_sessions: BTreeSet::new(),
            capabilities: None,
            limits: None,
            stage: PeerStage::Loading,
            last_server_tick: None,
            spawned: BTreeMap::new(),
            max_despawn_gen: BTreeMap::new(),
            baselines: BTreeMap::new(),
            interpolation: SnapshotInterpolationBuffer::new(config.interp),
            rtt: RttEstimator::default(),
            clock: ClockDilationController::new(),
            pending_scope_acks: BTreeMap::new(),
            pending_baseline_missing: BTreeMap::new(),
            transport_events_scratch: Vec::new(),
            decode_scratch: StateBatchDecodeScratch::with_capacity(max_words),
            missing_baselines_scratch: Vec::new(),
        }
    }

    fn reset_session_state(&mut self) {
        self.session = None;
        self.capabilities = None;
        self.limits = None;
        self.stage = PeerStage::Loading;
        self.last_server_tick = None;
        self.spawned.clear();
        self.max_despawn_gen.clear();
        self.baselines.clear();
        self.interpolation.clear();
        self.rtt = RttEstimator::default();
        self.clock = ClockDilationController::new();
        self.pending_scope_acks.clear();
        self.pending_baseline_missing.clear();
    }

    /// Read-only access to the underlying [`TransportDriver`].
    #[inline]
    #[must_use]
    pub const fn driver(&self) -> &D {
        &self.driver
    }

    /// Mutable access to the underlying [`TransportDriver`].
    #[inline]
    pub fn driver_mut(&mut self) -> &mut D {
        &mut self.driver
    }

    /// Active client [`SessionId`], once connected.
    #[inline]
    #[must_use]
    pub const fn session_id(&self) -> Option<SessionId> {
        self.session
    }

    /// Negotiated transport capabilities, once connected.
    #[inline]
    #[must_use]
    pub const fn capabilities(&self) -> Option<TransportCapabilities> {
        self.capabilities
    }

    /// Current dynamic payload limits, once connected.
    #[inline]
    #[must_use]
    pub const fn payload_limits(&self) -> Option<PayloadLimits> {
        self.limits
    }

    /// Current local readiness stage (`Loading` until [`Self::signal_in_game`] succeeds).
    #[inline]
    #[must_use]
    pub const fn stage(&self) -> PeerStage {
        self.stage
    }

    /// Client's [`SchemaTable`].
    #[inline]
    #[must_use]
    pub const fn schemas(&self) -> &SchemaTable {
        &self.schemas
    }

    /// Latest server tick observed from state batches or clock pongs.
    #[inline]
    #[must_use]
    pub const fn last_server_tick(&self) -> Option<CompletedTick> {
        self.last_server_tick
    }

    /// Loop 1 RTT & jitter estimator fed by [`Self::send_clock_ping`].
    #[inline]
    #[must_use]
    pub const fn rtt(&self) -> &RttEstimator {
        &self.rtt
    }

    /// Loop 2 bounded anti-oscillation clock dilation controller.
    #[inline]
    #[must_use]
    pub const fn clock_dilation(&self) -> &ClockDilationController {
        &self.clock
    }

    /// Mutable access to the Loop 2 clock dilation controller.
    #[inline]
    pub fn clock_dilation_mut(&mut self) -> &mut ClockDilationController {
        &mut self.clock
    }

    /// Remote entity presentation-space [`SnapshotInterpolationBuffer`].
    #[inline]
    #[must_use]
    pub const fn interpolation(&self) -> &SnapshotInterpolationBuffer {
        &self.interpolation
    }

    /// Mutable access to [`SnapshotInterpolationBuffer`].
    #[inline]
    pub fn interpolation_mut(&mut self) -> &mut SnapshotInterpolationBuffer {
        &mut self.interpolation
    }

    /// Returns whether `entity` is currently spawned in this client's scope.
    #[must_use]
    pub fn is_entity_spawned(&self, entity: EntityKey) -> bool {
        self.spawned.contains_key(&entity)
    }

    /// Total number of entities currently spawned on this client.
    #[inline]
    #[must_use]
    pub fn spawned_entity_count(&self) -> usize {
        self.spawned.len()
    }

    /// Reads the latest materialized quantized words for `(entity, component)`.
    #[must_use]
    pub fn latest_component_words(
        &self,
        entity: EntityKey,
        component: ComponentId,
    ) -> Option<&[u32]> {
        self.baselines
            .get(&(entity, component))
            .and_then(ClientBaselineRing::latest_words)
    }

    /// Reads materialized quantized words at an exact `rev` (e.g. matching
    /// [`ClientRoomEvent::ComponentUpdated::rev`] when multiple packets arrive in one poll).
    #[must_use]
    pub fn component_words_at_rev(
        &self,
        entity: EntityKey,
        component: ComponentId,
        rev: u64,
    ) -> Option<&[u32]> {
        self.baselines
            .get(&(entity, component))
            .and_then(|ring| ring.lookup_rev(rev))
    }

    /// Decodes a typed `#[derive(Replicate)]` / [`ReplicateShadow`] component from the exact
    /// historical `rev` materialized on this client (use when all fields are visible to this peer).
    pub fn decode_replicated_at_rev<T: ReplicateShadow>(
        &self,
        entity: EntityKey,
        component: ComponentId,
        rev: u64,
    ) -> Result<Option<T>, DecodeError> {
        let Some(words) = self.component_words_at_rev(entity, component, rev) else {
            return Ok(None);
        };
        T::decode_shadow(words).map(Some)
    }

    /// Decodes a typed `#[derive(Replicate)]` / [`ReplicateShadow`] component from the latest
    /// materialized revision on this client.
    pub fn decode_latest_replicated<T: ReplicateShadow>(
        &self,
        entity: EntityKey,
        component: ComponentId,
    ) -> Result<Option<T>, DecodeError> {
        let Some(words) = self.latest_component_words(entity, component) else {
            return Ok(None);
        };
        T::decode_shadow(words).map(Some)
    }

    /// Applies ONLY the fields visible under `view` from materialized revision `rev` onto `target`,
    /// preserving hidden fields unchanged (recommended for partial-view spectators receiving
    /// `ViewMask::PUBLIC` updates on structs containing `ViewMask::OWNER` fields).
    ///
    /// Returns `Ok(true)` if `rev` existed and was applied, or `Ok(false)` if `rev` was absent.
    pub fn apply_replicated_at_rev<T: ReplicateShadow>(
        &self,
        entity: EntityKey,
        component: ComponentId,
        rev: u64,
        view: ViewMask,
        target: &mut T,
    ) -> Result<bool, DecodeError> {
        let Some(words) = self.component_words_at_rev(entity, component, rev) else {
            return Ok(false);
        };
        target.apply_shadow_for_view(words, view)?;
        Ok(true)
    }

    /// Recommended prediction lead ahead of authoritative `last_server_tick` in fixed ticks
    /// (`ceil((srtt / 2 + jitter) / tick_duration_us)`, clamped to `1..=16`).
    #[must_use]
    pub fn recommended_input_lead_ticks(&self, tick_duration_us: u64) -> u16 {
        if tick_duration_us == 0 {
            return 1;
        }
        let half_rtt = self.rtt.srtt_us().unwrap_or(0) / 2;
        let jitter = self.rtt.jitter_us().unwrap_or(0);
        let lead_us = half_rtt.saturating_add(jitter);
        let ticks = lead_us.saturating_add(tick_duration_us - 1) / tick_duration_us;
        ticks.clamp(1, 16) as u16
    }

    /// Convenience render-cursor base tick (`last_server_tick`) for feeding into
    /// [`SnapshotInterpolationBuffer::sample_at`].
    #[inline]
    #[must_use]
    pub const fn recommended_render_tick(&self) -> Option<u64> {
        match self.last_server_tick {
            Some(t) => Some(t.get()),
            None => None,
        }
    }

    /// Feeds the current `(local_predicted_tick, last_server_tick + recommended_input_lead_ticks)`
    /// error into [`ClockDilationController`] and returns the bounded speed multiplier in per-mille
    /// (`1000` = `1.000x`, `> 1000` = speed up slightly, `< 1000` = slow down slightly).
    pub fn update_clock_dilation(
        &mut self,
        local_predicted_tick: u64,
        tick_duration_us: u64,
    ) -> u16 {
        let Some(server_tick) = self.last_server_tick else {
            return self.clock.speed_permille();
        };
        let lead = u64::from(self.recommended_input_lead_ticks(tick_duration_us));
        let target_tick = server_tick.get().saturating_add(lead);
        let diff_ticks = i128::from(target_tick) - i128::from(local_predicted_tick);
        let err_milli = diff_ticks
            .saturating_mul(1000)
            .clamp(i128::from(i32::MIN), i128::from(i32::MAX)) as i32;
        self.clock.update(err_milli)
    }

    /// Sends an opaque host application payload (reliable RPC on `Lane::ReliableOrdered`, bulk
    /// payload on `Lane::ReliableBulk`, or custom unreliable cue on `Lane::UnreliableFast`) to
    /// the server.
    pub fn send_app_message(&mut self, lane: Lane, payload: &[u8]) -> Result<(), SendError> {
        let session = self.session.ok_or(SendError::NotConnected)?;
        let msg = build_app_outbound_message(lane, payload);
        self.driver.try_send(session, msg).map_err(|r| r.error)
    }

    /// Evicts cached local baseline words for `(entity, component)` while preserving its revision
    /// high-watermark so delayed older `Full` packets can never roll back materialized state.
    pub fn evict_local_baseline(&mut self, entity: EntityKey, component: ComponentId) -> bool {
        self.baselines
            .get_mut(&(entity, component))
            .is_some_and(ClientBaselineRing::evict_words)
    }

    /// Proactively queues a retryable Lane 0 `FastAckMessage::BaselineMissing` recovery request
    /// (retried with bounded exponential backoff until healed or despawned; useful after
    /// [`Self::evict_local_baseline`] when a component may be stationary).
    ///
    /// Returns `true` if queued or already tracked, or `false` if the bounded recovery queue
    /// (`256` entries) is full.
    pub fn request_baseline_resync(&mut self, entity: EntityKey, component: ComponentId) -> bool {
        let initial_delay = self.initial_resync_retry_us();
        if let Some(state) = self.pending_baseline_missing.get_mut(&(entity, component)) {
            state.next_send_at = None;
            state.retry_delay_us = initial_delay;
            return true;
        }
        if self.pending_baseline_missing.len() >= MAX_PENDING_BASELINE_MISSING {
            return false;
        }
        self.pending_baseline_missing.insert(
            (entity, component),
            BaselineRecoveryState {
                next_send_at: None,
                retry_delay_us: initial_delay,
            },
        );
        true
    }

    fn initial_resync_retry_us(&self) -> u64 {
        self.rtt
            .srtt_us()
            .map_or(MIN_BASELINE_RESYNC_RETRY_US, |s| {
                s.saturating_mul(2).clamp(
                    MIN_BASELINE_RESYNC_RETRY_US,
                    MAX_BASELINE_RESYNC_RETRY_US / 2,
                )
            })
    }

    /// Signals that the client has loaded its level/assets and is ready to receive AOI spawns and
    /// state snapshots, transmitting the 32-byte BLAKE3 [`SchemaFingerprint`] on
    /// `Lane::ReliableOrdered` for server-side verification.
    pub fn signal_in_game(&mut self) -> Result<(), SendError> {
        let session = self.session.ok_or(SendError::NotConnected)?;
        let fp: SchemaFingerprint = self.schemas.fingerprint();
        let mut payload = Vec::with_capacity(33);
        payload.push(WIRE_TAG_CLIENT_IN_GAME);
        payload.extend_from_slice(&fp.0);
        self.driver
            .try_send(session, OutboundMessage::reliable_ordered(payload))
            .map_err(|r| r.error)?;
        self.stage = PeerStage::InGame;
        Ok(())
    }

    /// Sends one tick-stamped opaque client input payload on `Lane::UnreliableFast`
    /// (`is_replaceable_snapshot = false`, never dropped by `wss://` snapshot backpressure).
    pub fn send_input(&mut self, tick: CompletedTick, input_bytes: &[u8]) -> Result<(), SendError> {
        let session = self.session.ok_or(SendError::NotConnected)?;
        if input_bytes.len() > MAX_CLIENT_INPUT_PAYLOAD_BYTES {
            return Err(SendError::TooLarge {
                actual: input_bytes.len(),
                maximum: MAX_CLIENT_INPUT_PAYLOAD_BYTES,
            });
        }
        let mut payload = Vec::with_capacity(11 + input_bytes.len());
        payload.push(WIRE_TAG_CLIENT_INPUT);
        payload.extend_from_slice(&tick.get().to_le_bytes());
        payload.extend_from_slice(&(input_bytes.len() as u16).to_le_bytes());
        payload.extend_from_slice(input_bytes);
        self.driver
            .try_send(session, OutboundMessage::fast_input(payload, None))
            .map_err(|r| r.error)
    }

    /// Sends one Lane 0 clock ping carrying `now` microseconds to measure RTT and server tick.
    pub fn send_clock_ping(&mut self, now: Timestamp) -> Result<(), SendError> {
        let session = self.session.ok_or(SendError::NotConnected)?;
        let mut payload = Vec::with_capacity(9);
        payload.push(WIRE_TAG_CLOCK_PING);
        payload.extend_from_slice(&now.as_micros().to_le_bytes());
        self.driver
            .try_send(session, OutboundMessage::fast_input(payload, None))
            .map_err(|r| r.error)
    }

    /// Polls the underlying transport, enforces single-session isolation, processes
    /// `ScopeLifecycle`, decodes `StateBatch` datagrams atomically, prioritizes pending
    /// `BaselineMissing` recovery before `StateAck`, updates RTT on `ClockPong`, and flushes.
    pub fn poll(
        &mut self,
        now: Timestamp,
        budget: PollBudget,
        out_events: &mut Vec<ClientRoomEvent>,
    ) -> PollOutcome {
        self.flush_pending_scope_acks();
        self.flush_pending_baseline_missing(now, out_events);

        let mut events = core::mem::take(&mut self.transport_events_scratch);
        events.clear();
        let outcome = self.driver.poll(now, &mut events, budget);

        for ev in events.drain(..) {
            match ev {
                TransportEvent::Connecting { .. } => {}
                TransportEvent::Connected {
                    session,
                    capabilities,
                    limits,
                } => {
                    if let Some(active) = self.session {
                        if active != session {
                            // Enforce single-session isolation on muxed drivers and remember the
                            // rejected session so its delayed Disconnected never double-fires.
                            if self.rejected_sessions.len() >= MAX_REJECTED_SESSIONS
                                && let Some(&oldest) = self.rejected_sessions.first()
                            {
                                self.rejected_sessions.remove(&oldest);
                            }
                            self.rejected_sessions.insert(session);
                            self.driver
                                .disconnect(session, DisconnectReason::LocalClose(0));
                            continue;
                        }
                    } else {
                        self.reset_session_state();
                        self.rejected_sessions.remove(&session);
                        self.session = Some(session);
                    }
                    self.capabilities = Some(capabilities);
                    self.limits = Some(limits);
                    self.stage = PeerStage::Loading;
                    out_events.push(ClientRoomEvent::Connected { session, limits });
                }
                TransportEvent::PayloadLimitsChanged { session, limits } => {
                    if self.session == Some(session) {
                        self.limits = Some(limits);
                    }
                }
                TransportEvent::Disconnected { session, reason } => {
                    if self.rejected_sessions.remove(&session) {
                        continue;
                    }
                    if self.session.is_some() && self.session != Some(session) {
                        continue;
                    }
                    self.reset_session_state();
                    out_events.push(ClientRoomEvent::Disconnected { reason });
                }
                TransportEvent::Message(msg) => {
                    if self.session != Some(msg.session) {
                        continue;
                    }
                    self.handle_inbound_message(now, msg.lane, &msg.payload, out_events);
                }
            }
        }
        self.transport_events_scratch = events;

        self.flush_pending_scope_acks();
        self.flush_pending_baseline_missing(now, out_events);
        self.driver.flush(now);
        outcome
    }

    fn handle_inbound_message(
        &mut self,
        now: Timestamp,
        lane: Lane,
        payload: &[u8],
        out_events: &mut Vec<ClientRoomEvent>,
    ) {
        let Some(&tag) = payload.first() else {
            return;
        };
        match (lane, tag) {
            (Lane::ReliableOrdered, WIRE_TAG_SCOPE_LIFECYCLE) => {
                let Ok(cmds) = decode_scope_lifecycle_batch(payload) else {
                    return;
                };
                for cmd in cmds {
                    match cmd {
                        ScopeLifecycleCmd::Spawn {
                            entity,
                            spawn_gen,
                            view,
                        } => {
                            let stale_despawn = self
                                .max_despawn_gen
                                .get(&entity)
                                .is_some_and(|&d| spawn_gen <= d);
                            let already_newer = self
                                .spawned
                                .get(&entity)
                                .is_some_and(|s| spawn_gen < s.spawn_gen);
                            if !stale_despawn && !already_newer {
                                if let Some(prev) = self.spawned.get(&entity).copied() {
                                    if prev.spawn_gen < spawn_gen {
                                        // Atomic generational replacement if an unsent Despawn was
                                        // superseded by rapid re-entry: clear old state & pending
                                        // recovery requests cleanly first.
                                        self.record_despawn_tombstone(entity, prev.spawn_gen);
                                        self.baselines.retain(|&(e, _), _| e != entity);
                                        self.interpolation.remove_entity(entity);
                                        self.pending_baseline_missing
                                            .retain(|&(e, _), _| e != entity);
                                        out_events.push(ClientRoomEvent::EntityDespawned {
                                            entity,
                                            spawn_gen: prev.spawn_gen,
                                        });
                                        self.spawned
                                            .insert(entity, ClientEntityScope { spawn_gen, view });
                                        out_events.push(ClientRoomEvent::EntitySpawned {
                                            entity,
                                            spawn_gen,
                                            view,
                                        });
                                    } else {
                                        self.spawned
                                            .insert(entity, ClientEntityScope { spawn_gen, view });
                                    }
                                } else {
                                    self.spawned
                                        .insert(entity, ClientEntityScope { spawn_gen, view });
                                    out_events.push(ClientRoomEvent::EntitySpawned {
                                        entity,
                                        spawn_gen,
                                        view,
                                    });
                                }
                            }
                            self.record_pending_scope_ack(entity, true, spawn_gen);
                        }
                        ScopeLifecycleCmd::Despawn { entity, spawn_gen } => {
                            self.record_despawn_tombstone(entity, spawn_gen);
                            let should_remove = self
                                .spawned
                                .get(&entity)
                                .is_some_and(|s| s.spawn_gen <= spawn_gen);
                            if should_remove {
                                self.spawned.remove(&entity);
                                self.baselines.retain(|&(e, _), _| e != entity);
                                self.interpolation.remove_entity(entity);
                                self.pending_baseline_missing
                                    .retain(|&(e, _), _| e != entity);
                                out_events
                                    .push(ClientRoomEvent::EntityDespawned { entity, spawn_gen });
                            }
                            self.record_pending_scope_ack(entity, false, spawn_gen);
                        }
                    }
                }
            }
            (Lane::UnreliableFast, WIRE_TAG_STATE_BATCH) => {
                let mut budget = BudgetTracker::new(self.config.decode_budget);
                self.missing_baselines_scratch.clear();
                let mut sink = ClientBatchSink {
                    schemas: &self.schemas,
                    spawned: &self.spawned,
                    baselines: &mut self.baselines,
                    pending_baseline_missing: &mut self.pending_baseline_missing,
                    missing: &mut self.missing_baselines_scratch,
                    out_events,
                };
                if let Ok((header, applied_mask)) = decode_state_batch_datagram(
                    &self.schemas,
                    payload,
                    &mut budget,
                    &mut self.decode_scratch,
                    &mut sink,
                ) {
                    if self.last_server_tick.is_none_or(|t| header.tick > t) {
                        self.last_server_tick = Some(header.tick);
                    }
                    // Queue any missing baselines FIRST so recovery has priority over StateAck
                    // under tiny send queues (e.g. max_pending_messages = 1).
                    let initial_delay = self.initial_resync_retry_us();
                    for idx in 0..self.missing_baselines_scratch.len() {
                        if let Some(&key) = self.missing_baselines_scratch.get(idx)
                            && !self.pending_baseline_missing.contains_key(&key)
                            && self.pending_baseline_missing.len() < MAX_PENDING_BASELINE_MISSING
                        {
                            self.pending_baseline_missing.insert(
                                key,
                                BaselineRecoveryState {
                                    next_send_at: None,
                                    retry_delay_us: initial_delay,
                                },
                            );
                        }
                    }
                    self.flush_pending_baseline_missing(now, out_events);

                    // Only emit `StateAck` when at least one record was actually accepted/materialized!
                    if applied_mask != 0
                        && let Some(session) = self.session
                        && let Ok(ack_msg) = encode_tagged_fast_ack(FastAckMessage::StateAck {
                            batch_id: header.batch_id,
                            applied_mask,
                        })
                    {
                        let _ = self.driver.try_send(session, ack_msg);
                    }
                }
            }
            (Lane::UnreliableFast, WIRE_TAG_CLOCK_PONG) => {
                if payload.len() != 17 {
                    return;
                }
                if let (Ok(sent_us), Ok(raw_tick)) =
                    (read_u64_le(payload, 1), read_u64_le(payload, 9))
                {
                    let rtt_us = now.saturating_sub(Timestamp::from_micros(sent_us));
                    self.rtt.observe(rtt_us);
                    let server_tick = CompletedTick(raw_tick);
                    if self.last_server_tick.is_none_or(|t| server_tick > t) {
                        self.last_server_tick = Some(server_tick);
                    }
                    out_events.push(ClientRoomEvent::ClockPongReceived {
                        rtt_us,
                        server_tick,
                    });
                }
            }
            (lane, WIRE_TAG_APP_MESSAGE) => {
                if let Some(body) = payload.get(1..) {
                    out_events.push(ClientRoomEvent::AppMessageReceived {
                        lane,
                        payload: body.to_vec(),
                    });
                }
            }
            // Enforce strict lane purity: ignore misplaced tags fail-closed.
            _ => {}
        }
    }

    fn record_despawn_tombstone(&mut self, entity: EntityKey, spawn_gen: u64) {
        if let Some(cur) = self.max_despawn_gen.get_mut(&entity) {
            if spawn_gen > *cur {
                *cur = spawn_gen;
            }
            return;
        }
        if self.max_despawn_gen.len() >= MAX_DESPAWN_TOMBSTONES {
            let mut oldest: Option<(EntityKey, u64)> = None;
            for (&k, &g) in &self.max_despawn_gen {
                if oldest.is_none_or(|(_, og)| g < og) {
                    oldest = Some((k, g));
                }
            }
            if let Some((old_k, _)) = oldest {
                self.max_despawn_gen.remove(&old_k);
            }
        }
        self.max_despawn_gen.insert(entity, spawn_gen);
    }

    fn record_pending_scope_ack(&mut self, entity: EntityKey, is_spawn: bool, spawn_gen: u64) {
        let replace = match self.pending_scope_acks.get(&entity).copied() {
            None => true,
            Some((prev_is_spawn, prev_gen)) => {
                spawn_gen > prev_gen || (spawn_gen == prev_gen && prev_is_spawn && !is_spawn)
            }
        };
        if replace {
            self.pending_scope_acks
                .insert(entity, (is_spawn, spawn_gen));
        }
    }

    fn flush_pending_scope_acks(&mut self) {
        let Some(session) = self.session else {
            return;
        };
        if self.pending_scope_acks.is_empty() {
            return;
        }
        let reliable_limit = self
            .limits
            .map_or(PayloadLimits::default().max_reliable_message, |l| {
                l.max_reliable_message
            });
        let max_per_msg = reliable_limit.saturating_sub(SCOPE_BATCH_HEADER_BYTES)
            / SCOPE_DESPAWN_OR_ACK_RECORD_BYTES;
        let chunk_cap = max_per_msg.min(MAX_SCOPE_RECORDS_PER_MSG);
        if chunk_cap == 0 {
            return;
        }

        while !self.pending_scope_acks.is_empty() {
            let mut chunk: Vec<(bool, EntityKey, u64)> = Vec::with_capacity(chunk_cap.min(32));
            for (&entity, &(is_spawn, spawn_gen)) in &self.pending_scope_acks {
                if chunk.len() >= chunk_cap {
                    break;
                }
                chunk.push((is_spawn, entity, spawn_gen));
            }
            let Ok(payload) = encode_scope_ack_batch(&chunk) else {
                break;
            };
            match self
                .driver
                .try_send(session, OutboundMessage::reliable_ordered(payload))
            {
                Ok(()) => {
                    for &(_, entity, _) in &chunk {
                        self.pending_scope_acks.remove(&entity);
                    }
                }
                Err(_) => break,
            }
        }
    }

    fn flush_pending_baseline_missing(
        &mut self,
        now: Timestamp,
        out_events: &mut Vec<ClientRoomEvent>,
    ) {
        let Some(session) = self.session else {
            return;
        };
        if self.pending_baseline_missing.is_empty() {
            return;
        }
        let mut sent_updates: Vec<((EntityKey, ComponentId), u64)> = Vec::new();
        for (&(entity, component), state) in &self.pending_baseline_missing {
            if state.next_send_at.is_some_and(|due| now < due) {
                continue;
            }
            let Ok(bm_msg) =
                encode_tagged_fast_ack(FastAckMessage::BaselineMissing { entity, component })
            else {
                continue;
            };
            match self.driver.try_send(session, bm_msg) {
                Ok(()) => {
                    sent_updates.push(((entity, component), state.retry_delay_us));
                    out_events.push(ClientRoomEvent::BaselineMissingSent { entity, component });
                }
                Err(_) => break,
            }
        }
        for (key, delay_us) in sent_updates {
            if let Some(ring) = self.baselines.get_mut(&key) {
                ring.on_resync_sent();
            }
            if let Some(state) = self.pending_baseline_missing.get_mut(&key) {
                state.next_send_at = Some(now.saturating_add_micros(delay_us));
                state.retry_delay_us = delay_us
                    .saturating_mul(2)
                    .clamp(MIN_BASELINE_RESYNC_RETRY_US, MAX_BASELINE_RESYNC_RETRY_US);
            }
        }
    }
}

struct ClientBatchSink<'a> {
    schemas: &'a SchemaTable,
    spawned: &'a BTreeMap<EntityKey, ClientEntityScope>,
    baselines: &'a mut BTreeMap<(EntityKey, ComponentId), ClientBaselineRing>,
    pending_baseline_missing: &'a mut BTreeMap<(EntityKey, ComponentId), BaselineRecoveryState>,
    missing: &'a mut Vec<(EntityKey, ComponentId)>,
    out_events: &'a mut Vec<ClientRoomEvent>,
}

impl StateBatchSink for ClientBatchSink<'_> {
    fn load_baseline(
        &mut self,
        entity: EntityKey,
        component: ComponentId,
        base_rev: u64,
        out_words: &mut Vec<u32>,
    ) -> bool {
        if let Some(ring) = self.baselines.get(&(entity, component))
            && let Some(words) = ring.lookup_rev(base_rev)
        {
            out_words.clear();
            out_words.extend_from_slice(words);
            true
        } else {
            false
        }
    }

    fn on_record(
        &mut self,
        batch_id: u32,
        entity: EntityKey,
        spawn_gen: u64,
        component: ComponentId,
        record_rev: u64,
        view: ViewMask,
        tick: CompletedTick,
        action: DecodedRecordAction,
        decoded_words: &[u32],
    ) -> RecordApplyOutcome {
        // Gate state materialization strictly against currently spawned entity & non-zero matching
        // `spawn_gen` (rejects standalone unscoped `spawn_gen == 0` datagrams and stale ghosts).
        let Some(&scope) = self.spawned.get(&entity) else {
            return RecordApplyOutcome::Rejected;
        };
        if spawn_gen == 0 || scope.spawn_gen != spawn_gen {
            return RecordApplyOutcome::Rejected;
        }

        match action {
            DecodedRecordAction::Applied(encoding) => {
                let Some(schema) = self.schemas.get(component) else {
                    return RecordApplyOutcome::Rejected;
                };
                let ring = self
                    .baselines
                    .entry((entity, component))
                    .or_insert_with(|| ClientBaselineRing::new(decoded_words.len()));
                match ring.insert(
                    schema,
                    batch_id,
                    record_rev,
                    view,
                    matches!(encoding, StateEncoding::Full),
                    decoded_words,
                ) {
                    BaselineInsertOutcome::Applied { emit_updated } => {
                        self.pending_baseline_missing.remove(&(entity, component));
                        if emit_updated {
                            self.out_events.push(ClientRoomEvent::ComponentUpdated {
                                entity,
                                component,
                                rev: record_rev,
                                view,
                                tick,
                                encoding,
                            });
                        }
                        RecordApplyOutcome::Applied
                    }
                    BaselineInsertOutcome::AlreadyMaterialized => {
                        if ring.latest_words().is_some() {
                            self.pending_baseline_missing.remove(&(entity, component));
                        }
                        RecordApplyOutcome::AlreadyMaterialized
                    }
                    BaselineInsertOutcome::NeedsBaselineResync => {
                        self.missing.push((entity, component));
                        RecordApplyOutcome::Rejected
                    }
                    BaselineInsertOutcome::Rejected => RecordApplyOutcome::Rejected,
                }
            }
            DecodedRecordAction::MissingBaseline => {
                self.missing.push((entity, component));
                RecordApplyOutcome::Rejected
            }
        }
    }
}

fn build_app_outbound_message(lane: Lane, payload: &[u8]) -> OutboundMessage {
    let mut framed = Vec::with_capacity(1 + payload.len());
    framed.push(WIRE_TAG_APP_MESSAGE);
    framed.extend_from_slice(payload);
    match lane {
        Lane::UnreliableFast => OutboundMessage::fast_input(framed, None),
        Lane::ReliableBulk => OutboundMessage::reliable_bulk(framed),
        Lane::ReliableOrdered => OutboundMessage::reliable_ordered(framed),
    }
}

fn encode_tagged_fast_ack(ack: FastAckMessage) -> Result<OutboundMessage, EncodeError> {
    let mut raw = [0u8; 32];
    let len = ack.encode_into(&mut raw)?;
    let mut payload = Vec::with_capacity(1 + len);
    payload.push(WIRE_TAG_FAST_ACK);
    let body = raw.get(..len).ok_or(EncodeError::BufferFull)?;
    payload.extend_from_slice(body);
    Ok(OutboundMessage::fast_input(payload, None))
}

fn encode_scope_lifecycle_batch(cmds: &[ScopeLifecycleCmd]) -> Result<Vec<u8>, EncodeError> {
    if cmds.len() > MAX_SCOPE_RECORDS_PER_MSG {
        return Err(EncodeError::BufferFull);
    }
    let mut out =
        Vec::with_capacity(SCOPE_BATCH_HEADER_BYTES + cmds.len() * SCOPE_SPAWN_RECORD_BYTES);
    out.push(WIRE_TAG_SCOPE_LIFECYCLE);
    out.extend_from_slice(&(cmds.len() as u16).to_le_bytes());
    for cmd in cmds {
        match *cmd {
            ScopeLifecycleCmd::Spawn {
                entity,
                spawn_gen,
                view,
            } => {
                out.push(0u8);
                out.extend_from_slice(&entity.network_id.get().to_le_bytes());
                out.extend_from_slice(&entity.spawn_incarnation.to_le_bytes());
                out.extend_from_slice(&spawn_gen.to_le_bytes());
                out.push(view.0);
            }
            ScopeLifecycleCmd::Despawn { entity, spawn_gen } => {
                out.push(1u8);
                out.extend_from_slice(&entity.network_id.get().to_le_bytes());
                out.extend_from_slice(&entity.spawn_incarnation.to_le_bytes());
                out.extend_from_slice(&spawn_gen.to_le_bytes());
            }
        }
    }
    Ok(out)
}

fn decode_scope_lifecycle_batch(bytes: &[u8]) -> Result<Vec<ScopeLifecycleCmd>, DecodeError> {
    if bytes.len() < SCOPE_BATCH_HEADER_BYTES {
        return Err(DecodeError::UnexpectedEof);
    }
    if bytes.first().copied() != Some(WIRE_TAG_SCOPE_LIFECYCLE) {
        return Err(DecodeError::SchemaMismatch);
    }
    let count = usize::from(read_u16_le(bytes, 1)?);
    if count > MAX_SCOPE_RECORDS_PER_MSG {
        return Err(DecodeError::BudgetExceeded);
    }
    let mut out = Vec::with_capacity(count);
    let mut cursor = SCOPE_BATCH_HEADER_BYTES;
    for _ in 0..count {
        let kind = *bytes.get(cursor).ok_or(DecodeError::UnexpectedEof)?;
        cursor += 1;
        let raw_id = read_u64_le(bytes, cursor)?;
        let net_id = NetworkEntityId::new(raw_id).ok_or(DecodeError::ValueOutOfRange)?;
        let spawn_incarnation = read_u32_le(bytes, cursor + 8)?;
        let spawn_gen = read_u64_le(bytes, cursor + 12)?;
        if spawn_gen == 0 {
            return Err(DecodeError::ValueOutOfRange);
        }
        cursor += 20;
        let entity = EntityKey::new(net_id, spawn_incarnation);
        match kind {
            0 => {
                let view = ViewMask(*bytes.get(cursor).ok_or(DecodeError::UnexpectedEof)?);
                cursor += 1;
                out.push(ScopeLifecycleCmd::Spawn {
                    entity,
                    spawn_gen,
                    view,
                });
            }
            1 => {
                out.push(ScopeLifecycleCmd::Despawn { entity, spawn_gen });
            }
            _ => return Err(DecodeError::ValueOutOfRange),
        }
    }
    if cursor != bytes.len() {
        return Err(DecodeError::TrailingData);
    }
    Ok(out)
}

fn encode_scope_ack_batch(acks: &[(bool, EntityKey, u64)]) -> Result<Vec<u8>, EncodeError> {
    if acks.len() > MAX_SCOPE_RECORDS_PER_MSG {
        return Err(EncodeError::BufferFull);
    }
    let mut out = Vec::with_capacity(
        SCOPE_BATCH_HEADER_BYTES + acks.len() * SCOPE_DESPAWN_OR_ACK_RECORD_BYTES,
    );
    out.push(WIRE_TAG_SCOPE_ACK);
    out.extend_from_slice(&(acks.len() as u16).to_le_bytes());
    for &(is_spawn, entity, spawn_gen) in acks {
        out.push(u8::from(is_spawn));
        out.extend_from_slice(&entity.network_id.get().to_le_bytes());
        out.extend_from_slice(&entity.spawn_incarnation.to_le_bytes());
        out.extend_from_slice(&spawn_gen.to_le_bytes());
    }
    Ok(out)
}

fn decode_scope_ack_batch(bytes: &[u8]) -> Result<Vec<(bool, EntityKey, u64)>, DecodeError> {
    if bytes.len() < SCOPE_BATCH_HEADER_BYTES {
        return Err(DecodeError::UnexpectedEof);
    }
    if bytes.first().copied() != Some(WIRE_TAG_SCOPE_ACK) {
        return Err(DecodeError::SchemaMismatch);
    }
    let count = usize::from(read_u16_le(bytes, 1)?);
    if count > MAX_SCOPE_RECORDS_PER_MSG {
        return Err(DecodeError::BudgetExceeded);
    }
    let expected_len = SCOPE_BATCH_HEADER_BYTES
        .checked_add(
            count
                .checked_mul(SCOPE_DESPAWN_OR_ACK_RECORD_BYTES)
                .ok_or(DecodeError::BudgetExceeded)?,
        )
        .ok_or(DecodeError::BudgetExceeded)?;
    if bytes.len() != expected_len {
        return Err(DecodeError::TrailingData);
    }
    let mut out = Vec::with_capacity(count);
    let mut cursor = SCOPE_BATCH_HEADER_BYTES;
    for _ in 0..count {
        let flag = *bytes.get(cursor).ok_or(DecodeError::UnexpectedEof)?;
        let is_spawn = match flag {
            0 => false,
            1 => true,
            _ => return Err(DecodeError::ValueOutOfRange),
        };
        let raw_id = read_u64_le(bytes, cursor + 1)?;
        let net_id = NetworkEntityId::new(raw_id).ok_or(DecodeError::ValueOutOfRange)?;
        let spawn_incarnation = read_u32_le(bytes, cursor + 9)?;
        let spawn_gen = read_u64_le(bytes, cursor + 13)?;
        if spawn_gen == 0 {
            return Err(DecodeError::ValueOutOfRange);
        }
        cursor += SCOPE_DESPAWN_OR_ACK_RECORD_BYTES;
        out.push((
            is_spawn,
            EntityKey::new(net_id, spawn_incarnation),
            spawn_gen,
        ));
    }
    Ok(out)
}

fn decode_client_input(bytes: &[u8]) -> Result<(CompletedTick, &[u8]), DecodeError> {
    if bytes.len() < 11 {
        return Err(DecodeError::UnexpectedEof);
    }
    if bytes.first().copied() != Some(WIRE_TAG_CLIENT_INPUT) {
        return Err(DecodeError::SchemaMismatch);
    }
    let tick = CompletedTick(read_u64_le(bytes, 1)?);
    let len = usize::from(read_u16_le(bytes, 9)?);
    if len > MAX_CLIENT_INPUT_PAYLOAD_BYTES {
        return Err(DecodeError::BudgetExceeded);
    }
    let end = 11usize.checked_add(len).ok_or(DecodeError::UnexpectedEof)?;
    if bytes.len() != end {
        return Err(DecodeError::TrailingData);
    }
    let slice = bytes.get(11..end).ok_or(DecodeError::UnexpectedEof)?;
    Ok((tick, slice))
}

#[inline]
fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, DecodeError> {
    let s = buf
        .get(offset..offset + 2)
        .ok_or(DecodeError::UnexpectedEof)?;
    let arr: [u8; 2] = s.try_into().map_err(|_| DecodeError::UnexpectedEof)?;
    Ok(u16::from_le_bytes(arr))
}

#[inline]
fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, DecodeError> {
    let s = buf
        .get(offset..offset + 4)
        .ok_or(DecodeError::UnexpectedEof)?;
    let arr: [u8; 4] = s.try_into().map_err(|_| DecodeError::UnexpectedEof)?;
    Ok(u32::from_le_bytes(arr))
}

#[inline]
fn read_u64_le(buf: &[u8], offset: usize) -> Result<u64, DecodeError> {
    let s = buf
        .get(offset..offset + 8)
        .ok_or(DecodeError::UnexpectedEof)?;
    let arr: [u8; 8] = s.try_into().map_err(|_| DecodeError::UnexpectedEof)?;
    Ok(u64::from_le_bytes(arr))
}
