//! High-level Sans-IO `ServerRoom` and `ClientRoom` session runtime with explicit
//! `Loading -> Entering -> InGame` readiness fence, BLAKE3 schema fingerprint verification,
//! ACK-confirmed Spawn/Despawn lifecycle, MTU-budgeted priority packing, and automatic
//! Lane 0 `StateAck` / `BaselineMissing` / RTT loops (M4.4).

mod baseline;
mod client;
mod cut;
mod input_buffer;
pub use cut::*;
mod predicted;
pub use predicted::*;
mod server;
mod wire;
pub(crate) use wire::build_app_outbound_message;

use alloc::vec::Vec;

use reelback_wire::{ComponentId, DecodeBudget, StateEncoding, ViewMask};

use crate::identity::{EntityKey, PeerId, SessionId};
use crate::interp::InterpConfig;
use crate::timeline::CompletedTick;
use crate::transport::{DisconnectReason, Lane, PayloadLimits};

pub use client::{ClientRoom, InputPacingAdvice, PacingSource, ServerTimelineEstimate};
pub use input_buffer::{InputIngestOutcome, PeerInputBuffer, PeerInputBufferConfig};
pub use server::*;

use crate::wire_tags::*;
use crate::{ExitReason, LifecycleStamp, PredictionKey, ScopeId, SpawnLayoutId};
/// Recipients among in-game sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventAudience {
    /// Every ready peer.
    Broadcast,
    /// One connection.
    Peer(SessionId),
    /// Current and pending observers.
    Observers(EntityKey),
    /// Authenticated owner.
    Owner(EntityKey),
}
/// Fence for independently ordered gameplay messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryDependency {
    /// No wait.
    Immediate,
    /// Wait for this incarnation.
    AfterSpawn(EntityKey),
    /// Wait for structural progress.
    AtStructuralEpoch {
        /// Fence domain.
        scope: ScopeId,
        /// Minimum epoch.
        epoch: u32,
    },
}
/// Gameplay message after causal delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameplayEvent {
    /// Peer lifecycle generation for AfterSpawn, or zero when emitted before scoping.
    pub spawn_gen: u64,
    /// Game-defined type.
    pub event_id: u16,
    /// Occurrence tick.
    pub tick: CompletedTick,
    /// Required progress.
    pub dependency: DeliveryDependency,
    /// Host bytes.
    pub payload: crate::Payload,
}
/// Oldest events are evicted at this limit or after ten seconds.
pub const MAX_PENDING_GAMEPLAY_EVENTS: usize = 256;
/// Aggregate waiting body limit. Larger individual events are discarded.
pub const MAX_PENDING_GAMEPLAY_EVENT_BYTES: usize = 256 * 1024;

/// Disconnect reason code passed to [`DisconnectReason::AuthRejected`] when a client presents a
/// mismatched [`reelback_wire::SchemaFingerprint`] during the `Loading -> InGame` handshake.
pub const SCHEMA_MISMATCH_DISCONNECT_CODE: u16 = 0x5343;
/// Disconnect reason code passed when a server rejects a duplicate active authenticated [`PeerId`].
pub const DUPLICATE_PEER_DISCONNECT_CODE: u16 = 409;

/// Maximum lifecycle records accepted in one `WIRE_TAG_SCOPE_LIFECYCLE` or `WIRE_TAG_SCOPE_ACK` frame.
pub(crate) const MAX_SCOPE_RECORDS_PER_MSG: usize = 256;
/// Fixed header bytes for lifecycle batch messages (`tag + u16 count`).
pub(crate) const SCOPE_BATCH_HEADER_BYTES: usize = 3;
/// Base size of a stamped spawn before optional layout and prediction metadata.
pub(crate) const SCOPE_SPAWN_RECORD_BYTES: usize = 38;
/// Wire bytes for one `ScopeAck` command (`kind + net_id + inc + spawn_gen`).
pub(crate) const SCOPE_ACK_RECORD_BYTES: usize = 21;
/// Maximum opaque client input payload length in one input record.
pub(crate) const MAX_CLIENT_INPUT_PAYLOAD_BYTES: usize = 1024;
/// Maximum redundant inputs packed into a single `WIRE_TAG_CLIENT_INPUT_BUNDLE` datagram.
pub(crate) const MAX_INPUT_BUNDLE_ENTRIES: usize = 16;
/// Fixed wire size of a `WIRE_TAG_SERVER_INPUT_ACK` datagram on `Lane::UnreliableFast`.
pub const SERVER_INPUT_ACK_BYTES: usize = 36;
/// Readiness protocol including negotiated pacing limits and sequenced arrival samples.
pub const ROOM_PROTOCOL_VERSION: u8 = 3;
/// Incompatible readiness payload.
pub const PROTOCOL_MISMATCH: u16 = 426;
/// The link cannot carry mandatory input acknowledgements.
pub const CONTROL_MTU_FAULT: u16 = 413;

/// Version-bound schema fingerprint. Keeping the original hello length makes older
/// servers explicitly reject incompatible clients at their schema gate too.
pub fn readiness_fingerprint(schemas: &reelback_wire::SchemaTable) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("reelback.room.readiness");
    h.update(&[ROOM_PROTOCOL_VERSION]);
    h.update(&schemas.fingerprint().0);
    *h.finalize().as_bytes()
}
/// Default safety ceiling on packed state datagram payload bytes.
pub(crate) const DEFAULT_MAX_DATAGRAM_BYTES: usize = 1200;

/// Peer lifecycle readiness stage gating AOI & state replication (Unity DOTS `NetworkStreamInGame`
/// / Mirror `Ready` fence equivalent, M4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerStage {
    /// Transport authenticated/connected, waiting for client assets to load and schema check to pass.
    /// Zero `ScopeLifecycle`, `StateBatch`, input, or app packets are sent while in `Loading`.
    Loading,
    /// Client transmitted `WIRE_TAG_CLIENT_IN_GAME` on `Lane::ReliableOrdered` and is awaiting
    /// server `WIRE_TAG_SERVER_IN_GAME_ACK` so cross-lane gameplay traffic can never race ahead of
    /// Lane 4 readiness promotion (`TD-09`).
    Entering,
    /// Client schema fingerprint verified by server and acknowledged; eligible for full replication
    /// and bidirectional gameplay traffic.
    InGame,
}

/// When the server sends Mode B input acknowledgements on Lane 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputAckPolicy {
    /// Send a standalone ACK from [`ServerRoom::poll`], even without broadcasts.
    Immediate,
    /// Attach pending ACKs to state batches. Requires regular calls to [`ServerRoom::broadcast_tick`].
    /// The `0x55` envelope requires a matching [`ClientRoom`]. Before v0.1.0, deploy the same
    /// version on both ends. [`ReliableFallback`](crate::UnreliableCapability::ReliableFallback)
    /// peers automatically use standalone ACKs so replacing a snapshot cannot discard an ACK.
    /// A batch that needs the full MTU also leaves its ACK for standalone delivery.
    PiggybackOnState {
        /// Minimum time since the last accepted ACK for a standalone fallback, in microseconds.
        /// The first fallback is eligible immediately.
        max_standalone_interval_us: u64,
    },
}

/// Pace state broadcasts and account for reliable scope changes and input ACKs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressBudgetConfig {
    /// Aggregate bits per second shared equally by in-game peers. Zero disables this cap.
    pub max_room_egress_bps: u64,
    /// Additional bits per second per peer. Zero leaves fair share and telemetry in control.
    pub max_peer_egress_bps: u64,
    /// Token refill frequency and fallback clock for stationary timestamps (at least one Hz).
    pub nominal_tick_hz: u16,
    /// Minimum burst capacity in bytes.
    pub min_peer_datagram_bytes: usize,
    /// Additional wire bytes charged per accepted packet, independent of the payload MTU.
    pub per_packet_overhead_bytes: usize,
    /// Use each transport's estimated bandwidth to adapt that peer independently.
    pub respect_peer_telemetry: bool,
}

impl EgressBudgetConfig {
    /// A 60 Hz WAN policy with per-peer bandwidth estimates.
    #[must_use]
    pub const fn cloud_wan(max_room_egress_bps: u64) -> Self {
        Self {
            max_room_egress_bps,
            max_peer_egress_bps: 0,
            nominal_tick_hz: 60,
            min_peer_datagram_bytes: 256,
            per_packet_overhead_bytes: 0,
            respect_peer_telemetry: true,
        }
    }

    /// Include estimated transport and network headers in token and room budgets.
    #[must_use]
    pub const fn with_packet_overhead(mut self, bytes: usize) -> Self {
        self.per_packet_overhead_bytes = bytes;
        self
    }
}

impl Default for EgressBudgetConfig {
    fn default() -> Self {
        Self::cloud_wan(0)
    }
}

/// Snapshot of accepted broadcast traffic and the room's adaptive send policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EgressBudgetStatus {
    /// Bits per second including configured overhead over up to 16 broadcasts.
    pub estimated_room_egress_bps: u64,
    /// Smallest active per-peer refill in bytes per tick, zero if uncapped or idle.
    pub active_peer_budget_bytes: usize,
    /// Broadcast ticks with at least one token-paced peer.
    pub throttled_ticks: u64,
}

/// Inputs to the host's authoritative prediction session. Interpolation-only clients omit this.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PredictionConfig {
    /// Seed for initializing the host's prediction history.
    pub match_seed: u64,
    /// History capacities and prediction horizon.
    pub rollback: crate::RollbackConfig,
    /// Error thresholds applied to predicted entities.
    pub reconcile: crate::ReconcileThresholds,
}

/// Configuration governing [`ServerRoom`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerRoomConfig {
    /// Distance policy for hosts using the room's interest callback.
    pub interest: crate::DualRadiusInterest,
    /// Optional per-peer byte budget for broadcast traffic. Disabled by default.
    pub egress_budget: Option<EgressBudgetConfig>,
    /// Delivery policy for Mode B input acknowledgements.
    pub input_ack_policy: InputAckPolicy,
    /// Maximum state datagram size budget (clamped per peer to `PayloadLimits::max_unreliable_payload`).
    pub max_datagram_bytes: usize,
    /// Maximum structural commands emitted per peer per tick (clamped to 256).
    pub max_lifecycle_cmds_per_tick: usize,
    /// When `true` (recommended default), state records for an entity are only sent after the
    /// client acknowledges its `Spawn` command (`EntitySpawned` strictly precedes `ComponentUpdated`).
    pub require_spawn_ack_before_state: bool,
    /// Pre-reserved `SentBatchRing` per-slot record capacity for zero-alloc steady-state packing.
    pub batch_ring_record_capacity: usize,
    /// Per-peer Mode B input jitter buffer & arrival-lead estimation policy.
    pub input_buffer: PeerInputBufferConfig,
    /// Minimum in-game peer count for scoped parallel packing under `feature = "parallel"`
    /// (default `16`; set `usize::MAX` to force serial execution).
    pub parallel_peer_threshold: usize,
    /// Maximum worker threads including the caller under `feature = "parallel"` (`0` = auto).
    pub parallel_max_threads: usize,
}

impl ServerRoomConfig {
    /// Enable egress pacing and piggyback input ACKs with a 50 ms standalone fallback.
    #[must_use]
    pub fn wan_tuned(egress_budget: EgressBudgetConfig) -> Self {
        Self {
            egress_budget: Some(egress_budget),
            input_ack_policy: InputAckPolicy::PiggybackOnState {
                max_standalone_interval_us: 50_000,
            },
            ..Self::default()
        }
    }

    /// Whether this build supports scoped multi-thread peer packing (`feature = "parallel"` on non-wasm).
    pub const PARALLEL_SUPPORTED: bool =
        cfg!(all(feature = "parallel", not(target_family = "wasm")));
}

impl Default for ServerRoomConfig {
    fn default() -> Self {
        Self {
            interest: crate::DualRadiusInterest::new(10_000, 15_625),
            max_datagram_bytes: DEFAULT_MAX_DATAGRAM_BYTES,
            egress_budget: None,
            input_ack_policy: InputAckPolicy::Immediate,
            max_lifecycle_cmds_per_tick: 64,
            require_spawn_ack_before_state: true,
            batch_ring_record_capacity: 64,
            input_buffer: PeerInputBufferConfig::default_config(),
            parallel_peer_threshold: 16,
            parallel_max_threads: 0,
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
        /// Authenticated (when supplied by `AuthHook`) or auto-assigned non-zero room peer ID.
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
    /// Peer presented a mismatched [`reelback_wire::SchemaFingerprint`] and was disconnected fail-closed.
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
        payload: crate::Payload,
    },
}

/// Configuration governing [`ClientRoom`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ClientRoomConfig {
    /// Local host prediction policy, when enabled.
    pub prediction: Option<PredictionConfig>,
    /// Initial clock policy restored on reconnect.
    pub clock: crate::ClockDilationConfig,
    /// Decode budget bounding untrusted state datagrams.
    pub decode_budget: DecodeBudget,
    /// Remote entity interpolation policy (`SmoothingAction`, delay, `MaxSmoothingDistance`).
    pub interp: InterpConfig,
    /// Desired sliding-window input redundancy (`1..=16`, default `4`). Automatically clamped to
    /// `1` on `ReliableFallback` transports (`ws://`/`wss://`) via
    /// [`crate::TransportCapabilities::effective_input_redundancy`].
    pub desired_input_redundancy: u8,
}

impl Default for ClientRoomConfig {
    fn default() -> Self {
        Self {
            prediction: None,
            decode_budget: DecodeBudget::default(),
            clock: crate::ClockDilationConfig::new(),
            interp: InterpConfig::default(),
            desired_input_redundancy: 4,
        }
    }
}

/// Typed access shared by borrowed updates, buffered events and confirmation cuts.
struct ViewFilteredWords<'a> {
    id: ComponentId,
    view: ViewMask,
    words: &'a [u32],
}
impl ViewFilteredWords<'_> {
    fn apply<T: reelback_wire::ReplicateShadow>(
        &self,
        component: reelback_wire::TypedComponent<T>,
        target: &mut T,
    ) -> Result<(), reelback_wire::DecodeError> {
        if self.id != component.id() {
            return Err(reelback_wire::DecodeError::SchemaMismatch);
        }
        target.apply_shadow_for_view(self.words, self.view)
    }
    fn decode<T: reelback_wire::ReplicateShadow>(
        &self,
        component: reelback_wire::TypedComponent<T>,
        schema: &reelback_wire::ComponentSchema,
    ) -> Result<T, reelback_wire::DecodeError> {
        if self.id != component.id() || !schema.is_full_view(self.view) {
            return Err(reelback_wire::DecodeError::SchemaMismatch);
        }
        T::decode_shadow(self.words)
    }
}

/// Full authoritative component projection for one observer view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmationCutEntry {
    /// Shadow revision fenced by component insertion.
    pub record_rev: u64,
    /// Entity and spawn incarnation.
    pub entity: EntityKey,
    /// Registered schema identifier.
    pub component: ComponentId,
    /// Delivered fields. Hidden word slots are zeroed.
    pub view: ViewMask,
    /// Quantized component words in schema order.
    pub words: Vec<u32>,
}
impl ConfirmationCutEntry {
    /// Updates visible fields of the matching typed component.
    pub fn apply<T: reelback_wire::ReplicateShadow>(
        &self,
        component: reelback_wire::TypedComponent<T>,
        target: &mut T,
    ) -> Result<(), reelback_wire::DecodeError> {
        ViewFilteredWords {
            id: self.component,
            view: self.view,
            words: &self.words,
        }
        .apply(component, target)
    }
    /// Decodes a complete value only when all registered fields were visible.
    pub fn decode<T: reelback_wire::ReplicateShadow>(
        &self,
        component: reelback_wire::TypedComponent<T>,
        schemas: &reelback_wire::SchemaTable,
    ) -> Result<T, reelback_wire::DecodeError> {
        let schema = schemas
            .get(self.component)
            .ok_or(reelback_wire::DecodeError::SchemaMismatch)?;
        ViewFilteredWords {
            id: self.component,
            view: self.view,
            words: &self.words,
        }
        .decode(component, schema)
    }
}

/// Identity of a specific assembly, including replacements and reconnects at the same tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CutToken {
    /// Assembler session instance preventing cross-reconnect token reuse.
    pub instance_id: u64,
    /// Prediction domain.
    pub scope: crate::ScopeId,
    /// Authoritative tick.
    pub tick: CompletedTick,
    /// Sender generation.
    pub generation: u32,
}
impl ConfirmationCut {
    /// Identity to confirm or discard after validation.
    pub const fn token(&self) -> CutToken {
        CutToken {
            instance_id: self.instance_id,
            scope: self.scope,
            tick: self.tick,
            generation: self.generation,
        }
    }
}

/// All parts of an authoritative scope update with its structural fence satisfied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmationCut {
    /// Assembler session instance that exposed this cut.
    pub instance_id: u64,
    /// Sender generation of this assembly.
    pub generation: u32,
    /// Scope covered by this confirmation.
    pub scope: crate::ScopeId,
    /// Authoritative completed tick.
    pub tick: CompletedTick,
    /// Minimum structural epoch required by the sender.
    pub required_structural_epoch: u32,
    /// Component projections in original sender order.
    pub entries: Vec<ConfirmationCutEntry>,
}

/// Events surfaced by [`ClientRoom::poll`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEvent<W, B> {
    /// The complete cut passed validation and its scope reached the required epoch.
    ConfirmationCutReady(ConfirmationCut),
    /// Underlying transport connected; caller may now load level assets and call `signal_in_game`.
    Connected {
        /// Initial dynamic payload limits.
        limits: PayloadLimits,
    },
    /// Server verified the client's BLAKE3 [`reelback_wire::SchemaFingerprint`] and confirmed
    /// promotion to [`PeerStage::InGame`]; `send_input` and `send_app_message` are now open.
    InGameConfirmed,
    /// Transport disconnected (including `AuthRejected(SCHEMA_MISMATCH_DISCONNECT_CODE)` on
    /// transports propagating application close codes, or `RemoteClose` on QUIC/WS peers).
    Disconnected {
        /// Structured disconnect cause.
        reason: DisconnectReason,
    },
    /// Gameplay message has satisfied its causal dependency.
    GameplayEventReceived(GameplayEvent),
    /// Begin a lifetime.
    EntitySpawned {
        /// Target incarnation.
        entity: EntityKey,
        /// Authoritative lifetime and boundary.
        stamp: LifecycleStamp,
        /// Observer visibility.
        view: ViewMask,
        /// Initial component contract.
        layout: Option<SpawnLayoutId>,
        /// Owner prediction echo.
        prediction_key: Option<PredictionKey>,
    },
    /// End a lifetime.
    EntityDespawned {
        /// Target incarnation.
        entity: EntityKey,
        /// Authoritative lifetime and boundary.
        stamp: LifecycleStamp,
        /// Cause of exit.
        reason: ExitReason,
    },
    /// Begin a component lifetime.
    ComponentInserted {
        /// Target incarnation.
        entity: EntityKey,
        /// Authoritative lifetime and boundary.
        stamp: LifecycleStamp,
        /// Affected schema.
        component: ComponentId,
        /// Observer visibility.
        view: ViewMask,
    },
    /// End a component lifetime.
    ComponentRemoved {
        /// Target incarnation.
        entity: EntityKey,
        /// Authoritative lifetime and boundary.
        stamp: LifecycleStamp,
        /// Affected schema.
        component: ComponentId,
    },
    /// All required fields are materialized for the first time.
    EntityReady {
        /// Target incarnation.
        entity: EntityKey,
        /// Authoritative lifetime and boundary.
        stamp: LifecycleStamp,
        /// Initial component contract.
        layout: Option<SpawnLayoutId>,
        /// Owner prediction echo.
        prediction_key: Option<PredictionKey>,
    },
    /// Component snapshot at delivery. The revision lookup can already reflect a later view.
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
        /// Wire encoding mode applied (`Full` / `Delta`).
        encoding: StateEncoding,
        /// Exact words at delivery, even if a later update replaces this same revision.
        words: W,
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
        payload: B,
    },
}

/// Buffered event retaining the exact delivered snapshot.
pub type ClientRoomEvent = ClientEvent<Vec<u32>, crate::Payload>;
/// Borrowed event delivered synchronously during a poll.
pub type ClientEventRef<'a> = ClientEvent<&'a [u32], &'a crate::Payload>;

impl ClientEventRef<'_> {
    fn into_owned(self) -> ClientRoomEvent {
        use ClientRoomEvent as Owned;
        match self {
            Self::ConfirmationCutReady(cut) => Owned::ConfirmationCutReady(cut),
            Self::Connected { limits } => Owned::Connected { limits },
            Self::Disconnected { reason } => Owned::Disconnected { reason },
            Self::InGameConfirmed => Owned::InGameConfirmed,
            Self::GameplayEventReceived(event) => Owned::GameplayEventReceived(event),
            Self::EntitySpawned {
                entity,
                stamp,
                view,
                layout,
                prediction_key,
            } => Owned::EntitySpawned {
                entity,
                stamp,
                view,
                layout,
                prediction_key,
            },
            Self::EntityDespawned {
                entity,
                stamp,
                reason,
            } => Owned::EntityDespawned {
                entity,
                stamp,
                reason,
            },
            Self::ComponentInserted {
                entity,
                stamp,
                component,
                view,
            } => Owned::ComponentInserted {
                entity,
                stamp,
                component,
                view,
            },
            Self::ComponentRemoved {
                entity,
                stamp,
                component,
            } => Owned::ComponentRemoved {
                entity,
                stamp,
                component,
            },
            Self::EntityReady {
                entity,
                stamp,
                layout,
                prediction_key,
            } => Owned::EntityReady {
                entity,
                stamp,
                layout,
                prediction_key,
            },
            Self::BaselineMissingSent { entity, component } => {
                Owned::BaselineMissingSent { entity, component }
            }
            Self::ClockPongReceived {
                rtt_us,
                server_tick,
            } => Owned::ClockPongReceived {
                rtt_us,
                server_tick,
            },
            Self::ComponentUpdated {
                entity,
                component,
                rev,
                view,
                tick,
                encoding,
                words,
            } => Owned::ComponentUpdated {
                entity,
                component,
                rev,
                view,
                tick,
                encoding,
                words: words.to_vec(),
            },
            Self::AppMessageReceived { lane, payload } => Owned::AppMessageReceived {
                lane,
                payload: payload.clone(),
            },
        }
    }
}

impl<W: AsRef<[u32]>, B> ClientEvent<W, B> {
    /// Applies a matching buffered [`Self::ComponentUpdated`] snapshot onto `target` using only
    /// fields visible under the delivered [`ViewMask`], preserving hidden fields untouched.
    ///
    /// Returns `None` if this event is not a `ComponentUpdated` for `component`.
    pub fn apply_component<T: reelback_wire::ReplicateShadow>(
        &self,
        component: reelback_wire::TypedComponent<T>,
        target: &mut T,
    ) -> Option<Result<CompletedTick, reelback_wire::DecodeError>> {
        match self {
            Self::ComponentUpdated {
                component: comp_id,
                words,
                view,
                tick,
                ..
            } if *comp_id == component.id() => Some(
                ViewFilteredWords {
                    id: *comp_id,
                    view: *view,
                    words: words.as_ref(),
                }
                .apply(component, target)
                .map(|()| *tick),
            ),
            _ => None,
        }
    }

    /// Decodes a matching buffered [`Self::ComponentUpdated`] snapshot into a full `T` value
    /// strictly when the delivered [`ViewMask`] covers all fields in `schemas`.
    ///
    /// Returns `None` if this event is not a `ComponentUpdated` for `component`.
    pub fn decode_component<T: reelback_wire::ReplicateShadow>(
        &self,
        component: reelback_wire::TypedComponent<T>,
        schemas: &reelback_wire::SchemaTable,
    ) -> Option<Result<(EntityKey, CompletedTick, ViewMask, T), reelback_wire::DecodeError>> {
        match self {
            Self::ComponentUpdated {
                entity,
                component: comp_id,
                words,
                view,
                tick,
                ..
            } if *comp_id == component.id() => {
                let Some(schema) = schemas.get(*comp_id) else {
                    return Some(Err(reelback_wire::DecodeError::SchemaMismatch));
                };
                Some(
                    ViewFilteredWords {
                        id: *comp_id,
                        view: *view,
                        words: words.as_ref(),
                    }
                    .decode(component, schema)
                    .map(|value| (*entity, *tick, *view, value)),
                )
            }
            _ => None,
        }
    }
}

/// A framed host message with a fixed semantic lane and little-endian ID.
pub trait AppMessage: Sized {
    /// Unique protocol identifier.
    const ID: u16;
    /// Required transport lane.
    const LANE: Lane;
    /// Encodes the message body.
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), reelback_wire::EncodeError>;
    /// Decodes the body after lane and ID validation.
    fn decode(bytes: &[u8]) -> Result<Self, reelback_wire::DecodeError>;
}
/// Encoding or delivery failure of a typed application message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppMessageError {
    /// Codec failure.
    Encode(reelback_wire::EncodeError),
    /// Driver rejection.
    Send(crate::SendError),
}
impl core::fmt::Display for AppMessageError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "AppMessageError ({self:?})")
    }
}
impl core::error::Error for AppMessageError {}

pub(crate) fn encode_app<M: AppMessage>(m: &M) -> Result<Vec<u8>, AppMessageError> {
    let mut body = Vec::new();
    m.encode(&mut body).map_err(AppMessageError::Encode)?;
    body.splice(..0, M::ID.to_le_bytes());
    Ok(body)
}
/// Checks the transport lane and ID before invoking the application decoder.
pub fn decode_typed_app_message<M: AppMessage>(
    lane: Lane,
    bytes: &[u8],
) -> Result<M, reelback_wire::DecodeError> {
    use reelback_wire::DecodeError;
    let (id, body) = bytes
        .split_first_chunk()
        .ok_or(DecodeError::UnexpectedEof)?;
    if lane != M::LANE || u16::from_le_bytes(*id) != M::ID {
        return Err(DecodeError::SchemaMismatch);
    }
    M::decode(body)
}

/// A client input either conflicts with retained history or fails transport submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputSubmitError {
    /// A different or evicted unacknowledged input already owns this tick.
    ConflictingInput(crate::CompletedTick),
    /// Transport validation or queueing failed.
    Send(crate::SendError),
}
impl From<crate::SendError> for InputSubmitError {
    fn from(error: crate::SendError) -> Self {
        Self::Send(error)
    }
}
impl core::fmt::Display for InputSubmitError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ConflictingInput(tick) => write!(f, "conflicting input for tick {}", tick.get()),
            Self::Send(e) => e.fmt(f),
        }
    }
}
impl core::error::Error for InputSubmitError {}

mod bounded;
use bounded::{BoundedTombstoneMap, PeerIdRegistry};
