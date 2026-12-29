//! Semantic six-lane Sans-IO transport abstraction, ACK-lane purity, `TransportMux`,
//! and lazy bounded fragment reassembly (ADR-0003).

mod endpoints;
mod payload;
pub use endpoints::*;
pub use payload::Payload;
mod primitives;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::fmt;
pub use primitives::*;

use reelback_wire::{BitReader, BitWriter, ComponentId, DecodeError, EncodeError};

use crate::identity::{EntityKey, PeerId, SessionId};
use crate::timeline::{BeforeFrame, Timestamp};

/// Fixed semantic transport lanes avoiding double-ARQ across QUIC, GNS, WebRTC, and UDP (ADR-0003).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Lane {
    /// Unreliable inputs, ACKs and pings. Never coalesce late input history.
    UnreliableFast = 0,
    /// Unreliable state snapshots eligible for latest-wins shedding.
    UnreliableLatest = 1,
    /// Independent reliable unordered messages.
    ReliableUnordered = 2,
    /// Reliable bulk transfers multiplexed over bounded long-lived streams.
    ReliableBulk = 3,
    /// Strictly ordered structural and control messages.
    ReliableOrdered = 4,
    /// Strictly ordered gameplay commands and RPCs.
    ReliableOrderedGameplay = 5,
}
impl Lane {
    /// Number of semantic lanes, independent of physical stream count.
    pub const COUNT: usize = 6;
    /// All lanes in wire order.
    pub const ALL: [Self; Self::COUNT] = [
        Self::UnreliableFast,
        Self::UnreliableLatest,
        Self::ReliableUnordered,
        Self::ReliableBulk,
        Self::ReliableOrdered,
        Self::ReliableOrderedGameplay,
    ];
    /// Decode a lane discriminant, rejecting reserved values.
    pub const fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::UnreliableFast),
            1 => Some(Self::UnreliableLatest),
            2 => Some(Self::ReliableUnordered),
            3 => Some(Self::ReliableBulk),
            4 => Some(Self::ReliableOrdered),
            5 => Some(Self::ReliableOrderedGameplay),
            _ => None,
        }
    }
    /// Whether retransmission is unnecessary.
    pub const fn is_unreliable(self) -> bool {
        matches!(self, Self::UnreliableFast | Self::UnreliableLatest)
    }
    /// Whether newer state can supersede this payload.
    pub const fn is_replaceable(self) -> bool {
        matches!(self, Self::UnreliableLatest)
    }
    /// Whether delivery requires reliability.
    pub const fn is_reliable(self) -> bool {
        !self.is_unreliable()
    }
    /// Whether messages require in-order delivery within the lane.
    pub const fn is_ordered(self) -> bool {
        matches!(self, Self::ReliableOrdered | Self::ReliableOrderedGameplay)
    }
    /// Zero-based index into lane arrays.
    #[inline]
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }
}

/// Declares which layer owns retransmission for a lane (Zero Double-ARQ Gate).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReliabilityOwner {
    /// No retransmission (unreliable datagrams).
    None,
    /// Underlying protocol owns reliability natively (QUIC, Steam GNS, WebRTC SCTP, TCP/WS).
    Native,
    /// Driver runs software selective ARQ (reliable UDP lanes only).
    Software,
}

/// Underlying capability of both unreliable lanes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnreliableCapability {
    /// True unordered datagrams (QUIC Datagram, UDP, GNS UnreliableNoDelay).
    Datagram,
    /// Partial-reliability SCTP (`maxRetransmits = 0`, shares association cwnd).
    PartialReliability,
    /// Reliable TCP stream fallback (`wss://`): core MUST drop `input_redundancy` to `1`.
    ReliableFallback,
    /// Unreliable lanes unavailable.
    Unsupported,
}

/// Underlying capability of `Lane::ReliableBulk`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BulkCapability {
    /// Fixed pool of 2–4 long-lived multiplexed streams (Safari `#317084`-safe WebTransport).
    MultiplexedLongStreams,
    /// Independent per-transfer streams.
    IndependentStreams,
    /// Reliable unordered messages.
    ReliableUnordered,
    /// Reliable ordered delivery (e.g. GNS or TCP).
    ReliableOrdered,
}

/// Capabilities reported by a [`TransportDriver`] for an active session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportCapabilities {
    /// Fast-lane delivery semantics.
    pub unreliable: UnreliableCapability,
    /// Bulk-lane delivery semantics.
    pub bulk: BulkCapability,
    /// Per-lane reliability owner `in lane index order`.
    pub reliability_owner: [ReliabilityOwner; Lane::COUNT],
    /// Whether transport payload is authenticated & encrypted on the wire.
    pub encrypted: bool,
    /// Whether the driver supplies native RTT/loss telemetry.
    pub native_telemetry: bool,
}

impl TransportCapabilities {
    /// Clamps rollback input redundancy to `1` automatically on `ReliableFallback` (`wss://`),
    /// preventing TCP congestion meltdown under packet loss (ADR-0003).
    #[inline]
    #[must_use]
    pub const fn effective_input_redundancy(&self, desired: u8) -> u8 {
        match self.unreliable {
            UnreliableCapability::ReliableFallback => 1,
            _ => {
                if desired == 0 {
                    1
                } else {
                    desired
                }
            }
        }
    }

    /// Returns true if no lane runs redundant software ARQ over a native-reliable transport.
    #[inline]
    #[must_use]
    pub const fn obeys_zero_double_arq(&self) -> bool {
        use ReliabilityOwner::{Native, Software};
        let [fast, latest, ..] = self.reliability_owner;
        !matches!(fast, Software)
            && !matches!(latest, Software)
            && (!matches!(self.unreliable, UnreliableCapability::ReliableFallback)
                || matches!(
                    self.reliability_owner,
                    [_, _, Native, Native, Native, Native]
                ))
    }
    /// Delegate reliable delivery to the underlying transport.
    pub const fn native_owners(
        unreliable_owner: ReliabilityOwner,
    ) -> [ReliabilityOwner; Lane::COUNT] {
        use ReliabilityOwner::Native;
        [
            unreliable_owner,
            unreliable_owner,
            Native,
            Native,
            Native,
            Native,
        ]
    }
    /// Software ARQ for reliable lanes on raw datagram transports.
    pub const fn software_reliable_owners() -> [ReliabilityOwner; Lane::COUNT] {
        use ReliabilityOwner::{None, Software};
        [None, None, Software, Software, Software, Software]
    }
}

/// Dynamic payload limits negotiated or updated when path MTU changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadLimits {
    /// Maximum application payload on either unreliable lane after framing overhead.
    pub max_unreliable_payload: usize,
    /// Maximum single message accepted on any reliable lane.
    pub max_reliable_message: usize,
    /// Preferred bulk chunk size for fair interleaving.
    pub preferred_bulk_chunk: usize,
    /// Monotonically incremented whenever limits change.
    pub revision: u32,
}

impl Default for PayloadLimits {
    fn default() -> Self {
        Self {
            max_unreliable_payload: 1150,
            max_reliable_message: 256 * 1024,
            preferred_bulk_chunk: 8 * 1024,
            revision: 0,
        }
    }
}

/// Per-lane queue and retransmission counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LaneTelemetry {
    /// Messages currently buffered inside the driver.
    pub queued_messages: usize,
    /// Bytes currently buffered inside the driver.
    pub queued_bytes: usize,
    /// Unacknowledged bytes in flight, if observable.
    pub unacked_bytes: Option<usize>,
    /// Cumulative software-layer retransmissions (must stay `0` for smart transports).
    pub software_retransmits: u64,
}

/// Aggregated per-session telemetry including `max_consecutive_lost_run`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TransportTelemetry {
    /// Timestamp when this sample was captured.
    pub sampled_at: Timestamp,
    /// Smoothed round-trip time in microseconds.
    pub smoothed_rtt_us: Option<u64>,
    /// Jitter estimate in microseconds.
    pub jitter_us: Option<u64>,
    /// Packet loss in parts-per-million (`1_000_000` = 100%).
    pub packet_loss_ppm: Option<u32>,
    /// Longest consecutive lost packet run in the recent telemetry window.
    pub max_consecutive_lost_run: u16,
    /// Cumulative transmitted payload bytes.
    pub tx_bytes: u64,
    /// Cumulative received payload bytes.
    pub rx_bytes: u64,
    /// Packets proactively dropped by backpressure (e.g., stale state snapshots on `wss://`).
    pub application_drops: u64,
    /// Current congestion-controller estimated send bandwidth in bits per second, if available.
    pub estimated_bandwidth_bps: Option<u64>,
    /// Recently confirmed receiver-acked goodput in bits per second (`yojimbo`-style feedback).
    pub acked_bandwidth_bps: Option<u64>,
    /// Estimated bottleneck queueing delay above baseline `min_rtt` in microseconds.
    pub queue_delay_us: Option<u64>,
    /// Per-lane counters `in lane index order`.
    pub lanes: [LaneTelemetry; Lane::COUNT],
}

/// Outbound semantic message submitted to a [`TransportDriver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundMessage {
    /// Semantic delivery lane.
    pub lane: Lane,
    /// Encoded payload bytes.
    pub payload: Payload,
    /// Optional expiration deadline for time-sensitive unreliable payloads.
    pub deadline: Option<Timestamp>,
}
impl OutboundMessage {
    /// Whether backpressure can shed this message as stale state.
    pub const fn is_replaceable(&self) -> bool {
        self.lane.is_replaceable()
    }

    /// The deadline is inclusive. A message without a deadline never expires.
    #[inline]
    #[must_use]
    pub const fn is_expired(&self, now: Timestamp) -> bool {
        match self.deadline {
            Some(dl) => now.as_micros() > dl.as_micros(),
            None => false,
        }
    }

    /// Unreliable inputs, ACKs and pings. Never coalesce late input history.
    #[must_use]
    pub fn fast_input(payload: impl Into<Payload>, deadline: Option<Timestamp>) -> Self {
        Self {
            lane: Lane::UnreliableFast,
            payload: payload.into(),
            deadline,
        }
    }
    /// Unreliable state snapshots eligible for latest-wins shedding.
    #[must_use]
    pub fn fast_snapshot(payload: impl Into<Payload>, deadline: Option<Timestamp>) -> Self {
        Self {
            lane: Lane::UnreliableLatest,
            payload: payload.into(),
            deadline,
        }
    }
    /// Independent reliable unordered messages.
    #[must_use]
    pub fn reliable_unordered(payload: impl Into<Payload>) -> Self {
        Self {
            lane: Lane::ReliableUnordered,
            payload: payload.into(),
            deadline: None,
        }
    }
    /// Reliable bulk transfers multiplexed over bounded long-lived streams.
    #[must_use]
    pub fn reliable_bulk(payload: impl Into<Payload>) -> Self {
        Self {
            lane: Lane::ReliableBulk,
            payload: payload.into(),
            deadline: None,
        }
    }
    /// Strictly ordered structural and control messages.
    #[must_use]
    pub fn reliable_ordered(payload: impl Into<Payload>) -> Self {
        Self {
            lane: Lane::ReliableOrdered,
            payload: payload.into(),
            deadline: None,
        }
    }
    /// Strictly ordered gameplay commands and RPCs.
    #[must_use]
    pub fn reliable_gameplay(payload: impl Into<Payload>) -> Self {
        Self {
            lane: Lane::ReliableOrderedGameplay,
            payload: payload.into(),
            deadline: None,
        }
    }
}

/// Semantic ACK messages statically restricted to `Lane::UnreliableFast` (ADR-0003).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastAckMessage {
    /// Mode A input receipt acknowledgment driving gap-repair liveness.
    InputAck {
        /// Active membership epoch.
        membership_epoch: u32,
        /// Highest contiguous received input frame (`None` if none yet).
        contiguous_through: Option<BeforeFrame>,
        /// Selective bitmap for frames `[contiguous + 1 ..= contiguous + 64]`.
        selective_bitmap: u64,
    },
    /// Mode B materialized state batch acknowledgment advancing peer baselines.
    StateAck {
        /// Monotonic batch identifier.
        batch_id: u32,
        /// Optional applied record mask (`u64::MAX` = all live records committed).
        applied_mask: u64,
    },
    /// Client notification that a referenced baseline was evicted locally and needs `Full`.
    BaselineMissing {
        /// Missing entity identity.
        entity: EntityKey,
        /// Missing component identifier.
        component: ComponentId,
    },
}

impl FastAckMessage {
    /// Encodes this ACK directly into a caller-provided slice without heap allocation.
    pub fn encode_into(&self, dst: &mut [u8]) -> Result<usize, EncodeError> {
        let mut w = BitWriter::new(dst);
        match *self {
            Self::InputAck {
                membership_epoch,
                contiguous_through,
                selective_bitmap,
            } => {
                w.write_bits(0, 2)?;
                w.write_bits(membership_epoch, 32)?;
                w.write_bool(contiguous_through.is_some())?;
                if let Some(f) = contiguous_through {
                    w.write_bits_u64(f.get(), 64)?;
                }
                w.write_bits_u64(selective_bitmap, 64)?;
            }
            Self::StateAck {
                batch_id,
                applied_mask,
            } => {
                w.write_bits(1, 2)?;
                w.write_bits(batch_id, 32)?;
                w.write_bits_u64(applied_mask, 64)?;
            }
            Self::BaselineMissing { entity, component } => {
                w.write_bits(2, 2)?;
                w.write_bits_u64(entity.network_id.get(), 64)?;
                w.write_bits(entity.spawn_incarnation, 32)?;
                w.write_bits_u64(component.0, 64)?;
            }
        }
        w.finish()
    }

    /// Encodes and wraps this ACK exclusively into a `Lane::UnreliableFast` message.
    ///
    /// Guarantees by construction that ACK traffic never pollutes `Lane::ReliableOrdered`.
    pub fn into_fast_message(self) -> Result<OutboundMessage, EncodeError> {
        let mut buf = [0u8; 32];
        let len = self.encode_into(&mut buf)?;
        let payload = buf.get(..len).ok_or(EncodeError::BufferFull)?.to_vec();
        Ok(OutboundMessage::fast_input(payload, None))
    }

    /// Decodes a [`FastAckMessage`] from a `Lane::UnreliableFast` payload.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = BitReader::new(bytes);
        let tag = r.read_bits(2)?;
        let msg = match tag {
            0 => {
                let membership_epoch = r.read_bits(32)?;
                let has_contig = r.read_bool()?;
                let contiguous_through = if has_contig {
                    Some(BeforeFrame(r.read_bits_u64(64)?))
                } else {
                    None
                };
                let selective_bitmap = r.read_bits_u64(64)?;
                Self::InputAck {
                    membership_epoch,
                    contiguous_through,
                    selective_bitmap,
                }
            }
            1 => {
                let batch_id = r.read_bits(32)?;
                let applied_mask = r.read_bits_u64(64)?;
                Self::StateAck {
                    batch_id,
                    applied_mask,
                }
            }
            2 => {
                let raw_id = r.read_bits_u64(64)?;
                let net_id = crate::identity::NetworkEntityId::new(raw_id)
                    .ok_or(DecodeError::ValueOutOfRange)?;
                let spawn_incarnation = r.read_bits(32)?;
                let component = ComponentId(r.read_bits_u64(64)?);
                Self::BaselineMissing {
                    entity: EntityKey::new(net_id, spawn_incarnation),
                    component,
                }
            }
            _ => return Err(DecodeError::ValueOutOfRange),
        };
        r.finish()?;
        Ok(msg)
    }
}

/// Inbound message delivered by a [`TransportDriver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundMessage {
    /// Sender session handle.
    pub session: SessionId,
    /// Semantic lane on which the message arrived.
    pub lane: Lane,
    /// Monotonic timestamp when the driver received this payload.
    pub received_at: Timestamp,
    /// Raw payload bytes.
    pub payload: Payload,
}

/// Explicit reason a [`TransportDriver::try_send`] refused to take ownership of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendError {
    /// Bounded driver queue or underlying SCTP/GNS/QUIC buffer is full.
    WouldBlock,
    /// Target session is not currently connected.
    NotConnected,
    /// Driver does not support the requested semantic lane.
    UnsupportedLane,
    /// Payload exceeds the current dynamic lane limit.
    TooLarge {
        /// Attempted payload size in bytes.
        actual: usize,
        /// Current permitted maximum in bytes.
        maximum: usize,
    },
    /// Session or driver is closed.
    Closed,
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WouldBlock => f.write_str("transport send queue full (would block)"),
            Self::NotConnected => f.write_str("session not connected"),
            Self::UnsupportedLane => f.write_str("unsupported semantic lane"),
            Self::TooLarge { actual, maximum } => {
                write!(f, "payload too large ({actual} > {maximum} bytes)")
            }
            Self::Closed => f.write_str("transport closed"),
        }
    }
}

/// Ownership-preserving rejection returned from [`TransportDriver::try_send`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedMessage {
    /// Original outbound message returned to caller for retry or drop.
    pub message: OutboundMessage,
    /// Typed rejection cause.
    pub error: SendError,
}

/// Semantic reason for an authentication or admission rejection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthRejectReason {
    /// Peer presented a mismatched schema or protocol manifest fingerprint (`0x5343`).
    SchemaMismatch,
    /// Peer presented an incompatible room or transport protocol version (`426`).
    ProtocolMismatch,
    /// Authenticated `PeerId` already owns an active session (`409`).
    DuplicatePeer,
    /// Application- or auth-hook-defined rejection code (for example `401` or `403`).
    Custom(u16),
}

impl AuthRejectReason {
    /// Canonicalizes a wire rejection code into a typed [`AuthRejectReason`].
    #[inline]
    #[must_use]
    pub const fn from_code(code: u16) -> Self {
        match code {
            crate::room::SCHEMA_MISMATCH_DISCONNECT_CODE => Self::SchemaMismatch,
            crate::room::PROTOCOL_MISMATCH => Self::ProtocolMismatch,
            crate::room::DUPLICATE_PEER_DISCONNECT_CODE => Self::DuplicatePeer,
            other => Self::Custom(other),
        }
    }

    /// Returns the canonical wire code for this authentication rejection.
    #[inline]
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::SchemaMismatch => crate::room::SCHEMA_MISMATCH_DISCONNECT_CODE,
            Self::ProtocolMismatch => crate::room::PROTOCOL_MISMATCH,
            Self::DuplicatePeer => crate::room::DUPLICATE_PEER_DISCONNECT_CODE,
            Self::Custom(code) => code,
        }
    }
}

impl From<u16> for AuthRejectReason {
    #[inline]
    fn from(code: u16) -> Self {
        Self::from_code(code)
    }
}

impl From<AuthRejectReason> for u16 {
    #[inline]
    fn from(reason: AuthRejectReason) -> Self {
        reason.code()
    }
}

impl fmt::Display for AuthRejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SchemaMismatch => f.write_str("schema or manifest mismatch (0x5343)"),
            Self::ProtocolMismatch => f.write_str("protocol version mismatch (426)"),
            Self::DuplicatePeer => f.write_str("duplicate active peer (409)"),
            Self::Custom(code) => write!(f, "auth rejected ({code})"),
        }
    }
}

/// Semantic category for a transport or room-protocol fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportFaultKind {
    /// Connection setup, dial, or worker initialization failed.
    ConnectFailed,
    /// Handshake framing or negotiation failed.
    HandshakeFailed,
    /// Incompatible room or transport protocol version (`426`).
    ProtocolMismatch,
    /// Control or reliable message exceeded negotiated payload or MTU limits (`413`).
    PayloadTooLarge,
    /// Control or reliable egress queue or backpressure limit exceeded.
    ControlEgressOverflow,
    /// Inbound event, early-message, or reassembly queue capacity exceeded.
    IngressOverflow,
    /// Peer violated transport or room wire framing / state-machine protocol.
    ProtocolViolation,
    /// Underlying socket, stream, QUIC, WebSocket, or worker I/O failure.
    IoError,
    /// Driver- or host-specific numeric diagnostic code.
    Custom(u16),
}

impl TransportFaultKind {
    /// Returns the canonical wire fault code for this fault category.
    #[inline]
    #[must_use]
    pub const fn wire_code(self) -> u16 {
        use crate::transport_framing::fault;
        match self {
            Self::ConnectFailed => fault::CONNECT,
            Self::HandshakeFailed => fault::HANDSHAKE_REQUEST,
            Self::ProtocolViolation => fault::PROTOCOL_VIOLATION,
            Self::IngressOverflow => fault::INGRESS_OVERFLOW,
            Self::ControlEgressOverflow => fault::CONTROL_EGRESS_OVERFLOW,
            Self::IoError => fault::IO_ERROR,
            Self::PayloadTooLarge => fault::PAYLOAD_TOO_LARGE,
            Self::ProtocolMismatch => fault::PROTOCOL_MISMATCH,
            Self::Custom(code) => code,
        }
    }

    /// Maps a wire or worker diagnostic fault code into a typed [`TransportFaultKind`].
    #[inline]
    #[must_use]
    pub const fn from_wire_code(code: u16) -> Self {
        use crate::transport_framing::fault;
        match code {
            fault::CONNECT | 20 => Self::ConnectFailed,
            fault::HANDSHAKE_REQUEST | fault::HANDSHAKE_RESPONSE | 6 | 10 => Self::HandshakeFailed,
            fault::PROTOCOL_MISMATCH => Self::ProtocolMismatch,
            fault::PAYLOAD_TOO_LARGE | 12 => Self::PayloadTooLarge,
            fault::CONTROL_EGRESS_OVERFLOW | 23 | 0x4345 | 0x4947 | 0x5341 => {
                Self::ControlEgressOverflow
            }
            fault::INGRESS_OVERFLOW | 13 | 0x4150 => Self::IngressOverflow,
            fault::PROTOCOL_VIOLATION | 3 | 8 | 11 | 14 | 22 => Self::ProtocolViolation,
            fault::IO_ERROR | 16 | 18 | 21 => Self::IoError,
            other => Self::Custom(other),
        }
    }
}

impl fmt::Display for TransportFaultKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConnectFailed => f.write_str("connect failed"),
            Self::HandshakeFailed => f.write_str("handshake failed"),
            Self::ProtocolMismatch => f.write_str("protocol mismatch"),
            Self::PayloadTooLarge => f.write_str("payload too large"),
            Self::ControlEgressOverflow => f.write_str("control egress overflow"),
            Self::IngressOverflow => f.write_str("ingress overflow"),
            Self::ProtocolViolation => f.write_str("protocol violation"),
            Self::IoError => f.write_str("transport I/O error"),
            Self::Custom(code) => write!(f, "transport fault ({code})"),
        }
    }
}

/// Structured disconnect reason surfaced by transport drivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DisconnectReason {
    /// Clean local shutdown.
    LocalClose(u16),
    /// Peer initiated close.
    RemoteClose(u16),
    /// Handshake or authentication rejected (permanent credential/identity/schema failure).
    AuthRejected(AuthRejectReason),
    /// Server rejected admission due to temporary session capacity exhaustion (retryable).
    ServerFull,
    /// Idle or keepalive timeout.
    TimedOut,
    /// Underlying protocol, backpressure, or I/O fault.
    TransportFault(TransportFaultKind),
}

impl DisconnectReason {
    /// Constructs a typed [`DisconnectReason::AuthRejected`] from a raw wire rejection code.
    #[inline]
    #[must_use]
    pub const fn auth_rejected(code: u16) -> Self {
        Self::AuthRejected(AuthRejectReason::from_code(code))
    }

    /// Constructs a typed [`DisconnectReason::TransportFault`] from a wire/worker fault code.
    #[inline]
    #[must_use]
    pub const fn transport_fault(code: u16) -> Self {
        Self::TransportFault(TransportFaultKind::from_wire_code(code))
    }

    /// Returns the canonical wire close/fault code associated with this disconnect reason.
    #[inline]
    #[must_use]
    pub const fn wire_code(self) -> u16 {
        match self {
            Self::LocalClose(code) | Self::RemoteClose(code) => code,
            Self::AuthRejected(reason) => reason.code(),
            Self::TransportFault(kind) => kind.wire_code(),
            Self::ServerFull => SERVER_FULL_CODE,
            Self::TimedOut => 0,
        }
    }

    /// Returns `true` when automatic fallback/reconnect may safely try another candidate or retry
    /// after backoff, and `false` for permanent local cancellations, authentication rejections,
    /// or incompatible protocol versions.
    #[inline]
    #[must_use]
    pub const fn is_retryable(self) -> bool {
        match self {
            Self::ServerFull | Self::TimedOut | Self::RemoteClose(_) => true,
            Self::TransportFault(TransportFaultKind::ProtocolMismatch) => false,
            Self::TransportFault(_) => true,
            Self::LocalClose(_) | Self::AuthRejected(_) => false,
        }
    }
}

impl fmt::Display for DisconnectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocalClose(code) => write!(f, "local close ({code})"),
            Self::RemoteClose(code) => write!(f, "remote close ({code})"),
            Self::AuthRejected(reason) => write!(f, "auth rejected: {reason}"),
            Self::ServerFull => f.write_str("server full"),
            Self::TimedOut => f.write_str("timed out"),
            Self::TransportFault(kind) => write!(f, "transport fault: {kind}"),
        }
    }
}

/// Polling budget bounding per-frame event processing work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PollBudget {
    /// Maximum transport events emitted in one `poll()` call.
    pub max_events: usize,
    /// Maximum cumulative inbound payload bytes emitted in one `poll()` call.
    pub max_bytes: usize,
}

impl Default for PollBudget {
    fn default() -> Self {
        Self {
            max_events: 256,
            max_bytes: 512 * 1024,
        }
    }
}

/// Summary returned by [`TransportDriver::poll`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[must_use]
pub struct PollOutcome {
    /// Earliest future timestamp when the driver needs to be polled again.
    pub next_wakeup: Option<Timestamp>,
    /// True if more queued events remain beyond `PollBudget`.
    pub has_pending_work: bool,
    /// Minimum [`PollBudget::max_bytes`] required when a queued payload event exceeded the
    /// caller's byte budget and could not fit even as the sole event of the poll.
    pub blocked_event_min_bytes: Option<usize>,
}

impl PollOutcome {
    /// Merges another driver/subsystem poll outcome into `self` (taking earliest wakeup, logical
    /// OR of pending work, and smallest blocked byte requirement).
    pub fn merge(&mut self, other: Self) {
        if other.has_pending_work {
            self.has_pending_work = true;
        }
        if let Some(w) = other.next_wakeup {
            self.next_wakeup = Some(match self.next_wakeup {
                Some(cur) if cur < w => cur,
                _ => w,
            });
        }
        if let Some(min_b) = other.blocked_event_min_bytes {
            self.blocked_event_min_bytes = Some(match self.blocked_event_min_bytes {
                Some(cur) if cur < min_b => cur,
                _ => min_b,
            });
        }
    }
}

/// Decision returned by [`PollBudgetTracker::try_consume`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollBudgetDecision {
    /// Event fits within `max_events` and `max_bytes` and has been charged to the tracker.
    Accept,
    /// `max_events` reached; stop emitting further events in this poll.
    EventsExhausted,
    /// Payload fits in a fresh poll (`event_bytes <= max_bytes`) but exceeds remaining bytes in
    /// the current poll; defer to the next poll.
    BytesExhausted,
    /// Single payload strictly exceeds `budget.max_bytes`; caller must raise `max_bytes` to drain.
    OversizedForBudget {
        /// Exact byte size of the blocked event.
        min_bytes: usize,
    },
}

/// Shared strict [`PollBudget`] enforcer used across all [`TransportDriver`] implementations and
/// [`TransportMux`], ensuring 0-byte control events are never starved by `max_bytes` while
/// strictly honoring cumulative payload byte caps and surfacing oversized blockers cleanly.
#[derive(Debug, Clone, Copy)]
pub struct PollBudgetTracker {
    budget: PollBudget,
    emitted_events: usize,
    emitted_bytes: usize,
    blocked_event_min_bytes: Option<usize>,
}

impl PollBudgetTracker {
    /// Creates a fresh tracker for `budget`.
    #[must_use]
    pub const fn new(budget: PollBudget) -> Self {
        Self {
            budget,
            emitted_events: 0,
            emitted_bytes: 0,
            blocked_event_min_bytes: None,
        }
    }

    /// Evaluates whether an event carrying `event_bytes` payload bytes fits in the remaining
    /// budget, charging it immediately upon [`PollBudgetDecision::Accept`].
    pub fn try_consume(&mut self, event_bytes: usize) -> PollBudgetDecision {
        if self.emitted_events >= self.budget.max_events {
            return PollBudgetDecision::EventsExhausted;
        }
        if event_bytes > 0 {
            if event_bytes > self.budget.max_bytes {
                self.record_blocked(event_bytes);
                return PollBudgetDecision::OversizedForBudget {
                    min_bytes: event_bytes,
                };
            }
            if self.emitted_bytes.saturating_add(event_bytes) > self.budget.max_bytes {
                return PollBudgetDecision::BytesExhausted;
            }
        }
        self.emitted_events = self.emitted_events.saturating_add(1);
        self.emitted_bytes = self.emitted_bytes.saturating_add(event_bytes);
        PollBudgetDecision::Accept
    }

    /// Charges an already-emitted event (e.g., emitted by a child driver under [`TransportMux`]).
    pub fn record_emitted(&mut self, event_bytes: usize) {
        self.emitted_events = self.emitted_events.saturating_add(1);
        self.emitted_bytes = self.emitted_bytes.saturating_add(event_bytes);
    }

    /// Records the minimum byte size of an oversized blocked payload event.
    pub fn record_blocked(&mut self, min_bytes: usize) {
        self.blocked_event_min_bytes = Some(match self.blocked_event_min_bytes {
            Some(cur) if cur < min_bytes => cur,
            _ => min_bytes,
        });
    }

    /// Returns `true` when `max_events` has been reached.
    #[inline]
    #[must_use]
    pub const fn events_exhausted(&self) -> bool {
        self.emitted_events >= self.budget.max_events
    }

    /// Remaining event and byte budget for downstream child drivers.
    #[inline]
    #[must_use]
    pub const fn remaining(&self) -> PollBudget {
        PollBudget {
            max_events: self.budget.max_events.saturating_sub(self.emitted_events),
            max_bytes: self.budget.max_bytes.saturating_sub(self.emitted_bytes),
        }
    }

    /// Smallest single-event byte requirement that exceeded `budget.max_bytes`, if any.
    #[inline]
    #[must_use]
    pub const fn blocked_event_min_bytes(&self) -> Option<usize> {
        self.blocked_event_min_bytes
    }

    /// Total events emitted so far in this poll.
    #[inline]
    #[must_use]
    pub const fn emitted_events(&self) -> usize {
        self.emitted_events
    }
}

/// Wrap-safe generational [`SessionId`] allocator incrementing `generation` only when `index`
/// wraps back to `1`, preventing `index` and `generation` from co-wrapping every `2^32` sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionIdAllocator {
    next_index: u32,
    generation: u32,
}

impl Default for SessionIdAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionIdAllocator {
    /// Creates an allocator starting at `(index = 1, generation = 1)`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next_index: 1,
            generation: 1,
        }
    }

    /// Creates an allocator starting at custom non-zero `(next_index, generation)` (useful for
    /// wraparound tests).
    #[must_use]
    pub const fn with_start(next_index: u32, generation: u32) -> Self {
        Self {
            next_index: if next_index == 0 { 1 } else { next_index },
            generation: if generation == 0 { 1 } else { generation },
        }
    }

    /// Allocates the next non-zero [`SessionId`], advancing `generation` whenever `index` wraps.
    pub fn alloc(&mut self) -> SessionId {
        let idx = self.next_index.max(1);
        let gen_val = self.generation.max(1);
        let next = idx.wrapping_add(1).max(1);
        self.next_index = next;
        if next == 1 {
            self.generation = gen_val.wrapping_add(1).max(1);
        }
        SessionId::new(idx, gen_val)
    }

    /// Allocates the next non-zero [`SessionId`] whose `index` is not currently active according
    /// to `is_slot_occupied`, returning `None` only if all `u32::MAX` slots are simultaneously live.
    pub fn alloc_unused(
        &mut self,
        mut is_slot_occupied: impl FnMut(u32) -> bool,
    ) -> Option<SessionId> {
        let start_idx = self.next_index.max(1);
        loop {
            let candidate = self.alloc();
            if !is_slot_occupied(candidate.index) {
                return Some(candidate);
            }
            if self.next_index == start_idx {
                return None;
            }
        }
    }
}

impl TransportEvent {
    /// Returns the [`SessionId`] associated with this event.
    #[inline]
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        match self {
            Self::Connected { session, .. }
            | Self::PayloadLimitsChanged { session, .. }
            | Self::Disconnected { session, .. } => *session,
            Self::Message(msg) => msg.session,
        }
    }

    /// Canonical [`PollBudget::max_bytes`] cost for this event (`payload.len()` for messages,
    /// and `0` for fixed-size control events).
    #[inline]
    #[must_use]
    pub fn budget_bytes(&self) -> usize {
        match self {
            Self::Message(msg) => msg.payload.len(),
            Self::Connected { .. }
            | Self::PayloadLimitsChanged { .. }
            | Self::Disconnected { .. } => 0,
        }
    }
}

/// Reusable storage for processing a bounded event backlog without re-allocating deferred events.
pub struct DrainScratch<Q> {
    blocked: Vec<SessionId>,
    deferred: Vec<Q>,
}
impl<Q> Default for DrainScratch<Q> {
    fn default() -> Self {
        Self::new()
    }
}
impl<Q> DrainScratch<Q> {
    /// Create empty scratch storage without allocating.
    pub const fn new() -> Self {
        Self {
            blocked: Vec::new(),
            deferred: Vec::new(),
        }
    }

    /// Drain with per-session FIFO fences, retaining temporary storage for the next call.
    pub fn drain(
        &mut self,
        queue: &mut VecDeque<Q>,
        budget: PollBudget,
        mut session_of: impl FnMut(&Q) -> SessionId,
        mut bytes_of: impl FnMut(&Q) -> usize,
        mut on_emit: impl FnMut(Q),
    ) -> PollOutcome {
        self.blocked.clear();
        let mut tracker = PollBudgetTracker::new(budget);
        while !tracker.events_exhausted() {
            let Some(item) = queue.pop_front() else { break };
            let id = session_of(&item);
            if self.blocked.binary_search(&id).is_ok()
                || tracker.try_consume(bytes_of(&item)) != PollBudgetDecision::Accept
            {
                if let Err(pos) = self.blocked.binary_search(&id) {
                    self.blocked.insert(pos, id);
                }
                self.deferred.push(item);
            } else {
                on_emit(item);
            }
        }
        for item in self.deferred.drain(..).rev() {
            queue.push_front(item);
        }
        PollOutcome {
            next_wakeup: None,
            has_pending_work: !queue.is_empty(),
            blocked_event_min_bytes: tracker.blocked_event_min_bytes(),
        }
    }
}

/// Drains queued events under a strict [`PollBudget`] while preserving per-session FIFO order.
///
/// Once any event for a session is deferred (`BytesExhausted` or `OversizedForBudget`), all
/// subsequent queued events for that same session are fenced and left in place while smaller
/// events belonging to sibling sessions continue to drain fairly without head-of-line starvation.
pub fn drain_session_fenced_events<Q>(
    queue: &mut VecDeque<Q>,
    budget: PollBudget,
    session_of: impl FnMut(&Q) -> SessionId,
    bytes_of: impl FnMut(&Q) -> usize,
    on_emit: impl FnMut(Q),
) -> PollOutcome {
    DrainScratch::default().drain(queue, budget, session_of, bytes_of, on_emit)
}

/// Event emitted by a [`TransportDriver`] during `poll()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportEvent {
    /// Session finished handshake and is ready for traffic.
    Connected {
        /// Active session handle.
        session: SessionId,
        /// Optional authenticated [`PeerId`] assigned by the transport's [`AuthHook`] on server
        /// sessions (`None` for client-side sessions or unauthenticated simulated links).
        peer_id: Option<PeerId>,
        /// Negotiated transport capabilities.
        capabilities: TransportCapabilities,
        /// Initial dynamic payload limits.
        limits: PayloadLimits,
    },
    /// Dynamic path MTU or payload limits changed mid-session.
    PayloadLimitsChanged {
        /// Target session handle.
        session: SessionId,
        /// Updated limits with bumped `revision`.
        limits: PayloadLimits,
    },
    /// Inbound semantic message ready for consumption.
    Message(InboundMessage),
    /// Session disconnected.
    Disconnected {
        /// Closed session handle.
        session: SessionId,
        /// Disconnect cause.
        reason: DisconnectReason,
    },
}

/// Sans-IO semantic transport driver trait (ADR-0003).
///
/// Intentionally omits `Send + Sync` so browser Wasm `!Send` JS objects implement it directly.
pub trait TransportDriver {
    /// Non-blocking poll advancing internal timers/I/O and pushing events up to `budget`.
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome;

    /// Attempts to enqueue `message` on `session`, returning ownership on rejection.
    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage>;

    /// Returns capabilities for `session`, if connected.
    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities>;

    /// Returns current dynamic payload limits for `session`, if connected.
    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits>;

    /// Returns latest telemetry snapshot for `session`, if available.
    fn telemetry(&self, session: SessionId, now: Timestamp) -> Option<TransportTelemetry>;

    /// Flushes queued outbound messages at `now`.
    fn flush(&mut self, now: Timestamp);

    /// Initiates session disconnect with `reason`.
    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason);

    /// Closes every active, accepted-but-unpublished, or pending session owned by this driver.
    ///
    /// Called by [`TransportMux::unmount`] after disconnecting explicitly routed sessions so
    /// unannounced server-side sessions admitted under a zero-event poll budget are also torn down
    /// cleanly.
    fn close_all_sessions(&mut self, _reason: DisconnectReason) {}
}

/// Extension slot for opaque handshake ticket validation (Steam, EOS, JWT, custom).
pub trait AuthHook {
    /// Validates `auth_payload` and assigns an authenticated [`PeerId`], or rejects with a code.
    fn authenticate(&mut self, auth_payload: &[u8]) -> Result<PeerId, u16>;
}

impl<F> AuthHook for F
where
    F: FnMut(&[u8]) -> Result<PeerId, u16>,
{
    fn authenticate(&mut self, auth_payload: &[u8]) -> Result<PeerId, u16> {
        self(auth_payload)
    }
}

/// Permissive development [`AuthHook`] assigning sequential `PeerId`s starting at `1`.
#[derive(Debug, Clone, Copy)]
pub struct SequentialAuthHook {
    next_peer: u32,
}

impl Default for SequentialAuthHook {
    fn default() -> Self {
        Self { next_peer: 1 }
    }
}

impl AuthHook for SequentialAuthHook {
    fn authenticate(&mut self, _auth_payload: &[u8]) -> Result<PeerId, u16> {
        let id = self.next_peer;
        self.next_peer = self.next_peer.checked_add(1).ok_or(1u16)?;
        Ok(PeerId(id))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MuxRoute {
    driver_idx: usize,
    driver_generation: u32,
    local_session: SessionId,
    mux_generation: u32,
}

// Encapsulate target-specific identity. Non-atomic targets keep the token alive in every key.
#[derive(Debug, Clone)]
#[cfg_attr(target_has_atomic = "ptr", derive(Copy))]
struct MuxIdentity {
    #[cfg(target_has_atomic = "ptr")]
    id: usize,
    #[cfg(not(target_has_atomic = "ptr"))]
    token: alloc::rc::Rc<()>,
}
impl MuxIdentity {
    fn new() -> Self {
        #[cfg(target_has_atomic = "ptr")]
        {
            use core::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(1);
            Self {
                id: NEXT.fetch_add(1, Ordering::Relaxed),
            }
        }
        #[cfg(not(target_has_atomic = "ptr"))]
        {
            Self {
                token: alloc::rc::Rc::new(()),
            }
        }
    }
    fn matches(&self, other: &Self) -> bool {
        #[cfg(target_has_atomic = "ptr")]
        {
            self.id == other.id
        }
        #[cfg(not(target_has_atomic = "ptr"))]
        {
            alloc::rc::Rc::ptr_eq(&self.token, &other.token)
        }
    }
}

/// Driver handle scoped to the originating multiplexer and slot generation.
/// Clone the key for repeated use on targets without pointer-width atomics.
#[derive(Debug)]
pub struct DriverKey<D> {
    mux: MuxIdentity,
    index: usize,
    generation: u32,
    marker: core::marker::PhantomData<fn() -> D>,
}
#[cfg(target_has_atomic = "ptr")]
impl<D> Copy for DriverKey<D> {}
impl<D> Clone for DriverKey<D> {
    #[cfg(target_has_atomic = "ptr")]
    fn clone(&self) -> Self {
        *self
    }
    #[cfg(not(target_has_atomic = "ptr"))]
    fn clone(&self) -> Self {
        Self {
            mux: self.mux.clone(),
            index: self.index,
            generation: self.generation,
            marker: core::marker::PhantomData,
        }
    }
}
trait TypedDriver: TransportDriver + core::any::Any {
    fn as_any(&self) -> &dyn core::any::Any;
    fn as_any_mut(&mut self) -> &mut dyn core::any::Any;
    fn into_any(self: Box<Self>) -> Box<dyn core::any::Any>;
}
impl<D: TransportDriver + 'static> TypedDriver for D {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn core::any::Any {
        self
    }
    fn into_any(self: Box<Self>) -> Box<dyn core::any::Any> {
        self
    }
}
type CloseClientFn = fn(&mut dyn TypedDriver, &[SessionId], DisconnectReason);

struct DriverSlot {
    generation: u32,
    is_client: bool,
    close_client: Option<CloseClientFn>,
    driver: Option<Box<dyn TypedDriver>>,
}
/// Multiplexes heterogeneous [`TransportDriver`] instances (e.g., Memory + WebTransport + Steam)
/// into one unified generational [`SessionId`] namespace with O(1) slot mount/unmount (ADR-0003).
#[derive(Default)]
pub struct TransportMux {
    identity: Option<MuxIdentity>,
    drivers: Vec<DriverSlot>,
    free_slots: Vec<usize>,
    active_driver_count: usize,
    routes: BTreeMap<u32, MuxRoute>,
    reverse: BTreeMap<(usize, SessionId), SessionId>,
    id_alloc: SessionIdAllocator,
    poll_cursor: usize,
    poll_scratch: Vec<TransportEvent>,
}

impl TransportMux {
    /// Creates an empty multiplexer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            identity: None,
            drivers: Vec::new(),
            free_slots: Vec::new(),
            active_driver_count: 0,
            routes: BTreeMap::new(),
            reverse: BTreeMap::new(),
            id_alloc: SessionIdAllocator::new(),
            poll_cursor: 0,
            poll_scratch: Vec::new(),
        }
    }

    /// Number of currently mounted drivers.
    #[must_use]
    pub const fn driver_count(&self) -> usize {
        self.active_driver_count
    }

    /// Mounts a driver in an O(1) generational slot and retains its concrete type for host access.
    pub fn mount<D: TransportDriver + 'static>(&mut self, driver: D) -> DriverKey<D> {
        let identity = self.identity.get_or_insert_with(MuxIdentity::new);
        let boxed: Box<dyn TypedDriver> = Box::new(driver);
        let (index, generation) = if let Some(slot_idx) = self.free_slots.pop()
            && let Some(slot) = self.drivers.get_mut(slot_idx)
        {
            slot.generation = slot.generation.wrapping_add(1).max(1);
            slot.is_client = false;
            slot.close_client = None;
            slot.driver = Some(boxed);
            (slot_idx, slot.generation)
        } else {
            let index = self.drivers.len();
            self.drivers.push(DriverSlot {
                generation: 1,
                is_client: false,
                close_client: None,
                driver: Some(boxed),
            });
            (index, 1)
        };
        self.active_driver_count = self.active_driver_count.saturating_add(1);
        DriverKey {
            #[cfg(target_has_atomic = "ptr")]
            mux: *identity,
            #[cfg(not(target_has_atomic = "ptr"))]
            mux: identity.clone(),
            index,
            generation,
            marker: core::marker::PhantomData,
        }
    }

    /// Mounts a single-session [`ClientTransport`] into this multiplexer via [`ClientAsDriver`],
    /// automatically registering its initial outbound route so pre-connect failures and early
    /// `unmount()` calls are never lost.
    pub fn mount_client<C: ClientTransport + 'static>(
        &mut self,
        client: C,
    ) -> DriverKey<ClientAsDriver<C>> {
        fn close_adapted_client<C: ClientTransport + 'static>(
            drv: &mut dyn TypedDriver,
            already_closed: &[SessionId],
            reason: DisconnectReason,
        ) {
            if let Some(adapted) = drv.as_any_mut().downcast_mut::<ClientAsDriver<C>>() {
                let current = adapted.session_id();
                if !already_closed.contains(&current) {
                    adapted.disconnect(current, reason);
                }
            }
        }
        let adapted = ClientAsDriver::new(client);
        let initial_local = adapted.session_id();
        let key = self.mount(adapted);
        if let Some(slot) = self.drivers.get_mut(key.index) {
            slot.is_client = true;
            slot.close_client = Some(close_adapted_client::<C>);
        }
        let _ = self.get_or_bind_route(key.index, key.generation, initial_local);
        key
    }

    /// Unmounts a previously mounted driver, disconnects every live, dialing, or accepted-but-
    /// unpublished session belonging to it, appends synthetic [`TransportEvent::Disconnected`]
    /// notifications to `disconnects`, and returns the concrete driver instance. Returns `None`
    /// for a foreign, stale, or wrong-type key.
    pub fn unmount<D: TransportDriver + 'static>(
        &mut self,
        key: DriverKey<D>,
        reason: DisconnectReason,
        disconnects: &mut Vec<TransportEvent>,
    ) -> Option<D> {
        if !self.owns_key(&key) {
            return None;
        }
        {
            let slot = self.drivers.get(key.index)?;
            if slot.generation != key.generation {
                return None;
            }
            let driver = slot.driver.as_deref()?;
            if !driver.as_any().is::<D>() {
                return None;
            }
        }
        let mut removed_sessions: Vec<(SessionId, SessionId)> = Vec::new();
        let range =
            (key.index, SessionId::new(0, 0))..=(key.index, SessionId::new(u32::MAX, u32::MAX));
        for (&(_, local_session), &mux_id) in self.reverse.range(range) {
            removed_sessions.push((local_session, mux_id));
        }
        let slot = self.drivers.get_mut(key.index)?;
        let mut boxed = slot.driver.take()?;
        let close_client = slot.close_client.take();
        let was_client = slot.is_client;
        slot.is_client = false;
        self.active_driver_count = self.active_driver_count.saturating_sub(1);
        self.free_slots.push(key.index);
        let mut closed_locals = Vec::with_capacity(removed_sessions.len());
        for (local_session, mux_id) in removed_sessions {
            self.reverse.remove(&(key.index, local_session));
            self.routes.remove(&mux_id.index);
            boxed.disconnect(local_session, reason);
            closed_locals.push(local_session);
            disconnects.push(TransportEvent::Disconnected {
                session: mux_id,
                reason,
            });
        }
        // Close any unpublished or reconnecting client generation without double-disconnecting an
        // already-routed session; for server drivers, close any accepted-but-unpublished sessions.
        if let Some(close_fn) = close_client {
            close_fn(boxed.as_mut(), &closed_locals, reason);
        } else if !was_client {
            boxed.close_all_sessions(reason);
        }
        boxed.into_any().downcast::<D>().ok().map(|d| *d)
    }

    fn owns_key<D>(&self, key: &DriverKey<D>) -> bool {
        self.identity
            .as_ref()
            .is_some_and(|id| id.matches(&key.mux))
    }

    fn slot_driver(&self, index: usize, generation: u32) -> Option<&dyn TypedDriver> {
        let slot = self.drivers.get(index)?;
        if slot.generation != generation {
            return None;
        }
        slot.driver.as_deref()
    }

    fn slot_driver_mut(&mut self, index: usize, generation: u32) -> Option<&mut dyn TypedDriver> {
        let slot = self.drivers.get_mut(index)?;
        if slot.generation != generation {
            return None;
        }
        slot.driver.as_deref_mut()
    }

    /// Resolves a handle issued by this mux.
    #[must_use]
    pub fn driver<D: 'static>(&self, key: DriverKey<D>) -> Option<&D> {
        if !self.owns_key(&key) {
            return None;
        }
        let driver = self.slot_driver(key.index, key.generation)?;
        driver.as_any().downcast_ref()
    }
    /// Mutably borrows a mounted driver without invalidating its routes.
    pub fn driver_mut<D: 'static>(&mut self, key: DriverKey<D>) -> Option<&mut D> {
        if !self.owns_key(&key) {
            return None;
        }
        let driver = self.slot_driver_mut(key.index, key.generation)?;
        driver.as_any_mut().downcast_mut()
    }
    /// Binds an outbound route before connection so an early disconnect reaches the host.
    /// Returns None for a foreign, stale, or wrong-type key.
    pub fn register_outbound_session_for<D: TransportDriver + 'static>(
        &mut self,
        key: DriverKey<D>,
        local_session: SessionId,
    ) -> Option<SessionId> {
        let index = key.index;
        let generation = key.generation;
        self.driver(key)?;
        Some(self.get_or_bind_route(index, generation, local_session))
    }

    /// Polls all mounted drivers in fair round-robin order so busy drivers never starve sibling
    /// drivers, translating driver-local session handles into mux `SessionId`s while preserving
    /// 0-byte control event progress even when `remaining.max_bytes == 0`.
    pub fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        let slot_count = self.drivers.len();
        if self.active_driver_count == 0 || slot_count == 0 {
            return PollOutcome::default();
        }
        let mut combined = PollOutcome::default();
        let mut tracker = PollBudgetTracker::new(budget);
        let mut scratch = core::mem::take(&mut self.poll_scratch);
        let start = self.poll_cursor % slot_count;
        let mut next_cursor: Option<usize> = None;

        // Always poll every active driver (even once `remaining.max_events == 0`) so internal
        // timers, sockets, keepalives, and `next_wakeup` deadlines keep advancing without false
        // `has_pending_work` spin-loops on idle drivers.
        for offset in 0..slot_count {
            let driver_idx = (start + offset) % slot_count;
            let Some(slot) = self.drivers.get_mut(driver_idx) else {
                continue;
            };
            let driver_generation = slot.generation;
            let is_client = slot.is_client;
            let Some(driver) = slot.driver.as_deref_mut() else {
                continue;
            };
            let remaining = tracker.remaining();
            scratch.clear();
            let mut outcome = driver.poll(now, &mut scratch, remaining);
            // Only report `blocked_event_min_bytes` when the blocked event strictly exceeds the
            // caller's full `budget.max_bytes` (not merely the shrunken per-driver remainder).
            outcome.blocked_event_min_bytes = outcome
                .blocked_event_min_bytes
                .filter(|&b| b > budget.max_bytes);
            if offset > 0 && outcome.has_pending_work && next_cursor.is_none() {
                next_cursor = Some(driver_idx);
            }
            combined.merge(outcome);

            for ev in scratch.drain(..) {
                match ev {
                    TransportEvent::Connected {
                        session,
                        peer_id,
                        capabilities,
                        limits,
                    } => {
                        let mux_id = self.get_or_bind_route(driver_idx, driver_generation, session);
                        tracker.record_emitted(0);
                        events.push(TransportEvent::Connected {
                            session: mux_id,
                            peer_id,
                            capabilities,
                            limits,
                        });
                    }
                    TransportEvent::PayloadLimitsChanged { session, limits } => {
                        if let Some(&mux_id) = self.reverse.get(&(driver_idx, session)) {
                            tracker.record_emitted(0);
                            events.push(TransportEvent::PayloadLimitsChanged {
                                session: mux_id,
                                limits,
                            });
                        }
                    }
                    TransportEvent::Message(mut msg) => {
                        if let Some(&mux_id) = self.reverse.get(&(driver_idx, msg.session)) {
                            tracker.record_emitted(msg.payload.len());
                            msg.session = mux_id;
                            events.push(TransportEvent::Message(msg));
                        }
                    }
                    TransportEvent::Disconnected { session, reason } => {
                        if let Some(mux_id) = self.reverse.remove(&(driver_idx, session)) {
                            self.routes.remove(&mux_id.index);
                            tracker.record_emitted(0);
                            events.push(TransportEvent::Disconnected {
                                session: mux_id,
                                reason,
                            });
                        } else if is_client {
                            // Pre-connect terminal disconnect on a reconnecting client attempt
                            // never had a bound route; allocate a fresh generational SessionId
                            // without inserting into `routes` so the host still observes failure.
                            let mux_id = self.id_alloc.alloc();
                            tracker.record_emitted(0);
                            events.push(TransportEvent::Disconnected {
                                session: mux_id,
                                reason,
                            });
                        }
                    }
                }
            }
        }

        self.poll_cursor = next_cursor.unwrap_or((start + 1) % slot_count);
        self.poll_scratch = scratch;
        combined
    }

    /// Routes an outbound message to the driver owning `session`.
    pub fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        let Some(&route) = self.routes.get(&session.index) else {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        };
        if route.mux_generation != session.generation {
            return Err(RejectedMessage {
                message,
                error: SendError::NotConnected,
            });
        }
        let Some(driver) = self.slot_driver_mut(route.driver_idx, route.driver_generation) else {
            return Err(RejectedMessage {
                message,
                error: SendError::Closed,
            });
        };
        driver.try_send(route.local_session, message, now)
    }

    /// Looks up dynamic payload limits for a muxed session.
    #[must_use]
    pub fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        let route = self.routes.get(&session.index)?;
        if route.mux_generation != session.generation {
            return None;
        }
        self.slot_driver(route.driver_idx, route.driver_generation)?
            .payload_limits(route.local_session)
    }

    /// Looks up transport capabilities for a muxed session.
    #[must_use]
    pub fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        let route = self.routes.get(&session.index)?;
        if route.mux_generation != session.generation {
            return None;
        }
        self.slot_driver(route.driver_idx, route.driver_generation)?
            .capabilities(route.local_session)
    }

    /// Looks up telemetry for a muxed session.
    #[must_use]
    pub fn telemetry(&self, session: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        let route = self.routes.get(&session.index)?;
        if route.mux_generation != session.generation {
            return None;
        }
        self.slot_driver(route.driver_idx, route.driver_generation)?
            .telemetry(route.local_session, now)
    }

    /// Flushes all mounted drivers.
    pub fn flush(&mut self, now: Timestamp) {
        for slot in &mut self.drivers {
            if let Some(d) = slot.driver.as_deref_mut() {
                d.flush(now);
            }
        }
    }

    /// Disconnects a muxed session.
    pub fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        if let Some(&route) = self.routes.get(&session.index)
            && route.mux_generation == session.generation
            && let Some(driver) = self.slot_driver_mut(route.driver_idx, route.driver_generation)
        {
            driver.disconnect(route.local_session, reason);
        }
    }

    fn get_or_bind_route(
        &mut self,
        driver_idx: usize,
        driver_generation: u32,
        local_session: SessionId,
    ) -> SessionId {
        if let Some(&existing) = self.reverse.get(&(driver_idx, local_session)) {
            return existing;
        }
        // Probe for an unused slot index so `u32` wraparound never overwrites an active session
        // and `generation` advances independently across index wraparound.
        let routes = &self.routes;
        let mux_id = self
            .id_alloc
            .alloc_unused(|idx| routes.contains_key(&idx))
            .unwrap_or_else(|| self.id_alloc.alloc());
        self.routes.insert(
            mux_id.index,
            MuxRoute {
                driver_idx,
                driver_generation,
                local_session,
                mux_generation: mux_id.generation,
            },
        );
        self.reverse.insert((driver_idx, local_session), mux_id);
        mux_id
    }
}

impl TransportDriver for TransportMux {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        TransportMux::poll(self, now, events, budget)
    }

    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        TransportMux::try_send(self, session, message, now)
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        TransportMux::capabilities(self, session)
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        TransportMux::payload_limits(self, session)
    }

    fn telemetry(&self, session: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        TransportMux::telemetry(self, session, now)
    }

    fn flush(&mut self, now: Timestamp) {
        TransportMux::flush(self, now);
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        TransportMux::disconnect(self, session, reason);
    }

    fn close_all_sessions(&mut self, reason: DisconnectReason) {
        for idx in 0..self.drivers.len() {
            let mut removed_sessions: Vec<(SessionId, SessionId)> = Vec::new();
            let range = (idx, SessionId::new(0, 0))..=(idx, SessionId::new(u32::MAX, u32::MAX));
            for (&(_, local_session), &mux_id) in self.reverse.range(range) {
                removed_sessions.push((local_session, mux_id));
            }
            let Some(slot) = self.drivers.get_mut(idx) else {
                continue;
            };
            let Some(boxed) = slot.driver.as_mut() else {
                continue;
            };
            let mut closed_locals = Vec::with_capacity(removed_sessions.len());
            for (local_session, mux_id) in removed_sessions {
                self.reverse.remove(&(idx, local_session));
                self.routes.remove(&mux_id.index);
                boxed.disconnect(local_session, reason);
                closed_locals.push(local_session);
            }
            if let Some(close_fn) = slot.close_client {
                close_fn(boxed.as_mut(), &closed_locals, reason);
            } else if !slot.is_client {
                boxed.close_all_sessions(reason);
            }
        }
    }
}
impl TransportDriver for Box<dyn TransportDriver> {
    fn poll(
        &mut self,
        now: Timestamp,
        events: &mut Vec<TransportEvent>,
        budget: PollBudget,
    ) -> PollOutcome {
        TransportDriver::poll(&mut **self, now, events, budget)
    }

    fn try_send(
        &mut self,
        session: SessionId,
        message: OutboundMessage,
        now: Timestamp,
    ) -> Result<(), RejectedMessage> {
        TransportDriver::try_send(&mut **self, session, message, now)
    }

    fn capabilities(&self, session: SessionId) -> Option<TransportCapabilities> {
        TransportDriver::capabilities(&**self, session)
    }

    fn payload_limits(&self, session: SessionId) -> Option<PayloadLimits> {
        TransportDriver::payload_limits(&**self, session)
    }

    fn telemetry(&self, session: SessionId, now: Timestamp) -> Option<TransportTelemetry> {
        TransportDriver::telemetry(&**self, session, now)
    }

    fn flush(&mut self, now: Timestamp) {
        TransportDriver::flush(&mut **self, now);
    }

    fn disconnect(&mut self, session: SessionId, reason: DisconnectReason) {
        TransportDriver::disconnect(&mut **self, session, reason);
    }

    fn close_all_sessions(&mut self, reason: DisconnectReason) {
        TransportDriver::close_all_sessions(&mut **self, reason);
    }
}

impl core::error::Error for SendError {}
pub use crate::memory_transport::{InMemoryClientDriver, InMemoryConnector, InMemoryServerDriver};
