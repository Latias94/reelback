//! Wire discriminants and fixed frame sizes shared by encoders and dispatchers.

/// One MTU-bounded Mode B confirmation part on [`crate::Lane::UnreliableFast`].
pub const WIRE_TAG_CONFIRMATION_CUT: u8 = 0x43;
/// Structural epoch fence on [`crate::Lane::ReliableOrdered`].
pub const WIRE_TAG_SCOPE_EPOCH: u8 = 0x45;
/// Wire tag on `Lane::ReliableOrdered` carrying client readiness + 32-byte version-bound schema fingerprint.
pub const WIRE_TAG_CLIENT_IN_GAME: u8 = 0x47; // 'G'
/// Wire tag on `Lane::ReliableOrdered` confirming schema acceptance, followed by version, target buffer and future window (three bytes).
pub const WIRE_TAG_SERVER_IN_GAME_ACK: u8 = 0x48; // 'H'
/// Wire tag on `Lane::ReliableOrdered` carrying batched `Spawn` / `Despawn` commands.
pub const WIRE_TAG_SCOPE_LIFECYCLE: u8 = 0x4C; // 'L'
/// Wire tag on `Lane::ReliableOrdered` acknowledging applied `Spawn` / `Despawn` generations.
pub const WIRE_TAG_SCOPE_ACK: u8 = 0x4B; // 'K'
/// Wire tag on `Lane::UnreliableFast` wrapping [`crate::FastAckMessage`] (`InputAck`/`StateAck`/`BaselineMissing`).
pub const WIRE_TAG_FAST_ACK: u8 = 0x41; // 'A'
/// Wire tag on `Lane::UnreliableFast` carrying a sliding redundant bundle of recent unacknowledged
/// client inputs (auto-clamped to single input on `ReliableFallback` transports).
pub const WIRE_TAG_CLIENT_INPUT_BUNDLE: u8 = 0x4A; // 'J'
/// Wire tag on `Lane::UnreliableFast` carrying server Mode B `InputAck` (`contiguous_through`,
/// 64-bit selective bitmap, arrival-lead `clock_error_milli`, simulation tick and feedback sequence (u64 each)).
pub const WIRE_TAG_SERVER_INPUT_ACK: u8 = 0x4E; // 'N'
/// Replaceable state batch with piggybacked Mode B input feedback.
pub const WIRE_TAG_STATE_BATCH_WITH_INPUT_ACK: u8 = 0x55;
/// Wire tag on `Lane::UnreliableFast` carrying client clock ping timestamp (`u64` microseconds).
pub const WIRE_TAG_CLOCK_PING: u8 = 0x50; // 'P'
/// Wire tag on `Lane::UnreliableFast` carrying server clock pong `(client_sent_us, server_tick)`.
pub const WIRE_TAG_CLOCK_PONG: u8 = 0x51; // 'Q'
/// Wire tag on any [`crate::Lane`] carrying opaque host-application RPCs or `Lane::ReliableBulk`
/// checkpoints (`BARYXWLD v1`, join blobs) cleanly isolated from internal room protocol frames.
pub const WIRE_TAG_APP_MESSAGE: u8 = 0x58; // 'X'

/// Wire tag byte identifying a state batch. Bit 23 of each record selects an inline key.
pub const WIRE_TAG_STATE_BATCH_COMPACT: u8 = 0x54; // 'T'
/// Fixed byte header size of a packed state batch:
/// `[tag: u8 (1), record_count: u8 (1), batch_id: u32 (4), tick: u64 (8)] = 14 bytes`.
pub const STATE_BATCH_HEADER_BYTES: usize = 14;
/// Minimum per-record prefix size inside a compact `SessionEntitySlot` state batch (`0x54`):
/// `[hdr24: 3B | schema_idx: 1B+ | record_rev: 1B+ | payload_len: 1B+] = 6 bytes` (7–8 bytes typical
/// for steady-state residual deltas with `rev_diff`).
pub const COMPACT_STATE_RECORD_MIN_PREFIX_BYTES: usize = 6;
/// Includes the 20-byte inline entity key and spawn generation.
pub const COMPACT_STATE_RECORD_MAX_PREFIX_BYTES: usize = 48;
/// Maximum encoded payload length for a single component record inside a fast state datagram.
pub const MAX_SINGLE_RECORD_BYTES: usize = 1200;

/// Version, reserved flags, transfer ID, payload length, byte offset and body length.
pub const BULK_CHUNK_HEADER_BYTES: usize = 18;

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
/// Mode A low-frequency frame clock and round-trip echo on the fast lane.
pub const WIRE_TAG_ARENA_CLOCK_SYNC: u8 = 0x65;
/// Mode A bounded online desync bisection probe requesting remote cumulative prefixes (and
/// optional per-stage digests for a finalized single-tick query) on the fast lane.
pub const WIRE_TAG_ARENA_DESYNC_PROBE: u8 = 0x66;
/// Mode A bounded online desync bisection reply carrying matching-basis cumulative prefixes
/// and optional per-stage digests on the fast lane.
pub const WIRE_TAG_ARENA_DESYNC_REPLY: u8 = 0x67;

/// Causally fenced gameplay message on `Lane::ReliableOrderedGameplay`.
pub const WIRE_TAG_GAMEPLAY_EVENT: u8 = 0x59;
/// Cumulative component structural acknowledgment.
pub const WIRE_TAG_COMPONENT_ACK: u8 = 0x5a;
/// Scoped component edit carrying its minimum valid state revision.
pub const WIRE_TAG_COMPONENT_EDIT: u8 = 0x5b;
