//! Compact symmetric handshake & payload framing for Valve GameNetworkingSockets (ADR-0003).
//!
//! Handshake frames are re-exported directly from [`reelback_core::transport_framing::dual_limit`];
//! this module adds the 2-byte GNS data frame prefix (`[0x10, lane_byte]`).

use alloc::vec::Vec;

use reelback_core::Lane;
use reelback_core::transport_framing::dual_limit;

pub use dual_limit::{
    HandshakeRequest, HandshakeResponse, MAX_AUTH_PAYLOAD_BYTES as MAX_STEAM_TICKET_BYTES,
    MAX_REASON_BYTES as MAX_REJECT_REASON_BYTES, PROTOCOL_VERSION as GNS_PROTOCOL_VERSION,
    ProtocolError, decode_handshake_request, decode_handshake_response, encode_handshake_ok,
    encode_handshake_reject, encode_handshake_request,
};

/// Framing overhead (`[TAG_DATA, lane_byte]`) prepended to every GNS application message.
pub const GNS_DATA_FRAME_OVERHEAD: usize = 2;

const TAG_DATA: u8 = 0x10;

/// Encodes one application message prefixed with `[0x10 | lane_byte]`.
pub fn encode_data_frame(
    lane: Lane,
    payload: &[u8],
    max_payload: usize,
) -> Result<Vec<u8>, ProtocolError> {
    if payload.len() > max_payload {
        return Err(ProtocolError::PayloadTooLarge);
    }
    let mut out = Vec::with_capacity(2 + payload.len());
    out.push(TAG_DATA);
    out.push(lane as u8);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes one application message enforcing lane-specific payload ceilings.
pub fn decode_data_frame(
    raw: &[u8],
    max_unreliable_payload: usize,
    max_reliable_message: usize,
) -> Result<(Lane, &[u8]), ProtocolError> {
    let tag = *raw.first().ok_or(ProtocolError::MalformedFrame)?;
    if tag != TAG_DATA {
        return Err(ProtocolError::MalformedFrame);
    }
    let lane_byte = *raw.get(1).ok_or(ProtocolError::MalformedFrame)?;
    let lane = match lane_byte {
        0 => Lane::UnreliableFast,
        1 => Lane::ReliableBulk,
        2 => Lane::ReliableOrdered,
        _ => return Err(ProtocolError::MalformedFrame),
    };
    let payload = raw.get(2..).ok_or(ProtocolError::MalformedFrame)?;
    let limit = match lane {
        Lane::UnreliableFast => max_unreliable_payload,
        Lane::ReliableBulk | Lane::ReliableOrdered => max_reliable_message,
    };
    if payload.len() > limit {
        return Err(ProtocolError::PayloadTooLarge);
    }
    Ok((lane, payload))
}
