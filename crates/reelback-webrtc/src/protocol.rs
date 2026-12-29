//! Symmetric WebRTC DataChannel lane labels and ordered-lane handshake framing (ADR-0003).
//!
//! Handshake frames are delegated to [`reelback_core::transport_framing::dual_limit`]; this module
//! adds SCTP DataChannel labels and the ordered-channel application frame (`0x10`).

use reelback_core::Lane;
use reelback_core::transport_framing::dual_limit;

pub use dual_limit::{
    HandshakeRequest, HandshakeResponse, MAX_AUTH_PAYLOAD_BYTES,
    PROTOCOL_VERSION as WEBRTC_PROTOCOL_VERSION, ProtocolError, encode_handshake_ok,
    encode_handshake_reject, encode_handshake_request,
};

/// Maximum permitted SDP offer/answer string byte length (`64 KiB`).
pub const MAX_SDP_BYTES: usize = 64 * 1024;

/// SCTP DataChannel label mapped to `Lane::UnreliableFast` (`ordered=false, maxRetransmits=0`).
pub const LABEL_FAST: &str = "rb-fast";
/// SCTP DataChannel label mapped to `Lane::ReliableBulk` (`ordered=false, reliable`).
pub const LABEL_BULK: &str = "rb-bulk";
/// SCTP DataChannel label mapped to `Lane::ReliableOrdered` (`ordered=true, reliable`).
pub const LABEL_ORDERED: &str = "rb-ordered";

/// Channel for UnreliableLatest messages.
pub const LABEL_LATEST: &str = "rb-latest";
/// Channel for ReliableUnordered messages.
pub const LABEL_UNORDERED: &str = "rb-unordered";
/// Channel for ReliableOrderedGameplay messages.
pub const LABEL_GAMEPLAY: &str = "rb-gameplay";
const TAG_ORDERED_DATA: u8 = 0x10;

/// Maps a Reelback semantic [`Lane`] to its canonical SCTP DataChannel label.
#[must_use]
pub const fn lane_label(lane: Lane) -> &'static str {
    match lane {
        Lane::UnreliableLatest => LABEL_LATEST,
        Lane::ReliableUnordered => LABEL_UNORDERED,
        Lane::ReliableOrderedGameplay => LABEL_GAMEPLAY,
        Lane::UnreliableFast => LABEL_FAST,
        Lane::ReliableBulk => LABEL_BULK,
        Lane::ReliableOrdered => LABEL_ORDERED,
    }
}

/// Resolves an SCTP DataChannel label back to its Reelback semantic [`Lane`].
#[must_use]
pub fn lane_from_label(label: &str) -> Option<Lane> {
    match label {
        LABEL_LATEST => Some(Lane::UnreliableLatest),
        LABEL_UNORDERED => Some(Lane::ReliableUnordered),
        LABEL_GAMEPLAY => Some(Lane::ReliableOrderedGameplay),
        LABEL_FAST => Some(Lane::UnreliableFast),
        LABEL_BULK => Some(Lane::ReliableBulk),
        LABEL_ORDERED => Some(Lane::ReliableOrdered),
        _ => None,
    }
}

/// Decoded frame received on `"rb-ordered"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrderedFrame<'a> {
    /// Client handshake request (only valid during server-side `Handshaking`).
    HandshakeReq(HandshakeRequest),
    /// Server handshake response (only valid during client-side `Handshaking`).
    HandshakeResp(HandshakeResponse),
    /// Ordered payload. Clients defer delivery until handshake acceptance.
    AppData(&'a [u8]),
}

/// Encodes an application payload frame on `"rb-ordered"`.
pub fn encode_ordered_data(payload: &[u8], max_payload: usize) -> Result<Vec<u8>, ProtocolError> {
    if payload.len() > max_payload {
        return Err(ProtocolError::PayloadTooLarge);
    }
    let mut out = Vec::with_capacity(1 + payload.len());
    out.push(TAG_ORDERED_DATA);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes a raw message arrived on `"rb-ordered"`.
pub fn decode_ordered_frame(
    raw: &[u8],
    max_reliable_message: usize,
) -> Result<OrderedFrame<'_>, ProtocolError> {
    let (&tag, rest) = raw.split_first().ok_or(ProtocolError::MalformedFrame)?;
    match tag {
        dual_limit::TAG_HANDSHAKE_REQ => Ok(OrderedFrame::HandshakeReq(
            dual_limit::decode_handshake_request(raw)?,
        )),
        dual_limit::TAG_HANDSHAKE_OK | dual_limit::TAG_HANDSHAKE_REJECT => Ok(
            OrderedFrame::HandshakeResp(dual_limit::decode_handshake_response(raw)?),
        ),
        TAG_ORDERED_DATA => {
            if rest.len() > max_reliable_message {
                return Err(ProtocolError::PayloadTooLarge);
            }
            Ok(OrderedFrame::AppData(rest))
        }
        _ => Err(ProtocolError::MalformedFrame),
    }
}
