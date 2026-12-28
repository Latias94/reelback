//! Binary WebSocket three-lane message framing protocol (ADR-0003).
//!
//! Handshake frames reuse [`reelback_core::transport_framing::dual_limit`]; this module adds the
//! WebSocket semantic-lane data frame (`0x10`).

use std::fmt;

use reelback_core::Lane;
use reelback_core::transport_framing::dual_limit;

pub use dual_limit::{
    HandshakeRequest, HandshakeResponse, MAX_AUTH_PAYLOAD_BYTES,
    PROTOCOL_VERSION as WS_PROTOCOL_VERSION, TAG_HANDSHAKE_OK as WS_TAG_HANDSHAKE_OK,
    TAG_HANDSHAKE_REJECT as WS_TAG_HANDSHAKE_REJECT, TAG_HANDSHAKE_REQ as WS_TAG_HANDSHAKE_REQ,
    encode_handshake_ok, encode_handshake_reject,
};

/// Frame tag: application semantic-lane payload.
pub const WS_TAG_DATA: u8 = 0x10;

/// Data frame flag bit 0: payload is a replaceable state snapshot.
pub const WS_DATA_FLAG_REPLACEABLE_SNAPSHOT: u8 = 0x01;

/// WebSocket binary framing error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    /// Frame was empty, truncated, or structurally invalid.
    MalformedFrame,
    /// Payload exceeded the configured lane limit.
    PayloadTooLarge,
    /// Protocol version did not match [`WS_PROTOCOL_VERSION`].
    UnsupportedVersion(u16),
    /// Encoded lane identifier was not one of `0..=2`.
    InvalidLane(u8),
}

impl From<dual_limit::ProtocolError> for ProtocolError {
    fn from(err: dual_limit::ProtocolError) -> Self {
        match err {
            dual_limit::ProtocolError::MalformedFrame => Self::MalformedFrame,
            dual_limit::ProtocolError::PayloadTooLarge => Self::PayloadTooLarge,
            dual_limit::ProtocolError::UnsupportedVersion(v) => Self::UnsupportedVersion(v),
        }
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedFrame => f.write_str("malformed WebSocket frame"),
            Self::PayloadTooLarge => f.write_str("WebSocket payload exceeded configured limit"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported WS protocol version {v}"),
            Self::InvalidLane(l) => write!(f, "invalid semantic lane byte {l}"),
        }
    }
}

impl std::error::Error for ProtocolError {}

/// Decoded semantic data frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedDataFrame<'a> {
    /// Semantic lane carried by this WebSocket binary message.
    pub lane: Lane,
    /// Whether the sender tagged this message as a replaceable state snapshot.
    pub is_replaceable_snapshot: bool,
    /// Raw application payload slice.
    pub payload: &'a [u8],
}

/// Encodes a client handshake request binary WebSocket frame carrying symmetric receive ceilings.
pub fn encode_handshake_request(
    max_reliable_message: u32,
    max_unreliable_payload: u32,
    auth_payload: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    dual_limit::encode_handshake_request(max_reliable_message, max_unreliable_payload, auth_payload)
        .map_err(Into::into)
}

/// Decodes a client handshake request from a binary WebSocket message.
pub fn decode_handshake_request(raw: &[u8]) -> Result<HandshakeRequest, ProtocolError> {
    dual_limit::decode_handshake_request(raw).map_err(Into::into)
}

/// Decodes a server handshake response from a binary WebSocket message.
pub fn decode_handshake_response(raw: &[u8]) -> Result<HandshakeResponse, ProtocolError> {
    dual_limit::decode_handshake_response(raw).map_err(Into::into)
}

/// Encodes a semantic lane application payload into a binary WebSocket frame.
pub fn encode_data_frame(
    lane: Lane,
    is_replaceable_snapshot: bool,
    payload: &[u8],
    max_payload: usize,
) -> Result<Vec<u8>, ProtocolError> {
    if payload.len() > max_payload {
        return Err(ProtocolError::PayloadTooLarge);
    }
    let flags = if is_replaceable_snapshot {
        WS_DATA_FLAG_REPLACEABLE_SNAPSHOT
    } else {
        0
    };
    let mut out = Vec::with_capacity(3 + payload.len());
    out.push(WS_TAG_DATA);
    out.push(lane as u8);
    out.push(flags);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes a semantic lane application payload from a binary WebSocket message, enforcing the
/// lane-specific ceiling (`max_unreliable_payload` for Lane 0 vs `max_reliable_message` for Lanes 1/2).
pub fn decode_data_frame(
    raw: &[u8],
    max_unreliable_payload: usize,
    max_reliable_message: usize,
) -> Result<DecodedDataFrame<'_>, ProtocolError> {
    let tag = *raw.first().ok_or(ProtocolError::MalformedFrame)?;
    if tag != WS_TAG_DATA {
        return Err(ProtocolError::MalformedFrame);
    }
    let lane_byte = *raw.get(1).ok_or(ProtocolError::MalformedFrame)?;
    let flags = *raw.get(2).ok_or(ProtocolError::MalformedFrame)?;
    let lane = match lane_byte {
        0 => Lane::UnreliableFast,
        1 => Lane::ReliableBulk,
        2 => Lane::ReliableOrdered,
        other => return Err(ProtocolError::InvalidLane(other)),
    };
    if (flags & !WS_DATA_FLAG_REPLACEABLE_SNAPSHOT) != 0 {
        return Err(ProtocolError::MalformedFrame);
    }
    let payload = raw.get(3..).ok_or(ProtocolError::MalformedFrame)?;
    let lane_limit = match lane {
        Lane::UnreliableFast => max_unreliable_payload,
        Lane::ReliableBulk | Lane::ReliableOrdered => max_reliable_message,
    };
    if payload.len() > lane_limit {
        return Err(ProtocolError::PayloadTooLarge);
    }
    Ok(DecodedDataFrame {
        lane,
        is_replaceable_snapshot: (flags & WS_DATA_FLAG_REPLACEABLE_SNAPSHOT) != 0,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_and_data_roundtrip() {
        let req = encode_handshake_request(128 * 1024, 1200, b"jwt-123").ok();
        assert!(req.is_some());
        let decoded = req
            .as_deref()
            .and_then(|b| decode_handshake_request(b).ok());
        assert_eq!(
            decoded,
            Some(HandshakeRequest {
                version: WS_PROTOCOL_VERSION,
                max_reliable_message: 128 * 1024,
                max_unreliable_payload: 1200,
                auth_payload: b"jwt-123".to_vec(),
            })
        );

        let ok = encode_handshake_ok(128 * 1024, 1200);
        assert_eq!(
            decode_handshake_response(&ok),
            Ok(HandshakeResponse::Accepted {
                version: WS_PROTOCOL_VERSION,
                max_reliable_message: 128 * 1024,
                max_unreliable_payload: 1200,
            })
        );

        let rej = encode_handshake_reject(401, "expired");
        assert_eq!(
            decode_handshake_response(&rej),
            Ok(HandshakeResponse::Rejected {
                reason_code: 401,
                reason: "expired".to_owned(),
            })
        );

        let frame = encode_data_frame(Lane::UnreliableFast, true, &[0xAB; 800], 1200).ok();
        let dec = frame
            .as_deref()
            .and_then(|f| decode_data_frame(f, 1200, 512).ok());
        assert!(dec.is_some());
        assert_eq!(dec.as_ref().map(|d| d.payload.len()), Some(800));
    }

    #[test]
    fn rejection_reason_boundaries() -> Result<(), ProtocolError> {
        let decode = decode_handshake_response;
        for length in [0, 1, 256, 257] {
            let mut frame = encode_handshake_reject(403, "");
            frame.extend(std::iter::repeat_n(b'x', length));
            assert_eq!(decode(&frame).is_ok(), length <= 256);
        }
        let prefix = "x".repeat(255);
        let text = format!("{prefix}\u{e9}");
        let frame = encode_handshake_reject(403, &text);
        assert_eq!(
            decode(&frame)?,
            HandshakeResponse::Rejected {
                reason_code: 403,
                reason: prefix
            }
        );
        Ok(())
    }
}
