//! Binary WebSocket six-lane message framing protocol (ADR-0003).
//!
//! Handshake frames reuse [`reelback_core::transport_framing::dual_limit`]; this module adds the
//! WebSocket semantic-lane data frame (`0x10`).

use reelback_core::Lane;
use reelback_core::transport_framing::dual_limit;

pub use dual_limit::{
    HandshakeRequest, HandshakeResponse, MAX_AUTH_PAYLOAD_BYTES,
    PROTOCOL_VERSION as WS_PROTOCOL_VERSION, ProtocolError,
    TAG_HANDSHAKE_OK as WS_TAG_HANDSHAKE_OK, TAG_HANDSHAKE_REJECT as WS_TAG_HANDSHAKE_REJECT,
    TAG_HANDSHAKE_REQ as WS_TAG_HANDSHAKE_REQ, decode_handshake_request, decode_handshake_response,
    encode_handshake_ok, encode_handshake_reject, encode_handshake_request,
};

/// Frame tag: application semantic-lane payload.
pub const WS_TAG_DATA: u8 = 0x10;

/// Data frame flag bit 0: payload is a replaceable state snapshot.
pub const WS_DATA_FLAG_REPLACEABLE_SNAPSHOT: u8 = 0x01;

/// Decoded semantic data frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedDataFrame<'a> {
    /// Semantic lane carried by this WebSocket binary message.
    pub lane: Lane,
    /// Raw application payload slice.
    pub payload: &'a [u8],
}

/// Encodes a semantic lane application payload into a binary WebSocket frame.
pub fn encode_data_frame(
    lane: Lane,
    payload: &[u8],
    max_payload: usize,
) -> Result<Vec<u8>, ProtocolError> {
    if payload.len() > max_payload {
        return Err(ProtocolError::PayloadTooLarge);
    }
    let flags = if lane.is_replaceable() {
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
/// lane-specific ceiling for unreliable or reliable traffic.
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
    let lane = Lane::from_u8(lane_byte).ok_or(ProtocolError::MalformedFrame)?;
    if flags != u8::from(lane.is_replaceable()) {
        return Err(ProtocolError::MalformedFrame);
    }
    let payload = raw.get(3..).ok_or(ProtocolError::MalformedFrame)?;
    let lane_limit = match lane {
        Lane::UnreliableFast | Lane::UnreliableLatest => max_unreliable_payload,
        _ => max_reliable_message,
    };
    if payload.len() > lane_limit {
        return Err(ProtocolError::PayloadTooLarge);
    }
    Ok(DecodedDataFrame { lane, payload })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lane_byte_and_snapshot_flag_must_agree() -> Result<(), ProtocolError> {
        for lane in Lane::ALL {
            let wire = encode_data_frame(lane, b"abc", 3)?;
            assert_eq!(
                decode_data_frame(&wire, 3, 3)?,
                DecodedDataFrame {
                    lane,
                    payload: b"abc"
                }
            );
            let invalid = [WS_TAG_DATA, lane as u8, u8::from(!lane.is_replaceable())];
            assert_eq!(
                decode_data_frame(&invalid, 3, 3),
                Err(ProtocolError::MalformedFrame)
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_lane_is_malformed() {
        assert_eq!(
            decode_data_frame(&[WS_TAG_DATA, 6, 0], 32, 32),
            Err(ProtocolError::MalformedFrame)
        );
    }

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

        let frame = encode_data_frame(Lane::UnreliableLatest, &[0xAB; 800], 1200).ok();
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
