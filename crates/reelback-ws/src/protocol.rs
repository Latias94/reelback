//! Binary WebSocket three-lane message framing protocol (ADR-0003).
//!
//! Every RFC 6455 binary WebSocket message carries exactly one framed Reelback packet:
//! - `0x01`: Client -> Server handshake
//!   (`[0x01 | u16_be version | u32_be max_reliable | u32_be max_unreliable | auth_payload...]`)
//! - `0x02`: Server -> Client handshake accepted
//!   (`[0x02 | u16_be version | u32_be negotiated_max_reliable | u32_be negotiated_max_unreliable]`)
//! - `0x03`: Server -> Client handshake rejected (`[0x03 | u16_be reason_code | utf8_reason...]`)
//! - `0x10`: Application data (`[0x10 | u8 lane | u8 flags | payload...]`)

use std::fmt;

use reelback_core::Lane;

/// Current Reelback WebSocket framing protocol version.
pub const WS_PROTOCOL_VERSION: u16 = 1;

/// Frame tag: client -> server handshake.
pub const WS_TAG_HANDSHAKE_REQ: u8 = 0x01;
/// Frame tag: server -> client handshake accepted.
pub const WS_TAG_HANDSHAKE_OK: u8 = 0x02;
/// Frame tag: server -> client handshake rejected.
pub const WS_TAG_HANDSHAKE_REJECT: u8 = 0x03;
/// Frame tag: application semantic-lane payload.
pub const WS_TAG_DATA: u8 = 0x10;

/// Data frame flag bit 0: payload is a replaceable state snapshot.
pub const WS_DATA_FLAG_REPLACEABLE_SNAPSHOT: u8 = 0x01;

/// Maximum permitted auth handshake payload length (`16 KiB`).
pub const MAX_AUTH_PAYLOAD_BYTES: usize = 16 * 1024;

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

/// Decoded client handshake request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeRequest {
    /// Protocol version (`1`).
    pub version: u16,
    /// Client's maximum accepted reliable message byte length (`Lane::ReliableBulk`/`Ordered`).
    pub max_reliable_message: u32,
    /// Client's maximum accepted fast-lane message byte length (`Lane::UnreliableFast`).
    pub max_unreliable_payload: u32,
    /// Opaque auth token passed to `AuthHook::authenticate`.
    pub auth_payload: Vec<u8>,
}

/// Decoded server handshake response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeResponse {
    /// Server accepted the connection and negotiated symmetric lane ceilings.
    Accepted {
        /// Negotiated protocol version.
        version: u16,
        /// Negotiated maximum reliable message byte length.
        max_reliable_message: u32,
        /// Negotiated maximum fast-lane payload byte length.
        max_unreliable_payload: u32,
    },
    /// Server rejected authentication.
    Rejected {
        /// Game-specific rejection status code from `AuthHook`.
        reason_code: u16,
        /// Optional UTF-8 diagnostic.
        reason: String,
    },
}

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
    if max_reliable_message == 0 || max_unreliable_payload == 0 {
        return Err(ProtocolError::MalformedFrame);
    }
    if auth_payload.len() > MAX_AUTH_PAYLOAD_BYTES {
        return Err(ProtocolError::PayloadTooLarge);
    }
    let mut out = Vec::with_capacity(11 + auth_payload.len());
    out.push(WS_TAG_HANDSHAKE_REQ);
    out.extend_from_slice(&WS_PROTOCOL_VERSION.to_be_bytes());
    out.extend_from_slice(&max_reliable_message.to_be_bytes());
    out.extend_from_slice(&max_unreliable_payload.to_be_bytes());
    out.extend_from_slice(auth_payload);
    Ok(out)
}

/// Decodes a client handshake request from a binary WebSocket message.
pub fn decode_handshake_request(raw: &[u8]) -> Result<HandshakeRequest, ProtocolError> {
    let Some((&tag, rest)) = raw.split_first() else {
        return Err(ProtocolError::MalformedFrame);
    };
    if tag != WS_TAG_HANDSHAKE_REQ {
        return Err(ProtocolError::MalformedFrame);
    }
    let ver_arr: [u8; 2] = rest
        .get(0..2)
        .and_then(|s| s.try_into().ok())
        .ok_or(ProtocolError::MalformedFrame)?;
    let ver = u16::from_be_bytes(ver_arr);
    if ver != WS_PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion(ver));
    }
    let max_rel_arr: [u8; 4] = rest
        .get(2..6)
        .and_then(|s| s.try_into().ok())
        .ok_or(ProtocolError::MalformedFrame)?;
    let max_reliable_message = u32::from_be_bytes(max_rel_arr);
    let max_unrel_arr: [u8; 4] = rest
        .get(6..10)
        .and_then(|s| s.try_into().ok())
        .ok_or(ProtocolError::MalformedFrame)?;
    let max_unreliable_payload = u32::from_be_bytes(max_unrel_arr);
    if max_reliable_message == 0 || max_unreliable_payload == 0 {
        return Err(ProtocolError::MalformedFrame);
    }
    let auth = rest.get(10..).ok_or(ProtocolError::MalformedFrame)?;
    if auth.len() > MAX_AUTH_PAYLOAD_BYTES {
        return Err(ProtocolError::PayloadTooLarge);
    }
    Ok(HandshakeRequest {
        version: ver,
        max_reliable_message,
        max_unreliable_payload,
        auth_payload: auth.to_vec(),
    })
}

/// Encodes a server handshake acceptance binary WebSocket frame.
#[must_use]
pub fn encode_handshake_ok(max_reliable_message: u32, max_unreliable_payload: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(11);
    out.push(WS_TAG_HANDSHAKE_OK);
    out.extend_from_slice(&WS_PROTOCOL_VERSION.to_be_bytes());
    out.extend_from_slice(&max_reliable_message.to_be_bytes());
    out.extend_from_slice(&max_unreliable_payload.to_be_bytes());
    out
}

const MAX_REASON_BYTES: usize = 256;

/// Encodes a server handshake rejection binary WebSocket frame.
#[must_use]
pub fn encode_handshake_reject(reason_code: u16, reason: &str) -> Vec<u8> {
    let mut end = reason.len().min(MAX_REASON_BYTES);
    while end > 0 && !reason.is_char_boundary(end) {
        end -= 1;
    }
    let truncated = reason.as_bytes().get(..end).unwrap_or(b"");
    let mut out = Vec::with_capacity(3 + truncated.len());
    out.push(WS_TAG_HANDSHAKE_REJECT);
    out.extend_from_slice(&reason_code.to_be_bytes());
    out.extend_from_slice(truncated);
    out
}

/// Decodes a server handshake response from a binary WebSocket message.
pub fn decode_handshake_response(raw: &[u8]) -> Result<HandshakeResponse, ProtocolError> {
    let Some((&tag, rest)) = raw.split_first() else {
        return Err(ProtocolError::MalformedFrame);
    };
    match tag {
        WS_TAG_HANDSHAKE_OK => {
            if rest.len() != 10 {
                return Err(ProtocolError::MalformedFrame);
            }
            let ver_arr: [u8; 2] = rest
                .get(0..2)
                .and_then(|s| s.try_into().ok())
                .ok_or(ProtocolError::MalformedFrame)?;
            let ver = u16::from_be_bytes(ver_arr);
            if ver != WS_PROTOCOL_VERSION {
                return Err(ProtocolError::UnsupportedVersion(ver));
            }
            let max_rel_arr: [u8; 4] = rest
                .get(2..6)
                .and_then(|s| s.try_into().ok())
                .ok_or(ProtocolError::MalformedFrame)?;
            let max_rel = u32::from_be_bytes(max_rel_arr);
            let max_unrel_arr: [u8; 4] = rest
                .get(6..10)
                .and_then(|s| s.try_into().ok())
                .ok_or(ProtocolError::MalformedFrame)?;
            let max_unrel = u32::from_be_bytes(max_unrel_arr);
            if max_rel == 0 || max_unrel == 0 {
                return Err(ProtocolError::MalformedFrame);
            }
            Ok(HandshakeResponse::Accepted {
                version: ver,
                max_reliable_message: max_rel,
                max_unreliable_payload: max_unrel,
            })
        }
        WS_TAG_HANDSHAKE_REJECT => {
            let code_arr: [u8; 2] = rest
                .get(0..2)
                .and_then(|s| s.try_into().ok())
                .ok_or(ProtocolError::MalformedFrame)?;
            let reason_code = u16::from_be_bytes(code_arr);
            let reason_slice = rest.get(2..).ok_or(ProtocolError::MalformedFrame)?;
            if reason_slice.len() > MAX_REASON_BYTES {
                return Err(ProtocolError::MalformedFrame);
            }
            let reason = std::str::from_utf8(reason_slice)
                .map_err(|_| ProtocolError::MalformedFrame)?
                .to_owned();
            Ok(HandshakeResponse::Rejected {
                reason_code,
                reason,
            })
        }
        _ => Err(ProtocolError::MalformedFrame),
    }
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
    // Reject unknown reserved flag bits.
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

        // Fast lane may exceed `max_reliable_message` when `max_unreliable_payload > max_reliable_message`.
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
