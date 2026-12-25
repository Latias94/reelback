//! Compact symmetric handshake & payload framing for Valve GameNetworkingSockets (ADR-0003).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use reelback_core::Lane;

/// Current Reelback GNS framing version.
pub const GNS_PROTOCOL_VERSION: u16 = 1;

/// Maximum permitted Steam Auth Session Ticket / opaque auth payload length (`16 KiB`).
pub const MAX_STEAM_TICKET_BYTES: usize = 16 * 1024;

/// Framing overhead (`[TAG_DATA, lane_byte]`) prepended to every GNS application message.
pub const GNS_DATA_FRAME_OVERHEAD: usize = 2;

/// Maximum UTF-8 rejection reason length placed on the wire (`256` bytes).
pub const MAX_REJECT_REASON_BYTES: usize = 256;

const TAG_HANDSHAKE_REQ: u8 = 0x01;
const TAG_HANDSHAKE_OK: u8 = 0x02;
const TAG_HANDSHAKE_REJECT: u8 = 0x03;
const TAG_DATA: u8 = 0x10;

/// GNS wire framing error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    /// Truncated or invalid frame header/tag.
    MalformedFrame,
    /// Payload exceeded lane limit.
    PayloadTooLarge,
    /// Unsupported protocol version.
    UnsupportedVersion(u16),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedFrame => f.write_str("malformed GNS frame"),
            Self::PayloadTooLarge => f.write_str("GNS payload exceeded lane ceiling"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported GNS protocol version {v}"),
        }
    }
}

/// Decoded client handshake carrying symmetric limits and Steam Auth Session Ticket bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeRequest {
    /// Protocol version (`1`).
    pub version: u16,
    /// Client maximum reliable message ceiling (`Lane::ReliableBulk`/`Ordered`).
    pub max_reliable_message: u32,
    /// Client maximum unreliable datagram ceiling (`Lane::UnreliableFast`).
    pub max_unreliable_payload: u32,
    /// Opaque Steam Auth Session Ticket or custom auth bytes for `AuthHook`.
    pub auth_payload: Vec<u8>,
}

/// Decoded server handshake response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeResponse {
    /// Accepted with negotiated symmetric ceilings.
    Accepted {
        /// Protocol version (`1`).
        version: u16,
        /// Negotiated maximum reliable message ceiling.
        max_reliable_message: u32,
        /// Negotiated maximum unreliable payload ceiling.
        max_unreliable_payload: u32,
    },
    /// Rejected by `AuthHook` (e.g. invalid/revoked Steam ticket).
    Rejected {
        /// Rejection status code.
        reason_code: u16,
        /// Optional diagnostic string.
        reason: String,
    },
}

/// Encodes a client handshake frame sent on GNS Lane 0 (`Lane::ReliableOrdered`).
pub fn encode_handshake_request(
    max_reliable_message: u32,
    max_unreliable_payload: u32,
    auth_payload: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    if max_reliable_message == 0 || max_unreliable_payload == 0 {
        return Err(ProtocolError::MalformedFrame);
    }
    if auth_payload.len() > MAX_STEAM_TICKET_BYTES {
        return Err(ProtocolError::PayloadTooLarge);
    }
    let mut out = Vec::with_capacity(11 + auth_payload.len());
    out.push(TAG_HANDSHAKE_REQ);
    out.extend_from_slice(&GNS_PROTOCOL_VERSION.to_be_bytes());
    out.extend_from_slice(&max_reliable_message.to_be_bytes());
    out.extend_from_slice(&max_unreliable_payload.to_be_bytes());
    out.extend_from_slice(auth_payload);
    Ok(out)
}

/// Decodes a client handshake frame.
pub fn decode_handshake_request(raw: &[u8]) -> Result<HandshakeRequest, ProtocolError> {
    let (&tag, rest) = raw.split_first().ok_or(ProtocolError::MalformedFrame)?;
    if tag != TAG_HANDSHAKE_REQ {
        return Err(ProtocolError::MalformedFrame);
    }
    let ver = u16::from_be_bytes(
        rest.get(0..2)
            .and_then(|s| s.try_into().ok())
            .ok_or(ProtocolError::MalformedFrame)?,
    );
    if ver != GNS_PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion(ver));
    }
    let max_reliable_message = u32::from_be_bytes(
        rest.get(2..6)
            .and_then(|s| s.try_into().ok())
            .ok_or(ProtocolError::MalformedFrame)?,
    );
    let max_unreliable_payload = u32::from_be_bytes(
        rest.get(6..10)
            .and_then(|s| s.try_into().ok())
            .ok_or(ProtocolError::MalformedFrame)?,
    );
    if max_reliable_message == 0 || max_unreliable_payload == 0 {
        return Err(ProtocolError::MalformedFrame);
    }
    let auth = rest.get(10..).ok_or(ProtocolError::MalformedFrame)?;
    if auth.len() > MAX_STEAM_TICKET_BYTES {
        return Err(ProtocolError::PayloadTooLarge);
    }
    Ok(HandshakeRequest {
        version: ver,
        max_reliable_message,
        max_unreliable_payload,
        auth_payload: auth.to_vec(),
    })
}

/// Encodes a server handshake acceptance frame.
#[must_use]
pub fn encode_handshake_ok(max_reliable_message: u32, max_unreliable_payload: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(11);
    out.push(TAG_HANDSHAKE_OK);
    out.extend_from_slice(&GNS_PROTOCOL_VERSION.to_be_bytes());
    out.extend_from_slice(&max_reliable_message.to_be_bytes());
    out.extend_from_slice(&max_unreliable_payload.to_be_bytes());
    out
}

/// Encodes a server handshake rejection frame.
#[must_use]
pub fn encode_handshake_reject(reason_code: u16, reason: &str) -> Vec<u8> {
    let mut end = reason.len().min(MAX_REJECT_REASON_BYTES);
    while end > 0 && !reason.is_char_boundary(end) {
        end -= 1;
    }
    let truncated = reason.as_bytes().get(..end).unwrap_or(b"");
    let mut out = Vec::with_capacity(3 + truncated.len());
    out.push(TAG_HANDSHAKE_REJECT);
    out.extend_from_slice(&reason_code.to_be_bytes());
    out.extend_from_slice(truncated);
    out
}

/// Decodes a server handshake response frame.
pub fn decode_handshake_response(raw: &[u8]) -> Result<HandshakeResponse, ProtocolError> {
    let (&tag, rest) = raw.split_first().ok_or(ProtocolError::MalformedFrame)?;
    match tag {
        TAG_HANDSHAKE_OK => {
            if rest.len() != 10 {
                return Err(ProtocolError::MalformedFrame);
            }
            let ver = u16::from_be_bytes(
                rest.get(0..2)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(ProtocolError::MalformedFrame)?,
            );
            if ver != GNS_PROTOCOL_VERSION {
                return Err(ProtocolError::UnsupportedVersion(ver));
            }
            let max_reliable_message = u32::from_be_bytes(
                rest.get(2..6)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(ProtocolError::MalformedFrame)?,
            );
            let max_unreliable_payload = u32::from_be_bytes(
                rest.get(6..10)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(ProtocolError::MalformedFrame)?,
            );
            if max_reliable_message == 0 || max_unreliable_payload == 0 {
                return Err(ProtocolError::MalformedFrame);
            }
            Ok(HandshakeResponse::Accepted {
                version: ver,
                max_reliable_message,
                max_unreliable_payload,
            })
        }
        TAG_HANDSHAKE_REJECT => {
            let reason_code = u16::from_be_bytes(
                rest.get(0..2)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(ProtocolError::MalformedFrame)?,
            );
            let reason_bytes = rest.get(2..).ok_or(ProtocolError::MalformedFrame)?;
            if reason_bytes.len() > MAX_REJECT_REASON_BYTES {
                return Err(ProtocolError::PayloadTooLarge);
            }
            Ok(HandshakeResponse::Rejected {
                reason_code,
                reason: String::from_utf8_lossy(reason_bytes).into_owned(),
            })
        }
        _ => Err(ProtocolError::MalformedFrame),
    }
}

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
