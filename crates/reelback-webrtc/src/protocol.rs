//! Symmetric WebRTC DataChannel lane labels and ordered-lane handshake framing (ADR-0003).

use core::fmt;

use reelback_core::Lane;

/// Current Reelback WebRTC framing protocol version.
pub const WEBRTC_PROTOCOL_VERSION: u16 = 1;

/// Maximum permitted opaque `AuthHook` payload length (`16 KiB`).
pub const MAX_AUTH_PAYLOAD_BYTES: usize = 16 * 1024;

/// Maximum permitted SDP offer/answer string byte length (`64 KiB`).
pub const MAX_SDP_BYTES: usize = 64 * 1024;

/// Maximum UTF-8 rejection reason length placed on the wire.
const MAX_REJECT_REASON_BYTES: usize = 256;

/// SCTP DataChannel label mapped to `Lane::UnreliableFast` (`ordered=false, maxRetransmits=0`).
pub const LABEL_FAST: &str = "rb-fast";
/// SCTP DataChannel label mapped to `Lane::ReliableBulk` (`ordered=false, reliable`).
pub const LABEL_BULK: &str = "rb-bulk";
/// SCTP DataChannel label mapped to `Lane::ReliableOrdered` (`ordered=true, reliable`).
pub const LABEL_ORDERED: &str = "rb-ordered";

const TAG_HANDSHAKE_REQ: u8 = 0x01;
const TAG_HANDSHAKE_OK: u8 = 0x02;
const TAG_HANDSHAKE_REJECT: u8 = 0x03;
const TAG_ORDERED_DATA: u8 = 0x10;

/// Framing and protocol errors on WebRTC DataChannels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    /// Truncated, unknown-tag, or zero-limit wire frame.
    MalformedFrame,
    /// Payload exceeded the negotiated lane ceiling.
    PayloadTooLarge,
    /// Unsupported protocol version.
    UnsupportedVersion(u16),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedFrame => f.write_str("malformed WebRTC control frame"),
            Self::PayloadTooLarge => f.write_str("WebRTC payload exceeded lane ceiling"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported WebRTC protocol version {v}"),
        }
    }
}

impl std::error::Error for ProtocolError {}

/// Maps a Reelback semantic [`Lane`] to its canonical SCTP DataChannel label.
#[must_use]
pub const fn lane_label(lane: Lane) -> &'static str {
    match lane {
        Lane::UnreliableFast => LABEL_FAST,
        Lane::ReliableBulk => LABEL_BULK,
        Lane::ReliableOrdered => LABEL_ORDERED,
    }
}

/// Resolves an SCTP DataChannel label back to its Reelback semantic [`Lane`].
#[must_use]
pub fn lane_from_label(label: &str) -> Option<Lane> {
    match label {
        LABEL_FAST => Some(Lane::UnreliableFast),
        LABEL_BULK => Some(Lane::ReliableBulk),
        LABEL_ORDERED => Some(Lane::ReliableOrdered),
        _ => None,
    }
}

/// Decoded client handshake frame sent over `"rb-ordered"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeRequest {
    /// Protocol version (`1`).
    pub version: u16,
    /// Client maximum reliable message ceiling (`Lane::ReliableBulk` / `Lane::ReliableOrdered`).
    pub max_reliable_message: u32,
    /// Client maximum unreliable fast payload ceiling (`Lane::UnreliableFast`).
    pub max_unreliable_payload: u32,
    /// Opaque authentication ticket bytes validated by `AuthHook`.
    pub auth_payload: Vec<u8>,
}

/// Decoded server handshake response frame sent over `"rb-ordered"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeResponse {
    /// Handshake accepted with symmetric negotiated ceilings.
    Accepted {
        /// Protocol version (`1`).
        version: u16,
        /// Negotiated maximum reliable message ceiling.
        max_reliable_message: u32,
        /// Negotiated maximum unreliable fast payload ceiling.
        max_unreliable_payload: u32,
    },
    /// Handshake rejected by `AuthHook`.
    Rejected {
        /// Application rejection code.
        reason_code: u16,
        /// Diagnostic UTF-8 reason string.
        reason: String,
    },
}

/// Decoded frame received on `"rb-ordered"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrderedFrame<'a> {
    /// Client handshake request (only valid during server-side `Handshaking`).
    HandshakeReq(HandshakeRequest),
    /// Server handshake response (only valid during client-side `Handshaking`).
    HandshakeResp(HandshakeResponse),
    /// Application ordered payload (only valid once `Connected`).
    AppData(&'a [u8]),
}

/// Encodes a client handshake request for `"rb-ordered"`.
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
    out.push(TAG_HANDSHAKE_REQ);
    out.extend_from_slice(&WEBRTC_PROTOCOL_VERSION.to_be_bytes());
    out.extend_from_slice(&max_reliable_message.to_be_bytes());
    out.extend_from_slice(&max_unreliable_payload.to_be_bytes());
    out.extend_from_slice(auth_payload);
    Ok(out)
}

/// Encodes a server handshake acceptance frame for `"rb-ordered"`.
#[must_use]
pub fn encode_handshake_ok(max_reliable_message: u32, max_unreliable_payload: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(11);
    out.push(TAG_HANDSHAKE_OK);
    out.extend_from_slice(&WEBRTC_PROTOCOL_VERSION.to_be_bytes());
    out.extend_from_slice(&max_reliable_message.to_be_bytes());
    out.extend_from_slice(&max_unreliable_payload.to_be_bytes());
    out
}

/// Encodes a server handshake rejection frame for `"rb-ordered"`.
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
        TAG_HANDSHAKE_REQ => {
            let ver = u16::from_be_bytes(
                rest.get(0..2)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(ProtocolError::MalformedFrame)?,
            );
            if ver != WEBRTC_PROTOCOL_VERSION {
                return Err(ProtocolError::UnsupportedVersion(ver));
            }
            let max_reliable = u32::from_be_bytes(
                rest.get(2..6)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(ProtocolError::MalformedFrame)?,
            );
            let max_unreliable = u32::from_be_bytes(
                rest.get(6..10)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(ProtocolError::MalformedFrame)?,
            );
            if max_reliable == 0 || max_unreliable == 0 {
                return Err(ProtocolError::MalformedFrame);
            }
            let auth = rest.get(10..).ok_or(ProtocolError::MalformedFrame)?;
            if auth.len() > MAX_AUTH_PAYLOAD_BYTES {
                return Err(ProtocolError::PayloadTooLarge);
            }
            Ok(OrderedFrame::HandshakeReq(HandshakeRequest {
                version: ver,
                max_reliable_message: max_reliable,
                max_unreliable_payload: max_unreliable,
                auth_payload: auth.to_vec(),
            }))
        }
        TAG_HANDSHAKE_OK => {
            if rest.len() != 10 {
                return Err(ProtocolError::MalformedFrame);
            }
            let ver = u16::from_be_bytes(
                rest.get(0..2)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(ProtocolError::MalformedFrame)?,
            );
            if ver != WEBRTC_PROTOCOL_VERSION {
                return Err(ProtocolError::UnsupportedVersion(ver));
            }
            let max_reliable = u32::from_be_bytes(
                rest.get(2..6)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(ProtocolError::MalformedFrame)?,
            );
            let max_unreliable = u32::from_be_bytes(
                rest.get(6..10)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(ProtocolError::MalformedFrame)?,
            );
            if max_reliable == 0 || max_unreliable == 0 {
                return Err(ProtocolError::MalformedFrame);
            }
            Ok(OrderedFrame::HandshakeResp(HandshakeResponse::Accepted {
                version: ver,
                max_reliable_message: max_reliable,
                max_unreliable_payload: max_unreliable,
            }))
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
            Ok(OrderedFrame::HandshakeResp(HandshakeResponse::Rejected {
                reason_code,
                reason: String::from_utf8_lossy(reason_bytes).into_owned(),
            }))
        }
        TAG_ORDERED_DATA => {
            if rest.len() > max_reliable_message {
                return Err(ProtocolError::PayloadTooLarge);
            }
            Ok(OrderedFrame::AppData(rest))
        }
        _ => Err(ProtocolError::MalformedFrame),
    }
}
