//! Shared WebTransport three-lane stream-role & length-prefixed framing protocol (ADR-0003).
//!
//! Byte-for-byte identical to `reelback-webtransport-web` (Dedicated Web Worker JS + Wasm32):
//! - Stream `0x01`: single long-lived `Lane::ReliableOrdered` stream (handshake + control).
//! - Streams `0x02..=0x05`: fixed pool of `2..=4` long-lived `Lane::ReliableBulk` streams
//!   (prevents Safari 26.4 WebKit `#317084` 16 MiB dynamic-stream stall).
//! - QUIC Datagrams: `0x20` user payload (`Lane::UnreliableFast`), `0x21`/`0x22` keepalive ping/pong.

use std::fmt;

/// Current Reelback WebTransport framing protocol version.
pub const WT_PROTOCOL_VERSION: u16 = 1;

/// Minimum allowed fixed bulk stream pool size (ADR-0003).
pub const MIN_BULK_STREAMS: u8 = 2;
/// Maximum allowed fixed bulk stream pool size (ADR-0003).
pub const MAX_BULK_STREAMS: u8 = 4;

/// Dedicated strictly ordered stream role (`Lane::ReliableOrdered`).
pub const STREAM_ROLE_ORDERED: u8 = 0x01;
/// First fixed bulk stream pool role (`0x02 ..= 0x05` maps to slots `0..4`).
pub const STREAM_ROLE_BULK_BASE: u8 = 0x02;

/// Stream frame tag: client -> server handshake
/// (`[u16_be ver | u8 bulk_streams | u32_be max_reliable_message | auth_payload...]`).
pub const FRAME_TAG_HANDSHAKE_REQ: u8 = 0x01;
/// Stream frame tag: server -> client handshake accepted (`[u16_be ver | u8 bulk_streams | u32_be max_reliable]`).
pub const FRAME_TAG_HANDSHAKE_OK: u8 = 0x02;
/// Server-to-client rejection on the ordered stream during or after the handshake (`[u16_be reason_code | utf8...]`).
pub const FRAME_TAG_HANDSHAKE_REJECT: u8 = 0x03;
/// Stream frame tag: application payload frame (`[payload...]`).
pub const FRAME_TAG_DATA: u8 = 0x10;

/// Datagram tag: application `Lane::UnreliableFast` payload.
pub const DATAGRAM_TAG_DATA: u8 = 0x20;
/// Datagram tag: keepalive / background-tab ping (`[u64_le seq]`).
pub const DATAGRAM_TAG_PING: u8 = 0x21;
/// Datagram tag: keepalive / background-tab pong (`[u64_le seq]`).
pub const DATAGRAM_TAG_PONG: u8 = 0x22;

/// Maximum permitted auth handshake payload length (`16 KiB`).
pub const MAX_AUTH_PAYLOAD_BYTES: usize = 16 * 1024;

/// Protocol framing error returned by stream/datagram codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    /// Declared frame length was zero or exceeded configured `max_reliable_message`.
    FrameTooLargeOrEmpty,
    /// Frame tag or payload structure was invalid/truncated.
    MalformedFrame,
    /// Protocol version disagreed with [`WT_PROTOCOL_VERSION`].
    UnsupportedVersion(u16),
    /// Negotiated bulk stream count was outside `2..=4`.
    InvalidBulkPoolSize(u8),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooLargeOrEmpty => f.write_str("frame length empty or exceeded limit"),
            Self::MalformedFrame => f.write_str("malformed WebTransport frame"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported protocol version {v}"),
            Self::InvalidBulkPoolSize(n) => {
                write!(
                    f,
                    "invalid bulk stream pool size {n} (expected {MIN_BULK_STREAMS}..={MAX_BULK_STREAMS})"
                )
            }
        }
    }
}

/// Decoded client handshake request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeRequest {
    /// Protocol version (`1`).
    pub version: u16,
    /// Requested fixed bulk stream pool size (`2..=4`).
    pub bulk_streams: u8,
    /// Client's maximum accepted reliable message size in bytes.
    pub max_reliable_message: u32,
    /// Opaque authentication token forwarded to `AuthHook`.
    pub auth_payload: Vec<u8>,
}

/// Decoded server handshake response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeResponse {
    /// Server accepted handshake and negotiated limits.
    Accepted {
        /// Negotiated protocol version.
        version: u16,
        /// Negotiated fixed bulk stream pool size (`2..=4`).
        bulk_streams: u8,
        /// Negotiated maximum reliable message byte size.
        max_reliable_message: u32,
    },
    /// Server rejected handshake with game/auth error code and UTF-8 diagnostic.
    Rejected {
        /// Game-specific rejection code from `AuthHook`.
        reason_code: u16,
        /// Optional diagnostic message.
        reason: String,
    },
}

/// Clamps a requested bulk stream count strictly into ADR-0003's `2..=4` pool range.
#[inline]
#[must_use]
pub const fn clamp_bulk_streams(requested: u8) -> u8 {
    if requested < MIN_BULK_STREAMS {
        MIN_BULK_STREAMS
    } else if requested > MAX_BULK_STREAMS {
        MAX_BULK_STREAMS
    } else {
        requested
    }
}

/// Maps bulk stream pool slot `0..4` to its wire stream role byte `0x02..=0x05`.
#[inline]
#[must_use]
pub const fn bulk_role_for_slot(slot: u8) -> u8 {
    STREAM_ROLE_BULK_BASE.saturating_add(slot)
}

/// Parses a wire stream role byte into `Ok(None)` for `Ordered` or `Ok(Some(slot))` for `Bulk[slot]`.
pub const fn parse_stream_role(role: u8, pool_size: u8) -> Result<Option<u8>, ProtocolError> {
    if role == STREAM_ROLE_ORDERED {
        return Ok(None);
    }
    if role >= STREAM_ROLE_BULK_BASE {
        let slot = role - STREAM_ROLE_BULK_BASE;
        if slot < pool_size && pool_size <= MAX_BULK_STREAMS {
            return Ok(Some(slot));
        }
    }
    Err(ProtocolError::MalformedFrame)
}

/// Encodes a length-prefixed stream frame `[u32_be body_len | tag | body...]`.
pub fn encode_stream_frame(
    tag: u8,
    body: &[u8],
    max_body_len: usize,
) -> Result<Vec<u8>, ProtocolError> {
    if body.len() > max_body_len {
        return Err(ProtocolError::FrameTooLargeOrEmpty);
    }
    let total_body = 1usize
        .checked_add(body.len())
        .ok_or(ProtocolError::FrameTooLargeOrEmpty)?;
    let len_u32 = u32::try_from(total_body).map_err(|_| ProtocolError::FrameTooLargeOrEmpty)?;
    let mut out = Vec::with_capacity(4 + total_body);
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.push(tag);
    out.extend_from_slice(body);
    Ok(out)
}

/// Encodes a client handshake request frame carrying the client's desired bulk pool size,
/// maximum reliable message receive ceiling, and opaque `auth_payload`.
pub fn encode_handshake_request(
    bulk_streams: u8,
    max_reliable_message: u32,
    auth_payload: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    if max_reliable_message == 0 || auth_payload.len() > MAX_AUTH_PAYLOAD_BYTES {
        return Err(ProtocolError::FrameTooLargeOrEmpty);
    }
    let clamped = clamp_bulk_streams(bulk_streams);
    let mut body = Vec::with_capacity(7 + auth_payload.len());
    body.extend_from_slice(&WT_PROTOCOL_VERSION.to_be_bytes());
    body.push(clamped);
    body.extend_from_slice(&max_reliable_message.to_be_bytes());
    body.extend_from_slice(auth_payload);
    encode_stream_frame(FRAME_TAG_HANDSHAKE_REQ, &body, 7 + MAX_AUTH_PAYLOAD_BYTES)
}

/// Decodes a handshake request body (excluding outer 4-byte length and tag byte).
pub fn decode_handshake_request(body: &[u8]) -> Result<HandshakeRequest, ProtocolError> {
    let ver_bytes: [u8; 2] = body
        .get(0..2)
        .and_then(|s| s.try_into().ok())
        .ok_or(ProtocolError::MalformedFrame)?;
    let version = u16::from_be_bytes(ver_bytes);
    if version != WT_PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion(version));
    }
    let bulk_streams = *body.get(2).ok_or(ProtocolError::MalformedFrame)?;
    if !(MIN_BULK_STREAMS..=MAX_BULK_STREAMS).contains(&bulk_streams) {
        return Err(ProtocolError::InvalidBulkPoolSize(bulk_streams));
    }
    let max_arr: [u8; 4] = body
        .get(3..7)
        .and_then(|s| s.try_into().ok())
        .ok_or(ProtocolError::MalformedFrame)?;
    let max_reliable_message = u32::from_be_bytes(max_arr);
    if max_reliable_message == 0 {
        return Err(ProtocolError::FrameTooLargeOrEmpty);
    }
    let auth_payload = body.get(7..).ok_or(ProtocolError::MalformedFrame)?;
    if auth_payload.len() > MAX_AUTH_PAYLOAD_BYTES {
        return Err(ProtocolError::FrameTooLargeOrEmpty);
    }
    Ok(HandshakeRequest {
        version,
        bulk_streams,
        max_reliable_message,
        auth_payload: auth_payload.to_vec(),
    })
}

/// Encodes a server handshake accept frame.
pub fn encode_handshake_ok(
    bulk_streams: u8,
    max_reliable_message: u32,
) -> Result<Vec<u8>, ProtocolError> {
    if max_reliable_message == 0 {
        return Err(ProtocolError::FrameTooLargeOrEmpty);
    }
    let clamped = clamp_bulk_streams(bulk_streams);
    let mut body = [0u8; 7];
    let ver = WT_PROTOCOL_VERSION.to_be_bytes();
    let max_b = max_reliable_message.to_be_bytes();
    body[0] = ver[0];
    body[1] = ver[1];
    body[2] = clamped;
    body[3] = max_b[0];
    body[4] = max_b[1];
    body[5] = max_b[2];
    body[6] = max_b[3];
    encode_stream_frame(FRAME_TAG_HANDSHAKE_OK, &body, 64)
}

pub(crate) const MAX_REASON_BYTES: usize = 256;

/// Encodes a server handshake reject frame.
pub fn encode_handshake_reject(reason_code: u16, reason: &str) -> Result<Vec<u8>, ProtocolError> {
    let mut end = reason.len().min(MAX_REASON_BYTES);
    while end > 0 && !reason.is_char_boundary(end) {
        end -= 1;
    }
    let truncated = reason.as_bytes().get(..end).unwrap_or(b"");
    let mut body = Vec::with_capacity(2 + truncated.len());
    body.extend_from_slice(&reason_code.to_be_bytes());
    body.extend_from_slice(truncated);
    encode_stream_frame(FRAME_TAG_HANDSHAKE_REJECT, &body, 512)
}

/// Decodes a server handshake response given `(tag, body)`.
pub fn decode_handshake_response(tag: u8, body: &[u8]) -> Result<HandshakeResponse, ProtocolError> {
    match tag {
        FRAME_TAG_HANDSHAKE_OK => {
            if body.len() != 7 {
                return Err(ProtocolError::MalformedFrame);
            }
            let ver_arr: [u8; 2] = body
                .get(0..2)
                .and_then(|s| s.try_into().ok())
                .ok_or(ProtocolError::MalformedFrame)?;
            let version = u16::from_be_bytes(ver_arr);
            if version != WT_PROTOCOL_VERSION {
                return Err(ProtocolError::UnsupportedVersion(version));
            }
            let bulk_streams = *body.get(2).ok_or(ProtocolError::MalformedFrame)?;
            if !(MIN_BULK_STREAMS..=MAX_BULK_STREAMS).contains(&bulk_streams) {
                return Err(ProtocolError::InvalidBulkPoolSize(bulk_streams));
            }
            let max_arr: [u8; 4] = body
                .get(3..7)
                .and_then(|s| s.try_into().ok())
                .ok_or(ProtocolError::MalformedFrame)?;
            let max_reliable_message = u32::from_be_bytes(max_arr);
            if max_reliable_message == 0 {
                return Err(ProtocolError::FrameTooLargeOrEmpty);
            }
            Ok(HandshakeResponse::Accepted {
                version,
                bulk_streams,
                max_reliable_message,
            })
        }
        FRAME_TAG_HANDSHAKE_REJECT => {
            let code_arr: [u8; 2] = body
                .get(0..2)
                .and_then(|s| s.try_into().ok())
                .ok_or(ProtocolError::MalformedFrame)?;
            let reason_code = u16::from_be_bytes(code_arr);
            let msg_bytes = body.get(2..).ok_or(ProtocolError::MalformedFrame)?;
            if msg_bytes.len() > MAX_REASON_BYTES {
                return Err(ProtocolError::MalformedFrame);
            }
            let reason = std::str::from_utf8(msg_bytes)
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

/// Encodes one unreliable datagram payload prefixed by [`DATAGRAM_TAG_DATA`].
#[must_use]
pub fn encode_datagram_data(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + payload.len());
    out.push(DATAGRAM_TAG_DATA);
    out.extend_from_slice(payload);
    out
}

/// Encodes a 9-byte keepalive ping or pong datagram.
#[must_use]
pub fn encode_keepalive_datagram(tag: u8, seq: u64) -> [u8; 9] {
    let b = seq.to_le_bytes();
    [tag, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]
}

/// Decoded inbound QUIC datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedDatagram<'a> {
    /// Application `Lane::UnreliableFast` payload.
    Data(&'a [u8]),
    /// Keepalive ping sequence number.
    Ping(u64),
    /// Keepalive pong sequence number.
    Pong(u64),
}

/// Decodes a raw QUIC/WebTransport datagram without allocations.
pub fn decode_datagram(raw: &[u8]) -> Result<DecodedDatagram<'_>, ProtocolError> {
    let (&tag, rest) = raw.split_first().ok_or(ProtocolError::MalformedFrame)?;
    match tag {
        DATAGRAM_TAG_DATA => Ok(DecodedDatagram::Data(rest)),
        DATAGRAM_TAG_PING => {
            let arr: [u8; 8] = rest.try_into().map_err(|_| ProtocolError::MalformedFrame)?;
            Ok(DecodedDatagram::Ping(u64::from_le_bytes(arr)))
        }
        DATAGRAM_TAG_PONG => {
            let arr: [u8; 8] = rest.try_into().map_err(|_| ProtocolError::MalformedFrame)?;
            Ok(DecodedDatagram::Pong(u64::from_le_bytes(arr)))
        }
        _ => Err(ProtocolError::MalformedFrame),
    }
}

/// Reads one length-prefixed stream frame enforcing `max_payload_bytes` BEFORE allocating.
pub async fn read_stream_frame(
    recv: &mut wtransport::RecvStream,
    max_payload_bytes: usize,
) -> Result<(u8, Vec<u8>), ProtocolError> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf)
        .await
        .map_err(|_| ProtocolError::MalformedFrame)?;
    let total_body = u32::from_be_bytes(len_buf) as usize;
    if total_body == 0 || total_body > max_payload_bytes.saturating_add(1) {
        return Err(ProtocolError::FrameTooLargeOrEmpty);
    }
    let mut tag_buf = [0u8; 1];
    recv.read_exact(&mut tag_buf)
        .await
        .map_err(|_| ProtocolError::MalformedFrame)?;
    let payload_len = total_body - 1;
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        recv.read_exact(&mut payload)
            .await
            .map_err(|_| ProtocolError::MalformedFrame)?;
    }
    Ok((tag_buf[0], payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acceptance_requires_nonzero_reliable_limit() {
        assert!(encode_handshake_ok(2, 0).is_err());
        assert!(encode_handshake_ok(2, 1).is_ok());
    }

    #[test]
    fn rejection_reason_boundaries() -> Result<(), ProtocolError> {
        let decode = |raw: &[u8]| {
            decode_handshake_response(
                FRAME_TAG_HANDSHAKE_REJECT,
                raw.get(5..).ok_or(ProtocolError::MalformedFrame)?,
            )
        };
        for length in [0, 1, 256, 257] {
            let mut frame = encode_handshake_reject(403, "")?;
            frame.extend(std::iter::repeat_n(b'x', length));
            assert_eq!(decode(&frame).is_ok(), length <= 256);
        }
        let prefix = "x".repeat(255);
        let text = format!("{prefix}\u{e9}");
        let frame = encode_handshake_reject(403, &text)?;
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
