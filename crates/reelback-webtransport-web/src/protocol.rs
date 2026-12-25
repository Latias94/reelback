//! Pure `#![no_std]` WebTransport wire framing mirror of `reelback-webtransport-native` (ADR-0003).
//!
//! Kept byte-for-byte identical across native QUIC and browser Dedicated Web Worker transports.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Current Reelback WebTransport framing protocol version.
pub const WT_PROTOCOL_VERSION: u16 = 1;

/// Minimum allowed fixed bulk stream pool size (ADR-0003).
pub const MIN_BULK_STREAMS: u8 = 2;
/// Maximum allowed fixed bulk stream pool size (ADR-0003).
pub const MAX_BULK_STREAMS: u8 = 4;

/// Dedicated strictly ordered stream role (`Lane::ReliableOrdered`).
pub const STREAM_ROLE_ORDERED: u8 = 0x01;
/// First fixed bulk stream pool role (`0x02..=0x05` maps to slots `0..4`).
pub const STREAM_ROLE_BULK_BASE: u8 = 0x02;

/// Stream frame tag: client -> server handshake.
pub const FRAME_TAG_HANDSHAKE_REQ: u8 = 0x01;
/// Stream frame tag: server -> client handshake accepted.
pub const FRAME_TAG_HANDSHAKE_OK: u8 = 0x02;
/// Stream frame tag: server -> client handshake rejected.
pub const FRAME_TAG_HANDSHAKE_REJECT: u8 = 0x03;
/// Stream frame tag: application payload frame.
pub const FRAME_TAG_DATA: u8 = 0x10;

/// Datagram tag: application `Lane::UnreliableFast` payload.
pub const DATAGRAM_TAG_DATA: u8 = 0x20;
/// Datagram tag: keepalive / background-tab ping (`[u64_le seq]`).
pub const DATAGRAM_TAG_PING: u8 = 0x21;
/// Datagram tag: keepalive / background-tab pong (`[u64_le seq]`).
pub const DATAGRAM_TAG_PONG: u8 = 0x22;

/// Maximum permitted auth handshake payload length (`16 KiB`).
pub const MAX_AUTH_PAYLOAD_BYTES: usize = 16 * 1024;

/// Framing codec error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    /// Declared frame length was zero or exceeded `max_payload`.
    FrameTooLargeOrEmpty,
    /// Frame structure, tag, or length was invalid or truncated.
    MalformedFrame,
    /// Protocol version did not match [`WT_PROTOCOL_VERSION`].
    UnsupportedVersion(u16),
    /// Bulk pool size was outside `2..=4`.
    InvalidBulkPoolSize(u8),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooLargeOrEmpty => f.write_str("frame length empty or exceeded limit"),
            Self::MalformedFrame => f.write_str("malformed WebTransport frame"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported protocol version {v}"),
            Self::InvalidBulkPoolSize(n) => write!(f, "invalid bulk pool size {n}"),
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
    /// Client's maximum accepted reliable message byte length.
    pub max_reliable_message: u32,
    /// Opaque authentication payload forwarded to `AuthHook`.
    pub auth_payload: Vec<u8>,
}

/// Decoded server handshake response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeResponse {
    /// Handshake accepted with negotiated stream pool & reliable ceiling.
    Accepted {
        /// Negotiated protocol version.
        version: u16,
        /// Negotiated fixed bulk stream pool size (`2..=4`).
        bulk_streams: u8,
        /// Negotiated maximum reliable message byte length.
        max_reliable_message: u32,
    },
    /// Handshake rejected by server authentication.
    Rejected {
        /// Game-specific rejection code from `AuthHook`.
        reason_code: u16,
        /// Optional UTF-8 diagnostic string.
        reason: String,
    },
}

/// Decoded QUIC datagram payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodedDatagram<'a> {
    /// Application `Lane::UnreliableFast` bytes.
    Data(&'a [u8]),
    /// Keepalive ping sequence number.
    Ping(u64),
    /// Keepalive pong sequence number.
    Pong(u64),
}

/// Clamps a requested bulk stream pool size strictly into `2..=4`.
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

/// Maps bulk stream pool slot `0..4` to wire role byte `0x02..=0x05`.
#[inline]
#[must_use]
pub const fn bulk_role_for_slot(slot: u8) -> u8 {
    STREAM_ROLE_BULK_BASE.saturating_add(slot)
}

/// Parses a wire stream role byte against a negotiated `pool_size` (`2..=4`).
/// Returns `Ok(None)` for `STREAM_ROLE_ORDERED`, or `Ok(Some(slot))` for valid bulk slots.
pub fn parse_stream_role(role: u8, pool_size: u8) -> Result<Option<u8>, ProtocolError> {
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

/// Encodes a length-prefixed stream frame `[u32_be (1 + body.len()) | tag | body...]`.
pub fn encode_stream_frame(
    tag: u8,
    body: &[u8],
    max_body: usize,
) -> Result<Vec<u8>, ProtocolError> {
    if body.len() > max_body {
        return Err(ProtocolError::FrameTooLargeOrEmpty);
    }
    let frame_len = body
        .len()
        .checked_add(1)
        .ok_or(ProtocolError::FrameTooLargeOrEmpty)?;
    let frame_len_u32 =
        u32::try_from(frame_len).map_err(|_| ProtocolError::FrameTooLargeOrEmpty)?;
    let mut out = Vec::with_capacity(4 + frame_len);
    out.extend_from_slice(&frame_len_u32.to_be_bytes());
    out.push(tag);
    out.extend_from_slice(body);
    Ok(out)
}

/// Decodes a single length-prefixed stream frame from a contiguous slice, returning
/// `(tag, body_slice, total_bytes_consumed)`.
pub fn decode_stream_frame(
    buf: &[u8],
    max_body: usize,
) -> Result<(u8, &[u8], usize), ProtocolError> {
    let hdr = buf.get(0..4).ok_or(ProtocolError::MalformedFrame)?;
    let frame_len = u32::from_be_bytes([
        *hdr.first().ok_or(ProtocolError::MalformedFrame)?,
        *hdr.get(1).ok_or(ProtocolError::MalformedFrame)?,
        *hdr.get(2).ok_or(ProtocolError::MalformedFrame)?,
        *hdr.get(3).ok_or(ProtocolError::MalformedFrame)?,
    ]) as usize;
    if frame_len == 0 || frame_len - 1 > max_body {
        return Err(ProtocolError::FrameTooLargeOrEmpty);
    }
    let total = 4usize
        .checked_add(frame_len)
        .ok_or(ProtocolError::FrameTooLargeOrEmpty)?;
    let frame = buf.get(4..total).ok_or(ProtocolError::MalformedFrame)?;
    let (&tag, body) = frame.split_first().ok_or(ProtocolError::MalformedFrame)?;
    Ok((tag, body, total))
}

/// Encodes a client handshake request stream frame carrying desired bulk pool size, client
/// reliable message receive ceiling, and opaque `auth_payload`.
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
    encode_stream_frame(FRAME_TAG_HANDSHAKE_REQ, &body, MAX_AUTH_PAYLOAD_BYTES + 7)
}

/// Decodes a client handshake request body (without outer length/tag header).
pub fn decode_handshake_request(body: &[u8]) -> Result<HandshakeRequest, ProtocolError> {
    if body.len() < 7 {
        return Err(ProtocolError::MalformedFrame);
    }
    let ver = u16::from_be_bytes([
        *body.first().ok_or(ProtocolError::MalformedFrame)?,
        *body.get(1).ok_or(ProtocolError::MalformedFrame)?,
    ]);
    if ver != WT_PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion(ver));
    }
    let bulk_streams = *body.get(2).ok_or(ProtocolError::MalformedFrame)?;
    if !(MIN_BULK_STREAMS..=MAX_BULK_STREAMS).contains(&bulk_streams) {
        return Err(ProtocolError::InvalidBulkPoolSize(bulk_streams));
    }
    let max_reliable_message = u32::from_be_bytes([
        *body.get(3).ok_or(ProtocolError::MalformedFrame)?,
        *body.get(4).ok_or(ProtocolError::MalformedFrame)?,
        *body.get(5).ok_or(ProtocolError::MalformedFrame)?,
        *body.get(6).ok_or(ProtocolError::MalformedFrame)?,
    ]);
    if max_reliable_message == 0 {
        return Err(ProtocolError::FrameTooLargeOrEmpty);
    }
    let auth = body.get(7..).ok_or(ProtocolError::MalformedFrame)?;
    if auth.len() > MAX_AUTH_PAYLOAD_BYTES {
        return Err(ProtocolError::FrameTooLargeOrEmpty);
    }
    Ok(HandshakeRequest {
        version: ver,
        bulk_streams,
        max_reliable_message,
        auth_payload: auth.to_vec(),
    })
}

/// Encodes a server handshake accept stream frame.
pub fn encode_handshake_ok(
    bulk_streams: u8,
    max_reliable_message: u32,
) -> Result<Vec<u8>, ProtocolError> {
    if max_reliable_message == 0 {
        return Err(ProtocolError::FrameTooLargeOrEmpty);
    }
    let clamped = clamp_bulk_streams(bulk_streams);
    let ver = WT_PROTOCOL_VERSION.to_be_bytes();
    let max_b = max_reliable_message.to_be_bytes();
    let body = [
        ver[0], ver[1], clamped, max_b[0], max_b[1], max_b[2], max_b[3],
    ];
    encode_stream_frame(FRAME_TAG_HANDSHAKE_OK, &body, 64)
}

/// Encodes a server handshake reject stream frame.
pub fn encode_handshake_reject(reason_code: u16, reason: &str) -> Result<Vec<u8>, ProtocolError> {
    let mut end = reason.len().min(256);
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
            let ver = u16::from_be_bytes([
                *body.first().ok_or(ProtocolError::MalformedFrame)?,
                *body.get(1).ok_or(ProtocolError::MalformedFrame)?,
            ]);
            if ver != WT_PROTOCOL_VERSION {
                return Err(ProtocolError::UnsupportedVersion(ver));
            }
            let bulk_streams = *body.get(2).ok_or(ProtocolError::MalformedFrame)?;
            if !(MIN_BULK_STREAMS..=MAX_BULK_STREAMS).contains(&bulk_streams) {
                return Err(ProtocolError::InvalidBulkPoolSize(bulk_streams));
            }
            let max_rel = u32::from_be_bytes([
                *body.get(3).ok_or(ProtocolError::MalformedFrame)?,
                *body.get(4).ok_or(ProtocolError::MalformedFrame)?,
                *body.get(5).ok_or(ProtocolError::MalformedFrame)?,
                *body.get(6).ok_or(ProtocolError::MalformedFrame)?,
            ]);
            if max_rel == 0 {
                return Err(ProtocolError::FrameTooLargeOrEmpty);
            }
            Ok(HandshakeResponse::Accepted {
                version: ver,
                bulk_streams,
                max_reliable_message: max_rel,
            })
        }
        FRAME_TAG_HANDSHAKE_REJECT => {
            if !(2..=258).contains(&body.len()) {
                return Err(ProtocolError::MalformedFrame);
            }
            let reason_code = u16::from_be_bytes([
                *body.first().ok_or(ProtocolError::MalformedFrame)?,
                *body.get(1).ok_or(ProtocolError::MalformedFrame)?,
            ]);
            let reason_slice = body.get(2..).ok_or(ProtocolError::MalformedFrame)?;
            let reason = core::str::from_utf8(reason_slice)
                .map_err(|_| ProtocolError::MalformedFrame)?
                .into();
            Ok(HandshakeResponse::Rejected {
                reason_code,
                reason,
            })
        }
        _ => Err(ProtocolError::MalformedFrame),
    }
}

/// Encodes a `Lane::UnreliableFast` datagram frame.
#[must_use]
pub fn encode_datagram_data(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + payload.len());
    out.push(DATAGRAM_TAG_DATA);
    out.extend_from_slice(payload);
    out
}

/// Encodes a keepalive ping (`DATAGRAM_TAG_PING`) or pong (`DATAGRAM_TAG_PONG`) datagram.
#[must_use]
pub fn encode_keepalive_datagram(tag: u8, seq: u64) -> [u8; 9] {
    let le = seq.to_le_bytes();
    [tag, le[0], le[1], le[2], le[3], le[4], le[5], le[6], le[7]]
}

/// Decodes a QUIC datagram payload.
pub fn decode_datagram(raw: &[u8]) -> Result<DecodedDatagram<'_>, ProtocolError> {
    let (&tag, rest) = raw.split_first().ok_or(ProtocolError::MalformedFrame)?;
    match tag {
        DATAGRAM_TAG_DATA => Ok(DecodedDatagram::Data(rest)),
        DATAGRAM_TAG_PING | DATAGRAM_TAG_PONG => {
            if rest.len() != 8 {
                return Err(ProtocolError::MalformedFrame);
            }
            let arr = [
                *rest.first().ok_or(ProtocolError::MalformedFrame)?,
                *rest.get(1).ok_or(ProtocolError::MalformedFrame)?,
                *rest.get(2).ok_or(ProtocolError::MalformedFrame)?,
                *rest.get(3).ok_or(ProtocolError::MalformedFrame)?,
                *rest.get(4).ok_or(ProtocolError::MalformedFrame)?,
                *rest.get(5).ok_or(ProtocolError::MalformedFrame)?,
                *rest.get(6).ok_or(ProtocolError::MalformedFrame)?,
                *rest.get(7).ok_or(ProtocolError::MalformedFrame)?,
            ];
            let seq = u64::from_le_bytes(arr);
            if tag == DATAGRAM_TAG_PING {
                Ok(DecodedDatagram::Ping(seq))
            } else {
                Ok(DecodedDatagram::Pong(seq))
            }
        }
        _ => Err(ProtocolError::MalformedFrame),
    }
}
