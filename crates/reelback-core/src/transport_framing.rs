//! Shared transport wire formats. All buffers are owned by the caller or allocated via alloc.

/// Portable close reasons. Only clients may interpret an authentication rejection.
pub mod auth_close {
    use alloc::string::String;
    /// Encode the complete application rejection code, including zero.
    pub fn encode_auth_close_reason(code: u16) -> String {
        alloc::format!("AUTH:{code}")
    }
    /// Parse only unsigned ASCII decimal. A peer cannot impersonate the authenticating server.
    pub fn decode_auth_close_reason(raw: &str, accept_auth_reject: bool) -> Option<u16> {
        let digits = raw.strip_prefix("AUTH:")?;
        if !accept_auth_reject || digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse().ok()
    }
}
/// Common stage codes for transport faults.
pub mod fault {
    /// Connection setup failed.
    pub const CONNECT: u16 = 1;
    /// Handshake request could not be encoded.
    pub const HANDSHAKE_REQUEST: u16 = 2;
    /// Wire framing or state-machine protocol invariant violated.
    pub const PROTOCOL_VIOLATION: u16 = 4;
    /// Handshake response was invalid.
    pub const HANDSHAKE_RESPONSE: u16 = 5;
    /// Reliable ingress cannot accept another event.
    pub const INGRESS_OVERFLOW: u16 = 7;
    /// Control or reliable egress queue/backpressure capacity exceeded.
    pub const CONTROL_EGRESS_OVERFLOW: u16 = 9;
    /// Underlying socket, stream, codec, or worker I/O failure.
    pub const IO_ERROR: u16 = 15;
    /// Message exceeded negotiated payload or control MTU limit.
    pub const PAYLOAD_TOO_LARGE: u16 = 413;
    /// Incompatible room or transport protocol version.
    pub const PROTOCOL_MISMATCH: u16 = 426;
    /// Authentication worker unavailable.
    pub const AUTH_UNAVAILABLE: u16 = 500;
}
use alloc::vec::Vec;
fn handshake_bytes(prefix: &[u8], version: u16, first: &[u8], second: u32, auth: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(prefix.len() + 6 + first.len() + auth.len());
    bytes.extend_from_slice(prefix);
    bytes.extend_from_slice(&version.to_be_bytes());
    bytes.extend_from_slice(first);
    bytes.extend_from_slice(&second.to_be_bytes());
    bytes.extend_from_slice(auth);
    bytes
}
fn versioned_limits<const N: usize, E>(
    body: &[u8],
    version: u16,
    malformed: E,
    unsupported: impl FnOnce(u16) -> E,
) -> Result<(&[u8; N], u32, &[u8]), E> {
    let Some((raw, rest)) = body.split_first_chunk() else {
        return Err(malformed);
    };
    let wire = u16::from_be_bytes(*raw);
    if wire != version {
        return Err(unsupported(wire));
    }
    let Some((first, rest)) = rest.split_first_chunk() else {
        return Err(malformed);
    };
    let Some((second, auth)) = rest.split_first_chunk() else {
        return Err(malformed);
    };
    Ok((first, u32::from_be_bytes(*second), auth))
}
fn rejection_bytes(prefix: &[u8], code: u16, reason: &str) -> Vec<u8> {
    let reason = dual_limit::truncate_reason(reason);
    let mut bytes = Vec::with_capacity(prefix.len() + 2 + reason.len());
    bytes.extend_from_slice(prefix);
    bytes.extend_from_slice(&code.to_be_bytes());
    bytes.extend_from_slice(reason.as_bytes());
    bytes
}

/// Maximum permitted authentication payload length.
pub const MAX_AUTH_PAYLOAD_BYTES: usize = 16 * 1024;

/// WebTransport stream roles, stream frames and unreliable datagrams.
pub mod wt {
    pub use super::dual_limit::MAX_REASON_BYTES;
    use crate::Lane;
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
    /// Dedicated ordered gameplay stream.
    pub const STREAM_ROLE_GAMEPLAY: u8 = 0x06;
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
    /// Unordered application data on a pooled stream.
    pub const FRAME_TAG_UNORDERED: u8 = 0x11;
    /// Replaceable datagram, with no additional MTU overhead.
    pub const DATAGRAM_TAG_LATEST: u8 = 0x23;

    /// Select a data tag without opening additional streams.
    pub const fn stream_data_tag(lane: Lane) -> Option<u8> {
        match lane {
            Lane::ReliableBulk | Lane::ReliableOrdered | Lane::ReliableOrderedGameplay => {
                Some(FRAME_TAG_DATA)
            }
            Lane::ReliableUnordered => Some(FRAME_TAG_UNORDERED),
            _ => None,
        }
    }
    /// Purpose of a bidirectional stream, fixed for its lifetime.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum WtStreamRole {
        /// Handshake, structural events and ordered control.
        Ordered,
        /// Independently ordered gameplay messages.
        Gameplay,
        /// Zero-based slot in the negotiated bulk pool.
        Bulk(u8),
    }

    /// Validate the data tag against the negotiated stream role.
    pub const fn stream_data_lane(role: WtStreamRole, tag: u8) -> Option<Lane> {
        match (role, tag) {
            (WtStreamRole::Ordered, FRAME_TAG_DATA) => Some(Lane::ReliableOrdered),
            (WtStreamRole::Gameplay, FRAME_TAG_DATA) => Some(Lane::ReliableOrderedGameplay),
            (WtStreamRole::Bulk(_), FRAME_TAG_DATA) => Some(Lane::ReliableBulk),
            (WtStreamRole::Bulk(_), FRAME_TAG_UNORDERED) => Some(Lane::ReliableUnordered),
            _ => None,
        }
    }

    /// Datagram tag: application `Lane::UnreliableFast` payload.
    pub const DATAGRAM_TAG_DATA: u8 = 0x20;
    /// Datagram tag: keepalive / background-tab ping (`[u64_le seq]`).
    pub const DATAGRAM_TAG_PING: u8 = 0x21;
    /// Datagram tag: keepalive / background-tab pong (`[u64_le seq]`).
    pub const DATAGRAM_TAG_PONG: u8 = 0x22;
    /// V2 receiver goodput report, a cumulative little-endian payload byte count.
    pub const DATAGRAM_TAG_RECEIVED_BYTES: u8 = 0x24;

    pub use super::MAX_AUTH_PAYLOAD_BYTES;

    /// Framing codec error.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum WtProtocolError {
        /// Declared frame length was zero or exceeded `max_payload`.
        FrameTooLargeOrEmpty,
        /// Frame structure, tag, or length was invalid or truncated.
        MalformedFrame,
        /// Protocol version did not match [`WT_PROTOCOL_VERSION`].
        UnsupportedVersion(u16),
        /// Bulk pool size was outside `2..=4`.
        InvalidBulkPoolSize(u8),
    }

    impl fmt::Display for WtProtocolError {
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
    pub struct WtHandshakeRequest {
        /// Protocol version (`2`).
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
    pub enum WtHandshakeResponse {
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
    pub enum DecodedWtDatagram<'a> {
        /// Application `Lane::UnreliableFast` bytes.
        Data(Lane, &'a [u8]),
        /// Keepalive ping sequence number.
        Ping(u64),
        /// Keepalive pong sequence number.
        Pong(u64),
        /// Cumulative admitted payload bytes, used only for telemetry.
        ReceivedBytes(u64),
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
        // Invalid slots must never alias the dedicated gameplay role.
        if slot < MAX_BULK_STREAMS {
            STREAM_ROLE_BULK_BASE + slot
        } else {
            0
        }
    }

    /// Parses a wire stream role byte against a negotiated `pool_size` (`2..=4`).
    pub const fn parse_stream_role(
        role: u8,
        pool_size: u8,
    ) -> Result<WtStreamRole, WtProtocolError> {
        if pool_size < MIN_BULK_STREAMS || pool_size > MAX_BULK_STREAMS {
            return Err(WtProtocolError::InvalidBulkPoolSize(pool_size));
        }
        match role {
            STREAM_ROLE_ORDERED => Ok(WtStreamRole::Ordered),
            STREAM_ROLE_GAMEPLAY => Ok(WtStreamRole::Gameplay),
            r if r >= STREAM_ROLE_BULK_BASE && r < STREAM_ROLE_BULK_BASE + pool_size => {
                Ok(WtStreamRole::Bulk(r - STREAM_ROLE_BULK_BASE))
            }
            _ => Err(WtProtocolError::MalformedFrame),
        }
    }

    /// Encodes a length-prefixed stream frame `[u32_be (1 + body.len()) | tag | body...]`.
    pub fn encode_stream_frame(
        tag: u8,
        body: &[u8],
        max_body: usize,
    ) -> Result<Vec<u8>, WtProtocolError> {
        if body.len() > max_body {
            return Err(WtProtocolError::FrameTooLargeOrEmpty);
        }
        let frame_len = body
            .len()
            .checked_add(1)
            .ok_or(WtProtocolError::FrameTooLargeOrEmpty)?;
        let frame_len_u32 =
            u32::try_from(frame_len).map_err(|_| WtProtocolError::FrameTooLargeOrEmpty)?;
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
    ) -> Result<(u8, &[u8], usize), WtProtocolError> {
        let frame_len =
            u32::from_be_bytes(*buf.first_chunk().ok_or(WtProtocolError::MalformedFrame)?) as usize;
        if frame_len == 0 || frame_len - 1 > max_body {
            return Err(WtProtocolError::FrameTooLargeOrEmpty);
        }
        let total = 4usize
            .checked_add(frame_len)
            .ok_or(WtProtocolError::FrameTooLargeOrEmpty)?;
        let frame = buf.get(4..total).ok_or(WtProtocolError::MalformedFrame)?;
        let (&tag, body) = frame.split_first().ok_or(WtProtocolError::MalformedFrame)?;
        Ok((tag, body, total))
    }

    /// Encodes a client handshake request stream frame carrying desired bulk pool size, client
    /// reliable message receive ceiling, and opaque `auth_payload`.
    pub fn encode_handshake_request(
        bulk_streams: u8,
        max_reliable_message: u32,
        auth_payload: &[u8],
    ) -> Result<Vec<u8>, WtProtocolError> {
        if max_reliable_message == 0 || auth_payload.len() > MAX_AUTH_PAYLOAD_BYTES {
            return Err(WtProtocolError::FrameTooLargeOrEmpty);
        }
        let body = super::handshake_bytes(
            &[],
            WT_PROTOCOL_VERSION,
            &[clamp_bulk_streams(bulk_streams)],
            max_reliable_message,
            auth_payload,
        );
        encode_stream_frame(FRAME_TAG_HANDSHAKE_REQ, &body, MAX_AUTH_PAYLOAD_BYTES + 7)
    }

    /// Decodes a client handshake request body (without outer length/tag header).
    pub fn decode_handshake_request(body: &[u8]) -> Result<WtHandshakeRequest, WtProtocolError> {
        let (bulk_streams, max_reliable_message, auth) = decode_limits(body)?;
        if auth.len() > MAX_AUTH_PAYLOAD_BYTES {
            return Err(WtProtocolError::FrameTooLargeOrEmpty);
        }
        Ok(WtHandshakeRequest {
            version: WT_PROTOCOL_VERSION,
            bulk_streams,
            max_reliable_message,
            auth_payload: auth.to_vec(),
        })
    }

    fn decode_limits(body: &[u8]) -> Result<(u8, u32, &[u8]), WtProtocolError> {
        if body.len() < 7 {
            return Err(WtProtocolError::MalformedFrame);
        }
        let ([streams], limit, auth) = super::versioned_limits(
            body,
            WT_PROTOCOL_VERSION,
            WtProtocolError::MalformedFrame,
            WtProtocolError::UnsupportedVersion,
        )?;
        if !(MIN_BULK_STREAMS..=MAX_BULK_STREAMS).contains(streams) {
            return Err(WtProtocolError::InvalidBulkPoolSize(*streams));
        }
        if limit == 0 {
            return Err(WtProtocolError::FrameTooLargeOrEmpty);
        }
        Ok((*streams, limit, auth))
    }

    /// Encodes a server handshake accept stream frame.
    pub fn encode_handshake_ok(
        bulk_streams: u8,
        max_reliable_message: u32,
    ) -> Result<Vec<u8>, WtProtocolError> {
        if max_reliable_message == 0 {
            return Err(WtProtocolError::FrameTooLargeOrEmpty);
        }
        let body = super::handshake_bytes(
            &[],
            WT_PROTOCOL_VERSION,
            &[clamp_bulk_streams(bulk_streams)],
            max_reliable_message,
            &[],
        );
        encode_stream_frame(FRAME_TAG_HANDSHAKE_OK, &body, 64)
    }

    /// Encodes a server handshake reject stream frame.
    pub fn encode_handshake_reject(
        reason_code: u16,
        reason: &str,
    ) -> Result<Vec<u8>, WtProtocolError> {
        let body = super::rejection_bytes(&[], reason_code, reason);
        encode_stream_frame(FRAME_TAG_HANDSHAKE_REJECT, &body, 512)
    }

    /// Decodes a server handshake response given `(tag, body)`.
    pub fn decode_handshake_response(
        tag: u8,
        body: &[u8],
    ) -> Result<WtHandshakeResponse, WtProtocolError> {
        match tag {
            FRAME_TAG_HANDSHAKE_OK => {
                if body.len() != 7 {
                    return Err(WtProtocolError::MalformedFrame);
                }
                let (bulk_streams, max_reliable_message, _) = decode_limits(body)?;
                Ok(WtHandshakeResponse::Accepted {
                    version: WT_PROTOCOL_VERSION,
                    bulk_streams,
                    max_reliable_message,
                })
            }
            FRAME_TAG_HANDSHAKE_REJECT => {
                let (reason_code, reason) =
                    super::decode_rejection(body).ok_or(WtProtocolError::MalformedFrame)?;
                Ok(WtHandshakeResponse::Rejected {
                    reason_code,
                    reason,
                })
            }
            _ => Err(WtProtocolError::MalformedFrame),
        }
    }

    /// Encodes a `Lane::UnreliableFast` datagram frame.
    #[must_use]
    pub fn encode_datagram_data(payload: &[u8]) -> Vec<u8> {
        datagram(DATAGRAM_TAG_DATA, payload)
    }
    /// Encode an unreliable message preserving its semantic lane.
    pub fn encode_lane_datagram(lane: Lane, payload: &[u8]) -> Option<Vec<u8>> {
        let tag = match lane {
            Lane::UnreliableFast => DATAGRAM_TAG_DATA,
            Lane::UnreliableLatest => DATAGRAM_TAG_LATEST,
            _ => return None,
        };
        Some(datagram(tag, payload))
    }
    fn datagram(tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + payload.len());
        out.push(tag);
        out.extend_from_slice(payload);
        out
    }

    /// Encode a cumulative receiver report without requesting retransmission.
    pub fn encode_received_bytes(bytes: u64) -> [u8; 9] {
        encode_keepalive_datagram(DATAGRAM_TAG_RECEIVED_BYTES, bytes)
    }

    /// Encodes a keepalive ping (`DATAGRAM_TAG_PING`) or pong (`DATAGRAM_TAG_PONG`) datagram.
    #[must_use]
    pub fn encode_keepalive_datagram(tag: u8, seq: u64) -> [u8; 9] {
        let [a, b, c, d, e, f, g, h] = seq.to_le_bytes();
        [tag, a, b, c, d, e, f, g, h]
    }

    /// Decodes a QUIC datagram payload.
    pub fn decode_datagram(raw: &[u8]) -> Result<DecodedWtDatagram<'_>, WtProtocolError> {
        let (&tag, rest) = raw.split_first().ok_or(WtProtocolError::MalformedFrame)?;
        match tag {
            DATAGRAM_TAG_DATA => Ok(DecodedWtDatagram::Data(Lane::UnreliableFast, rest)),
            DATAGRAM_TAG_LATEST => Ok(DecodedWtDatagram::Data(Lane::UnreliableLatest, rest)),
            DATAGRAM_TAG_RECEIVED_BYTES => {
                Ok(DecodedWtDatagram::ReceivedBytes(u64::from_le_bytes(
                    rest.try_into()
                        .map_err(|_| WtProtocolError::MalformedFrame)?,
                )))
            }
            DATAGRAM_TAG_PING | DATAGRAM_TAG_PONG => {
                let seq = u64::from_le_bytes(
                    rest.try_into()
                        .map_err(|_| WtProtocolError::MalformedFrame)?,
                );
                if tag == DATAGRAM_TAG_PING {
                    Ok(DecodedWtDatagram::Ping(seq))
                } else {
                    Ok(DecodedWtDatagram::Pong(seq))
                }
            }
            _ => Err(WtProtocolError::MalformedFrame),
        }
    }

    impl core::error::Error for WtProtocolError {}
}

/// Symmetric reliable and fast-lane receive ceilings for WS, Steam and WebRTC.
pub mod dual_limit {
    use alloc::{string::String, vec::Vec};
    use core::fmt;
    /// Largest rejection reason on the wire in bytes.
    pub const MAX_REASON_BYTES: usize = 256;
    /// Returns the longest complete UTF-8 prefix that fits in the rejection frame.
    #[must_use]
    pub fn truncate_reason(reason: &str) -> &str {
        reason
            .get(..reason.floor_char_boundary(MAX_REASON_BYTES))
            .unwrap_or_default()
    }
    /// Current dual-limit stream handshake protocol version (WebSocket, WebRTC, Steam GNS).
    pub const PROTOCOL_VERSION: u16 = 1;

    /// Frame tag: client -> server handshake.
    pub const TAG_HANDSHAKE_REQ: u8 = 0x01;
    /// Frame tag: server -> client handshake accepted.
    pub const TAG_HANDSHAKE_OK: u8 = 0x02;
    /// Frame tag: server -> client handshake rejected.
    pub const TAG_HANDSHAKE_REJECT: u8 = 0x03;
    pub use super::MAX_AUTH_PAYLOAD_BYTES;

    /// handshake binary framing error.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ProtocolError {
        /// Frame was empty, truncated, or structurally invalid.
        MalformedFrame,
        /// Payload exceeded the configured lane limit.
        PayloadTooLarge,
        /// Protocol version did not match [`PROTOCOL_VERSION`].
        UnsupportedVersion(u16),
    }

    impl fmt::Display for ProtocolError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::MalformedFrame => f.write_str("malformed handshake frame"),
                Self::PayloadTooLarge => f.write_str("handshake payload exceeded configured limit"),
                Self::UnsupportedVersion(v) => {
                    write!(f, "unsupported handshake protocol version {v}")
                }
            }
        }
    }

    impl core::error::Error for ProtocolError {}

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

    /// Encodes a client handshake request frame carrying symmetric receive ceilings.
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
        Ok(super::handshake_bytes(
            &[TAG_HANDSHAKE_REQ],
            PROTOCOL_VERSION,
            &max_reliable_message.to_be_bytes(),
            max_unreliable_payload,
            auth_payload,
        ))
    }

    /// Decodes a client handshake request from a binary handshake message.
    pub fn decode_handshake_request(raw: &[u8]) -> Result<HandshakeRequest, ProtocolError> {
        let Some((&tag, rest)) = raw.split_first() else {
            return Err(ProtocolError::MalformedFrame);
        };
        if tag != TAG_HANDSHAKE_REQ {
            return Err(ProtocolError::MalformedFrame);
        }
        let (max_reliable_message, max_unreliable_payload, auth) = decode_limits(rest)?;
        if auth.len() > MAX_AUTH_PAYLOAD_BYTES {
            return Err(ProtocolError::PayloadTooLarge);
        }
        Ok(HandshakeRequest {
            version: PROTOCOL_VERSION,
            max_reliable_message,
            max_unreliable_payload,
            auth_payload: auth.to_vec(),
        })
    }

    fn decode_limits(body: &[u8]) -> Result<(u32, u32, &[u8]), ProtocolError> {
        let (raw, unreliable, auth) = super::versioned_limits(
            body,
            PROTOCOL_VERSION,
            ProtocolError::MalformedFrame,
            ProtocolError::UnsupportedVersion,
        )?;
        let reliable = u32::from_be_bytes(*raw);
        if reliable == 0 || unreliable == 0 {
            return Err(ProtocolError::MalformedFrame);
        }
        Ok((reliable, unreliable, auth))
    }

    /// Encodes a server handshake acceptance frame.
    #[must_use]
    pub fn encode_handshake_ok(max_reliable_message: u32, max_unreliable_payload: u32) -> Vec<u8> {
        super::handshake_bytes(
            &[TAG_HANDSHAKE_OK],
            PROTOCOL_VERSION,
            &max_reliable_message.to_be_bytes(),
            max_unreliable_payload,
            &[],
        )
    }

    /// Encodes a server handshake rejection frame.
    #[must_use]
    pub fn encode_handshake_reject(reason_code: u16, reason: &str) -> Vec<u8> {
        super::rejection_bytes(&[TAG_HANDSHAKE_REJECT], reason_code, reason)
    }

    /// Decodes a server handshake response from a binary handshake message.
    pub fn decode_handshake_response(raw: &[u8]) -> Result<HandshakeResponse, ProtocolError> {
        let Some((&tag, rest)) = raw.split_first() else {
            return Err(ProtocolError::MalformedFrame);
        };
        match tag {
            TAG_HANDSHAKE_OK => {
                if rest.len() != 10 {
                    return Err(ProtocolError::MalformedFrame);
                }
                let (max_reliable_message, max_unreliable_payload, _) = decode_limits(rest)?;
                Ok(HandshakeResponse::Accepted {
                    version: PROTOCOL_VERSION,
                    max_reliable_message,
                    max_unreliable_payload,
                })
            }
            TAG_HANDSHAKE_REJECT => {
                let (reason_code, reason) =
                    super::decode_rejection(rest).ok_or(ProtocolError::MalformedFrame)?;
                Ok(HandshakeResponse::Rejected {
                    reason_code,
                    reason,
                })
            }
            _ => Err(ProtocolError::MalformedFrame),
        }
    }
}

fn decode_rejection(body: &[u8]) -> Option<(u16, alloc::string::String)> {
    let (code, reason) = body.split_first_chunk()?;
    if reason.len() > dual_limit::MAX_REASON_BYTES {
        return None;
    }
    Some((
        u16::from_be_bytes(*code),
        core::str::from_utf8(reason).ok()?.into(),
    ))
}
