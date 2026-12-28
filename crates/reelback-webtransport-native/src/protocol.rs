//! Shared WebTransport three-lane stream-role & length-prefixed framing protocol (ADR-0003).
//!
//! Pure wire codecs live in [`reelback_core::transport_framing::wt`] and are shared
//! byte-for-byte with `reelback-webtransport-web`. This module adds the async `wtransport`
//! stream reader.

pub use reelback_core::transport_framing::wt::{
    DATAGRAM_TAG_DATA, DATAGRAM_TAG_PING, DATAGRAM_TAG_PONG, DecodedWtDatagram as DecodedDatagram,
    FRAME_TAG_DATA, FRAME_TAG_HANDSHAKE_OK, FRAME_TAG_HANDSHAKE_REJECT, FRAME_TAG_HANDSHAKE_REQ,
    MAX_AUTH_PAYLOAD_BYTES, MAX_BULK_STREAMS, MAX_REASON_BYTES, MIN_BULK_STREAMS,
    STREAM_ROLE_BULK_BASE, STREAM_ROLE_ORDERED, WT_PROTOCOL_VERSION,
    WtHandshakeRequest as HandshakeRequest, WtHandshakeResponse as HandshakeResponse,
    WtProtocolError as ProtocolError, bulk_role_for_slot, clamp_bulk_streams, decode_datagram,
    decode_handshake_request, decode_handshake_response, decode_stream_frame, encode_datagram_data,
    encode_handshake_ok, encode_handshake_reject, encode_handshake_request,
    encode_keepalive_datagram, encode_stream_frame, parse_stream_role,
};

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
