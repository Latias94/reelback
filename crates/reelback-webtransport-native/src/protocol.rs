//! Shared WebTransport six-lane stream-role & length-prefixed framing protocol (ADR-0003).
//!
//! The v2 wire codec lives in [reelback_core::transport_framing::wt]. This module
//! adds the asynchronous stream reader for native WebTransport.

use crate::ProtocolError;
pub use reelback_core::transport_framing::wt::*;

/// Length includes the semantic tag. The caller writes the payload separately.
pub(crate) fn stream_header(tag: u8, len: usize, max: usize) -> Option<[u8; 5]> {
    if len > max {
        return None;
    }
    let [a, b, c, d] = u32::try_from(len.checked_add(1)?).ok()?.to_be_bytes();
    Some([a, b, c, d, tag])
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
    let [tag] = tag_buf;
    Ok((tag, payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HandshakeResponse;

    #[test]
    fn v2_roles_fence_the_fixed_pool_and_receiver_report() -> Result<(), ProtocolError> {
        assert_eq!(WT_PROTOCOL_VERSION, 2);
        assert_eq!(
            encode_handshake_request(3, 0x01020304, b"a")?,
            [0, 0, 0, 9, 1, 0, 2, 3, 1, 2, 3, 4, 97]
        );
        assert_eq!(
            encode_handshake_ok(3, 1)?,
            [0, 0, 0, 8, 2, 0, 2, 3, 0, 0, 0, 1]
        );
        assert!(parse_stream_role(bulk_role_for_slot(4), 4).is_err());
        assert!(parse_stream_role(STREAM_ROLE_GAMEPLAY, 5).is_err());
        assert_eq!(
            decode_handshake_request(&[0, 1, 2, 0, 0, 0, 1]),
            Err(ProtocolError::UnsupportedVersion(1))
        );
        for size in MIN_BULK_STREAMS..=MAX_BULK_STREAMS {
            let roles = (0..=u8::MAX)
                .filter_map(|role| parse_stream_role(role, size).ok())
                .collect::<Vec<_>>();
            assert_eq!(roles.len(), usize::from(size) + 2);
            assert_eq!(parse_stream_role(1, size)?, WtStreamRole::Ordered);
            assert_eq!(parse_stream_role(6, size)?, WtStreamRole::Gameplay);
            for i in 0..size {
                assert_eq!(
                    parse_stream_role(bulk_role_for_slot(i), size)?,
                    WtStreamRole::Bulk(i)
                );
            }
        }
        assert_eq!(
            decode_datagram(&encode_received_bytes(42))?,
            DecodedWtDatagram::ReceivedBytes(42)
        );
        assert!(decode_datagram(&[DATAGRAM_TAG_RECEIVED_BYTES, 1]).is_err());
        Ok(())
    }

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
