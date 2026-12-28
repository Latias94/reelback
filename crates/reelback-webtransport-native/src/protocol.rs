//! Shared WebTransport three-lane stream-role & length-prefixed framing protocol (ADR-0003).
//!
//! Pure wire codecs live in [`reelback_core::transport_framing::wt`] and are shared
//! byte-for-byte with `reelback-webtransport-web`. This module adds the async `wtransport`
//! stream reader.

use crate::ProtocolError;
pub use reelback_core::transport_framing::wt::*;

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
