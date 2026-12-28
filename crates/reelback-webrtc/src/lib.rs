//! Isolated Sans-IO WebRTC (ICE-Lite + DTLS + SCTP) 3-lane [`reelback_core::TransportDriver`] for Reelback
//! built on `str0m` (`rust-crypto` feature; zero `tokio`, zero `openssl-sys`, zero `web-sys`)
//! (ADR-0001, ADR-0003).
//!
//! # Semantic Lane Mapping
//!
//! | Reelback [`Lane`](reelback_core::Lane) | SCTP DataChannel | Delivery Semantics |
//! | --- | --- | --- |
//! | `Lane::UnreliableFast` | `"rb-fast"` (`ordered=false, maxRetransmits=0`) | `UnreliableCapability::PartialReliability`, zero software ARQ |
//! | `Lane::ReliableBulk` | `"rb-bulk"` (`ordered=false, reliable`) | `BulkCapability::ReliableUnordered`, native SCTP ARQ |
//! | `Lane::ReliableOrdered` | `"rb-ordered"` (`ordered=true, reliable`) | Ordered control + symmetric `AuthHook` handshake |
//!
//! Fast and Bulk carry nonempty payloads as binary messages. A single text NUL
//! represents the empty payload on these two channels. Other text is invalid.
//! Ordered data already carries a binary frame tag even for empty messages.
//!
//! # Authentication failures
//! The server runs the hook synchronously while polling. A handshake rejection
//! surfaces as AuthRejected(code) locally and on the client when the ordered reject
//! frame arrives. A timeout or channel failure without that frame has no authenticated
//! rejection code. After admission a plain SCTP shutdown cannot convey AuthRejected.
//!
//! # Example — Sans-IO SDP Offer/Answer Exchange
//!
//! ```rust
//! use std::net::{IpAddr, Ipv4Addr, SocketAddr};
//! use reelback_core::{PeerId, Timestamp};
//! use reelback_webrtc::{WebRtcClientDriver, WebRtcConfig, WebRtcServerDriver};
//!
//! # fn main() -> Result<(), reelback_webrtc::WebRtcError> {
//! let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 34_001);
//! let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 34_002);
//! let now = Timestamp::from_millis(16);
//!
//! let mut server = WebRtcServerDriver::new(
//!     WebRtcConfig::default(),
//!     server_addr,
//!     |token: &[u8]| if token == b"ok" { Ok(PeerId(1)) } else { Err(401) },
//! )?;
//! let mut client = WebRtcClientDriver::new(
//!     WebRtcConfig::default(),
//!     client_addr,
//!     b"ok".to_vec(),
//! )?;
//!
//! let (client_sid, offer) = client.create_offer(now)?;
//! let (_server_sid, answer) = server.accept_offer(&offer, now)?;
//! client.accept_answer(client_sid, &answer, now)?;
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![doc(html_logo_url = "https://frankorz.com/reelback/mark.svg")]
#![doc(html_favicon_url = "https://frankorz.com/reelback/mark.svg")]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::indexing_slicing
    )
)]

pub mod driver;
pub mod protocol;

pub use driver::{
    WebRtcClientDriver, WebRtcConfig, WebRtcDatagram, WebRtcError, WebRtcServerDriver,
};
pub use protocol::{
    HandshakeRequest, HandshakeResponse, LABEL_BULK, LABEL_FAST, LABEL_ORDERED,
    MAX_AUTH_PAYLOAD_BYTES, MAX_SDP_BYTES, ProtocolError, WEBRTC_PROTOCOL_VERSION, lane_from_label,
    lane_label,
};
