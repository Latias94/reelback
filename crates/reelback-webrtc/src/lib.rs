//! Isolated Sans-IO WebRTC (ICE-Lite + DTLS + SCTP) six-lane [`reelback_core::TransportDriver`] for Reelback
//! built on `str0m` (`rust-crypto` feature; zero `tokio`, zero `openssl-sys`, zero `web-sys`)
//! (ADR-0001, ADR-0003).
//!
//! # Semantic Lane Mapping
//!
//! | Reelback [`Lane`](reelback_core::Lane) | SCTP DataChannel | Delivery Semantics |
//! | --- | --- | --- |
//! | `Lane::UnreliableFast` | `"rb-fast"` (`ordered=false, maxRetransmits=0`) | `UnreliableCapability::PartialReliability`, zero software ARQ |
//! | `Lane::UnreliableLatest` | `"rb-latest"` (`ordered=false, maxRetransmits=0`) | Replaceable, unordered, zero retransmits |
//! | `Lane::ReliableUnordered` | `"rb-unordered"` (`ordered=false, reliable`) | Unordered, native SCTP ARQ |
//! | `Lane::ReliableOrderedGameplay` | `"rb-gameplay"` (`ordered=true, reliable`) | Ordered gameplay data, isolated from structural control |
//! | `Lane::ReliableBulk` | `"rb-bulk"` (`ordered=false, reliable`) | `BulkCapability::ReliableUnordered`, native SCTP ARQ |
//! | `Lane::ReliableOrdered` | `"rb-ordered"` (`ordered=true, reliable`) | Ordered control + symmetric `AuthHook` handshake |
//!
//! Only the structural channel uses a binary frame tag. Other channels use binary
//! data for nonempty payloads and a single text NUL to represent empty payloads.
//! The fast channel also carries text probes and responses. Data-only sessions report
//! round-trip probe loss and peer-confirmed payload goodput when media stats are absent.
//! Bandwidth falls back to this measured goodput when no native estimate is available.
//!
//! # Authentication failures
//! [`WebRtcServerDriver`] (`ServerTransport`) authenticates synchronously or queues tickets for
//! host review via `ServerTransport::{poll_auth_requests, complete_auth}`; [`WebRtcClientDriver`]
//! implements `ClientTransport`. A handshake rejection surfaces as
//! `DisconnectReason::AuthRejected(AuthRejectReason)` locally and on the client when the ordered
//! reject frame arrives. A timeout or channel failure without that frame has no authenticated
//! rejection code. After admission a plain SCTP shutdown cannot convey `AuthRejected`.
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
    IceServerConfig, SignalingMessage, WebRtcClientDriver, WebRtcConfig, WebRtcDatagram,
    WebRtcError, WebRtcServerDriver,
};
pub use protocol::{
    HandshakeRequest, HandshakeResponse, LABEL_BULK, LABEL_FAST, LABEL_GAMEPLAY, LABEL_LATEST,
    LABEL_ORDERED, LABEL_UNORDERED, MAX_AUTH_PAYLOAD_BYTES, MAX_SDP_BYTES, ProtocolError,
    WEBRTC_PROTOCOL_VERSION, lane_from_label, lane_label,
};
