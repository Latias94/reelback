//! Pure-Rust `#![no_std]` authenticated UDP [`reelback_core::TransportDriver`] for Reelback
//! (ADR-0001, ADR-0003).
//!
//! # Architecture
//!
//! - **Zero `tokio`, zero `async`, zero C/C++ TLS**: the core protocol ([`UdpServerCore`] /
//!   [`UdpClientCore`]) is completely Sans-IO and `#![no_std]` (+ `alloc`).
//! - **Stateless anti-amplification cookies**: `ClientHello` packets shorter than
//!   [`MIN_CLIENT_HELLO_BYTES`] (128 B) are silently dropped; valid `ClientHello` packets receive
//!   a 73-byte BLAKE3-keyed, source-address-bound `CookieChallenge` (`< 0.58x` amplification)
//!   with zero server session allocation until authenticated `ClientConnect` completes.
//! - **Authenticated encryption & 3-way fresh-salt key schedule**: Every `ClientConnect`,
//!   `ServerAccept`, and `Data` packet is authenticated and encrypted with RFC 8439
//!   ChaCha20-Poly1305. Each `ServerAccept` mixes a strictly unique server-generated 192-bit
//!   `server_session_salt` into both its own AEAD key and the data-plane [`SessionKeys`], and
//!   sessions promote (and invoke [`reelback_core::AuthHook`]) only after the client's 3-way
//!   `HandshakeConfirm` proves live possession of the fresh session keys — preventing AEAD nonce
//!   reuse and post-disconnect replay resurrection without stateful tombstone caches.
//! - **Three-lane isolation**:
//!   - `Lane::UnreliableFast`: unretried datagrams (`software_retransmits == 0`) with deadline drop.
//!   - `Lane::ReliableBulk`: unordered chunked transfer with lazy bounded reassembly and selective ARQ.
//!   - `Lane::ReliableOrdered`: ordered reliable messages on an independent KCP-style selective ARQ
//!     window (`1.5x` RTO backoff, fast retransmit after 2 out-of-order skips).

#![no_std]
#![forbid(unsafe_code)]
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

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod cc;
pub mod crypto;
pub mod endpoint;
pub mod reliable;
#[cfg(all(feature = "std", not(target_arch = "wasm32")))]
pub mod socket;
pub mod wire;

pub use cc::{BLACKHOLE_FLOOR_DATAGRAM_BYTES, BLACKHOLE_STEP_DATAGRAM_BYTES, CongestionConfig};
pub use crypto::{
    CookieSecret, CryptoError, Direction, HandshakeKeys, ReplayWindow, SessionKeys, UdpPsk,
};
pub use endpoint::{UdpClientCore, UdpConfig, UdpDatagram, UdpServerCore};
pub use reliable::ReliableLaneConfig;
#[cfg(all(feature = "std", not(target_arch = "wasm32")))]
pub use socket::{UdpClientDriver, UdpServerDriver};
pub use wire::{
    AEAD_TAG_BYTES, COOKIE_BYTES, COOKIE_CHALLENGE_BYTES, DATA_HEADER_BYTES, DATA_OVERHEAD_BYTES,
    MAX_AUTH_PAYLOAD_BYTES, MIN_CLIENT_HELLO_BYTES, NONCE_ENTROPY_BYTES, UDP_PROTOCOL_VERSION,
    UdpPeerAddr, WireError,
};
