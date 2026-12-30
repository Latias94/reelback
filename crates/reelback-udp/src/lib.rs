//! Pure-Rust `#![no_std]` authenticated UDP [`reelback_core::TransportDriver`] for Reelback
//! (ADR-0001, ADR-0003).
//!
//! # Architecture
//!
//! - **Zero `tokio`, zero `async`, zero C/C++ TLS**: the core protocol ([`UdpServerCore`] /
//!   [`UdpClientCore`]) is completely Sans-IO and `#![no_std]` (+ `alloc`). With the `std`
//!   feature enabled, [`UdpServerDriver`], [`UdpClientDriver`], and [`UdpSocketBridge::from_socket`]
//!   bind standard non-blocking `std::net::UdpSocket` sockets (including externally bound or
//!   pre-connected sockets) with zero async runtime overhead.
//! - **Stateless anti-amplification cookies**: `ClientHello` packets shorter than
//!   [`MIN_CLIENT_HELLO_BYTES`] (128 B) are silently dropped; valid `ClientHello` packets receive
//!   a 73-byte BLAKE3-keyed, source-address-bound `CookieChallenge` (`< 0.58x` amplification)
//!   with zero server session allocation until authenticated `ClientConnect` completes.
//! - **Noise-NKpsk-style hybrid X25519 + PSK key agreement & immediate forward secrecy**:
//!   Every `ClientConnect`, `ServerAccept`, and `Data` packet is authenticated and encrypted with
//!   RFC 8439 ChaCha20-Poly1305. Clients pin the server's static X25519 [`UdpPublicKey`] and send
//!   a fresh ephemeral X25519 public key in `ClientHello` (bound into the stateless cookie with
//!   zero pre-cookie elliptic-curve CPU work on the server). `ClientConnect` encrypts
//!   `auth_payload` under `PSK || X25519(client_ephemeral_sk, server_static_pk)` so even peers
//!   sharing a room [`UdpPsk`] cannot passively eavesdrop on or actively MITM other peers.
//!   `ServerAccept` carries a single-use server ephemeral X25519 public key authenticated under
//!   [`HandshakeKeys`] and a 256-bit [`HandshakeTranscript`], deriving forward-secret data-plane
//!   [`SessionKeys`] from `PSK || dh_static || dh_ephemeral || transcript_hash` (binding every
//!   wire byte including negotiated transport parameters) and immediately zeroizing both
//!   ephemeral secret keys and ratcheting internal PRNG states forward. Sessions promote (and
//!   invoke [`reelback_core::AuthHook`] or two-phase [`DeferredAuthHook`] via
//!   `bind_deferred_auth` / `from_socket_deferred_auth` + `ServerTransport::{poll_auth_requests,
//!   complete_auth}`) only after the client's 3-way `HandshakeConfirm` proves
//!   live possession of the fresh session keys.
//! - **Six semantic lanes**:
//!   - `Lane::UnreliableFast` and `Lane::UnreliableLatest`: unretried datagrams (`software_retransmits == 0`) with deadline drop (`UnreliableFast` prioritized ahead of replaceable `UnreliableLatest`).
//!   - `Lane::ReliableUnordered`, `Lane::ReliableBulk`, `Lane::ReliableOrdered`, and
//!     `Lane::ReliableOrderedGameplay`: four independent KCP-style selective ARQ windows
//!     (`1.5x` RTO backoff, fast retransmit after 2 out-of-order skips) with lazy bounded reassembly.
//!
//! # Example — Sans-IO 3-Way Authenticated Handshake
//!
//! ```rust
//! use reelback_core::{
//!     ClientTransport, ClientTransportEvent, PeerId, PollBudget, Timestamp, TransportDriver,
//!     TransportEvent,
//! };
//! use reelback_udp::{
//!     UdpClientCore, UdpConfig, UdpPeerAddr, UdpPsk, UdpServerCore, UdpServerKeypair,
//! };
//!
//! let server_keypair = UdpServerKeypair::from_secret_bytes([0x77; 32]);
//! let server_pk = server_keypair.public_key();
//! let psk = UdpPsk::new([0x5A; 32]);
//! let server_addr = UdpPeerAddr::V4([127, 0, 0, 1], 9000);
//! let client_addr = UdpPeerAddr::V4([127, 0, 0, 1], 45000);
//! let mut now = Timestamp::from_millis(16);
//!
//! let mut server = UdpServerCore::new(
//!     server_keypair,
//!     psk.clone(),
//!     [0x11; 32],
//!     |token: &[u8]| if token == b"ok" { Ok(PeerId(7)) } else { Err(401) },
//!     UdpConfig::default(),
//!     now,
//! );
//! let mut client = UdpClientCore::new(
//!     server_addr,
//!     server_pk,
//!     psk,
//!     [0x22; 32],
//!     b"ok".to_vec(),
//!     UdpConfig::default(),
//!     now,
//! )?;
//!
//! let (mut s_evs, mut c_evs) = (Vec::new(), Vec::new());
//! for _ in 0..8 {
//!     now = now.saturating_add_micros(16_000);
//!     client.poll_client(now, &mut c_evs, PollBudget::default());
//!     while let Some(dg) = client.pop_outbound() {
//!         server.receive_datagram(client_addr, &dg.payload, now);
//!     }
//!     server.poll(now, &mut s_evs, PollBudget::default());
//!     while let Some(dg) = server.pop_outbound() {
//!         client.receive_datagram(server_addr, &dg.payload, now);
//!     }
//! }
//! assert!(s_evs.iter().any(|e| matches!(e, TransportEvent::Connected { peer_id: Some(PeerId(7)), .. })));
//! assert!(c_evs.iter().any(|e| matches!(e, ClientTransportEvent::Connected { .. })));
//! # Ok::<(), reelback_udp::WireError>(())
//! ```

#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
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

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod cc;
pub mod crypto;
pub mod endpoint;
mod fragment;
pub mod reliable;
#[cfg(all(feature = "std", not(target_arch = "wasm32")))]
pub mod socket;
pub mod wire;

pub use cc::{BLACKHOLE_FLOOR_DATAGRAM_BYTES, BLACKHOLE_STEP_DATAGRAM_BYTES, CongestionConfig};
pub use crypto::{
    CookieSecret, CryptoError, DataDirection, HandshakeContext, HandshakeKeys, HandshakeTranscript,
    ReplayWindow, SessionKeys, UdpPsk, UdpPublicKey, UdpServerKeypair,
};
pub use endpoint::{DeferredAuthHook, UdpClientCore, UdpConfig, UdpDatagram, UdpServerCore};
pub use fragment::ReassemblyBudget;
pub use reliable::ReliableLaneConfig;
#[cfg(all(feature = "std", not(target_arch = "wasm32")))]
pub use socket::{UdpClientDriver, UdpEndpoint, UdpServerDriver, UdpSocketBridge};
pub use wire::{
    AEAD_TAG_BYTES, COOKIE_BYTES, COOKIE_CHALLENGE_BYTES, ClientHelloView, DATA_HEADER_BYTES,
    DATA_OVERHEAD_BYTES, MAX_AUTH_PAYLOAD_BYTES, MIN_CLIENT_HELLO_BYTES, NONCE_ENTROPY_BYTES,
    UDP_PROTOCOL_VERSION, UdpPeerAddr, WireError, X25519_KEY_BYTES,
};
