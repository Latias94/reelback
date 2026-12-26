//! Isolated `#![no_std]` Wasm32 browser WebTransport and WebSocket [`reelback_core::TransportDriver`] with
//! zero-COOP/COEP Dedicated Web Worker support (ADR-0003).
//!
//! On Wasm32, `WebTransportWebDriver` and `WebSocketWebDriver` share the embedded
//! [`WORKER_SCRIPT_SOURCE`] script. Each connection attempt spawns an isolated,
//! single-session Dedicated Web Worker, including each fallback attempt.
//!
//! [`state::BrowserCore`] is the Sans-IO state machine behind both drivers. Use
//! [`WebTransportWebCore`] or [`WebSocketWebCore`] to exchange [`WorkerCommand`]s and
//! [`WorkerEvent`]s without browser APIs.
//!
//! # Key Guarantees
//! - `#![no_std]` (`alloc`-only) and `#![forbid(unsafe_code)]`.
//! - Embedded Dedicated Web Worker script ([`WORKER_SCRIPT_SOURCE`]) using `Transferable`
//!   `ArrayBuffer` `postMessage` — requires **zero** `SharedArrayBuffer` and **zero** COOP/COEP
//!   HTTP response headers.
//! - Forces `{ allowPooling: false }` on browser `new WebTransport(url, opts)`.
//! - WebTransport opens a fixed `2..=4` pool of long-lived `Lane::ReliableBulk` streams (`0x02..=0x05`) once
//!   per connection (prevents Safari 26.4 WebKit `#317084` 16 MiB dynamic-stream stalls).
//! - WebSocket provides `ReliableFallback` on a single TCP stream with snapshot shedding.
//! - Framing matches `reelback-webtransport-native` and `reelback-ws` respectively.
//! - Background-tab visibility controller ([`VisibilityResilienceController`]) preserves Worker
//!   keepalives during 1 Hz tab throttling and signals foreground `HardResync` on tab resume.
//!
//! # Example — Sans-IO Browser Core (Host-Testable Without Browser APIs)
//!
//! ```rust
//! use reelback_webtransport_web::{
//!     WebSocketWebConfig, WebSocketWebCore, WebTransportWebConfig, WebTransportWebCore,
//!     WorkerCommand,
//! };
//!
//! let mut wt = WebTransportWebCore::connect(
//!     "https://127.0.0.1:4433/".into(),
//!     b"token".to_vec(),
//!     WebTransportWebConfig::default(),
//! )
//! .unwrap();
//! assert!(matches!(wt.pop_worker_command(), Some(WorkerCommand::Connect { .. })));
//!
//! let mut ws = WebSocketWebCore::connect(
//!     "wss://example.com/ws".into(),
//!     b"token".to_vec(),
//!     WebSocketWebConfig::default(),
//! )
//! .unwrap();
//! assert!(matches!(ws.pop_worker_command(), Some(WorkerCommand::ConnectWebSocket { .. })));
//! ```

#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![doc(html_logo_url = "https://frankorz.com/reelback/mark.svg")]
#![doc(html_favicon_url = "https://frankorz.com/reelback/mark.svg")]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::indexing_slicing
)]

extern crate alloc;

pub mod protocol;
pub mod state;

#[cfg(target_arch = "wasm32")]
pub mod wasm_driver;

/// Embedded zero-COOP/COEP Dedicated Web Worker JavaScript implementation.
///
/// Supports both WebTransport and WebSocket sessions. May be spawned directly via
/// `Blob` URL or served from a static same-origin URL under strict CSP policies.
pub const WORKER_SCRIPT_SOURCE: &str = include_str!("../js/reelback_wt_worker.js");

pub use protocol::{
    DATAGRAM_TAG_DATA, DATAGRAM_TAG_PING, DATAGRAM_TAG_PONG, DecodedDatagram, FRAME_TAG_DATA,
    FRAME_TAG_HANDSHAKE_OK, FRAME_TAG_HANDSHAKE_REJECT, FRAME_TAG_HANDSHAKE_REQ, HandshakeRequest,
    HandshakeResponse, MAX_AUTH_PAYLOAD_BYTES, MAX_BULK_STREAMS, MIN_BULK_STREAMS, ProtocolError,
    STREAM_ROLE_BULK_BASE, STREAM_ROLE_ORDERED, WT_PROTOCOL_VERSION, bulk_role_for_slot,
    clamp_bulk_streams, decode_datagram, decode_handshake_request, decode_handshake_response,
    decode_stream_frame, encode_datagram_data, encode_handshake_ok, encode_handshake_reject,
    encode_handshake_request, encode_keepalive_datagram, encode_stream_frame, parse_stream_role,
};
pub use state::{
    PageVisibility, VisibilityResilienceController, WebSocketWebConfig, WebSocketWebCore,
    WebTransportWebConfig, WebTransportWebCore, WebTransportWebError, WorkerCommand, WorkerEvent,
};
#[cfg(target_arch = "wasm32")]
pub use wasm_driver::{WebSocketWebDriver, WebTransportWebDriver};
