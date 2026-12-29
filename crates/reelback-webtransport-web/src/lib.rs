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
//! # fn main() -> Result<(),reelback_webtransport_web::WebTransportWebError> {
//! let mut wt = WebTransportWebCore::connect(
//!     "https://127.0.0.1:4433/".into(),
//!     b"token".to_vec(),
//!     WebTransportWebConfig::default(),
//! )?;
//! assert!(matches!(wt.pop_worker_command(), Some(WorkerCommand::Connect { .. })));
//!
//! let mut ws = WebSocketWebCore::connect(
//!     "wss://example.com/ws".into(),
//!     b"token".to_vec(),
//!     WebSocketWebConfig::default(),
//! )?;
//! assert!(matches!(ws.pop_worker_command(), Some(WorkerCommand::ConnectWebSocket { .. })));
//! # Ok(())
//! # }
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

pub use reelback_core::transport_framing::wt as protocol;
// Use the same credit and failure paths as the mux, including the Wasm IPC pump.
macro_rules! browser_client {
    ($ty:ident) => {
        impl<const WS: bool> reelback_core::ClientTransport for $ty<WS> {
            fn poll_client(
                &mut self,
                now: Timestamp,
                events: &mut Vec<reelback_core::ClientTransportEvent>,
                budget: PollBudget,
            ) -> PollOutcome {
                let mut batch = core::mem::take(&mut self.client_events);
                let outcome = TransportDriver::poll(self, now, &mut batch, budget);
                events.extend(
                    batch
                        .drain(..)
                        .map(reelback_core::ClientTransportEvent::from),
                );
                self.client_events = batch;
                outcome
            }
            fn try_send(
                &mut self,
                message: OutboundMessage,
                now: Timestamp,
            ) -> Result<(), RejectedMessage> {
                TransportDriver::try_send(self, self.session_id(), message, now)
            }
            fn capabilities(&self) -> Option<TransportCapabilities> {
                TransportDriver::capabilities(self, self.session_id())
            }
            fn payload_limits(&self) -> Option<PayloadLimits> {
                TransportDriver::payload_limits(self, self.session_id())
            }
            fn telemetry(&self, now: Timestamp) -> Option<TransportTelemetry> {
                TransportDriver::telemetry(self, self.session_id(), now)
            }
            fn flush(&mut self, now: Timestamp) {
                TransportDriver::flush(self, now);
            }
            fn disconnect(&mut self, reason: DisconnectReason) {
                TransportDriver::disconnect(self, self.session_id(), reason);
            }
            fn notify_visibility(&mut self, visible: bool) {
                self.notify_page_visibility(visible);
            }
            fn take_resync_needed(&mut self) -> bool {
                self.take_foreground_resync_needed()
            }
        }
    };
}

pub mod state;

#[cfg(target_arch = "wasm32")]
pub mod wasm_driver;

/// Embedded zero-COOP/COEP Dedicated Web Worker JavaScript implementation.
///
/// Supports both WebTransport and WebSocket sessions. May be spawned directly via
/// `Blob` URL or served from a static same-origin URL under strict CSP policies.
pub const WORKER_SCRIPT_SOURCE: &str = include_str!("../js/reelback_wt_worker.js");

pub use protocol::*;
pub use protocol::{
    DecodedWtDatagram as DecodedDatagram, WtHandshakeRequest as HandshakeRequest,
    WtHandshakeResponse as HandshakeResponse, WtProtocolError as ProtocolError,
};
pub use state::{
    PageVisibility, VisibilityResilienceController, WebSocketWebConfig, WebSocketWebCore,
    WebTransportWebConfig, WebTransportWebCore, WebTransportWebError, WorkerCommand, WorkerEvent,
};
#[cfg(target_arch = "wasm32")]
pub use wasm_driver::{WebSocketWebDriver, WebTransportWebDriver};
