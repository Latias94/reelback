//! Safe host boundary for Steamworks sockets. The game owns the SDK callback pump.
use crate::{
    GnsConnHandle, GnsInboundFrame, GnsLaneSpec, GnsQuickStatus, GnsSendError, GnsSendFlags,
    GnsSocketBackend,
};
use alloc::{collections::VecDeque, vec::Vec};
use reelback_core::DisconnectReason;

/// Valve EResult subset used by socket operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum SteamEResult {
    /// Operation succeeded.
    Ok = 1,
    /// Unclassified SDK failure.
    Fail = 2,
    /// Connection unavailable.
    NoConnection = 3,
    /// Invalid message or size.
    InvalidParam = 8,
    /// Invalid connection state.
    InvalidState = 11,
    /// Native send buffer is full.
    LimitExceeded = 25,
    /// Unreliable message cannot currently be queued.
    Ignored = 41,
}

impl SteamEResult {
    /// Translates send results into the driver's portable error categories.
    pub fn into_send_result(self) -> Result<(), GnsSendError> {
        match self {
            Self::Ok => Ok(()),
            Self::LimitExceeded | Self::Ignored => Err(GnsSendError::BufferFull),
            Self::InvalidParam => Err(GnsSendError::TooLarge),
            _ => Err(GnsSendError::NotConnected),
        }
    }
}

/// Fields extracted from SteamNetConnectionRealTimeStatus_t plus the host MTU hint.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SteamNetRealTimeStatus {
    /// Native ping, negative when unknown.
    pub ping_ms: i32,
    /// Local connection quality in [0, 1], negative when unavailable.
    pub connection_quality_local: f32,
    /// Reliable bytes waiting to send.
    pub pending_reliable: i32,
    /// Reliable bytes sent but not acknowledged.
    pub sent_unacked_reliable: i32,
    /// Unreliable bytes waiting to send.
    pub pending_unreliable: i32,
    /// Optional path payload ceiling before framing.
    pub max_unreliable_payload: Option<usize>,
}

impl From<SteamNetRealTimeStatus> for GnsQuickStatus {
    fn from(s: SteamNetRealTimeStatus) -> Self {
        let q = s.connection_quality_local;
        Self {
            ping_ms: s.ping_ms.try_into().ok(),
            packet_loss_ppm: (0.0..=1.0)
                .contains(&q)
                .then_some(((1.0 - q) * 1_000_000.0 + 0.5) as u32),
            pending_reliable_bytes: (s.pending_reliable.max(0) as usize)
                .saturating_add(s.sent_unacked_reliable.max(0) as usize),
            pending_unreliable_bytes: s.pending_unreliable.max(0) as usize,
            max_unreliable_payload: s.max_unreliable_payload,
        }
    }
}

/// Implement on a game-local wrapper around the SDK. Resolve raw handles through
/// the game's connection table. For nonzero lanes use native SendMessages with
/// m_idxLane set. The SDK's plain SendMessageToConnection defaults to lane zero.
/// Copy received bytes before releasing the SDK message.
///
/// The recipe uses a stand-in for the optional SDK and a game-side adapter for
/// typed connections, send flags and status conversion. The driver wiring is
/// compiled without linking Valve binaries.
///
/// ```rust
/// use reelback_steam::*;
/// # mod steamworks {pub mod networking_sockets {pub struct NetworkingSockets;}}
/// use steamworks::networking_sockets::NetworkingSockets;
/// # mod sdk {
/// # use super::*;
/// # pub fn send(_: &NetworkingSockets, _: u32, _: &[u8], _: u32, _: u16) -> SteamEResult { SteamEResult::Ok }
/// # pub fn receive(_: &NetworkingSockets, _: u32, _: usize) -> Vec<(u16,Vec<u8>)> { vec![] }
/// # pub fn lanes(_: &NetworkingSockets, _: u32, _: &[GnsLaneSpec]) -> SteamEResult { SteamEResult::Ok }
/// # pub fn status(_: &NetworkingSockets, _: u32) -> Option<SteamNetRealTimeStatus> { None }
/// # pub fn flush(_: &NetworkingSockets, _: u32) {}
/// # pub fn close(_: &NetworkingSockets, _: u32, _: i32, _: bool) {}
/// # }
/// // The game's sdk module resolves typed connections and translates native results.
/// struct PcSockets(NetworkingSockets);
/// impl SteamworksSocketsApi for PcSockets {
///     fn send_message_to_connection(&mut self, h: u32, data: &[u8], flags: u32, lane: u16) -> SteamEResult {
///         sdk::send(&self.0, h, data, flags, lane)
///     }
///     fn receive_messages_on_connection(&mut self, h: u32, n: usize) -> Vec<(u16, Vec<u8>)> {
///         sdk::receive(&self.0, h, n)
///     }
///     fn configure_connection_lanes(&mut self, h: u32, lanes: &[GnsLaneSpec]) -> SteamEResult {
///         sdk::lanes(&self.0, h, lanes)
///     }
///     fn get_connection_real_time_status(&self, h: u32) -> Option<SteamNetRealTimeStatus> {
///         sdk::status(&self.0, h)
///     }
///     fn flush_messages_on_connection(&mut self, h: u32) { sdk::flush(&self.0, h) }
///     fn close_connection(&mut self, h: u32, code: i32, linger: bool) {
///         sdk::close(&self.0, h, code, linger)
///     }
/// }
/// # fn main() -> Result<(), GnsError> {
/// # let (sockets, ticket, handle) = (NetworkingSockets, vec![42], 12);
/// let backend = SteamworksGnsBackend::new(PcSockets(sockets));
/// let mut driver = GnsTransportDriver::new_client(backend, GnsConfig::default(), ticket)?;
/// // From the Connected callback for an outbound dial:
/// driver.backend_mut().connected(GnsConnHandle(handle), false);
/// # Ok(())
/// # }
/// ```
pub trait SteamworksSocketsApi {
    /// Sends the supplied flag bits and native lane index unchanged.
    fn send_message_to_connection(
        &mut self,
        handle: u32,
        payload: &[u8],
        flags: u32,
        lane: u16,
    ) -> SteamEResult;
    /// Returns at most max_messages owned (native lane, payload) pairs.
    fn receive_messages_on_connection(
        &mut self,
        handle: u32,
        max_messages: usize,
    ) -> Vec<(u16, Vec<u8>)>;
    /// Configures native priorities and weights in lane order.
    fn configure_connection_lanes(&mut self, handle: u32, lanes: &[GnsLaneSpec]) -> SteamEResult;
    /// Reads native connection telemetry.
    fn get_connection_real_time_status(&self, handle: u32) -> Option<SteamNetRealTimeStatus>;
    /// Flushes queued messages.
    fn flush_messages_on_connection(&mut self, handle: u32);
    /// Releases the host's handle, honoring Valve's linger flag.
    fn close_connection(&mut self, handle: u32, code: i32, linger: bool);
}

/// Callback-driven bridge with round-robin reception across live connections.
pub struct SteamworksGnsBackend<S: SteamworksSocketsApi> {
    api: S,
    handles: VecDeque<GnsConnHandle>,
    events: VecDeque<GnsInboundFrame>,
}

impl<S: SteamworksSocketsApi> SteamworksGnsBackend<S> {
    /// Takes ownership of the game's sockets adapter.
    pub fn new(api: S) -> Self {
        Self {
            api,
            handles: VecDeque::new(),
            events: VecDeque::new(),
        }
    }

    /// Access to the game adapter for dialing and pumping native callbacks.
    pub fn api_mut(&mut self) -> &mut S {
        &mut self.api
    }

    /// Transfers ownership of a newly established connection to the bridge.
    pub fn connected(&mut self, handle: GnsConnHandle, inbound: bool) {
        if !self.handles.contains(&handle) {
            self.handles.push_back(handle);
            self.events
                .push_back(GnsInboundFrame::Connected { handle, inbound });
        }
    }

    /// Report the native terminal callback while the SDK handle is still readable,
    /// before releasing it. Do not forward callbacks for locally released handles.
    /// A dial may fail before the first connected callback.
    pub fn closed(&mut self, handle: GnsConnHandle, mut reason: DisconnectReason) {
        if self.close_pending(handle) {
            return;
        }
        if self.handles.contains(&handle) {
            // Bound termination work even if the SDK keeps producing data. Read one
            // extra item to distinguish a full, drained queue from truncation.
            const MAX_MESSAGES: usize = 256;
            const MAX_BYTES: usize = 4 * 1024 * 1024;
            let mut remaining = MAX_BYTES;
            for i in 0..=MAX_MESSAGES {
                let Some((gns_lane, payload)) =
                    self.api.receive_messages_on_connection(handle.0, 1).pop()
                else {
                    break;
                };
                if i == MAX_MESSAGES || payload.len() > remaining {
                    if !matches!(reason, DisconnectReason::AuthRejected(_)) {
                        reason = DisconnectReason::TransportFault(413);
                    }
                    break;
                }
                remaining -= payload.len();
                self.events.push_back(GnsInboundFrame::Message {
                    handle,
                    gns_lane,
                    payload,
                });
            }
            self.forget_handle(handle);
        }
        self.events
            .push_back(GnsInboundFrame::Closed { handle, reason });
    }

    fn forget_handle(&mut self, handle: GnsConnHandle) -> bool {
        let Some(index) = self.handles.iter().position(|&h| h == handle) else {
            return false;
        };
        self.handles.remove(index);
        true
    }
}

impl<S: SteamworksSocketsApi> Drop for SteamworksGnsBackend<S> {
    fn drop(&mut self) {
        for h in self.handles.drain(..) {
            self.api.close_connection(h.0, 0, false);
        }
    }
}

impl<S: SteamworksSocketsApi> GnsSocketBackend for SteamworksGnsBackend<S> {
    fn close_pending(&self, handle: GnsConnHandle) -> bool {
        self.events
            .iter()
            .any(|ev| matches!(ev, GnsInboundFrame::Closed {handle:h,..} if *h==handle))
    }

    fn configure_lanes(&mut self, h: GnsConnHandle, lanes: &[GnsLaneSpec]) {
        if !self.handles.contains(&h) {
            return;
        }
        if self.api.configure_connection_lanes(h.0, lanes) != SteamEResult::Ok {
            self.closed(h, DisconnectReason::TransportFault(0));
            self.api.close_connection(h.0, 0, false);
        }
    }

    fn send_message(
        &mut self,
        h: GnsConnHandle,
        lane: u16,
        flags: GnsSendFlags,
        payload: &[u8],
    ) -> Result<(), GnsSendError> {
        if !self.handles.contains(&h) {
            return Err(GnsSendError::NotConnected);
        }
        self.api
            .send_message_to_connection(h.0, payload, flags.0, lane)
            .into_send_result()
    }

    fn poll_events(&mut self, out: &mut Vec<GnsInboundFrame>, max_events: usize) {
        let n = max_events.min(self.events.len());
        out.extend(self.events.drain(..n));
        let mut remaining = max_events - n;
        for _ in 0..self.handles.len() {
            if remaining == 0 {
                break;
            }
            let Some(handle) = self.handles.pop_front() else {
                break;
            };
            self.handles.push_back(handle);
            let packets = self
                .api
                .receive_messages_on_connection(handle.0, remaining.min(32));
            for (gns_lane, payload) in packets.into_iter().take(remaining) {
                out.push(GnsInboundFrame::Message {
                    handle,
                    gns_lane,
                    payload,
                });
                remaining -= 1;
            }
        }
    }

    fn quick_status(&self, h: GnsConnHandle) -> Option<GnsQuickStatus> {
        if !self.handles.contains(&h) {
            return None;
        }
        self.api
            .get_connection_real_time_status(h.0)
            .map(Into::into)
    }

    fn flush_connection(&mut self, h: GnsConnHandle) {
        if self.handles.contains(&h) {
            self.api.flush_messages_on_connection(h.0);
        }
    }

    fn close_connection(&mut self, h: GnsConnHandle, code: u16, linger: bool) {
        // An explicit teardown consumes any queued terminal for this generation.
        self.events.retain(|ev| match ev {
            GnsInboundFrame::Connected { handle, .. }
            | GnsInboundFrame::Message { handle, .. }
            | GnsInboundFrame::Closed { handle, .. } => *handle != h,
        });
        if self.forget_handle(h) {
            self.api.close_connection(h.0, i32::from(code), linger);
        }
    }
}
