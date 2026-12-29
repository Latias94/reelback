//! Safe host boundary for Steamworks sockets. The game owns the SDK callback pump.
use crate::{
    GnsConnHandle, GnsInboundFrame, GnsLaneSpec, GnsQuickStatus, GnsSendError, GnsSendFlags,
    GnsSocketBackend,
};
use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    vec::Vec,
};
use core::ops::Bound::{Excluded, Unbounded};
use reelback_core::DisconnectReason;

/// Callback-driven adapter for a host implementing [GnsSocketBackend].
///
/// Implement [GnsSocketBackend::receive_message] for native per-handle reads.
/// Forward connection callbacks to [Self::connected] and [Self::closed]. The
/// bridge polls handles round-robin and drains pending messages before closing.
/// Map SDK send limits and ignored sends to [GnsSendError::BufferFull]. Use
/// SendMessages with m_idxLane for lanes 0 through 3. Return the original m_idxLane
/// on receive and forward all native rate, queue and quality observations in GnsQuickStatus.
///
/// ```rust
/// use reelback_steam::{GnsConnHandle, GnsSocketBackend, SteamworksGnsBackend};
/// use reelback_core::DisconnectReason;
/// fn on_dial<S: GnsSocketBackend>(bridge: &mut SteamworksGnsBackend<S>, h: GnsConnHandle) {
///     bridge.dialing(h);
///     bridge.connected(h, false);
///     // At the terminal callback, while the native handle is still readable:
///     bridge.closed(h, DisconnectReason::RemoteClose(0));
/// }
/// ```
pub struct SteamworksGnsBackend<S: GnsSocketBackend> {
    api: S,
    handles: BTreeSet<GnsConnHandle>,
    dialing: BTreeSet<GnsConnHandle>,
    // Native ownership can advance before the driver consumes earlier incarnations.
    closing: BTreeMap<GnsConnHandle, usize>,
    last_read: Option<GnsConnHandle>,
    events: VecDeque<GnsInboundFrame>,
}

impl<S: GnsSocketBackend> SteamworksGnsBackend<S> {
    /// Takes ownership of the game's sockets adapter.
    pub fn new(api: S) -> Self {
        Self {
            api,
            handles: BTreeSet::new(),
            dialing: BTreeSet::new(),
            closing: BTreeMap::new(),
            last_read: None,
            events: VecDeque::new(),
        }
    }

    /// Access to the game adapter for dialing and pumping native callbacks.
    pub fn api_mut(&mut self) -> &mut S {
        &mut self.api
    }

    /// Register each outbound dial before forwarding callbacks. This distinguishes
    /// a reused handle's pre-connect failure from a repeated terminal callback.
    pub fn dialing(&mut self, handle: GnsConnHandle) {
        if !self.handles.contains(&handle) {
            self.dialing.insert(handle);
        }
    }

    /// Transfers ownership of a newly established connection to the bridge.
    pub fn connected(&mut self, handle: GnsConnHandle, inbound: bool) {
        self.dialing.remove(&handle);
        if self.handles.insert(handle) {
            self.events
                .push_back(GnsInboundFrame::Connected { handle, inbound });
        }
    }

    /// Report the native terminal callback while the SDK handle is still readable,
    /// before releasing it. Do not forward callbacks for locally released handles.
    /// A dial may fail before the first connected callback.
    pub fn closed(&mut self, handle: GnsConnHandle, mut reason: DisconnectReason) {
        let active = self.handles.remove(&handle);
        if !active && !self.dialing.remove(&handle) && self.close_pending(handle) {
            return;
        }
        *self.closing.entry(handle).or_default() += 1;
        if active {
            // Bound termination work even if the SDK keeps producing data. Read one
            // extra item to distinguish a full, drained queue from truncation.
            const MAX_MESSAGES: usize = 256;
            const MAX_BYTES: usize = 4 * 1024 * 1024;
            let mut remaining = MAX_BYTES;
            for i in 0..=MAX_MESSAGES {
                let Some((gns_lane, payload)) = self.api.receive_message(handle) else {
                    break;
                };
                if i == MAX_MESSAGES || payload.len() > remaining {
                    if !matches!(reason, DisconnectReason::AuthRejected(_)) {
                        reason = DisconnectReason::TransportFault(
                            reelback_core::TransportFaultKind::IngressOverflow,
                        );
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
        }
        self.events
            .push_back(GnsInboundFrame::Closed { handle, reason });
    }

    fn consume_close(&mut self, handle: GnsConnHandle) {
        if let Some(count) = self.closing.get_mut(&handle) {
            *count -= 1;
            if *count == 0 {
                self.closing.remove(&handle);
            }
        }
    }

    fn live(&self, handle: GnsConnHandle) -> bool {
        self.handles.contains(&handle) && !self.close_pending(handle)
    }

    fn next_handle(&mut self) -> Option<GnsConnHandle> {
        self.last_read = self
            .last_read
            .and_then(|h| self.handles.range((Excluded(h), Unbounded)).next())
            .or_else(|| self.handles.first())
            .copied();
        self.last_read
    }
}

impl<S: GnsSocketBackend> Drop for SteamworksGnsBackend<S> {
    fn drop(&mut self) {
        for &h in self.handles.iter().chain(&self.dialing) {
            self.api.close_connection(h, 0, false);
        }
    }
}

impl<S: GnsSocketBackend> GnsSocketBackend for SteamworksGnsBackend<S> {
    fn close_pending(&self, handle: GnsConnHandle) -> bool {
        self.closing.contains_key(&handle)
    }

    fn configure_lanes(
        &mut self,
        h: GnsConnHandle,
        lanes: &[GnsLaneSpec],
    ) -> Result<(), GnsSendError> {
        if self.live(h) {
            self.api.configure_lanes(h, lanes)
        } else if self.close_pending(h) {
            // Preserve buffered rejections.
            Ok(())
        } else {
            Err(GnsSendError::NotConnected)
        }
    }

    fn send_message(
        &mut self,
        h: GnsConnHandle,
        lane: u16,
        flags: GnsSendFlags,
        payload: &[u8],
    ) -> Result<(), GnsSendError> {
        if !self.live(h) || lane >= 4 {
            return Err(GnsSendError::NotConnected);
        }
        self.api.send_message(h, lane, flags, payload)
    }

    fn poll_events(&mut self, out: &mut Vec<GnsInboundFrame>, max_events: usize) {
        let mut remaining = max_events;
        while remaining > 0
            && let Some(event) = self.events.pop_front()
        {
            if let GnsInboundFrame::Closed { handle, .. } = &event {
                self.consume_close(*handle);
            }
            out.push(event);
            remaining -= 1;
        }
        for _ in 0..self.handles.len() {
            if remaining == 0 {
                break;
            }
            let Some(handle) = self.next_handle() else {
                break;
            };
            for _ in 0..remaining.min(32) {
                let Some((gns_lane, payload)) = self.api.receive_message(handle) else {
                    break;
                };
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
        if !self.live(h) {
            return None;
        }
        self.api.quick_status(h)
    }

    fn flush_connection(&mut self, h: GnsConnHandle) {
        if self.live(h) {
            self.api.flush_connection(h);
        }
    }

    fn close_connection(&mut self, h: GnsConnHandle, code: u16, linger: bool) {
        // An explicit teardown consumes any queued terminal for this generation.
        let mut consumed = false;
        self.events.retain(|ev| {
            if consumed {
                return true;
            }
            match ev {
                GnsInboundFrame::Connected { handle, .. }
                | GnsInboundFrame::Message { handle, .. } => *handle != h,
                GnsInboundFrame::Closed { handle, .. } => {
                    consumed = *handle == h;
                    !consumed
                }
            }
        });
        if consumed {
            self.consume_close(h);
        } else if self.handles.remove(&h) || self.dialing.remove(&h) {
            self.api.close_connection(h, code, linger);
        }
    }
}
