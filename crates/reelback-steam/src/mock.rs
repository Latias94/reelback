//! Deterministic in-memory GNS fabric for tests.
use crate::{
    GnsConnHandle, GnsInboundFrame, GnsLaneSpec, GnsQuickStatus, GnsSendError, GnsSendFlags,
    GnsSocketBackend,
};
use alloc::{
    collections::{BTreeMap, VecDeque},
    rc::Rc,
    vec::Vec,
};
use core::cell::RefCell;
use reelback_core::DisconnectReason;

struct MockPeerLink {
    remote_endpoint: usize,
    remote_handle: GnsConnHandle,
    configured_lanes: Vec<GnsLaneSpec>,
    paused: [bool; 4],
    last_flags: [Option<GnsSendFlags>; 4],
    status: GnsQuickStatus,
    closed: bool,
}

#[derive(Default)]
struct MockEndpointState {
    inbox: VecDeque<GnsInboundFrame>,
    links: BTreeMap<GnsConnHandle, MockPeerLink>,
    next_handle: u32,
}

/// Shared deterministic in-memory GNS fabric connecting multiple [`MockGnsBackend`] endpoints.
#[derive(Default, Clone)]
pub struct MockGnsNetwork {
    endpoints: Rc<RefCell<Vec<MockEndpointState>>>,
}

impl MockGnsNetwork {
    /// Creates an empty in-memory mock GNS network.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new [`MockGnsBackend`] endpoint attached to this mock GNS fabric.
    pub fn create_backend(&self) -> MockGnsBackend {
        let mut eps = self.endpoints.borrow_mut();
        let id = eps.len();
        eps.push(MockEndpointState {
            inbox: VecDeque::new(),
            links: BTreeMap::new(),
            next_handle: 1,
        });
        MockGnsBackend {
            net: self.clone(),
            endpoint_id: id,
            max_queued_per_link: 256,
        }
    }

    /// Connects a client backend to a server backend with simulated native GNS status metrics.
    pub fn connect(
        &self,
        server: &MockGnsBackend,
        client: &MockGnsBackend,
        simulated_status: GnsQuickStatus,
    ) -> (GnsConnHandle, GnsConnHandle) {
        let mut eps = self.endpoints.borrow_mut();
        let srv_h = if let Some(s) = eps.get_mut(server.endpoint_id) {
            let h = GnsConnHandle(s.next_handle);
            s.next_handle = s.next_handle.wrapping_add(1).max(1);
            h
        } else {
            return (GnsConnHandle(0), GnsConnHandle(0));
        };
        let cli_h = if let Some(c) = eps.get_mut(client.endpoint_id) {
            let h = GnsConnHandle(c.next_handle);
            c.next_handle = c.next_handle.wrapping_add(1).max(1);
            h
        } else {
            return (GnsConnHandle(0), GnsConnHandle(0));
        };
        if let Some(s) = eps.get_mut(server.endpoint_id) {
            s.links.insert(
                srv_h,
                MockPeerLink {
                    remote_endpoint: client.endpoint_id,
                    remote_handle: cli_h,
                    configured_lanes: Vec::new(),
                    paused: [false; 4],
                    last_flags: [None; 4],
                    status: simulated_status,
                    closed: false,
                },
            );
            s.inbox.push_back(GnsInboundFrame::Connected {
                handle: srv_h,
                inbound: true,
            });
        }
        if let Some(c) = eps.get_mut(client.endpoint_id) {
            c.links.insert(
                cli_h,
                MockPeerLink {
                    remote_endpoint: server.endpoint_id,
                    remote_handle: srv_h,
                    configured_lanes: Vec::new(),
                    paused: [false; 4],
                    last_flags: [None; 4],
                    status: simulated_status,
                    closed: false,
                },
            );
            c.inbox.push_back(GnsInboundFrame::Connected {
                handle: cli_h,
                inbound: false,
            });
        }
        (srv_h, cli_h)
    }
}

/// Deterministic in-memory [`GnsSocketBackend`] for unit/integration tests and CI without Valve SDK.
#[derive(Clone)]
pub struct MockGnsBackend {
    net: MockGnsNetwork,
    endpoint_id: usize,
    max_queued_per_link: usize,
}

impl MockGnsBackend {
    /// Pause inbound delivery on a single native lane to model independent ordered streams.
    pub fn pause_lane(&self, handle: GnsConnHandle, lane: u16, paused: bool) {
        if let Some(slot) = self
            .net
            .endpoints
            .borrow_mut()
            .get_mut(self.endpoint_id)
            .and_then(|ep| ep.links.get_mut(&handle))
            .and_then(|link| link.paused.get_mut(usize::from(lane)))
        {
            *slot = paused;
        }
    }
    /// Flags of the last submission on a native lane.
    pub fn last_flags(&self, handle: GnsConnHandle, lane: u16) -> Option<GnsSendFlags> {
        self.net
            .endpoints
            .borrow()
            .get(self.endpoint_id)?
            .links
            .get(&handle)?
            .last_flags
            .get(usize::from(lane))
            .copied()
            .flatten()
    }
    /// Inspects the [`GnsLaneSpec`] slice configured via `ConfigureConnectionLanes` for `handle`.
    #[must_use]
    pub fn configured_lanes(&self, handle: GnsConnHandle) -> Vec<GnsLaneSpec> {
        self.net
            .endpoints
            .borrow()
            .get(self.endpoint_id)
            .and_then(|ep| ep.links.get(&handle))
            .map(|l| l.configured_lanes.clone())
            .unwrap_or_default()
    }

    /// Updates simulated native GNS status (e.g. dynamic path MTU changes) on `handle`.
    pub fn set_status(&self, handle: GnsConnHandle, status: GnsQuickStatus) {
        if let Some(ep) = self.net.endpoints.borrow_mut().get_mut(self.endpoint_id)
            && let Some(link) = ep.links.get_mut(&handle)
        {
            link.status = status;
        }
    }

    /// Number of active `MockPeerLink` entries currently held by this backend (verifies zero leaks).
    #[must_use]
    pub fn active_link_count(&self) -> usize {
        self.net
            .endpoints
            .borrow()
            .get(self.endpoint_id)
            .map_or(0, |ep| ep.links.len())
    }

    /// Reorders the front two queued inbound frames (for deterministic cross-lane race tests).
    pub fn swap_first_two_inbox_frames(&self) {
        if let Some(ep) = self.net.endpoints.borrow_mut().get_mut(self.endpoint_id)
            && ep.inbox.len() >= 2
        {
            ep.inbox.swap(0, 1);
        }
    }
}

impl GnsSocketBackend for MockGnsBackend {
    fn close_pending(&self, handle: GnsConnHandle) -> bool {
        self.net
            .endpoints
            .borrow()
            .get(self.endpoint_id)
            .and_then(|ep| ep.links.get(&handle))
            .is_some_and(|l| l.closed)
    }

    fn configure_lanes(
        &mut self,
        handle: GnsConnHandle,
        lanes: &[GnsLaneSpec],
    ) -> Result<(), GnsSendError> {
        if let Some(ep) = self.net.endpoints.borrow_mut().get_mut(self.endpoint_id)
            && let Some(link) = ep.links.get_mut(&handle)
        {
            link.configured_lanes = lanes.to_vec();
            Ok(())
        } else {
            Err(GnsSendError::NotConnected)
        }
    }

    fn send_message(
        &mut self,
        handle: GnsConnHandle,
        gns_lane: u16,
        flags: GnsSendFlags,
        payload: &[u8],
    ) -> Result<(), GnsSendError> {
        let mut eps = self.net.endpoints.borrow_mut();
        let (remote_ep, remote_handle) = {
            let Some(ep) = eps.get_mut(self.endpoint_id) else {
                return Err(GnsSendError::NotConnected);
            };
            let Some(link) = ep.links.get_mut(&handle) else {
                return Err(GnsSendError::NotConnected);
            };
            if link.closed {
                return Err(GnsSendError::NotConnected);
            }
            let Some(slot) = link.last_flags.get_mut(usize::from(gns_lane)) else {
                return Err(GnsSendError::NotConnected);
            };
            *slot = Some(flags);
            (link.remote_endpoint, link.remote_handle)
        };
        let Some(dst) = eps.get_mut(remote_ep) else {
            return Err(GnsSendError::NotConnected);
        };
        if dst.inbox.len() >= self.max_queued_per_link {
            return Err(GnsSendError::BufferFull);
        }
        dst.inbox.push_back(GnsInboundFrame::Message {
            handle: remote_handle,
            gns_lane,
            payload: payload.to_vec(),
        });
        Ok(())
    }

    fn poll_events(&mut self, out: &mut Vec<GnsInboundFrame>, max_events: usize) {
        if let Some(ep) = self.net.endpoints.borrow_mut().get_mut(self.endpoint_id) {
            for _ in 0..max_events {
                let ready = ep.inbox.iter().position(|ev| match ev {
                    GnsInboundFrame::Message {
                        handle, gns_lane, ..
                    } => !ep
                        .links
                        .get(handle)
                        .and_then(|link| link.paused.get(usize::from(*gns_lane)))
                        .copied()
                        .unwrap_or(false),
                    _ => true,
                });
                let Some(ev) = ready.and_then(|index| ep.inbox.remove(index)) else {
                    break;
                };
                if let GnsInboundFrame::Closed { handle, .. } = &ev {
                    ep.links.remove(handle);
                }
                out.push(ev);
            }
        }
    }

    fn quick_status(&self, handle: GnsConnHandle) -> Option<GnsQuickStatus> {
        self.net
            .endpoints
            .borrow()
            .get(self.endpoint_id)?
            .links
            .get(&handle)
            .map(|l| l.status)
    }

    fn flush_connection(&mut self, _handle: GnsConnHandle) {}

    fn close_connection(&mut self, handle: GnsConnHandle, code: u16, _linger: bool) {
        let mut eps = self.net.endpoints.borrow_mut();
        let Some(local) = eps.get_mut(self.endpoint_id) else {
            return;
        };
        local.inbox.retain(|ev| match ev {
            GnsInboundFrame::Connected { handle: h, .. }
            | GnsInboundFrame::Message { handle: h, .. }
            | GnsInboundFrame::Closed { handle: h, .. } => *h != handle,
        });
        if let Some(link) = local.links.remove(&handle)
            && !link.closed
            && let Some(dst) = eps.get_mut(link.remote_endpoint)
            && let Some(remote) = dst.links.get_mut(&link.remote_handle)
            && !remote.closed
        {
            remote.closed = true;
            dst.inbox.push_back(GnsInboundFrame::Closed {
                handle: link.remote_handle,
                reason: DisconnectReason::RemoteClose(code),
            });
        }
    }
}
