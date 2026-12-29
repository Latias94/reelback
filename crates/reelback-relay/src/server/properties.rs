use super::*;
use crate::{PropertyKey, PropertyRecord, PropertyScope};
use core::ops::Bound::{Excluded, Unbounded};
use reelback_core::Payload;

pub(super) type PropertyId = (PropertyScope, PropertyKey);

// Tag, scope, optional entity, key and revision.
fn wire_size(scope: PropertyScope, bytes: usize) -> usize {
    bytes.saturating_add(match scope {
        PropertyScope::Room => 12,
        PropertyScope::Entity(_) => 24,
    })
}
#[derive(Default)]
pub(super) struct Properties {
    records: BTreeMap<PropertyId, PropertyRecord>,
    revision: u64,
    bytes: usize,
}
impl Properties {
    pub(super) fn next(&self, after: Option<PropertyId>) -> Option<PropertyId> {
        self.records
            .range((after.map_or(Unbounded, Excluded), Unbounded))
            .next()
            .map(|(&id, _)| id)
    }
    pub(super) fn count(&self) -> u32 {
        self.records.len() as u32
    }
    pub(super) fn fit(&self, limit: usize) -> bool {
        self.records
            .values()
            .all(|r| wire_size(r.scope, r.value.len()) <= limit)
    }
    pub(super) fn encode(
        &self,
        (scope, key): PropertyId,
        removed: Option<u64>,
    ) -> Result<Vec<u8>, RelayError> {
        encode_relay_message(&match self.records.get(&(scope, key)) {
            Some(r) => Wire::PropertyUpdated {
                scope,
                key,
                revision: r.revision,
                value: r.value.clone(),
            },
            None => Wire::PropertyRemoved {
                scope,
                key,
                revision: removed.ok_or(RelayError::Malformed)?,
            },
        })
    }
    fn commit(
        &mut self,
        id: PropertyId,
        value: Option<Payload>,
        cap: usize,
        limits: &RelayServerConfig,
    ) -> Result<Option<Wire>, RelayError> {
        let (scope, key) = id;
        let old = self.records.get(&id);
        if value.is_none() && old.is_none() {
            return Ok(None);
        }
        let revision = self
            .revision
            .checked_add(1)
            .ok_or(RelayError::SequenceExhausted)?;
        let base = self.bytes - old.map_or(0, |r| r.value.len());
        let frame = if let Some(value) = value {
            if old.is_none()
                && (self.records.len() >= u32::MAX as usize
                    || self
                        .records
                        .range((scope, PropertyKey(0))..=(scope, PropertyKey(u16::MAX)))
                        .count()
                        >= cap)
            {
                return Err(RelayError::CapacityExceeded);
            }
            let total = base
                .checked_add(value.len())
                .filter(|&n| n <= limits.max_cached_property_bytes)
                .ok_or(RelayError::CapacityExceeded)?;
            self.records.insert(
                id,
                PropertyRecord {
                    scope,
                    key,
                    revision,
                    value: value.clone(),
                },
            );
            self.bytes = total;
            Wire::PropertyUpdated {
                scope,
                key,
                revision,
                value,
            }
        } else {
            self.records.remove(&id);
            self.bytes = base;
            Wire::PropertyRemoved {
                scope,
                key,
                revision,
            }
        };
        self.revision = revision;
        Ok(Some(frame))
    }
}
impl RoomRelayServer {
    /// Current authoritative property, including records retained across migration.
    pub fn property(&self, scope: PropertyScope, key: PropertyKey) -> Option<&PropertyRecord> {
        self.properties.records.get(&(scope, key))
    }

    pub(super) fn purge_properties(&mut self, entity: EntityKey) {
        let scope = PropertyScope::Entity(entity);
        self.properties.records.retain(|id, r| {
            if id.0 != scope {
                return true;
            }
            self.properties.bytes -= r.value.len();
            false
        });
        for peer in self.peers.values_mut() {
            if let PeerSyncPhase::Syncing {
                dirty_properties, ..
            } = &mut peer.phase
            {
                dirty_properties.retain(|id, _| id.0 != scope);
            }
        }
    }
    fn validate_property(
        &self,
        peer: PeerId,
        scope: PropertyScope,
        epoch: u32,
        len: usize,
    ) -> Result<usize, RelayError> {
        if self.authority.barrier().is_active() {
            return Err(RelayError::TopologyBarrierActive {
                topology_epoch: self.authority.topology_epoch(),
            });
        }
        if !self.peers.get(&peer).is_some_and(RelayPeer::is_live) {
            return Err(RelayError::NotReady);
        }
        let owner = self.authority.session_owner();
        let cap = match scope {
            PropertyScope::Room if peer == owner => self.limits.max_room_properties,
            PropertyScope::Room => return Err(RelayError::UnauthorizedPeer),
            PropertyScope::Entity(entity) => {
                let binding = self
                    .authority
                    .lease(entity)
                    .ok_or(RelayError::UnknownEntity)?
                    .binding;
                if binding.authority_epoch != epoch {
                    return Err(RelayError::StaleAuthorityEpoch {
                        expected: binding.authority_epoch,
                        received: epoch,
                    });
                }
                if peer != owner && peer != binding.owner {
                    return Err(RelayError::UnauthorizedPeer);
                }
                self.limits.max_properties_per_entity
            }
        };
        let size = wire_size(scope, len);
        if len > self.limits.max_property_value_bytes
            || size > SNAPSHOT_BYTES
            || self
                .peers
                .values()
                .filter_map(|p| p.reliable_limit)
                .any(|limit| size > limit)
        {
            return Err(RelayError::CapacityExceeded);
        }
        Ok(cap)
    }
    pub(super) fn write_property<D: TransportDriver>(
        &mut self,
        driver: &mut D,
        peer: PeerId,
        id: PropertyId,
        epoch: u32,
        value: Option<Payload>,
    ) {
        let frame = match self
            .validate_property(peer, id.0, epoch, value.as_ref().map_or(0, Payload::len))
            .and_then(|cap| self.properties.commit(id, value, cap, &self.limits))
        {
            Ok(Some(frame)) => frame,
            Ok(None) => return,
            Err(error) => return self.record_reject(peer, error),
        };
        let max_dirty = self
            .limits
            .max_room_properties
            .saturating_add(
                self.authority
                    .config()
                    .max_entities
                    .saturating_mul(self.limits.max_properties_per_entity),
            )
            .saturating_mul(2);
        for p in self.peers.values_mut() {
            if let PeerSyncPhase::Syncing {
                property_cursor,
                dirty_properties,
                ..
            } = &mut p.phase
                && Some(id) <= *property_cursor
            {
                dirty_properties.insert(id, self.properties.revision);
                if dirty_properties.len() > max_dirty {
                    p.phase = PeerSyncPhase::Failed;
                }
            }
        }
        self.broadcast(driver, &frame);
    }
}
