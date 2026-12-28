//! Fixed-capacity spatial interest in canonical integer coordinates.
use super::DualRadiusInterest;
use crate::{EntityKey, ScopedEntities};
use alloc::vec::Vec;

/// Positions, cell size and radii must share the same scale.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SpatialPos {
    /// Horizontal coordinate.
    pub x: i64,
    /// Height (zero for planar worlds).
    pub y: i64,
    /// Depth coordinate.
    pub z: i64,
}
impl SpatialPos {
    /// A planar position on the XZ plane.
    #[must_use]
    pub const fn xz(x: i64, z: i64) -> Self {
        Self { x, y: 0, z }
    }
    /// A 3D position.
    #[must_use]
    pub const fn xyz(x: i64, y: i64, z: i64) -> Self {
        Self { x, y, z }
    }

    fn cell(self, size: i64) -> Self {
        Self::xyz(
            self.x.div_euclid(size),
            self.y.div_euclid(size),
            self.z.div_euclid(size),
        )
    }
    fn dist_sq(self, other: Self) -> Option<u64> {
        // Even one difference between opposite i64 endpoints can overflow i128 when squared.
        let square = |a: i64, b: i64| (i128::from(a) - i128::from(b)).checked_pow(2);
        let sum = square(self.x, other.x)?
            .checked_add(square(self.y, other.y)?)?
            .checked_add(square(self.z, other.z)?)?;
        u64::try_from(sum).ok()
    }
}

/// Bounds for an allocation-free spatial grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpatialGridConfig {
    /// Positive edge length, in position units.
    pub cell_size: i64,
    /// Hard upper bound on live entities.
    pub max_entities: usize,
    /// Maximum bounding-box cells visited per query, including empty cells.
    pub max_query_cells: usize,
}

/// Configuration, capacity and query failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpatialGridError {
    /// Cell size must be positive.
    InvalidCellSize,
    /// Storage could not be reserved or all entity slots are occupied.
    CapacityExceeded,
    /// Radius must be nonnegative and its square must fit in a u64.
    InvalidRadius,
    /// The bounding box exceeds the cell budget.
    QueryBudgetExceeded,
}

#[derive(Debug, Clone, Copy)]
struct Slot {
    entity: EntityKey,
    pos: SpatialPos,
    cell: SpatialPos,
    next: Option<usize>,
    key_next: Option<usize>,
}

/// Spatial hash with fixed bucket heads and intrusive chains. Vacant slots reuse the
/// same link for the free list. A second chain indexes entity keys without shifting slots.
#[derive(Debug)]
pub struct SpatialGridInterest {
    config: SpatialGridConfig,
    index: Vec<Option<usize>>,
    len: usize,
    slots: Vec<Slot>,
    heads: Vec<Option<usize>>,
    free: Option<usize>,
    non_planar: usize,
}

impl SpatialGridInterest {
    /// Reserves all storage, including buckets for cells never previously visited.
    pub fn new(config: SpatialGridConfig) -> Result<Self, SpatialGridError> {
        if config.cell_size <= 0 {
            return Err(SpatialGridError::InvalidCellSize);
        }
        let mut index = Vec::new();
        let mut slots = Vec::new();
        let mut heads = Vec::new();
        let n = config.max_entities;
        let buckets = n
            .checked_next_power_of_two()
            .ok_or(SpatialGridError::CapacityExceeded)?;
        index
            .try_reserve_exact(buckets)
            .map_err(|_| SpatialGridError::CapacityExceeded)?;
        slots
            .try_reserve_exact(n)
            .map_err(|_| SpatialGridError::CapacityExceeded)?;
        heads
            .try_reserve_exact(buckets)
            .map_err(|_| SpatialGridError::CapacityExceeded)?;
        heads.resize(buckets, None);
        index.resize(buckets, None);
        Ok(Self {
            config,
            index,
            len: 0,
            slots,
            heads,
            free: None,
            non_planar: 0,
        })
    }
    /// Number of live positions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }
    /// Whether the grid is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn bucket(&self, cell: SpatialPos) -> usize {
        let hash = (cell.x as u64).wrapping_mul(73856093)
            ^ (cell.y as u64).wrapping_mul(19349663)
            ^ (cell.z as u64).wrapping_mul(83492791);
        (hash as usize) & (self.heads.len() - 1)
    }

    fn key_bucket(&self, entity: EntityKey) -> usize {
        (entity.network_id.get().wrapping_mul(0x9e3779b97f4a7c15)
            ^ u64::from(entity.spawn_incarnation)) as usize
            & (self.index.len() - 1)
    }
    fn find(&self, entity: EntityKey) -> Option<(Option<usize>, usize)> {
        let mut prev = None;
        let mut id = (*self.index.get(self.key_bucket(entity))?)?;
        loop {
            let slot = self.slots.get(id)?;
            if slot.entity == entity {
                return Some((prev, id));
            }
            prev = Some(id);
            id = slot.key_next?;
        }
    }
    fn unlink(&mut self, id: usize, old: Slot) {
        let bucket = self.bucket(old.cell);
        let Some(head) = self.heads.get_mut(bucket) else {
            return;
        };
        if *head == Some(id) {
            *head = old.next;
            return;
        }
        let mut cursor = *head;
        while let Some(slot) = cursor.and_then(|i| self.slots.get_mut(i)) {
            if slot.next == Some(id) {
                slot.next = old.next;
                return;
            }
            cursor = slot.next;
        }
    }

    /// Inserts or moves an entity, including at full capacity for existing keys.
    pub fn upsert_entity(
        &mut self,
        entity: EntityKey,
        pos: SpatialPos,
    ) -> Result<(), SpatialGridError> {
        let cell = pos.cell(self.config.cell_size);
        let bucket = self.bucket(cell);
        let err = SpatialGridError::CapacityExceeded;
        let key = self.key_bucket(entity);
        let (id, key_next) = match self.find(entity) {
            Some((_, id)) => {
                let old = *self.slots.get(id).ok_or(err)?;
                self.non_planar -= usize::from(old.pos.y != 0);
                if old.cell == cell {
                    self.slots.get_mut(id).ok_or(err)?.pos = pos;
                    self.non_planar += usize::from(pos.y != 0);
                    return Ok(());
                }
                self.unlink(id, old);
                (id, old.key_next)
            }
            None => {
                if self.len() >= self.config.max_entities {
                    return Err(err);
                }
                let id = if let Some(id) = self.free {
                    self.free = self.slots.get(id).ok_or(err)?.next;
                    id
                } else {
                    self.slots.len()
                };
                self.len += 1;
                let chain = self.index.get_mut(key).ok_or(err)?;
                (id, chain.replace(id))
            }
        };
        let head = self.heads.get_mut(bucket).ok_or(err)?;
        let slot = Slot {
            entity,
            pos,
            cell,
            next: *head,
            key_next,
        };
        if let Some(existing) = self.slots.get_mut(id) {
            *existing = slot;
        } else {
            self.slots.push(slot);
        }
        *head = Some(id);
        self.non_planar += usize::from(pos.y != 0);
        Ok(())
    }

    /// Frees a slot, returning false for unknown keys.
    pub fn remove_entity(&mut self, entity: EntityKey) -> bool {
        let Some((prev, id)) = self.find(entity) else {
            return false;
        };
        let Some(&old) = self.slots.get(id) else {
            return false;
        };
        let key = self.key_bucket(entity);
        if let Some(prev) = prev {
            if let Some(slot) = self.slots.get_mut(prev) {
                slot.key_next = old.key_next;
            }
        } else if let Some(head) = self.index.get_mut(key) {
            *head = old.key_next;
        }
        self.len -= 1;
        self.unlink(id, old);
        self.non_planar -= usize::from(old.pos.y != 0);
        if let Some(slot) = self.slots.get_mut(id) {
            slot.next = self.free;
        }
        self.free = Some(id);
        true
    }

    /// Replaces the output with key-sorted matches and their exact squared distances.
    /// Reserve max_entities output entries to avoid growth. The radius is inclusive.
    pub fn query_radius_into(
        &self,
        center: SpatialPos,
        radius: i64,
        out: &mut Vec<(EntityKey, u64)>,
    ) -> Result<(), SpatialGridError> {
        out.clear();
        let radius = u32::try_from(radius).map_err(|_| SpatialGridError::InvalidRadius)?;
        if self.non_planar == 0 && center.y.unsigned_abs() > u64::from(radius) {
            return Ok(());
        }
        self.query(center, u64::from(radius).pow(2), out, |_, _| true)
    }

    /// Applies the exit radius only to active or pending-spawn entities.
    pub fn query_hysteresis_into(
        &self,
        center: SpatialPos,
        policy: &DualRadiusInterest,
        scoped: &ScopedEntities,
        out: &mut Vec<(EntityKey, u64)>,
    ) -> Result<(), SpatialGridError> {
        out.clear();
        let max_sq = policy.exit_radius_sq.max(policy.enter_radius_sq);
        if self.non_planar == 0 && center.y.unsigned_abs() > max_sq.isqrt() {
            return Ok(());
        }
        self.query(center, max_sq, out, |key, d| {
            if scoped.visible_view(key).is_some() {
                d <= policy.exit_radius_sq
            } else {
                d <= policy.enter_radius_sq
            }
        })
    }

    fn query(
        &self,
        center: SpatialPos,
        limit: u64,
        out: &mut Vec<(EntityKey, u64)>,
        include: impl Fn(EntityKey, u64) -> bool,
    ) -> Result<(), SpatialGridError> {
        let r = limit.isqrt() as i64;
        let size = self.config.cell_size;
        let axis =
            |v: i64| v.saturating_sub(r).div_euclid(size)..=v.saturating_add(r).div_euclid(size);
        let xs = axis(center.x);
        let ys = if self.non_planar == 0 {
            0..=0
        } else {
            axis(center.y)
        };
        let zs = axis(center.z);
        let mut budget = self.config.max_query_cells as u128;
        for range in [&xs, &ys, &zs] {
            budget /= u128::from(range.start().abs_diff(*range.end())) + 1;
        }
        if budget == 0 {
            return Err(SpatialGridError::QueryBudgetExceeded);
        }
        for x in xs {
            for y in ys.clone() {
                for z in zs.clone() {
                    let cell = SpatialPos::xyz(x, y, z);
                    let mut cursor = self.heads.get(self.bucket(cell)).copied().flatten();
                    while let Some(slot) = cursor.and_then(|id| self.slots.get(id)) {
                        cursor = slot.next;
                        if slot.cell == cell
                            && let Some(d) = slot.pos.dist_sq(center)
                            && d <= limit
                            && include(slot.entity, d)
                        {
                            out.push((slot.entity, d));
                        }
                    }
                }
            }
        }
        out.sort_unstable_by_key(|p| p.0);
        Ok(())
    }
}
