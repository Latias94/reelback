use super::MAX_FIELDS_PER_SCHEMA;

/// Opt-in per-field wire bit accounting collected by profiled schema encoders for NetDbg HUDs
/// (M4.3). Unprofiled records skip staging and counter updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldBitStats {
    /// Cumulative framing bits (1-bit `StateEncoding` tag + compact visible dirty field mask).
    pub header_bits: u64,
    /// Cumulative payload bits written for each schema field index (`0..MAX_FIELDS_PER_SCHEMA`).
    pub field_bits: [u64; MAX_FIELDS_PER_SCHEMA],
    /// Cumulative write count for each schema field index (`Full` or dirty in `Delta`).
    pub field_writes: [u64; MAX_FIELDS_PER_SCHEMA],
    /// Total encoded component records accumulated into this stats block.
    pub record_count: u64,
}

impl Default for FieldBitStats {
    fn default() -> Self {
        Self::new()
    }
}

impl FieldBitStats {
    /// Creates zeroed per-field bit counters.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            header_bits: 0,
            field_bits: [0; MAX_FIELDS_PER_SCHEMA],
            field_writes: [0; MAX_FIELDS_PER_SCHEMA],
            record_count: 0,
        }
    }

    /// Resets all counters back to zero.
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Total payload bits across all fields (excluding framing header bits).
    #[must_use]
    pub fn payload_bits(&self) -> u64 {
        let mut sum = 0u64;
        for &b in &self.field_bits {
            sum = sum.saturating_add(b);
        }
        sum
    }

    /// Total wire bits written (header + all field payloads).
    #[must_use]
    pub fn total_bits(&self) -> u64 {
        self.header_bits.saturating_add(self.payload_bits())
    }

    /// Merges counters from `other` into `self` with saturating addition.
    pub fn merge(&mut self, other: &Self) {
        self.header_bits = self.header_bits.saturating_add(other.header_bits);
        self.record_count = self.record_count.saturating_add(other.record_count);
        for (dst, &src) in self.field_bits.iter_mut().zip(other.field_bits.iter()) {
            *dst = dst.saturating_add(src);
        }
        for (dst, &src) in self.field_writes.iter_mut().zip(other.field_writes.iter()) {
            *dst = dst.saturating_add(src);
        }
    }
}

/// Zero denotes untouched. Bias by one to count writes of zero-width fields.
pub(super) struct RecordCosts([u16; MAX_FIELDS_PER_SCHEMA]);
impl RecordCosts {
    pub(super) fn new() -> Self {
        Self([0; MAX_FIELDS_PER_SCHEMA])
    }
    pub(super) fn field(&mut self, index: usize, bits: usize) {
        if let Some(cost) = self.0.get_mut(index) {
            *cost = bits as u16 + 1;
        }
    }
    pub(super) fn commit(self, stats: &mut FieldBitStats, header: u64) {
        stats.header_bits = stats.header_bits.saturating_add(header);
        stats.record_count = stats.record_count.saturating_add(1);
        for ((bits, count), cost) in stats
            .field_bits
            .iter_mut()
            .zip(&mut stats.field_writes)
            .zip(self.0)
        {
            if cost != 0 {
                *bits = bits.saturating_add(u64::from(cost - 1));
                *count = count.saturating_add(1);
            }
        }
    }
}
