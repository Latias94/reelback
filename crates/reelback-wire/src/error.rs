//! Typed wire encoding/decoding errors and layered resource budgets (ADR-0002).

use core::fmt;

/// Typed error returned by wire writers and quantizers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeError {
    /// Destination buffer does not have enough capacity for the requested write.
    BufferFull,
    /// Bit width is zero or exceeds the supported word width.
    InvalidBitWidth,
    /// Value lies outside the schema-declared `[min, max]` domain.
    ValueOutOfRange,
    /// Non-finite (`NaN` / `±Inf`) float rejected at wire boundary.
    NonFiniteFloat,
    /// Subnormal or tiny normal (`0 < |x| < 1e-20`) float rejected at wire boundary.
    NonCanonicalFloat,
    /// Input quantized word slice length does not match the schema's `word_count`.
    WordCountMismatch,
    /// Schema descriptor is internally inconsistent or exceeds field limits.
    InvalidSchema,
    /// Quantized state violates a wire-domain invariant (e.g., quaternion sphere overflow).
    InvalidQuantizedState,
    /// Operation exceeds the configured encoding budget.
    BudgetExceeded,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::BufferFull => "wire write buffer full",
            Self::InvalidBitWidth => "invalid bit width",
            Self::ValueOutOfRange => "value outside schema domain",
            Self::NonFiniteFloat => "non-finite float rejected on wire",
            Self::NonCanonicalFloat => "subnormal or tiny float rejected on wire",
            Self::WordCountMismatch => "quantized word slice length mismatch",
            Self::InvalidSchema => "invalid component schema descriptor",
            Self::InvalidQuantizedState => "quantized state violates wire invariant",
            Self::BudgetExceeded => "wire encode budget exceeded",
        };
        f.write_str(msg)
    }
}

#[cfg(feature = "std")]
impl std::error::Error for EncodeError {}

/// Typed error returned by untrusted wire readers and validators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// Input bitstream ended before completing the requested field.
    UnexpectedEof,
    /// Requested bit width is zero or exceeds the supported word width.
    InvalidBitWidth,
    /// Decoded integer or enum lies outside its schema-declared domain.
    ValueOutOfRange,
    /// Decoded float is `NaN` or `±Inf`.
    NonFiniteFloat,
    /// Decoded float is subnormal, `-0.0`, or `< 1e-20`.
    NonCanonicalFloat,
    /// Variable-length integer is not in shortest canonical form or overflows target width.
    NonCanonicalVarint,
    /// Reserved wire code encountered (e.g., `i16::MIN` or smallest-three `-max-1`).
    ReservedCode,
    /// Smallest-three quaternion components satisfy `a^2 + b^2 + c^2 > 2 * max^2`.
    QuaternionSphereOverflow,
    /// Non-zero bits found in byte-alignment or end-of-stream padding.
    InvalidPadding,
    /// Unconsumed whole bytes remain at `BitReader::finish()`.
    TrailingData,
    /// Untrusted packet exceeded a configured `DecodeBudget` ceiling.
    BudgetExceeded,
    /// Component or schema ID is unknown or mismatches the expected fingerprint.
    SchemaMismatch,
    /// Destination quantized word slice length does not match `schema.word_count`.
    WordCountMismatch,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::UnexpectedEof => "unexpected end of bitstream",
            Self::InvalidBitWidth => "invalid bit width",
            Self::ValueOutOfRange => "decoded value outside valid range",
            Self::NonFiniteFloat => "non-finite float decoded from wire",
            Self::NonCanonicalFloat => "non-canonical float decoded from wire",
            Self::NonCanonicalVarint => "non-canonical varint encoding",
            Self::ReservedCode => "reserved wire code rejected",
            Self::QuaternionSphereOverflow => "quaternion smallest-three sphere overflow",
            Self::InvalidPadding => "non-zero padding bits in bitstream",
            Self::TrailingData => "trailing unconsumed bytes in bitstream",
            Self::BudgetExceeded => "wire decode budget exceeded",
            Self::SchemaMismatch => "schema identifier or fingerprint mismatch",
            Self::WordCountMismatch => "quantized word slice length mismatch",
        };
        f.write_str(msg)
    }
}

#[cfg(feature = "std")]
impl std::error::Error for DecodeError {}

/// Layered defense-in-depth resource caps applied to untrusted wire payloads (ADR-0002).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeBudget {
    /// Maximum accepted single datagram size in bytes.
    pub max_datagram_bytes: usize,
    /// Maximum logical messages decoded from one packet.
    pub max_messages_per_packet: u16,
    /// Maximum entity/component state records decoded from one packet.
    pub max_records_per_packet: u16,
    /// Maximum schema nesting depth.
    pub max_nesting_depth: u8,
    /// Maximum single logical reliable message size in bytes.
    pub max_reliable_message_bytes: usize,
    /// Maximum unfinished fragment reassembly bytes held per peer.
    pub max_per_peer_reassembly_bytes: usize,
    /// Maximum unfinished fragment reassembly bytes held globally across all peers.
    pub max_global_reassembly_bytes: usize,
    /// Maximum abstract work units (field decodes / delta ops) per packet.
    pub max_work_units: u32,
}

impl Default for DecodeBudget {
    fn default() -> Self {
        Self {
            max_datagram_bytes: 1200,
            max_messages_per_packet: 64,
            max_records_per_packet: 128,
            max_nesting_depth: 8,
            max_reliable_message_bytes: 256 * 1024,
            max_per_peer_reassembly_bytes: 1024 * 1024,
            max_global_reassembly_bytes: 16 * 1024 * 1024,
            max_work_units: 4096,
        }
    }
}

/// Stateful per-packet budget accountant used during untrusted decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetTracker {
    budget: DecodeBudget,
    messages: u16,
    records: u16,
    work_units: u32,
}

impl BudgetTracker {
    /// Starts tracking a fresh packet against `budget`.
    #[must_use]
    pub const fn new(budget: DecodeBudget) -> Self {
        Self {
            budget,
            messages: 0,
            records: 0,
            work_units: 0,
        }
    }

    /// Verifies that an incoming datagram fits within `max_datagram_bytes`.
    pub const fn check_datagram_len(&self, bytes: usize) -> Result<(), DecodeError> {
        if bytes > self.budget.max_datagram_bytes {
            return Err(DecodeError::BudgetExceeded);
        }
        Ok(())
    }

    /// Charges one decoded message against `max_messages_per_packet`.
    pub fn charge_message(&mut self) -> Result<(), DecodeError> {
        let next = self
            .messages
            .checked_add(1)
            .ok_or(DecodeError::BudgetExceeded)?;
        if next > self.budget.max_messages_per_packet {
            return Err(DecodeError::BudgetExceeded);
        }
        self.messages = next;
        Ok(())
    }

    /// Charges one decoded component/entity record against `max_records_per_packet`.
    pub fn charge_record(&mut self) -> Result<(), DecodeError> {
        let next = self
            .records
            .checked_add(1)
            .ok_or(DecodeError::BudgetExceeded)?;
        if next > self.budget.max_records_per_packet {
            return Err(DecodeError::BudgetExceeded);
        }
        self.records = next;
        Ok(())
    }

    /// Charges `units` of abstract decode/delta work against `max_work_units`.
    pub fn charge_work(&mut self, units: u32) -> Result<(), DecodeError> {
        let next = self
            .work_units
            .checked_add(units)
            .ok_or(DecodeError::BudgetExceeded)?;
        if next > self.budget.max_work_units {
            return Err(DecodeError::BudgetExceeded);
        }
        self.work_units = next;
        Ok(())
    }

    /// Returns the underlying immutable budget configuration.
    #[must_use]
    pub const fn budget(&self) -> DecodeBudget {
        self.budget
    }
}
