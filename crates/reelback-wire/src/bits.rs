//! Checked, allocation-free 64-bit LSB-first bitstream writer, sliding-window reader,
//! and cursor-offset-aware bit measurer (ADR-0002).

use crate::error::{DecodeError, EncodeError};

/// Returns the minimum number of bits required to represent integers in `0..=range`.
///
/// Overflow-safe across the full `u32` range (`bits_required_u32(0) == 0`,
/// `bits_required_u32(u32::MAX) == 32`).
#[inline]
#[must_use]
pub const fn bits_required_u32(range: u32) -> u8 {
    if range == 0 {
        0
    } else {
        (32 - range.leading_zeros()) as u8
    }
}

/// Returns the minimum number of bits required to represent integers in `0..=range`.
#[inline]
#[must_use]
pub const fn bits_required_u64(range: u64) -> u8 {
    if range == 0 {
        0
    } else {
        (64 - range.leading_zeros()) as u8
    }
}

#[inline(always)]
pub(crate) const fn mask_u64(bits: u8) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

/// Canonical ZigZag encoding for signed integers (`0 -> 0, -1 -> 1, 1 -> 2, -2 -> 3, ...`).
#[inline]
#[must_use]
pub const fn zigzag_encode_i64(value: i64) -> u64 {
    ((value << 1) ^ (value >> 63)) as u64
}

/// Inverse of [`zigzag_encode_i64`].
#[inline]
#[must_use]
pub const fn zigzag_decode_i64(encoded: u64) -> i64 {
    ((encoded >> 1) as i64) ^ (-((encoded & 1) as i64))
}

/// Allocation-free checked LSB-first bitstream writer with a 64-bit scratch accumulator.
///
/// Requires no hidden trailing capacity in the backing slice.
pub struct BitWriter<'a> {
    buf: &'a mut [u8],
    byte_pos: usize,
    scratch: u64,
    scratch_bits: u8,
    bits_written: usize,
    bit_capacity: usize,
}

impl<'a> BitWriter<'a> {
    /// Creates a writer over `buf`.
    #[inline]
    #[must_use]
    pub fn new(buf: &'a mut [u8]) -> Self {
        let bit_capacity = buf.len().saturating_mul(8);
        Self {
            buf,
            byte_pos: 0,
            scratch: 0,
            scratch_bits: 0,
            bits_written: 0,
            bit_capacity,
        }
    }

    /// Total bits written so far (including bits still in the scratch register).
    #[inline(always)]
    #[must_use]
    pub const fn bits_written(&self) -> usize {
        self.bits_written
    }

    /// Remaining writable bit capacity in the destination buffer.
    #[inline(always)]
    #[must_use]
    pub const fn remaining_bits(&self) -> usize {
        self.bit_capacity.saturating_sub(self.bits_written)
    }

    /// Writes the low `bits` (`1..=32`) of `value` in LSB-first order.
    #[inline(always)]
    pub fn write_bits(&mut self, value: u32, bits: u8) -> Result<(), EncodeError> {
        if bits == 0 || bits > 32 {
            return Err(EncodeError::InvalidBitWidth);
        }
        let bits_usize = usize::from(bits);
        if bits_usize > self.remaining_bits() {
            return Err(EncodeError::BufferFull);
        }
        let masked = u64::from(value) & mask_u64(bits);
        let shift = self.scratch_bits;
        self.scratch |= masked << shift;
        let total = shift.wrapping_add(bits);
        self.bits_written += bits_usize;

        if total >= 64 {
            self.flush_full_qword()?;
            let overflow_shift = 64 - shift;
            self.scratch = if overflow_shift >= 64 {
                0
            } else {
                masked >> overflow_shift
            };
            self.scratch_bits = total - 64;
        } else {
            self.scratch_bits = total;
        }
        Ok(())
    }

    /// Writes the low `bits` (`1..=64`) of `value` in LSB-first order atomically.
    #[inline(always)]
    pub fn write_bits_u64(&mut self, value: u64, bits: u8) -> Result<(), EncodeError> {
        if bits == 0 || bits > 64 {
            return Err(EncodeError::InvalidBitWidth);
        }
        let bits_usize = usize::from(bits);
        if bits_usize > self.remaining_bits() {
            return Err(EncodeError::BufferFull);
        }
        let masked = value & mask_u64(bits);
        let shift = self.scratch_bits;
        self.scratch |= masked << shift;
        let total = shift.wrapping_add(bits);
        self.bits_written += bits_usize;

        if total >= 64 {
            self.flush_full_qword()?;
            self.scratch = if shift == 0 {
                0
            } else {
                masked >> (64 - shift)
            };
            self.scratch_bits = total - 64;
        } else {
            self.scratch_bits = total;
        }
        Ok(())
    }

    /// Writes a single boolean bit.
    #[inline(always)]
    pub fn write_bool(&mut self, value: bool) -> Result<(), EncodeError> {
        self.write_bits(u32::from(value), 1)
    }

    /// Pads with zero bits to the next byte boundary.
    pub fn align_zero(&mut self) -> Result<(), EncodeError> {
        let rem = self.bits_written & 7;
        if rem != 0 {
            self.write_bits(0, (8 - rem) as u8)?;
        }
        Ok(())
    }

    /// Byte-aligns with zero bits and copies `bytes` verbatim atomically.
    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        let rem = self.bits_written & 7;
        let pad_bits = if rem == 0 { 0 } else { 8 - rem };
        let byte_bits = bytes.len().checked_mul(8).ok_or(EncodeError::BufferFull)?;
        let total_bits = pad_bits
            .checked_add(byte_bits)
            .ok_or(EncodeError::BufferFull)?;
        if total_bits > self.remaining_bits() {
            return Err(EncodeError::BufferFull);
        }
        self.align_zero()?;
        self.flush_whole_bytes()?;
        let end = self
            .byte_pos
            .checked_add(bytes.len())
            .ok_or(EncodeError::BufferFull)?;
        let dst = self
            .buf
            .get_mut(self.byte_pos..end)
            .ok_or(EncodeError::BufferFull)?;
        dst.copy_from_slice(bytes);
        self.byte_pos = end;
        self.bits_written = self
            .bits_written
            .checked_add(byte_bits)
            .ok_or(EncodeError::BufferFull)?;
        Ok(())
    }

    /// Encodes `value` within closed integer bounds `[min, max]`.
    pub fn write_bounded_u32(&mut self, value: u32, min: u32, max: u32) -> Result<(), EncodeError> {
        if min > max || value < min || value > max {
            return Err(EncodeError::ValueOutOfRange);
        }
        let range = max - min;
        let bits = bits_required_u32(range);
        if bits == 0 {
            return Ok(());
        }
        self.write_bits(value - min, bits)
    }

    /// Encodes signed `value` within closed integer bounds `[min, max]`.
    pub fn write_bounded_i32(&mut self, value: i32, min: i32, max: i32) -> Result<(), EncodeError> {
        if min > max || value < min || value > max {
            return Err(EncodeError::ValueOutOfRange);
        }
        let range = max.abs_diff(min);
        let bits = bits_required_u32(range);
        if bits == 0 {
            return Ok(());
        }
        let offset = value.abs_diff(min);
        self.write_bits(offset, bits)
    }

    /// Encodes an unsigned 32-bit value in canonical shortest LEB128 form atomically, bounded by `max`.
    pub fn write_var_u32(&mut self, mut value: u32, max: u32) -> Result<(), EncodeError> {
        if value > max {
            return Err(EncodeError::ValueOutOfRange);
        }
        let needed_bytes = if value == 0 {
            1usize
        } else {
            (32 - value.leading_zeros() as usize).div_ceil(7)
        };
        if needed_bytes * 8 > self.remaining_bits() {
            return Err(EncodeError::BufferFull);
        }
        loop {
            let low7 = value & 0x7f;
            value >>= 7;
            if value == 0 {
                return self.write_bits(low7, 8);
            }
            self.write_bits(low7 | 0x80, 8)?;
        }
    }

    /// Encodes an unsigned 64-bit value in canonical shortest LEB128 form atomically, bounded by `max`.
    pub fn write_var_u64(&mut self, mut value: u64, max: u64) -> Result<(), EncodeError> {
        if value > max {
            return Err(EncodeError::ValueOutOfRange);
        }
        let needed_bytes = if value == 0 {
            1usize
        } else {
            (64 - value.leading_zeros() as usize).div_ceil(7)
        };
        if needed_bytes * 8 > self.remaining_bits() {
            return Err(EncodeError::BufferFull);
        }
        loop {
            let low7 = (value & 0x7f) as u32;
            value >>= 7;
            if value == 0 {
                return self.write_bits(low7, 8);
            }
            self.write_bits(low7 | 0x80, 8)?;
        }
    }

    /// Encodes a signed `i64` residual using ZigZag + canonical LEB128, bounded by `max_zigzag`.
    pub fn write_zigzag_i64(&mut self, value: i64, max_zigzag: u64) -> Result<(), EncodeError> {
        self.write_var_u64(zigzag_encode_i64(value), max_zigzag)
    }

    /// Flushes all buffered bits (zero-padding the final partial byte) and returns exact byte length.
    #[inline]
    pub fn finish(mut self) -> Result<usize, EncodeError> {
        self.flush_remaining_bytes()?;
        Ok(self.bits_written.div_ceil(8))
    }

    #[inline]
    fn flush_full_qword(&mut self) -> Result<(), EncodeError> {
        let bytes = self.scratch.to_le_bytes();
        let end = self
            .byte_pos
            .checked_add(8)
            .ok_or(EncodeError::BufferFull)?;
        let dst = self
            .buf
            .get_mut(self.byte_pos..end)
            .ok_or(EncodeError::BufferFull)?;
        dst.copy_from_slice(&bytes);
        self.byte_pos = end;
        Ok(())
    }

    fn flush_whole_bytes(&mut self) -> Result<(), EncodeError> {
        let whole = usize::from(self.scratch_bits / 8);
        if whole == 0 {
            return Ok(());
        }
        let bytes = self.scratch.to_le_bytes();
        let src = bytes.get(..whole).ok_or(EncodeError::BufferFull)?;
        let end = self
            .byte_pos
            .checked_add(whole)
            .ok_or(EncodeError::BufferFull)?;
        let dst = self
            .buf
            .get_mut(self.byte_pos..end)
            .ok_or(EncodeError::BufferFull)?;
        dst.copy_from_slice(src);
        self.byte_pos = end;
        let consumed_bits = (whole * 8) as u8;
        self.scratch = if consumed_bits >= 64 {
            0
        } else {
            self.scratch >> consumed_bits
        };
        self.scratch_bits -= consumed_bits;
        Ok(())
    }

    fn flush_remaining_bytes(&mut self) -> Result<(), EncodeError> {
        if self.scratch_bits == 0 {
            return Ok(());
        }
        let needed = usize::from(self.scratch_bits.div_ceil(8));
        // Zero out any bits beyond `scratch_bits` so trailing padding is strictly zero.
        let clean = self.scratch & mask_u64(self.scratch_bits);
        let bytes = clean.to_le_bytes();
        let src = bytes.get(..needed).ok_or(EncodeError::BufferFull)?;
        let end = self
            .byte_pos
            .checked_add(needed)
            .ok_or(EncodeError::BufferFull)?;
        let dst = self
            .buf
            .get_mut(self.byte_pos..end)
            .ok_or(EncodeError::BufferFull)?;
        dst.copy_from_slice(src);
        self.byte_pos = end;
        self.scratch = 0;
        self.scratch_bits = 0;
        Ok(())
    }
}

/// Loads an unaligned little-endian `u64` at `byte_off` (caller ensures `byte_off + 8 <= bytes.len()`).
#[inline(always)]
fn load_u64_le_at(bytes: &[u8], byte_off: usize) -> u64 {
    if let Some(slice) = bytes.get(byte_off..byte_off + 8) {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(slice);
        u64::from_le_bytes(arr)
    } else {
        0
    }
}

/// Preloads a short (`< 8`-byte) slice into a single little-endian `u64` register once at construction.
#[inline]
fn preload_short_bytes(bytes: &[u8]) -> u64 {
    let mut arr = [0u8; 8];
    let len = bytes.len();
    if let Some(dst) = arr.get_mut(..len) {
        dst.copy_from_slice(bytes);
    }
    u64::from_le_bytes(arr)
}

/// Checked branchless sliding-window bitstream reader over any `&[u8]` (zero hidden padding).
///
/// - For buffers `>= 8` bytes: clamps the 8-byte window start to `len - 8`, eliminating both
///   per-read scratch-refill branches and end-of-packet byte-copy loops right up to the final bit.
/// - For short buffers `< 8` bytes (e.g., 6-byte residual records): preloads the entire slice
///   once into `small_word` so every subsequent `read_bits` performs zero memory loads.
/// - Latches the first encountered error so subsequent reads cannot silently recover mid-stream.
pub struct BitReader<'a> {
    bytes: &'a [u8],
    bit_pos: usize,
    bit_limit: usize,
    small_word: u64,
    latched_error: Option<DecodeError>,
}

impl<'a> BitReader<'a> {
    /// Creates a reader spanning all bytes of `bytes`.
    #[inline]
    #[must_use]
    pub fn new(bytes: &'a [u8]) -> Self {
        let small_word = if bytes.len() < 8 {
            preload_short_bytes(bytes)
        } else {
            0
        };
        Self {
            bytes,
            bit_pos: 0,
            bit_limit: bytes.len().saturating_mul(8),
            small_word,
            latched_error: None,
        }
    }

    /// Creates a sub-reader constrained to `bit_len` bits starting at byte 0.
    #[inline]
    pub fn with_bit_limit(bytes: &'a [u8], bit_len: usize) -> Result<Self, DecodeError> {
        let total = bytes
            .len()
            .checked_mul(8)
            .ok_or(DecodeError::UnexpectedEof)?;
        if bit_len > total {
            return Err(DecodeError::UnexpectedEof);
        }
        let small_word = if bytes.len() < 8 {
            preload_short_bytes(bytes)
        } else {
            0
        };
        Ok(Self {
            bytes,
            bit_pos: 0,
            bit_limit: bit_len,
            small_word,
            latched_error: None,
        })
    }

    /// Number of bits consumed so far.
    #[inline(always)]
    #[must_use]
    pub const fn bits_read(&self) -> usize {
        self.bit_pos
    }

    /// Number of unread bits remaining before `bit_limit`.
    #[inline(always)]
    #[must_use]
    pub const fn remaining_bits(&self) -> usize {
        self.bit_limit.saturating_sub(self.bit_pos)
    }

    #[inline]
    fn fail(&mut self, err: DecodeError) -> DecodeError {
        if self.latched_error.is_none() {
            self.latched_error = Some(err);
        }
        self.bit_pos = self.bit_limit;
        err
    }

    #[cold]
    fn fail_read(&mut self, bits: u8, max_bits: u8) -> DecodeError {
        if let Some(err) = self.latched_error {
            return err;
        }
        if bits == 0 || bits > max_bits {
            return self.fail(DecodeError::InvalidBitWidth);
        }
        self.fail(DecodeError::UnexpectedEof)
    }

    /// Reads `bits` (`1..=32`) in LSB-first order.
    #[inline(always)]
    pub fn read_bits(&mut self, bits: u8) -> Result<u32, DecodeError> {
        let bits_usize = usize::from(bits);
        if bits == 0 || bits > 32 || bits_usize > self.remaining_bits() {
            return Err(self.fail_read(bits, 32));
        }
        let raw = if self.bytes.len() < 8 {
            self.small_word >> self.bit_pos
        } else {
            let max_off = self.bytes.len() - 8;
            let byte_off = (self.bit_pos >> 3).min(max_off);
            let shift = self.bit_pos - (byte_off << 3);
            load_u64_le_at(self.bytes, byte_off) >> shift
        };
        self.bit_pos += bits_usize;
        Ok((raw & mask_u64(bits)) as u32)
    }

    /// Reads `bits` (`1..=64`) in LSB-first order.
    #[inline(always)]
    pub fn read_bits_u64(&mut self, bits: u8) -> Result<u64, DecodeError> {
        let bits_usize = usize::from(bits);
        if bits == 0 || bits > 64 || bits_usize > self.remaining_bits() {
            return Err(self.fail_read(bits, 64));
        }
        let raw = if self.bytes.len() < 8 {
            self.small_word >> self.bit_pos
        } else {
            let max_off = self.bytes.len() - 8;
            let byte_off = (self.bit_pos >> 3).min(max_off);
            let shift = self.bit_pos - (byte_off << 3);
            let lo = load_u64_le_at(self.bytes, byte_off) >> shift;
            if shift + bits_usize <= 64 {
                lo
            } else {
                // `shift + bits > 64` with `bit_pos + bits <= bytes.len() * 8` guarantees
                // `byte_off + 8 < bytes.len()`, and `shift <= 7` so 1 extra byte suffices.
                let hi_byte = self.bytes.get(byte_off + 8).copied().unwrap_or(0);
                lo | (u64::from(hi_byte) << (64 - shift))
            }
        };
        self.bit_pos += bits_usize;
        Ok(raw & mask_u64(bits))
    }

    /// Reads a single boolean bit.
    #[inline(always)]
    pub fn read_bool(&mut self) -> Result<bool, DecodeError> {
        Ok(self.read_bits(1)? != 0)
    }

    /// Advances to the next byte boundary, rejecting non-zero padding bits.
    #[inline]
    pub fn align_zero(&mut self) -> Result<(), DecodeError> {
        if let Some(err) = self.latched_error {
            return Err(err);
        }
        let rem = self.bit_pos & 7;
        if rem != 0 {
            let pad = self.read_bits((8 - rem) as u8)?;
            if pad != 0 {
                return Err(self.fail(DecodeError::InvalidPadding));
            }
        }
        Ok(())
    }

    /// Verifies zero alignment padding and copies `out.len()` bytes verbatim.
    pub fn read_bytes_into(&mut self, out: &mut [u8]) -> Result<(), DecodeError> {
        self.align_zero()?;
        let needed_bits = out.len().checked_mul(8).ok_or(DecodeError::UnexpectedEof)?;
        if needed_bits > self.remaining_bits() {
            return Err(self.fail(DecodeError::UnexpectedEof));
        }
        let start = self.bit_pos >> 3;
        let end = start
            .checked_add(out.len())
            .ok_or(DecodeError::UnexpectedEof)?;
        let Some(src) = self.bytes.get(start..end) else {
            return Err(self.fail(DecodeError::UnexpectedEof));
        };
        out.copy_from_slice(src);
        self.bit_pos += needed_bits;
        Ok(())
    }

    /// Decodes a bounded `u32` in `[min, max]`, rejecting out-of-range bit patterns.
    #[inline]
    pub fn read_bounded_u32(&mut self, min: u32, max: u32) -> Result<u32, DecodeError> {
        if let Some(err) = self.latched_error {
            return Err(err);
        }
        if min > max {
            return Err(self.fail(DecodeError::ValueOutOfRange));
        }
        let range = max - min;
        let bits = bits_required_u32(range);
        if bits == 0 {
            return Ok(min);
        }
        let offset = self.read_bits(bits)?;
        if offset > range {
            return Err(self.fail(DecodeError::ValueOutOfRange));
        }
        Ok(min + offset)
    }

    /// Decodes a bounded signed `i32` in `[min, max]`, rejecting out-of-range bit patterns.
    #[inline]
    pub fn read_bounded_i32(&mut self, min: i32, max: i32) -> Result<i32, DecodeError> {
        if let Some(err) = self.latched_error {
            return Err(err);
        }
        if min > max {
            return Err(self.fail(DecodeError::ValueOutOfRange));
        }
        let range = max.abs_diff(min);
        let bits = bits_required_u32(range);
        if bits == 0 {
            return Ok(min);
        }
        let offset = self.read_bits(bits)?;
        if offset > range {
            return Err(self.fail(DecodeError::ValueOutOfRange));
        }
        Ok(min.wrapping_add_unsigned(offset))
    }

    /// Decodes a canonical shortest-form LEB128 `u32` bounded by `max`.
    pub fn read_var_u32(&mut self, max: u32) -> Result<u32, DecodeError> {
        let mut out = 0u32;
        let mut shift = 0u32;
        for group in 0..5u8 {
            let byte = self.read_bits(8)?;
            let low7 = byte & 0x7f;
            let cont = (byte & 0x80) != 0;
            // Reject non-canonical trailing zero continuation byte and bit overflow in group 4.
            if group > 0 && !cont && low7 == 0 {
                return Err(self.fail(DecodeError::NonCanonicalVarint));
            }
            if group == 4 && (cont || low7 > 0x0f) {
                return Err(self.fail(DecodeError::NonCanonicalVarint));
            }
            out |= low7 << shift;
            if !cont {
                if out > max {
                    return Err(self.fail(DecodeError::ValueOutOfRange));
                }
                return Ok(out);
            }
            shift += 7;
        }
        Err(self.fail(DecodeError::NonCanonicalVarint))
    }

    /// Decodes a canonical shortest-form LEB128 `u64` bounded by `max`.
    pub fn read_var_u64(&mut self, max: u64) -> Result<u64, DecodeError> {
        let mut out = 0u64;
        let mut shift = 0u32;
        for group in 0..10u8 {
            let byte = self.read_bits(8)?;
            let low7 = u64::from(byte & 0x7f);
            let cont = (byte & 0x80) != 0;
            if group > 0 && !cont && low7 == 0 {
                return Err(self.fail(DecodeError::NonCanonicalVarint));
            }
            if group == 9 && (cont || low7 > 0x01) {
                return Err(self.fail(DecodeError::NonCanonicalVarint));
            }
            out |= low7 << shift;
            if !cont {
                if out > max {
                    return Err(self.fail(DecodeError::ValueOutOfRange));
                }
                return Ok(out);
            }
            shift += 7;
        }
        Err(self.fail(DecodeError::NonCanonicalVarint))
    }

    /// Decodes a ZigZag + canonical LEB128 `i64` residual bounded by `max_zigzag`.
    pub fn read_zigzag_i64(&mut self, max_zigzag: u64) -> Result<i64, DecodeError> {
        let raw = self.read_var_u64(max_zigzag)?;
        Ok(zigzag_decode_i64(raw))
    }

    /// Verifies that no latched error occurred, fewer than 8 bits remain, and trailing padding is zero.
    #[inline]
    pub fn finish(mut self) -> Result<(), DecodeError> {
        if let Some(err) = self.latched_error {
            return Err(err);
        }
        let rem = self.remaining_bits();
        if rem >= 8 {
            return Err(self.fail(DecodeError::TrailingData));
        }
        if rem > 0 {
            let pad = self.read_bits(rem as u8)?;
            if pad != 0 {
                return Err(self.fail(DecodeError::InvalidPadding));
            }
        }
        Ok(())
    }
}

/// Cursor-offset-aware exact bit-length measurer sharing `BitWriter` cursor semantics (ADR-0002).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitMeasure {
    start_offset: usize,
    cursor: usize,
}

impl BitMeasure {
    /// Creates a measurer starting at bit offset `0`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            start_offset: 0,
            cursor: 0,
        }
    }

    /// Creates a measurer anchored at an existing writer's `bit_offset`.
    #[must_use]
    pub const fn from_bit_offset(bit_offset: usize) -> Self {
        Self {
            start_offset: bit_offset,
            cursor: bit_offset,
        }
    }

    /// Exact number of bits measured since construction (including any alignment padding).
    #[inline]
    #[must_use]
    pub const fn bits_measured(&self) -> usize {
        self.cursor - self.start_offset
    }

    /// Current absolute bit cursor.
    #[inline]
    #[must_use]
    pub const fn cursor(&self) -> usize {
        self.cursor
    }

    /// Measures `bits` (`1..=32`).
    pub fn measure_bits(&mut self, bits: u8) -> Result<(), EncodeError> {
        if bits == 0 || bits > 32 {
            return Err(EncodeError::InvalidBitWidth);
        }
        self.cursor = self
            .cursor
            .checked_add(usize::from(bits))
            .ok_or(EncodeError::BufferFull)?;
        Ok(())
    }

    /// Measures `bits` (`1..=64`).
    pub fn measure_bits_u64(&mut self, bits: u8) -> Result<(), EncodeError> {
        if bits == 0 || bits > 64 {
            return Err(EncodeError::InvalidBitWidth);
        }
        self.cursor = self
            .cursor
            .checked_add(usize::from(bits))
            .ok_or(EncodeError::BufferFull)?;
        Ok(())
    }

    /// Measures a single boolean bit.
    #[inline]
    pub fn measure_bool(&mut self) -> Result<(), EncodeError> {
        self.measure_bits(1)
    }

    /// Measures alignment zero-padding to the next byte boundary.
    pub fn measure_align_zero(&mut self) -> Result<(), EncodeError> {
        let rem = self.cursor & 7;
        if rem != 0 {
            self.measure_bits((8 - rem) as u8)?;
        }
        Ok(())
    }

    /// Measures byte alignment plus `len` verbatim bytes.
    pub fn measure_bytes(&mut self, len: usize) -> Result<(), EncodeError> {
        self.measure_align_zero()?;
        let bits = len.checked_mul(8).ok_or(EncodeError::BufferFull)?;
        self.cursor = self
            .cursor
            .checked_add(bits)
            .ok_or(EncodeError::BufferFull)?;
        Ok(())
    }

    /// Measures a bounded `u32` in `[min, max]`.
    pub fn measure_bounded_u32(&mut self, min: u32, max: u32) -> Result<(), EncodeError> {
        if min > max {
            return Err(EncodeError::ValueOutOfRange);
        }
        let bits = bits_required_u32(max - min);
        if bits == 0 {
            return Ok(());
        }
        self.measure_bits(bits)
    }

    /// Measures a bounded signed `i32` in `[min, max]`.
    pub fn measure_bounded_i32(&mut self, min: i32, max: i32) -> Result<(), EncodeError> {
        if min > max {
            return Err(EncodeError::ValueOutOfRange);
        }
        let bits = bits_required_u32(max.abs_diff(min));
        if bits == 0 {
            return Ok(());
        }
        self.measure_bits(bits)
    }

    /// Measures a canonical LEB128 `u32` value.
    pub fn measure_var_u32(&mut self, mut value: u32, max: u32) -> Result<(), EncodeError> {
        if value > max {
            return Err(EncodeError::ValueOutOfRange);
        }
        loop {
            value >>= 7;
            self.measure_bits(8)?;
            if value == 0 {
                return Ok(());
            }
        }
    }

    /// Measures a canonical LEB128 `u64` value.
    pub fn measure_var_u64(&mut self, mut value: u64, max: u64) -> Result<(), EncodeError> {
        if value > max {
            return Err(EncodeError::ValueOutOfRange);
        }
        loop {
            value >>= 7;
            self.measure_bits(8)?;
            if value == 0 {
                return Ok(());
            }
        }
    }

    /// Measures a ZigZag + canonical LEB128 `i64` residual.
    pub fn measure_zigzag_i64(&mut self, value: i64, max_zigzag: u64) -> Result<(), EncodeError> {
        self.measure_var_u64(zigzag_encode_i64(value), max_zigzag)
    }
}

impl Default for BitMeasure {
    fn default() -> Self {
        Self::new()
    }
}
