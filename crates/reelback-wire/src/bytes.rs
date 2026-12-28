use crate::DecodeError;

/// Checked little-endian cursor. Short reads leave the cursor unchanged.
#[derive(Debug, Clone, Copy)]
pub struct ByteReader<'a> {
    rest: &'a [u8],
}

impl<'a> ByteReader<'a> {
    /// Start at the beginning of a packet.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    /// Start at a checked byte offset.
    pub fn at(bytes: &'a [u8], offset: usize) -> Result<Self, DecodeError> {
        Ok(Self::new(
            bytes.get(offset..).ok_or(DecodeError::UnexpectedEof)?,
        ))
    }

    /// Number of unread bytes.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.rest.len()
    }

    /// Borrow the next contiguous span and advance.
    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], DecodeError> {
        let (data, rest) = self
            .rest
            .split_at_checked(len)
            .ok_or(DecodeError::UnexpectedEof)?;
        self.rest = rest;
        Ok(data)
    }

    fn take<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        self.read_bytes(N)?
            .try_into()
            .map_err(|_| DecodeError::UnexpectedEof)
    }

    /// Read one byte.
    pub fn read_u8(&mut self) -> Result<u8, DecodeError> {
        Ok(u8::from_le_bytes(self.take()?))
    }

    /// Read a little-endian 16-bit integer.
    pub fn read_u16_le(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_le_bytes(self.take()?))
    }

    /// Read a little-endian 32-bit integer.
    pub fn read_u32_le(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.take()?))
    }

    /// Read a little-endian 64-bit integer.
    pub fn read_u64_le(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_le_bytes(self.take()?))
    }

    /// Reject any unconsumed bytes.
    pub fn finish(self) -> Result<(), DecodeError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::TrailingData)
        }
    }
}
