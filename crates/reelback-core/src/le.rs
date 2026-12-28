use reelback_wire::DecodeError;
#[inline]
pub(crate) fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, DecodeError> {
    let s = buf
        .get(offset..offset.saturating_add(2))
        .ok_or(DecodeError::UnexpectedEof)?;
    let arr: [u8; 2] = s.try_into().map_err(|_| DecodeError::UnexpectedEof)?;
    Ok(u16::from_le_bytes(arr))
}

#[inline]
pub(crate) fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, DecodeError> {
    let s = buf
        .get(offset..offset.saturating_add(4))
        .ok_or(DecodeError::UnexpectedEof)?;
    let arr: [u8; 4] = s.try_into().map_err(|_| DecodeError::UnexpectedEof)?;
    Ok(u32::from_le_bytes(arr))
}

#[inline]
pub(crate) fn read_u64_le(buf: &[u8], offset: usize) -> Result<u64, DecodeError> {
    let s = buf
        .get(offset..offset.saturating_add(8))
        .ok_or(DecodeError::UnexpectedEof)?;
    let arr: [u8; 8] = s.try_into().map_err(|_| DecodeError::UnexpectedEof)?;
    Ok(u64::from_le_bytes(arr))
}
