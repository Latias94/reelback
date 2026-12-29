use alloc::{boxed::Box, vec::Vec};
use bytes::Bytes;
use core::{
    borrow::Borrow,
    fmt,
    ops::{Deref, Range},
};

/// Immutable transport bytes. Clones and subslices share their backing storage.
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Payload(Bytes);

impl Payload {
    /// Empty payload without allocation.
    pub const fn new() -> Self {
        Self(Bytes::new())
    }
    /// Reference static bytes without copying.
    pub const fn from_static(bytes: &'static [u8]) -> Self {
        Self(Bytes::from_static(bytes))
    }
    /// Copy borrowed bytes into shared storage.
    pub fn copy_from_slice(bytes: &[u8]) -> Self {
        Self(Bytes::copy_from_slice(bytes))
    }
    /// Adopt an existing byte buffer.
    pub fn from_bytes(bytes: Bytes) -> Self {
        Self(bytes)
    }
    /// Recover the shared buffer.
    pub fn into_bytes(self) -> Bytes {
        self.0
    }
    /// Borrow the shared buffer.
    pub fn as_bytes(&self) -> &Bytes {
        &self.0
    }
    /// Borrow the visible bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
    /// Recover a vector, reusing uniquely owned storage when possible.
    pub fn into_vec(self) -> Vec<u8> {
        Vec::from(self.0)
    }
    /// Visible length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }
    /// Whether the payload contains no bytes.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// Share a checked subrange, rejecting reversed and out-of-bounds ranges.
    pub fn try_slice(&self, range: Range<usize>) -> Option<Self> {
        let slice = self.0.get(range)?;
        Some(Self(self.0.slice_ref(slice)))
    }
    /// Read one tag byte and share the remaining payload.
    pub fn strip_prefix_byte(&self) -> Option<(u8, Self)> {
        Some((*self.first()?, self.try_slice(1..self.len())?))
    }
}
impl fmt::Debug for Payload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Payload").field(&self.0).finish()
    }
}
impl Deref for Payload {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}
impl AsRef<[u8]> for Payload {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}
impl Borrow<[u8]> for Payload {
    fn borrow(&self) -> &[u8] {
        self.as_slice()
    }
}
impl From<Vec<u8>> for Payload {
    fn from(v: Vec<u8>) -> Self {
        Self(v.into())
    }
}
impl From<Box<[u8]>> for Payload {
    fn from(v: Box<[u8]>) -> Self {
        Self(v.into())
    }
}
impl From<&'static [u8]> for Payload {
    fn from(v: &'static [u8]) -> Self {
        Self::from_static(v)
    }
}
impl<const N: usize> From<&'static [u8; N]> for Payload {
    fn from(v: &'static [u8; N]) -> Self {
        Self::from_static(v)
    }
}
impl From<Bytes> for Payload {
    fn from(v: Bytes) -> Self {
        Self(v)
    }
}
impl From<Payload> for Bytes {
    fn from(v: Payload) -> Self {
        v.into_bytes()
    }
}
impl From<Payload> for Vec<u8> {
    fn from(v: Payload) -> Self {
        v.into_vec()
    }
}

macro_rules! compare_bytes {
    ($ty:ty $(, $n:ident)?) => {
        impl $(<const $n: usize>)? PartialEq<$ty> for Payload {
            fn eq(&self, other: &$ty) -> bool { self.as_slice() == AsRef::<[u8]>::as_ref(other) }
        }
        impl $(<const $n: usize>)? PartialEq<Payload> for $ty {
            fn eq(&self, other: &Payload) -> bool { other == self }
        }
    };
}
compare_bytes!([u8]);
compare_bytes!(&[u8]);
compare_bytes!([u8; N], N);
compare_bytes!(&[u8; N], N);
compare_bytes!(Vec<u8>);
impl IntoIterator for Payload {
    type Item = u8;
    type IntoIter = <Bytes as IntoIterator>::IntoIter;
    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}
