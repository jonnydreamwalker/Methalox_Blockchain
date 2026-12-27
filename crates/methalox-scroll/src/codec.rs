// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Strict big-endian canonical binary codec and domain-separated SHA-256 helpers.
//!
//! All integers are encoded in fixed-width big-endian form. Variable-length byte slices
//! are length-prefixed with a `u32`. Decoders strictly reject truncated inputs,
//! length overflows, oversized allocations, and trailing bytes.

use sha2::{Digest, Sha256};

use crate::error::ScrollError;

/// Safety cap for length-prefixed byte vectors decoded from untrusted inputs (64 KiB).
pub const MAX_CANONICAL_BYTES_LEN: usize = 65_536;

/// Safety cap for length-prefixed item lists decoded from untrusted inputs.
pub const MAX_CANONICAL_LIST_LEN: usize = 4_096;

/// Compute a domain-separated SHA-256 digest: `SHA-256(domain || 0x00 || payload)`.
pub fn domain_hash(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update([0x00]);
    hasher.update(payload);
    let out = hasher.finalize();
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&out);
    digest
}

/// Big-endian canonical encoder.
#[derive(Clone, Debug, Default)]
pub struct Encoder {
    buf: Vec<u8>,
}

impl Encoder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    pub fn write_u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    pub fn write_bool(&mut self, value: bool) {
        self.buf.push(u8::from(value));
    }

    pub fn write_u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    pub fn write_u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    pub fn write_u128(&mut self, value: u128) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    pub fn write_fixed<const N: usize>(&mut self, bytes: &[u8; N]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Write a length-prefixed byte slice (`u32` BE length followed by raw bytes).
    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), ScrollError> {
        if bytes.len() > MAX_CANONICAL_BYTES_LEN {
            return Err(ScrollError::LengthTooLarge {
                len: bytes.len(),
                max: MAX_CANONICAL_BYTES_LEN,
            });
        }
        let len = u32::try_from(bytes.len()).map_err(|_| ScrollError::LengthOverflow)?;
        self.write_u32(len);
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    pub fn write_option<T, F>(
        &mut self,
        value: &Option<T>,
        mut write_inner: F,
    ) -> Result<(), ScrollError>
    where
        F: FnMut(&mut Self, &T) -> Result<(), ScrollError>,
    {
        match value {
            None => {
                self.write_u8(0);
                Ok(())
            }
            Some(inner) => {
                self.write_u8(1);
                write_inner(self, inner)
            }
        }
    }

    pub fn write_list<T, F>(&mut self, items: &[T], mut write_item: F) -> Result<(), ScrollError>
    where
        F: FnMut(&mut Self, &T) -> Result<(), ScrollError>,
    {
        if items.len() > MAX_CANONICAL_LIST_LEN {
            return Err(ScrollError::LengthTooLarge {
                len: items.len(),
                max: MAX_CANONICAL_LIST_LEN,
            });
        }
        let len = u32::try_from(items.len()).map_err(|_| ScrollError::LengthOverflow)?;
        self.write_u32(len);
        for item in items {
            write_item(self, item)?;
        }
        Ok(())
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }
}

/// Strict big-endian canonical decoder.
#[derive(Clone, Debug)]
pub struct Decoder<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> Decoder<'a> {
    pub fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.offset)
    }

    fn take(&mut self, needed: usize) -> Result<&'a [u8], ScrollError> {
        let remaining = self.remaining();
        if remaining < needed {
            return Err(ScrollError::UnexpectedEof { needed, remaining });
        }
        let end = self
            .offset
            .checked_add(needed)
            .ok_or(ScrollError::LengthOverflow)?;
        let slice = &self.input[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    pub fn read_u8(&mut self) -> Result<u8, ScrollError> {
        Ok(self.take(1)?[0])
    }

    pub fn read_bool(&mut self) -> Result<bool, ScrollError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            tag => Err(ScrollError::InvalidTag {
                context: "bool",
                tag,
            }),
        }
    }

    pub fn read_u32(&mut self) -> Result<u32, ScrollError> {
        let bytes: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| ScrollError::LengthOverflow)?;
        Ok(u32::from_be_bytes(bytes))
    }

    pub fn read_u64(&mut self) -> Result<u64, ScrollError> {
        let bytes: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| ScrollError::LengthOverflow)?;
        Ok(u64::from_be_bytes(bytes))
    }

    pub fn read_u128(&mut self) -> Result<u128, ScrollError> {
        let bytes: [u8; 16] = self
            .take(16)?
            .try_into()
            .map_err(|_| ScrollError::LengthOverflow)?;
        Ok(u128::from_be_bytes(bytes))
    }

    pub fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], ScrollError> {
        let slice = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    pub fn read_bytes(&mut self) -> Result<Vec<u8>, ScrollError> {
        let raw_len = self.read_u32()?;
        let len = usize::try_from(raw_len).map_err(|_| ScrollError::LengthOverflow)?;
        if len > MAX_CANONICAL_BYTES_LEN {
            return Err(ScrollError::LengthTooLarge {
                len,
                max: MAX_CANONICAL_BYTES_LEN,
            });
        }
        Ok(self.take(len)?.to_vec())
    }

    pub fn read_option<T, F>(&mut self, mut read_inner: F) -> Result<Option<T>, ScrollError>
    where
        F: FnMut(&mut Self) -> Result<T, ScrollError>,
    {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(read_inner(self)?)),
            tag => Err(ScrollError::InvalidTag {
                context: "Option",
                tag,
            }),
        }
    }

    pub fn read_list<T, F>(&mut self, mut read_item: F) -> Result<Vec<T>, ScrollError>
    where
        F: FnMut(&mut Self) -> Result<T, ScrollError>,
    {
        let raw_len = self.read_u32()?;
        let len = usize::try_from(raw_len).map_err(|_| ScrollError::LengthOverflow)?;
        if len > MAX_CANONICAL_LIST_LEN {
            return Err(ScrollError::LengthTooLarge {
                len,
                max: MAX_CANONICAL_LIST_LEN,
            });
        }
        // Cap initial capacity to remaining bytes (each item takes at least 1 byte).
        let cap = len.min(self.remaining());
        let mut out = Vec::with_capacity(cap);
        for _ in 0..len {
            out.push(read_item(self)?);
        }
        Ok(out)
    }

    /// Ensure every input byte has been consumed.
    pub fn finish(self) -> Result<(), ScrollError> {
        let remaining = self.remaining();
        if remaining != 0 {
            return Err(ScrollError::TrailingBytes { remaining });
        }
        Ok(())
    }
}
// יְהֹוָה יִרְאֶה
