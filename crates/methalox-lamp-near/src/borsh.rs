// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Strict Borsh reader and writer helpers, plus base58 for NEAR hash display.
//!
//! Borsh rules enforced here: little-endian fixed-width integers, bool only 0 or 1, u32
//! little-endian length prefixes for vectors and strings, UTF-8 strings, and no trailing bytes
//! after a top-level object ([BorshReader::finish]). Length prefixes are checked against caps
//! before any allocation, so a hostile prefix cannot cause a large allocation.

use crate::error::LampNearError;

/// 32-byte hash (NEAR CryptoHash).
pub type Hash32 = [u8; 32];

/// Default cap on the byte length of one vector or string.
pub const DEFAULT_MAX_BYTES: usize = 1 << 20;
/// Default cap on the element count of one vector.
pub const DEFAULT_MAX_ELEMENTS: usize = 1 << 16;

/// Caps applied while reading length-prefixed fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BorshLimits {
    /// Largest byte length of one length-prefixed byte vector or string.
    pub max_bytes: usize,
    /// Largest element count of one vector.
    pub max_elements: usize,
}

impl Default for BorshLimits {
    fn default() -> Self {
        BorshLimits {
            max_bytes: DEFAULT_MAX_BYTES,
            max_elements: DEFAULT_MAX_ELEMENTS,
        }
    }
}

/// Strict forward-only Borsh reader.
#[derive(Clone, Debug)]
pub struct BorshReader<'a> {
    data: &'a [u8],
    pos: usize,
    limits: BorshLimits,
}

impl<'a> BorshReader<'a> {
    /// Reader over `data` with default limits.
    pub fn new(data: &'a [u8]) -> Self {
        BorshReader {
            data,
            pos: 0,
            limits: BorshLimits::default(),
        }
    }

    /// Reader over `data` with custom limits.
    pub fn with_limits(data: &'a [u8], limits: BorshLimits) -> Self {
        BorshReader {
            data,
            pos: 0,
            limits,
        }
    }

    /// Current limits.
    pub fn limits(&self) -> BorshLimits {
        self.limits
    }

    /// Bytes not yet read.
    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    /// Bytes read so far.
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Fails if any bytes remain.
    pub fn finish(&self) -> Result<(), LampNearError> {
        let extra = self.remaining();
        if extra == 0 {
            Ok(())
        } else {
            Err(LampNearError::BorshTrailingBytes { extra })
        }
    }

    /// Reads exactly `n` bytes.
    pub fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], LampNearError> {
        if self.remaining() < n {
            return Err(LampNearError::BorshTruncated);
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    /// Reads a u8.
    pub fn read_u8(&mut self) -> Result<u8, LampNearError> {
        Ok(self.read_bytes(1)?[0])
    }

    /// Reads a little-endian u16.
    pub fn read_u16(&mut self) -> Result<u16, LampNearError> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    /// Reads a little-endian u32.
    pub fn read_u32(&mut self) -> Result<u32, LampNearError> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Reads a little-endian u64.
    pub fn read_u64(&mut self) -> Result<u64, LampNearError> {
        let b = self.read_bytes(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }

    /// Reads a little-endian u128.
    pub fn read_u128(&mut self) -> Result<u128, LampNearError> {
        let b = self.read_bytes(16)?;
        let mut a = [0u8; 16];
        a.copy_from_slice(b);
        Ok(u128::from_le_bytes(a))
    }

    /// Reads a bool; any byte other than 0 or 1 is rejected.
    pub fn read_bool(&mut self) -> Result<bool, LampNearError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            got => Err(LampNearError::BorshInvalidBool { got }),
        }
    }

    /// Reads a 32-byte array.
    pub fn read_array32(&mut self) -> Result<[u8; 32], LampNearError> {
        let b = self.read_bytes(32)?;
        let mut a = [0u8; 32];
        a.copy_from_slice(b);
        Ok(a)
    }

    /// Reads a 64-byte array.
    pub fn read_array64(&mut self) -> Result<[u8; 64], LampNearError> {
        let b = self.read_bytes(64)?;
        let mut a = [0u8; 64];
        a.copy_from_slice(b);
        Ok(a)
    }

    /// Reads a length prefix and checks it against `cap` and the remaining input.
    fn read_len(&mut self, cap: usize) -> Result<usize, LampNearError> {
        let len = self.read_u32()? as usize;
        if len > cap || len > self.limits.max_bytes {
            return Err(LampNearError::BorshLengthExceedsCap {
                len: len as u64,
                cap: cap.min(self.limits.max_bytes) as u64,
            });
        }
        if len > self.remaining() {
            return Err(LampNearError::BorshTruncated);
        }
        Ok(len)
    }

    /// Reads a length-prefixed byte vector of at most `max_len` bytes.
    pub fn read_byte_vec(&mut self, max_len: usize) -> Result<Vec<u8>, LampNearError> {
        let len = self.read_len(max_len)?;
        Ok(self.read_bytes(len)?.to_vec())
    }

    /// Reads a length-prefixed UTF-8 string of at most `max_len` bytes.
    pub fn read_string(&mut self, max_len: usize) -> Result<String, LampNearError> {
        let len = self.read_len(max_len)?;
        let b = self.read_bytes(len)?;
        core::str::from_utf8(b)
            .map(|s| s.to_owned())
            .map_err(|_| LampNearError::BorshInvalidUtf8)
    }

    /// Reads a vector of at most `max_items` items, each read by `read_item`.
    /// Every item takes at least one byte, so a count above the remaining bytes is truncated.
    pub fn read_vec<T>(
        &mut self,
        max_items: usize,
        mut read_item: impl FnMut(&mut BorshReader<'a>) -> Result<T, LampNearError>,
    ) -> Result<Vec<T>, LampNearError> {
        let n = self.read_u32()? as usize;
        let cap = max_items.min(self.limits.max_elements);
        if n > cap {
            return Err(LampNearError::BorshLengthExceedsCap {
                len: n as u64,
                cap: cap as u64,
            });
        }
        if n > self.remaining() {
            return Err(LampNearError::BorshTruncated);
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(read_item(self)?);
        }
        Ok(out)
    }

    /// Reads an optional value: 0 = None, 1 = Some, anything else is rejected.
    pub fn read_option<T>(
        &mut self,
        read_item: impl FnOnce(&mut BorshReader<'a>) -> Result<T, LampNearError>,
    ) -> Result<Option<T>, LampNearError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => read_item(self).map(Some),
            got => Err(LampNearError::BorshInvalidEnum { got }),
        }
    }
}

/// Appends a u8.
pub fn write_u8(out: &mut Vec<u8>, v: u8) {
    out.push(v);
}

/// Appends a little-endian u16.
pub fn write_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// Appends a little-endian u32.
pub fn write_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// Appends a little-endian u64.
pub fn write_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// Appends a little-endian u128.
pub fn write_u128(out: &mut Vec<u8>, v: u128) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// Appends a bool as 0 or 1.
pub fn write_bool(out: &mut Vec<u8>, v: bool) {
    out.push(u8::from(v));
}

/// Appends a length-prefixed byte slice.
pub fn write_byte_vec(out: &mut Vec<u8>, v: &[u8]) {
    write_u32(out, v.len() as u32);
    out.extend_from_slice(v);
}

/// Appends a length-prefixed UTF-8 string.
pub fn write_string(out: &mut Vec<u8>, v: &str) {
    write_byte_vec(out, v.as_bytes());
}

/// Appends a vector length prefix.
pub fn write_vec_len(out: &mut Vec<u8>, n: usize) {
    write_u32(out, n as u32);
}

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
/// Longest base58 input accepted (a 64-byte value is at most 88 characters).
pub const BASE58_MAX_INPUT: usize = 128;

/// Encodes bytes as Bitcoin-alphabet base58, the encoding NEAR uses for hashes.
pub fn base58_encode(input: &[u8]) -> String {
    let zeros = input.iter().take_while(|b| **b == 0).count();
    // Base 58 digits, least significant first.
    let mut digits: Vec<u8> = Vec::with_capacity(input.len() * 137 / 100 + 1);
    for &byte in input {
        let mut carry = u32::from(byte);
        for d in digits.iter_mut() {
            carry += u32::from(*d) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut s = String::with_capacity(zeros + digits.len());
    for _ in 0..zeros {
        s.push('1');
    }
    for d in digits.iter().rev() {
        s.push(BASE58_ALPHABET[*d as usize] as char);
    }
    s
}

/// Decodes Bitcoin-alphabet base58. Invalid characters and over-long input are rejected.
pub fn base58_decode(input: &str) -> Result<Vec<u8>, LampNearError> {
    if input.len() > BASE58_MAX_INPUT {
        return Err(LampNearError::Base58Invalid);
    }
    let zeros = input.bytes().take_while(|b| *b == b'1').count();
    let mut bytes: Vec<u8> = Vec::with_capacity(input.len());
    for c in input.bytes() {
        let mut carry = BASE58_ALPHABET
            .iter()
            .position(|a| *a == c)
            .ok_or(LampNearError::Base58Invalid)? as u32;
        for b in bytes.iter_mut() {
            carry += u32::from(*b) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0u8; zeros];
    out.extend(bytes.iter().rev());
    Ok(out)
}

/// Decodes a base58 NEAR hash, which must be exactly 32 bytes.
pub fn base58_decode_hash(input: &str) -> Result<Hash32, LampNearError> {
    let v = base58_decode(input)?;
    if v.len() != 32 {
        return Err(LampNearError::Base58HashLength { got: v.len() });
    }
    let mut a = [0u8; 32];
    a.copy_from_slice(&v);
    Ok(a)
}

/// Lowercase hex of bytes.
pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}
// יְהֹוָה יִרְאֶה
