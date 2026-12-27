// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Strict canonical RLP encoder and decoder.
//!
//! Decoding accepts only the canonical encoding (Ethereum Yellow Paper Appendix B):
//! a single byte below 0x80 is its own encoding; a one-byte string holding such a byte,
//! a long-form length for a payload under 56 bytes, a length with a leading zero byte,
//! truncated input, trailing bytes, nesting deeper than the limit and inputs over the size
//! limit are all rejected. Integers must be minimal big-endian with no leading zero byte.

use crate::error::LampEthError;

/// Default largest accepted RLP input, in bytes.
pub const DEFAULT_MAX_INPUT: usize = 16 * 1024 * 1024;
/// Default deepest accepted list nesting (the top-level item has depth 0).
pub const DEFAULT_MAX_DEPTH: usize = 32;

/// Decoding limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeLimits {
    /// Largest accepted input, in bytes.
    pub max_input: usize,
    /// Deepest accepted list nesting.
    pub max_depth: usize,
}

impl Default for DecodeLimits {
    fn default() -> Self {
        DecodeLimits {
            max_input: DEFAULT_MAX_INPUT,
            max_depth: DEFAULT_MAX_DEPTH,
        }
    }
}

/// A decoded RLP item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RlpItem {
    /// A byte string.
    Bytes(Vec<u8>),
    /// A list of items.
    List(Vec<RlpItem>),
}

impl RlpItem {
    /// The byte string, or an error if this is a list.
    pub fn as_bytes(&self) -> Result<&[u8], LampEthError> {
        match self {
            RlpItem::Bytes(b) => Ok(b),
            RlpItem::List(_) => Err(LampEthError::RlpExpectedBytes),
        }
    }

    /// The list items, or an error if this is a byte string.
    pub fn as_list(&self) -> Result<&[RlpItem], LampEthError> {
        match self {
            RlpItem::List(l) => Ok(l),
            RlpItem::Bytes(_) => Err(LampEthError::RlpExpectedList),
        }
    }

    /// Canonical encoding of this item.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_item(self, &mut out);
        out
    }
}

fn encode_len(len: usize, offset: u8, out: &mut Vec<u8>) {
    if len < 56 {
        out.push(offset + len as u8);
    } else {
        let be = len.to_be_bytes();
        let start = be.iter().position(|b| *b != 0).unwrap_or(be.len() - 1);
        let l = &be[start..];
        out.push(offset + 55 + l.len() as u8);
        out.extend_from_slice(l);
    }
}

/// Appends the canonical RLP encoding of a byte string.
pub fn encode_bytes_into(bytes: &[u8], out: &mut Vec<u8>) {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        out.push(bytes[0]);
    } else {
        encode_len(bytes.len(), 0x80, out);
        out.extend_from_slice(bytes);
    }
}

/// Canonical RLP encoding of a byte string.
pub fn encode_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_bytes_into(bytes, &mut out);
    out
}

/// Appends the canonical RLP encoding of a list whose items are already encoded in payload.
pub fn encode_list_payload_into(payload: &[u8], out: &mut Vec<u8>) {
    encode_len(payload.len(), 0xc0, out);
    out.extend_from_slice(payload);
}

/// Canonical RLP encoding of a list of already encoded items.
pub fn encode_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload: Vec<u8> = items.iter().flatten().copied().collect();
    let mut out = Vec::new();
    encode_list_payload_into(&payload, &mut out);
    out
}

fn encode_item(item: &RlpItem, out: &mut Vec<u8>) {
    match item {
        RlpItem::Bytes(b) => encode_bytes_into(b, out),
        RlpItem::List(l) => {
            let mut payload = Vec::new();
            for i in l {
                encode_item(i, &mut payload);
            }
            encode_list_payload_into(&payload, out);
        }
    }
}

/// Appends the canonical RLP encoding of an unsigned integer given as big-endian bytes
/// (leading zero bytes are stripped).
pub fn encode_uint_be_into(be: &[u8], out: &mut Vec<u8>) {
    let start = be.iter().position(|b| *b != 0).unwrap_or(be.len());
    encode_bytes_into(&be[start..], out);
}

/// Canonical RLP encoding of a u64.
pub fn encode_u64(v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    encode_uint_be_into(&v.to_be_bytes(), &mut out);
    out
}

/// Canonical RLP encoding of a u128.
pub fn encode_u128(v: u128) -> Vec<u8> {
    let mut out = Vec::new();
    encode_uint_be_into(&v.to_be_bytes(), &mut out);
    out
}

/// Canonical RLP encoding of a 256-bit unsigned integer given as 32 big-endian bytes.
pub fn encode_u256_be(v: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_uint_be_into(v, &mut out);
    out
}

#[derive(Clone, Copy)]
enum Kind {
    Bytes,
    List,
}

struct Header {
    kind: Kind,
    payload_start: usize,
    payload_len: usize,
}

fn read_long_len(
    input: &[u8],
    pos: usize,
    len_of_len: usize,
) -> Result<(usize, usize), LampEthError> {
    let end = pos
        .checked_add(len_of_len)
        .ok_or(LampEthError::RlpLengthOverflow)?;
    let lb = input.get(pos..end).ok_or(LampEthError::RlpTruncated)?;
    if lb[0] == 0 {
        return Err(LampEthError::RlpLeadingZeroInLength);
    }
    if len_of_len > 8 {
        return Err(LampEthError::RlpLengthOverflow);
    }
    let mut len: u64 = 0;
    for b in lb {
        len = (len << 8) | u64::from(*b);
    }
    if len < 56 {
        return Err(LampEthError::RlpLongFormForShortPayload);
    }
    let len = usize::try_from(len).map_err(|_| LampEthError::RlpLengthOverflow)?;
    Ok((len, end))
}

fn read_header(input: &[u8], pos: usize) -> Result<Header, LampEthError> {
    let b = *input.get(pos).ok_or(LampEthError::RlpTruncated)?;
    let (kind, payload_start, payload_len) = match b {
        0x00..=0x7f => (Kind::Bytes, pos, 1),
        0x80..=0xb7 => (Kind::Bytes, pos + 1, (b - 0x80) as usize),
        0xb8..=0xbf => {
            let (len, start) = read_long_len(input, pos + 1, (b - 0xb7) as usize)?;
            (Kind::Bytes, start, len)
        }
        0xc0..=0xf7 => (Kind::List, pos + 1, (b - 0xc0) as usize),
        _ => {
            let (len, start) = read_long_len(input, pos + 1, (b - 0xf7) as usize)?;
            (Kind::List, start, len)
        }
    };
    let end = payload_start
        .checked_add(payload_len)
        .ok_or(LampEthError::RlpLengthOverflow)?;
    if end > input.len() {
        return Err(LampEthError::RlpTruncated);
    }
    if matches!(kind, Kind::Bytes) && payload_len == 1 && b == 0x81 && input[payload_start] < 0x80 {
        return Err(LampEthError::RlpNonCanonicalSingleByte);
    }
    Ok(Header {
        kind,
        payload_start,
        payload_len,
    })
}

fn parse(
    input: &[u8],
    pos: usize,
    depth: usize,
    limits: &DecodeLimits,
) -> Result<(RlpItem, usize), LampEthError> {
    if depth > limits.max_depth {
        return Err(LampEthError::RlpDepthExceeded);
    }
    let h = read_header(input, pos)?;
    let end = h.payload_start + h.payload_len;
    match h.kind {
        Kind::Bytes => Ok((RlpItem::Bytes(input[h.payload_start..end].to_vec()), end)),
        Kind::List => {
            let mut items = Vec::new();
            let mut p = h.payload_start;
            while p < end {
                let (item, next) = parse(input, p, depth + 1, limits)?;
                if next > end {
                    return Err(LampEthError::RlpTruncated);
                }
                items.push(item);
                p = next;
            }
            Ok((RlpItem::List(items), end))
        }
    }
}

/// Decodes exactly one canonical RLP item that spans all of input, with the given limits.
pub fn decode_with_limits(input: &[u8], limits: &DecodeLimits) -> Result<RlpItem, LampEthError> {
    if input.len() > limits.max_input {
        return Err(LampEthError::RlpOversize {
            got: input.len(),
            max: limits.max_input,
        });
    }
    if input.is_empty() {
        return Err(LampEthError::RlpTruncated);
    }
    let (item, end) = parse(input, 0, 0, limits)?;
    if end != input.len() {
        return Err(LampEthError::RlpTrailingBytes);
    }
    Ok(item)
}

/// Decodes exactly one canonical RLP item that spans all of input, with default limits.
pub fn decode(input: &[u8]) -> Result<RlpItem, LampEthError> {
    decode_with_limits(input, &DecodeLimits::default())
}

/// Decodes a byte string that is a canonical minimal big-endian unsigned integer, returning
/// its bytes without leading zeros (empty for zero).
pub fn integer_bytes(item: &RlpItem) -> Result<&[u8], LampEthError> {
    let b = item.as_bytes()?;
    if b.first() == Some(&0) {
        return Err(LampEthError::RlpLeadingZeroInInteger);
    }
    Ok(b)
}

fn be_to_u128(b: &[u8]) -> Result<u128, LampEthError> {
    if b.len() > 16 {
        return Err(LampEthError::RlpIntegerOverflow);
    }
    let mut v: u128 = 0;
    for x in b {
        v = (v << 8) | u128::from(*x);
    }
    Ok(v)
}

/// Decodes a canonical u64.
pub fn decode_u64(item: &RlpItem) -> Result<u64, LampEthError> {
    let v = be_to_u128(integer_bytes(item)?)?;
    u64::try_from(v).map_err(|_| LampEthError::RlpIntegerOverflow)
}

/// Decodes a canonical u128.
pub fn decode_u128(item: &RlpItem) -> Result<u128, LampEthError> {
    be_to_u128(integer_bytes(item)?)
}

/// Decodes a canonical unsigned integer of at most 256 bits into 32 big-endian bytes.
pub fn decode_u256_be(item: &RlpItem) -> Result<[u8; 32], LampEthError> {
    let b = integer_bytes(item)?;
    if b.len() > 32 {
        return Err(LampEthError::RlpIntegerOverflow);
    }
    let mut out = [0u8; 32];
    out[32 - b.len()..].copy_from_slice(b);
    Ok(out)
}

/// A byte string of exactly N bytes.
pub fn fixed_bytes<const N: usize>(item: &RlpItem) -> Result<[u8; N], LampEthError> {
    let b = item.as_bytes()?;
    if b.len() != N {
        return Err(LampEthError::RlpWrongLength {
            expected: N,
            got: b.len(),
        });
    }
    let mut out = [0u8; N];
    out.copy_from_slice(b);
    Ok(out)
}
// יְהֹוָה יִרְאֶה
