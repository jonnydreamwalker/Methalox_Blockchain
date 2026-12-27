// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Minimal strict protobuf wire reader (varint, fixed64, length-delimited, fixed32).
//! Unknown fields are skipped, as protobuf requires; malformed wire data is rejected.

use crate::error::LampHederaError;

/// A decoded protobuf field value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireValue<'a> {
    /// Varint value.
    Varint(u64),
    /// Length-delimited bytes.
    Bytes(&'a [u8]),
    /// Fixed 64-bit little-endian value.
    Fixed64(u64),
    /// Fixed 32-bit little-endian value.
    Fixed32(u32),
}

/// Cursor over protobuf wire bytes.
#[derive(Clone, Debug)]
pub struct ProtoReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ProtoReader<'a> {
    /// New reader over `buf`.
    pub fn new(buf: &'a [u8]) -> ProtoReader<'a> {
        ProtoReader { buf, pos: 0 }
    }

    /// True when all bytes were consumed.
    pub fn is_done(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn byte(&mut self) -> Result<u8, LampHederaError> {
        let b = *self.buf.get(self.pos).ok_or(LampHederaError::Truncated)?;
        self.pos += 1;
        Ok(b)
    }

    fn varint(&mut self) -> Result<u64, LampHederaError> {
        let mut result: u64 = 0;
        for i in 0..10u32 {
            let b = self.byte()?;
            if i == 9 && b > 1 {
                return Err(LampHederaError::BadProtobuf("varint overflow"));
            }
            result |= u64::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                return Ok(result);
            }
        }
        Err(LampHederaError::BadProtobuf("varint too long"))
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], LampHederaError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(LampHederaError::BadProtobuf("length overflow"))?;
        if end > self.buf.len() {
            return Err(LampHederaError::Truncated);
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    /// Reads the next field, or `None` at the end.
    pub fn next_field(&mut self) -> Result<Option<(u32, WireValue<'a>)>, LampHederaError> {
        if self.is_done() {
            return Ok(None);
        }
        let key = self.varint()?;
        let field = key >> 3;
        if field == 0 || field > u64::from(u32::MAX >> 3) {
            return Err(LampHederaError::BadProtobuf("invalid field number"));
        }
        let field = field as u32;
        let value = match key & 7 {
            0 => WireValue::Varint(self.varint()?),
            1 => {
                let b = self.take(8)?;
                let mut a = [0u8; 8];
                a.copy_from_slice(b);
                WireValue::Fixed64(u64::from_le_bytes(a))
            }
            2 => {
                let n = self.varint()?;
                let n = usize::try_from(n).map_err(|_| LampHederaError::BadProtobuf("length"))?;
                WireValue::Bytes(self.take(n)?)
            }
            5 => {
                let b = self.take(4)?;
                let mut a = [0u8; 4];
                a.copy_from_slice(b);
                WireValue::Fixed32(u32::from_le_bytes(a))
            }
            _ => return Err(LampHederaError::BadProtobuf("unsupported wire type")),
        };
        Ok(Some((field, value)))
    }
}

/// Reads a HashObject message and returns its 48-byte `hash` field.
pub fn hash_object(bytes: &[u8]) -> Result<[u8; 48], LampHederaError> {
    let mut r = ProtoReader::new(bytes);
    let mut hash: Option<&[u8]> = None;
    while let Some((f, v)) = r.next_field()? {
        if f == 3 {
            match v {
                WireValue::Bytes(b) => hash = Some(b),
                _ => return Err(LampHederaError::BadProtobuf("hash field wire type")),
            }
        }
    }
    let h = hash.ok_or(LampHederaError::MissingField("HashObject.hash"))?;
    if h.len() != 48 {
        return Err(LampHederaError::BadHashLength(h.len()));
    }
    let mut out = [0u8; 48];
    out.copy_from_slice(h);
    Ok(out)
}
// יְהֹוָה יִרְאֶה
