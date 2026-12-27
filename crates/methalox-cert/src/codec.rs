// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
// Copyright (c) 2026 Jonathan B. Roberts. Licensed under BUSL-1.1 (see LICENSE).
//! Minimal big-endian canonical binary reader and writer.
//! Every read is bounds-checked and `finish` rejects any trailing bytes.

use crate::error::CertError;

#[derive(Default)]
pub(crate) struct Writer(Vec<u8>);

impl Writer {
    pub(crate) fn new() -> Self {
        Writer(Vec::new())
    }

    pub(crate) fn u8(&mut self, v: u8) {
        self.0.push(v);
    }

    pub(crate) fn bool(&mut self, v: bool) {
        self.0.push(u8::from(v));
    }

    pub(crate) fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    pub(crate) fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    pub(crate) fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    pub(crate) fn u128(&mut self, v: u128) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    pub(crate) fn raw(&mut self, v: &[u8]) {
        self.0.extend_from_slice(v);
    }

    pub(crate) fn bytes_u16(&mut self, v: &[u8]) -> Result<(), CertError> {
        let len = u16::try_from(v.len()).map_err(|_| CertError::Oversize {
            actual: v.len(),
            max: u16::MAX as usize,
        })?;
        self.u16(len);
        self.0.extend_from_slice(v);
        Ok(())
    }

    pub(crate) fn bytes_u32(&mut self, v: &[u8], max: usize) -> Result<(), CertError> {
        if v.len() > max {
            return Err(CertError::Oversize {
                actual: v.len(),
                max,
            });
        }
        let len = u32::try_from(v.len()).map_err(|_| CertError::Oversize {
            actual: v.len(),
            max,
        })?;
        self.u32(len);
        self.0.extend_from_slice(v);
        Ok(())
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        self.0
    }
}

pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], CertError> {
        let end = self.pos.checked_add(n).ok_or(CertError::Truncated)?;
        let out = self.buf.get(self.pos..end).ok_or(CertError::Truncated)?;
        self.pos = end;
        Ok(out)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], CertError> {
        let slice = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, CertError> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn bool(&mut self) -> Result<bool, CertError> {
        match self.u8()? {
            0x00 => Ok(false),
            0x01 => Ok(true),
            other => Err(CertError::InvalidBoolByte(other)),
        }
    }

    pub(crate) fn u16(&mut self) -> Result<u16, CertError> {
        Ok(u16::from_be_bytes(self.array::<2>()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, CertError> {
        Ok(u32::from_be_bytes(self.array::<4>()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, CertError> {
        Ok(u64::from_be_bytes(self.array::<8>()?))
    }

    pub(crate) fn u128(&mut self) -> Result<u128, CertError> {
        Ok(u128::from_be_bytes(self.array::<16>()?))
    }

    pub(crate) fn bytes_u16(&mut self, max: usize) -> Result<&'a [u8], CertError> {
        let n = self.u16()? as usize;
        if n > max {
            return Err(CertError::Oversize { actual: n, max });
        }
        self.take(n)
    }

    pub(crate) fn bytes_u32(&mut self, max: usize) -> Result<&'a [u8], CertError> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(CertError::Oversize { actual: n, max });
        }
        self.take(n)
    }

    pub(crate) fn finish(self) -> Result<(), CertError> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(CertError::TrailingBytes)
        }
    }
}

// יְהֹוָה יִרְאֶה
