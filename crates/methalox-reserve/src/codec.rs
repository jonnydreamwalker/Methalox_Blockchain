// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
// Copyright (c) 2026 Jonathan B. Roberts. All rights reserved.
// Licensed under BUSL-1.1. See LICENSE and NOTICE in the repository root.

use crate::error::ReserveError;
use sha2::{Digest, Sha256};

/// Compute a domain-separated SHA-256 digest over canonical bytes.
pub fn domain_hash(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let domain_len = (domain.len() as u64).to_be_bytes();
    hasher.update(domain_len);
    hasher.update(domain);
    let payload_len = (payload.len() as u64).to_be_bytes();
    hasher.update(payload_len);
    hasher.update(payload);
    hasher.finalize().into()
}

/// Big-endian canonical encoder.
#[derive(Debug, Default, Clone)]
pub struct Encoder {
    buf: Vec<u8>,
}

impl Encoder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    pub fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_u128(&mut self, v: u128) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_opt_u16(&mut self, v: Option<u16>) {
        match v {
            None => self.write_u8(0),
            Some(inner) => {
                self.write_u8(1);
                self.write_u16(inner);
            }
        }
    }

    pub fn write_opt_u64(&mut self, v: Option<u64>) {
        match v {
            None => self.write_u8(0),
            Some(inner) => {
                self.write_u8(1);
                self.write_u64(inner);
            }
        }
    }

    pub fn write_opt_u128(&mut self, v: Option<u128>) {
        match v {
            None => self.write_u8(0),
            Some(inner) => {
                self.write_u8(1);
                self.write_u128(inner);
            }
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

/// Bounds-checked big-endian canonical decoder that rejects trailing bytes.
pub struct Decoder<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    pub fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    pub fn read_exact<const N: usize>(&mut self) -> Result<[u8; N], ReserveError> {
        let end = self.pos.checked_add(N).ok_or(ReserveError::UnexpectedEof)?;
        let slice = self
            .input
            .get(self.pos..end)
            .ok_or(ReserveError::UnexpectedEof)?;
        self.pos = end;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    pub fn read_u8(&mut self) -> Result<u8, ReserveError> {
        Ok(self.read_exact::<1>()?[0])
    }

    pub fn read_bool(&mut self) -> Result<bool, ReserveError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            value => Err(ReserveError::InvalidBool { value }),
        }
    }

    pub fn read_u16(&mut self) -> Result<u16, ReserveError> {
        Ok(u16::from_be_bytes(self.read_exact::<2>()?))
    }

    pub fn read_u32(&mut self) -> Result<u32, ReserveError> {
        Ok(u32::from_be_bytes(self.read_exact::<4>()?))
    }

    pub fn read_u64(&mut self) -> Result<u64, ReserveError> {
        Ok(u64::from_be_bytes(self.read_exact::<8>()?))
    }

    pub fn read_u128(&mut self) -> Result<u128, ReserveError> {
        Ok(u128::from_be_bytes(self.read_exact::<16>()?))
    }

    pub fn read_opt_u16(&mut self) -> Result<Option<u16>, ReserveError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_u16()?)),
            value => Err(ReserveError::InvalidBool { value }),
        }
    }

    pub fn read_opt_u64(&mut self) -> Result<Option<u64>, ReserveError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_u64()?)),
            value => Err(ReserveError::InvalidBool { value }),
        }
    }

    pub fn read_opt_u128(&mut self) -> Result<Option<u128>, ReserveError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_u128()?)),
            value => Err(ReserveError::InvalidBool { value }),
        }
    }

    pub fn finish(&self) -> Result<(), ReserveError> {
        let remaining = self.input.len().saturating_sub(self.pos);
        if remaining != 0 {
            return Err(ReserveError::TrailingBytes { remaining });
        }
        Ok(())
    }
}
// יְהֹוָה יִרְאֶה
