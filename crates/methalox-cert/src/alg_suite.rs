// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
// Copyright (c) 2026 Jonathan B. Roberts. Licensed under BUSL-1.1 (see LICENSE).
//! Versioned `AlgSuiteId` prefix type (spec section 8).
//!
//! Every new address, signature, key capsule and proof is prefixed with a 2-byte big-endian
//! `[version, suite_code]` identifier so algorithms can age and migrate cleanly.

use crate::codec::{Reader, Writer};
use crate::error::CertError;

/// Exact encoded width of an `AlgSuiteId` prefix in bytes.
pub const ALG_SUITE_ID_BYTES: usize = 2;

/// Maximum payload bytes accepted inside a generic `PrefixedObject`.
pub const MAX_PREFIXED_PAYLOAD_BYTES: usize = 64 * 1024;

/// Versioned algorithm-suite identifier prefix.
///
/// The high byte is the suite version (`0x01` for v1); the low byte identifies the suite.
/// Unknown version/code pairs are rejected strictly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u16)]
pub enum AlgSuiteId {
    /// v1: ML-DSA-44 signature scheme paired with dual SHA-256 + SHA3-256 hashing.
    V1MlDsa44DualHash = 0x0101,
    /// v1: secp256k1 classical hardware-card scheme (NOT quantum-safe) with dual hashing.
    V1Secp256k1DualHash = 0x0102,
    /// v1: dual signature (secp256k1 AND ML-DSA-44) paired with dual hashing.
    V1DualSigDualHash = 0x0103,
    /// v1: SLH-DSA stateless hash-based signature scheme paired with dual hashing.
    V1SlhDsaDualHash = 0x0104,
    /// v1: ML-KEM-1024 key encapsulation paired with an authenticated cipher for capsules.
    V1MlKem1024Capsule = 0x0110,
}

impl AlgSuiteId {
    /// All known `AlgSuiteId` variants in canonical ascending numeric order.
    pub const ALL: [AlgSuiteId; 5] = [
        AlgSuiteId::V1MlDsa44DualHash,
        AlgSuiteId::V1Secp256k1DualHash,
        AlgSuiteId::V1DualSigDualHash,
        AlgSuiteId::V1SlhDsaDualHash,
        AlgSuiteId::V1MlKem1024Capsule,
    ];

    /// Canonical 16-bit numeric code (`(version << 8) | suite_code`).
    pub const fn to_u16(self) -> u16 {
        self as u16
    }

    /// Version byte (high byte of the 2-byte prefix).
    pub const fn version(self) -> u8 {
        (self.to_u16() >> 8) as u8
    }

    /// Suite code byte (low byte of the 2-byte prefix).
    pub const fn suite_code(self) -> u8 {
        (self.to_u16() & 0x00ff) as u8
    }

    /// Canonical 2-byte big-endian wire representation.
    pub const fn as_bytes(self) -> [u8; ALG_SUITE_ID_BYTES] {
        self.to_u16().to_be_bytes()
    }

    /// Strict parse from a 16-bit code. Rejects every unknown ID.
    pub const fn from_u16(raw: u16) -> Result<Self, CertError> {
        match raw {
            0x0101 => Ok(AlgSuiteId::V1MlDsa44DualHash),
            0x0102 => Ok(AlgSuiteId::V1Secp256k1DualHash),
            0x0103 => Ok(AlgSuiteId::V1DualSigDualHash),
            0x0104 => Ok(AlgSuiteId::V1SlhDsaDualHash),
            0x0110 => Ok(AlgSuiteId::V1MlKem1024Capsule),
            other => Err(CertError::UnknownAlgSuite(other)),
        }
    }

    /// Strict parse from exactly 2 big-endian bytes.
    pub const fn from_bytes(bytes: [u8; ALG_SUITE_ID_BYTES]) -> Result<Self, CertError> {
        Self::from_u16(u16::from_be_bytes(bytes))
    }

    /// Strict exact decoder: rejects truncated input, unknown IDs, and trailing bytes.
    pub fn decode_exact(input: &[u8]) -> Result<Self, CertError> {
        if input.len() < ALG_SUITE_ID_BYTES {
            return Err(CertError::Truncated);
        }
        if input.len() > ALG_SUITE_ID_BYTES {
            return Err(CertError::TrailingBytes);
        }
        Self::from_bytes([input[0], input[1]])
    }

    /// Reads the 2-byte `AlgSuiteId` prefix and returns the suite plus remaining slice.
    pub fn decode_prefix(input: &[u8]) -> Result<(Self, &[u8]), CertError> {
        let mut r = Reader::new(input);
        let raw = r.u16()?;
        let suite = Self::from_u16(raw)?;
        Ok((suite, &input[ALG_SUITE_ID_BYTES..]))
    }

    /// Prepends the canonical 2-byte `AlgSuiteId` prefix to `payload`.
    pub fn encode_prefixed(self, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(ALG_SUITE_ID_BYTES + payload.len());
        out.extend_from_slice(&self.as_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// Short stable name for logs and diagnostic output.
    pub const fn name(self) -> &'static str {
        match self {
            AlgSuiteId::V1MlDsa44DualHash => "v1-mldsa44-dualhash",
            AlgSuiteId::V1Secp256k1DualHash => "v1-secp256k1-dualhash",
            AlgSuiteId::V1DualSigDualHash => "v1-dual-sig-dualhash",
            AlgSuiteId::V1SlhDsaDualHash => "v1-slhdsa-dualhash",
            AlgSuiteId::V1MlKem1024Capsule => "v1-mlkem1024-capsule",
        }
    }

    /// True if this suite uses classical-only public-key math (currently secp256k1).
    pub const fn is_classical_only(self) -> bool {
        matches!(self, AlgSuiteId::V1Secp256k1DualHash)
    }

    /// Maps the legacy 1-byte `SigningScheme::tag` values (`0x01`..`0x03`) to v1 suites.
    pub const fn from_legacy_signing_tag(tag: u8) -> Result<Self, CertError> {
        match tag {
            0x01 => Ok(AlgSuiteId::V1MlDsa44DualHash),
            0x02 => Ok(AlgSuiteId::V1Secp256k1DualHash),
            0x03 => Ok(AlgSuiteId::V1DualSigDualHash),
            other => Err(CertError::UnknownAlgSuite(0x0100 | (other as u16))),
        }
    }
}

/// Type tag for objects prefixed with an `AlgSuiteId`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ObjectKind {
    Address = 0x01,
    Signature = 0x02,
    Capsule = 0x03,
    Proof = 0x04,
}

impl ObjectKind {
    pub const fn tag(self) -> u8 {
        self as u8
    }

    pub const fn from_tag(tag: u8) -> Result<Self, CertError> {
        match tag {
            0x01 => Ok(ObjectKind::Address),
            0x02 => Ok(ObjectKind::Signature),
            0x03 => Ok(ObjectKind::Capsule),
            0x04 => Ok(ObjectKind::Proof),
            other => Err(CertError::UnknownObjectKind(other)),
        }
    }
}

/// Generic canonical envelope carrying `[AlgSuiteId (2B)][ObjectKind (1B)][len (4B)][payload]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrefixedObject {
    pub suite: AlgSuiteId,
    pub kind: ObjectKind,
    pub payload: Vec<u8>,
}

impl PrefixedObject {
    pub fn new(suite: AlgSuiteId, kind: ObjectKind, payload: Vec<u8>) -> Result<Self, CertError> {
        if payload.len() > MAX_PREFIXED_PAYLOAD_BYTES {
            return Err(CertError::Oversize {
                actual: payload.len(),
                max: MAX_PREFIXED_PAYLOAD_BYTES,
            });
        }
        Ok(Self {
            suite,
            kind,
            payload,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, CertError> {
        let mut w = Writer::new();
        w.u16(self.suite.to_u16());
        w.u8(self.kind.tag());
        w.bytes_u32(&self.payload, MAX_PREFIXED_PAYLOAD_BYTES)?;
        Ok(w.finish())
    }

    pub fn decode(input: &[u8]) -> Result<Self, CertError> {
        let mut r = Reader::new(input);
        let suite = AlgSuiteId::from_u16(r.u16()?)?;
        let kind = ObjectKind::from_tag(r.u8()?)?;
        let payload = r.bytes_u32(MAX_PREFIXED_PAYLOAD_BYTES)?.to_vec();
        r.finish()?;
        Ok(Self {
            suite,
            kind,
            payload,
        })
    }
}

// יְהֹוָה יִרְאֶה
