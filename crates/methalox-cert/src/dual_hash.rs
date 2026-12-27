// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
// Copyright (c) 2026 Jonathan B. Roberts. Licensed under BUSL-1.1 (see LICENSE).
//! Dual-family hashing helper combining SHA-256 and SHA3-256 (spec section 8).
//!
//! Every domain-separated hash length-prefixes both its domain tag and its payload(s) so
//! boundary shifts between domain and message bytes cannot collide.

use crate::alg_suite::AlgSuiteId;
use crate::codec::{Reader, Writer};
use crate::error::CertError;
use core::fmt;
use sha2::{Digest as _, Sha256};
use sha3::Sha3_256;

/// Canonical encoded length of a `DualHash` (`32 + 32 = 64` bytes).
pub const DUAL_HASH_BYTES: usize = 64;

/// Global prefix separating all Methalox Phase 2c dual-family hashes.
pub const DUAL_HASH_PREFIX: &[u8] = b"METHALOX-DUAL-HASH-V1\0";

/// Domain tag for block/Avatar header dual hashes.
pub const DOMAIN_HEADER: &[u8] = b"HEADER";

/// Domain tag for state-root dual hashes.
pub const DOMAIN_STATE_ROOT: &[u8] = b"STATE-ROOT";

/// A paired digest from two independent hash families: SHA-256 and SHA3-256.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DualHash {
    pub sha256: [u8; 32],
    pub sha3_256: [u8; 32],
}

impl DualHash {
    /// All-zero sentinel digest (used only as `prev_cert_hash` on genesis certificate 0).
    pub const ZERO: DualHash = DualHash {
        sha256: [0u8; 32],
        sha3_256: [0u8; 32],
    };

    /// Returns true iff all 64 digest bytes are zero.
    pub fn is_zero(&self) -> bool {
        self.ct_eq(&Self::ZERO)
    }

    /// Constant-time equality over all 64 bytes.
    pub fn ct_eq(&self, other: &Self) -> bool {
        let mut diff = 0u8;
        for (a, b) in self.sha256.iter().zip(other.sha256.iter()) {
            diff |= a ^ b;
        }
        for (a, b) in self.sha3_256.iter().zip(other.sha3_256.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }

    /// Canonical 64-byte encoding: `sha256[0..32] || sha3_256[32..64]`.
    pub const fn to_bytes(self) -> [u8; DUAL_HASH_BYTES] {
        let mut out = [0u8; DUAL_HASH_BYTES];
        let mut i = 0;
        while i < 32 {
            out[i] = self.sha256[i];
            out[32 + i] = self.sha3_256[i];
            i += 1;
        }
        out
    }

    /// Strict parse from a slice; rejects any length other than 64 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CertError> {
        if bytes.len() != DUAL_HASH_BYTES {
            return Err(CertError::InvalidDigestLength {
                expected: DUAL_HASH_BYTES,
                actual: bytes.len(),
            });
        }
        let mut sha256 = [0u8; 32];
        let mut sha3_256 = [0u8; 32];
        sha256.copy_from_slice(&bytes[..32]);
        sha3_256.copy_from_slice(&bytes[32..]);
        Ok(Self { sha256, sha3_256 })
    }

    /// Lowercase 128-character hexadecimal encoding of `to_bytes()`.
    pub fn to_hex(self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let bytes = self.to_bytes();
        let mut out = String::with_capacity(DUAL_HASH_BYTES * 2);
        for b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    /// Strict parse from a 128-character hexadecimal string.
    pub fn from_hex(s: &str) -> Result<Self, CertError> {
        let raw = s.as_bytes();
        if raw.len() != DUAL_HASH_BYTES * 2 {
            return Err(CertError::InvalidHex);
        }
        let mut out = [0u8; DUAL_HASH_BYTES];
        for (i, chunk) in raw.chunks_exact(2).enumerate() {
            let hi = decode_nibble(chunk[0]).ok_or(CertError::InvalidHex)?;
            let lo = decode_nibble(chunk[1]).ok_or(CertError::InvalidHex)?;
            out[i] = (hi << 4) | lo;
        }
        Self::from_bytes(&out)
    }

    /// Domain-separated dual-family hash over a single payload.
    ///
    /// Preimage: `DUAL_HASH_PREFIX || u32_be(domain.len()) || domain || u64_be(payload.len()) || payload`.
    pub fn hash_domain(domain: &[u8], payload: &[u8]) -> Self {
        let mut h2 = Sha256::new();
        let mut h3 = Sha3_256::new();

        feed_both(&mut h2, &mut h3, DUAL_HASH_PREFIX);
        feed_both(&mut h2, &mut h3, &(domain.len() as u32).to_be_bytes());
        feed_both(&mut h2, &mut h3, domain);
        feed_both(&mut h2, &mut h3, &(payload.len() as u64).to_be_bytes());
        feed_both(&mut h2, &mut h3, payload);

        Self {
            sha256: h2.finalize().into(),
            sha3_256: h3.finalize().into(),
        }
    }

    /// Domain-separated dual-family hash over multiple length-prefixed parts.
    ///
    /// Preimage:
    /// `DUAL_HASH_PREFIX || u32_be(domain.len()) || domain || u32_be(parts.len()) || (u64_be(part.len()) || part)*`.
    pub fn hash_parts(domain: &[u8], parts: &[&[u8]]) -> Self {
        let mut h2 = Sha256::new();
        let mut h3 = Sha3_256::new();

        feed_both(&mut h2, &mut h3, DUAL_HASH_PREFIX);
        feed_both(&mut h2, &mut h3, &(domain.len() as u32).to_be_bytes());
        feed_both(&mut h2, &mut h3, domain);
        feed_both(&mut h2, &mut h3, &(parts.len() as u32).to_be_bytes());
        for part in parts {
            feed_both(&mut h2, &mut h3, &(part.len() as u64).to_be_bytes());
            feed_both(&mut h2, &mut h3, part);
        }

        Self {
            sha256: h2.finalize().into(),
            sha3_256: h3.finalize().into(),
        }
    }

    /// Un-domained dual-family hash `(SHA-256(data), SHA3-256(data))` for direct comparison
    /// against standard single-family reference vectors.
    pub fn hash_raw(data: &[u8]) -> Self {
        Self {
            sha256: Sha256::digest(data).into(),
            sha3_256: Sha3_256::digest(data).into(),
        }
    }

    /// Domain-separated header digest (`DOMAIN_HEADER`).
    pub fn hash_header(header_bytes: &[u8]) -> Self {
        Self::hash_domain(DOMAIN_HEADER, header_bytes)
    }

    /// Domain-separated state-root digest (`DOMAIN_STATE_ROOT`).
    pub fn hash_state_root(state_bytes: &[u8]) -> Self {
        Self::hash_domain(DOMAIN_STATE_ROOT, state_bytes)
    }

    /// Verifies in constant time that `self` equals `hash_domain(domain, payload)`.
    pub fn verify_domain(&self, domain: &[u8], payload: &[u8]) -> bool {
        self.ct_eq(&Self::hash_domain(domain, payload))
    }

    /// Verifies in constant time that `self` equals `hash_parts(domain, parts)`.
    pub fn verify_parts(&self, domain: &[u8], parts: &[&[u8]]) -> bool {
        self.ct_eq(&Self::hash_parts(domain, parts))
    }
}

impl fmt::Debug for DualHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DualHash({})", self.to_hex())
    }
}

impl fmt::Display for DualHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// A `DualHash` prefixed by its canonical `AlgSuiteId` (66 bytes total).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TaggedDualHash {
    pub suite: AlgSuiteId,
    pub digest: DualHash,
}

impl TaggedDualHash {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u16(self.suite.to_u16());
        w.raw(&self.digest.to_bytes());
        w.finish()
    }

    pub fn decode(input: &[u8]) -> Result<Self, CertError> {
        let mut r = Reader::new(input);
        let suite = AlgSuiteId::from_u16(r.u16()?)?;
        let digest = DualHash::from_bytes(&r.array::<DUAL_HASH_BYTES>()?)?;
        r.finish()?;
        Ok(Self { suite, digest })
    }
}

fn feed_both(h2: &mut Sha256, h3: &mut Sha3_256, bytes: &[u8]) {
    h2.update(bytes);
    h3.update(bytes);
}

fn decode_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// יְהֹוָה יִרְאֶה
