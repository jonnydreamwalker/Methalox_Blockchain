// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! RSA-3072 signature verification (RSASSA-PKCS1-v1_5 with SHA-384), the scheme Hedera
//! consensus nodes use for record stream signature files (`SHA_384_WITH_RSA`).
//!
//! The signed message is the 48-byte hash itself. Verification computes s^e mod n and
//! compares the encoded message with the expected EMSA-PKCS1-v1_5 encoding in constant
//! structure (no early exit on content). Only public keys are handled.

use num_bigint::BigUint;

use crate::error::LampHederaError;

/// DER DigestInfo prefix for SHA-384.
const SHA384_DIGEST_INFO_PREFIX: [u8; 19] = [
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
    0x00, 0x04, 0x30,
];

/// An RSA public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RsaPublicKey {
    n: BigUint,
    e: BigUint,
    k: usize,
}

struct Der<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Der<'a> {
    fn byte(&mut self) -> Result<u8, LampHederaError> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or(LampHederaError::BadPublicKey("truncated DER"))?;
        self.pos += 1;
        Ok(b)
    }

    fn len(&mut self) -> Result<usize, LampHederaError> {
        let first = self.byte()?;
        if first < 0x80 {
            return Ok(first as usize);
        }
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 {
            return Err(LampHederaError::BadPublicKey("unsupported DER length"));
        }
        let mut n: usize = 0;
        for _ in 0..count {
            n = (n << 8) | self.byte()? as usize;
        }
        Ok(n)
    }

    fn tlv(&mut self, tag: u8) -> Result<&'a [u8], LampHederaError> {
        if self.byte()? != tag {
            return Err(LampHederaError::BadPublicKey("unexpected DER tag"));
        }
        let n = self.len()?;
        let end = self
            .pos
            .checked_add(n)
            .ok_or(LampHederaError::BadPublicKey("DER length overflow"))?;
        if end > self.buf.len() {
            return Err(LampHederaError::BadPublicKey("truncated DER"));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }
}

const RSA_ENCRYPTION_OID: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

impl RsaPublicKey {
    /// Parses a DER SubjectPublicKeyInfo holding an RSA key (the address book format).
    pub fn from_spki_der(der: &[u8]) -> Result<RsaPublicKey, LampHederaError> {
        let mut outer = Der { buf: der, pos: 0 };
        let spki = outer.tlv(0x30)?;
        if outer.pos != der.len() {
            return Err(LampHederaError::BadPublicKey("trailing DER bytes"));
        }
        let mut r = Der { buf: spki, pos: 0 };
        let alg = r.tlv(0x30)?;
        let mut a = Der { buf: alg, pos: 0 };
        if a.tlv(0x06)? != RSA_ENCRYPTION_OID {
            return Err(LampHederaError::BadPublicKey("not an RSA key"));
        }
        let bits = r.tlv(0x03)?;
        if bits.first() != Some(&0) {
            return Err(LampHederaError::BadPublicKey("bad bit string"));
        }
        let mut k = Der {
            buf: &bits[1..],
            pos: 0,
        };
        let seq = k.tlv(0x30)?;
        let mut q = Der { buf: seq, pos: 0 };
        let n = q.tlv(0x02)?;
        let e = q.tlv(0x02)?;
        let n = BigUint::from_bytes_be(n);
        let e = BigUint::from_bytes_be(e);
        let bits = n.bits();
        if bits < 2048 {
            return Err(LampHederaError::BadPublicKey("RSA modulus too small"));
        }
        if e < BigUint::from(3u8) {
            return Err(LampHederaError::BadPublicKey("RSA exponent too small"));
        }
        let k = usize::try_from(bits.div_ceil(8))
            .map_err(|_| LampHederaError::BadPublicKey("modulus size"))?;
        Ok(RsaPublicKey { n, e, k })
    }

    /// Parses a hex-encoded DER SubjectPublicKeyInfo, with optional `0x` prefix.
    pub fn from_spki_hex(hex: &str) -> Result<RsaPublicKey, LampHederaError> {
        let hex = hex.strip_prefix("0x").unwrap_or(hex);
        if hex.len() % 2 != 0 {
            return Err(LampHederaError::BadPublicKey("odd hex length"));
        }
        let mut der = Vec::with_capacity(hex.len() / 2);
        let b = hex.as_bytes();
        let mut i = 0;
        while i < b.len() {
            let hi = hex_val(b[i]).ok_or(LampHederaError::BadPublicKey("bad hex"))?;
            let lo = hex_val(b[i + 1]).ok_or(LampHederaError::BadPublicKey("bad hex"))?;
            der.push((hi << 4) | lo);
            i += 2;
        }
        RsaPublicKey::from_spki_der(&der)
    }

    /// Modulus size in bytes.
    pub fn modulus_len(&self) -> usize {
        self.k
    }

    /// Verifies an RSASSA-PKCS1-v1_5 SHA-384 signature over `message`.
    pub fn verify_sha384(&self, message: &[u8], signature: &[u8]) -> Result<(), LampHederaError> {
        if signature.len() != self.k {
            return Err(LampHederaError::BadSignature);
        }
        let s = BigUint::from_bytes_be(signature);
        if s >= self.n {
            return Err(LampHederaError::BadSignature);
        }
        let m = s.modpow(&self.e, &self.n);
        let mb = m.to_bytes_be();
        if mb.len() > self.k {
            return Err(LampHederaError::BadSignature);
        }
        let mut em = vec![0u8; self.k];
        em[self.k - mb.len()..].copy_from_slice(&mb);
        let digest = crate::hash::sha384(message);
        let t_len = SHA384_DIGEST_INFO_PREFIX.len() + digest.len();
        if self.k < t_len + 11 {
            return Err(LampHederaError::BadSignature);
        }
        let ps_len = self.k - t_len - 3;
        let mut expected = Vec::with_capacity(self.k);
        expected.push(0x00);
        expected.push(0x01);
        expected.extend(core::iter::repeat_n(0xff, ps_len));
        expected.push(0x00);
        expected.extend_from_slice(&SHA384_DIGEST_INFO_PREFIX);
        expected.extend_from_slice(&digest);
        let mut diff = 0u8;
        for (a, b) in em.iter().zip(expected.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 && em.len() == expected.len() {
            Ok(())
        } else {
            Err(LampHederaError::BadSignature)
        }
    }
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}
// יְהֹוָה יִרְאֶה
