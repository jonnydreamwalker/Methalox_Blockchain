// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! SHA-384 helpers and lowercase hex.

use sha2::{Digest, Sha384};

/// A SHA-384 digest.
pub type Hash48 = [u8; 48];

/// SHA-384 of `data`.
pub fn sha384(data: &[u8]) -> Hash48 {
    let mut out = [0u8; 48];
    out.copy_from_slice(&Sha384::digest(data));
    out
}

/// SHA-384 of the concatenation of `parts`.
pub fn sha384_parts(parts: &[&[u8]]) -> Hash48 {
    let mut h = Sha384::new();
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 48];
    out.copy_from_slice(&h.finalize());
    out
}

/// Lowercase hex encoding.
pub fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    s
}
// יְהֹוָה יִרְאֶה
