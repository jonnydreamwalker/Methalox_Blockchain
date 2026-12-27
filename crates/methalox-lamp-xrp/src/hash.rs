// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! XRPL SHA-512-Half and the canonical XRPL hash prefixes, plus the strict XRPL
//! variable-length (VL) prefix codec.
//!
//! SHA-512-Half is the first 32 bytes of SHA-512 over a 4-byte hash prefix followed by the
//! data. The prefix separates the hash domains of ledger headers, SHAMap inner nodes,
//! transaction leaves and transaction IDs.

use sha2::{Digest, Sha512};

use crate::error::LampXrpError;

/// 32-byte XRPL hash.
pub type Hash32 = [u8; 32];

/// Ledger header hash prefix `LWR\0` (0x4C575200).
pub const HASH_PREFIX_LEDGER_MASTER: [u8; 4] = *b"LWR\0";
/// SHAMap inner node hash prefix `MIN\0` (0x4D494E00).
pub const HASH_PREFIX_INNER_NODE: [u8; 4] = *b"MIN\0";
/// SHAMap transaction-with-metadata leaf hash prefix `SND\0` (0x534E4400).
pub const HASH_PREFIX_TX_NODE: [u8; 4] = *b"SND\0";
/// Signed transaction ID hash prefix `TXN\0` (0x54584E00).
pub const HASH_PREFIX_TX_ID: [u8; 4] = *b"TXN\0";

/// Largest length a VL prefix can encode.
pub const VL_MAX_LEN: usize = 918_744;

/// SHA-512-Half over a prefix and several data slices, without copying them together.
pub fn sha512_half_parts(prefix: [u8; 4], parts: &[&[u8]]) -> Hash32 {
    let mut hasher = Sha512::new();
    hasher.update(prefix);
    for p in parts {
        hasher.update(p);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

/// SHA-512-Half: `SHA-512(prefix || data)[..32]`.
pub fn sha512_half(prefix: [u8; 4], data: &[u8]) -> Hash32 {
    sha512_half_parts(prefix, &[data])
}

/// Ledger header hash: `SHA-512-Half(LWR\0 || header_118_bytes)`.
pub fn ledger_hash(header_bytes: &[u8]) -> Hash32 {
    sha512_half(HASH_PREFIX_LEDGER_MASTER, header_bytes)
}

/// Transaction ID: `SHA-512-Half(TXN\0 || tx_blob)`.
pub fn tx_id(tx_blob: &[u8]) -> Hash32 {
    sha512_half(HASH_PREFIX_TX_ID, tx_blob)
}

/// Lowercase hex of bytes.
pub fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    s
}

/// Encodes the canonical VL prefix for a payload length.
pub fn encode_vl_length(len: usize) -> Result<Vec<u8>, LampXrpError> {
    if len <= 192 {
        Ok(vec![len as u8])
    } else if len <= 12_480 {
        let l = len - 193;
        Ok(vec![193 + (l >> 8) as u8, (l & 0xff) as u8])
    } else if len <= VL_MAX_LEN {
        let l = len - 12_481;
        Ok(vec![
            241 + (l >> 16) as u8,
            ((l >> 8) & 0xff) as u8,
            (l & 0xff) as u8,
        ])
    } else {
        Err(LampXrpError::VlLengthTooLarge)
    }
}

/// Encodes a VL field: canonical length prefix followed by the payload.
pub fn encode_vl(payload: &[u8]) -> Result<Vec<u8>, LampXrpError> {
    let mut out = encode_vl_length(payload.len())?;
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes a VL prefix at the start of `input`. Returns the payload length and the number of
/// prefix bytes. Rejects non-canonical prefixes and 0xFF.
pub fn decode_vl_length(input: &[u8]) -> Result<(usize, usize), LampXrpError> {
    let b0 = *input.first().ok_or(LampXrpError::VlTruncated)?;
    if b0 <= 192 {
        Ok((b0 as usize, 1))
    } else if b0 <= 240 {
        let b1 = *input.get(1).ok_or(LampXrpError::VlTruncated)?;
        let len = 193 + (((b0 - 193) as usize) << 8) + b1 as usize;
        Ok((len, 2))
    } else if b0 <= 254 {
        let b1 = *input.get(1).ok_or(LampXrpError::VlTruncated)?;
        let b2 = *input.get(2).ok_or(LampXrpError::VlTruncated)?;
        let len = 12_481 + (((b0 - 241) as usize) << 16) + ((b1 as usize) << 8) + b2 as usize;
        if len <= 12_480 {
            return Err(LampXrpError::VlNonCanonical);
        }
        Ok((len, 3))
    } else {
        Err(LampXrpError::VlLengthTooLarge)
    }
}

/// Decodes one VL field at the start of `input`. Returns the payload and the number of bytes
/// consumed (prefix plus payload).
pub fn decode_vl(input: &[u8]) -> Result<(&[u8], usize), LampXrpError> {
    let (len, prefix_len) = decode_vl_length(input)?;
    let end = prefix_len
        .checked_add(len)
        .ok_or(LampXrpError::VlTruncated)?;
    if input.len() < end {
        return Err(LampXrpError::VlTruncated);
    }
    Ok((&input[prefix_len..end], end))
}

/// SHAMap transaction leaf hash:
/// `SHA-512-Half(SND\0 || vl(tx_blob) || vl(meta_blob) || tx_id)`.
pub fn tx_leaf_hash(tx_blob: &[u8], meta_blob: &[u8], id: &Hash32) -> Result<Hash32, LampXrpError> {
    let tx_len = encode_vl_length(tx_blob.len())?;
    let meta_len = encode_vl_length(meta_blob.len())?;
    Ok(sha512_half_parts(
        HASH_PREFIX_TX_NODE,
        &[&tx_len, tx_blob, &meta_len, meta_blob, id],
    ))
}
// יְהֹוָה יִרְאֶה
