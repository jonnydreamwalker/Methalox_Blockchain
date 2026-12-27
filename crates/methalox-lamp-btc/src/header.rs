// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Strict 80-byte Bitcoin block header codec, double-SHA-256 block hash and proof of work.

use sha2::{Digest, Sha256};

use crate::error::LampBtcError;
use crate::u256::{block_work, checked_target_from_compact, U256};

/// Serialized size of a Bitcoin block header.
pub const HEADER_LEN: usize = 80;

/// Mainnet proof-of-work limit: the target of \`nBits = 0x1d00ffff\`.
pub const MAINNET_POW_LIMIT_BITS: u32 = 0x1d00_ffff;

/// A 32-byte hash in Bitcoin internal byte order (the reverse of the display hex).
pub type Hash32 = [u8; 32];

/// Double SHA-256: \`SHA256(SHA256(data))\`.
pub fn sha256d(data: &[u8]) -> Hash32 {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    let mut out = [0u8; 32];
    out.copy_from_slice(&second);
    out
}

/// Display hex of a hash: internal bytes reversed, lower-case (as explorers print block hashes
/// and txids).
pub fn display_hex(hash: &Hash32) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for b in hash.iter().rev() {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    s
}

/// Reverses byte order (internal <-> display).
pub fn reversed(hash: &Hash32) -> Hash32 {
    let mut r = *hash;
    r.reverse();
    r
}

/// A Bitcoin block header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BtcHeader {
    /// Block version.
    pub version: i32,
    /// Hash of the previous block, internal byte order.
    pub prev_block: Hash32,
    /// Merkle root of the block's transactions, internal byte order.
    pub merkle_root: Hash32,
    /// Block time (Unix seconds).
    pub time: u32,
    /// Compact proof-of-work target.
    pub bits: u32,
    /// Nonce.
    pub nonce: u32,
}

impl BtcHeader {
    /// Decodes exactly 80 bytes, little-endian fields. Any other length is rejected.
    pub fn decode(bytes: &[u8]) -> Result<BtcHeader, LampBtcError> {
        if bytes.len() != HEADER_LEN {
            return Err(LampBtcError::HeaderLength { got: bytes.len() });
        }
        let u32_at = |o: usize| -> u32 {
            let mut w = [0u8; 4];
            w.copy_from_slice(&bytes[o..o + 4]);
            u32::from_le_bytes(w)
        };
        let mut prev_block = [0u8; 32];
        prev_block.copy_from_slice(&bytes[4..36]);
        let mut merkle_root = [0u8; 32];
        merkle_root.copy_from_slice(&bytes[36..68]);
        Ok(BtcHeader {
            version: u32_at(0) as i32,
            prev_block,
            merkle_root,
            time: u32_at(68),
            bits: u32_at(72),
            nonce: u32_at(76),
        })
    }

    /// Serializes to the 80-byte wire format.
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..4].copy_from_slice(&(self.version as u32).to_le_bytes());
        out[4..36].copy_from_slice(&self.prev_block);
        out[36..68].copy_from_slice(&self.merkle_root);
        out[68..72].copy_from_slice(&self.time.to_le_bytes());
        out[72..76].copy_from_slice(&self.bits.to_le_bytes());
        out[76..80].copy_from_slice(&self.nonce.to_le_bytes());
        out
    }

    /// Block hash: double SHA-256 of the 80-byte header, internal byte order.
    pub fn block_hash(&self) -> Hash32 {
        sha256d(&self.encode())
    }

    /// Block hash in display hex.
    pub fn block_hash_display(&self) -> String {
        display_hex(&self.block_hash())
    }

    /// Decoded proof-of-work target, rejecting negative, overflowing and zero \`nBits\`.
    pub fn target(&self) -> Result<U256, LampBtcError> {
        checked_target_from_compact(self.bits)
    }

    /// Checks this header's own proof of work: its target must be valid, at most \`pow_limit\`
    /// when a limit is configured, and the block hash (as a little-endian integer) must be
    /// less than or equal to the target. Returns the target.
    pub fn check_pow(&self, pow_limit: Option<&U256>) -> Result<U256, LampBtcError> {
        let target = self.target()?;
        if let Some(limit) = pow_limit {
            if target > *limit {
                return Err(LampBtcError::TargetAbovePowLimit);
            }
        }
        let hash = U256::from_le_bytes(&self.block_hash());
        if hash > target {
            return Err(LampBtcError::InvalidPow);
        }
        Ok(target)
    }

    /// Work of this header: \`floor(2^256 / (target + 1))\`.
    pub fn work(&self) -> Result<U256, LampBtcError> {
        Ok(block_work(&self.target()?))
    }
}

/// The mainnet proof-of-work limit as a target.
pub fn mainnet_pow_limit() -> U256 {
    checked_target_from_compact(MAINNET_POW_LIMIT_BITS).unwrap_or(U256::ZERO)
}
// יְהֹוָה יִרְאֶה
