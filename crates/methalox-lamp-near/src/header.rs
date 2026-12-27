// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! NEAR block header codec and block hash.
//!
//! A NEAR block header splits its hashed content into `inner_lite` (sent to light clients)
//! and `inner_rest`. The block hash is computed exactly as nearcore does
//! (`BlockHeader::compute_hash`):
//!
//! ```text
//! inner_lite_hash = SHA-256(borsh(inner_lite))
//! inner_rest_hash = SHA-256(borsh(inner_rest))
//! inner_hash      = SHA-256(inner_lite_hash || inner_rest_hash)
//! block_hash      = SHA-256(inner_hash || prev_hash)
//! ```
//!
//! `inner_rest` changed layout across header versions, so this crate treats its bytes as
//! opaque and only hashes them, or accepts the pre-hashed `inner_rest_hash` that NEAR light
//! client RPC responses carry (`LightClientBlockLiteView`).
//!
//! `BlockHeaderInnerLite` is the pre-Spice layout (208 bytes). Spice headers
//! (`BlockHeaderInnerLiteV2`, protocol version 180 and later) add a `chunk_execution_root`
//! and are not decoded here.

use sha2::{Digest, Sha256};

use crate::borsh::{write_u64, BorshReader, Hash32};
use crate::error::LampNearError;

/// Borsh length of `BlockHeaderInnerLite`: u64 + 4 hashes + u64 + 2 hashes.
pub const INNER_LITE_LEN: usize = 8 + 32 * 4 + 8 + 32 * 2;
/// Largest inner_rest byte string accepted.
pub const MAX_INNER_REST_LEN: usize = 4 << 20;

/// SHA-256 of one byte string.
pub fn sha256(data: &[u8]) -> Hash32 {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// SHA-256 of several byte strings concatenated.
pub fn sha256_parts(parts: &[&[u8]]) -> Hash32 {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// NEAR `combine_hash(a, b) = SHA-256(a || b)`.
pub fn combine_hash(a: &Hash32, b: &Hash32) -> Hash32 {
    sha256_parts(&[a, b])
}

/// The light-client part of a NEAR block header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockHeaderInnerLite {
    /// Block height.
    pub height: u64,
    /// Epoch start hash of this block's epoch.
    pub epoch_id: Hash32,
    /// Epoch start hash of the next epoch.
    pub next_epoch_id: Hash32,
    /// State root at the previous block.
    pub prev_state_root: Hash32,
    /// Root of execution outcomes (named `prev_outcome_root` in nearcore, `outcome_root` in RPC).
    pub outcome_root: Hash32,
    /// Block timestamp in nanoseconds.
    pub timestamp: u64,
    /// Hash of the next epoch block producer set.
    pub next_bp_hash: Hash32,
    /// Merkle root of block hashes up to this block.
    pub block_merkle_root: Hash32,
}

impl BlockHeaderInnerLite {
    /// Borsh encoding (208 bytes).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(INNER_LITE_LEN);
        write_u64(&mut out, self.height);
        out.extend_from_slice(&self.epoch_id);
        out.extend_from_slice(&self.next_epoch_id);
        out.extend_from_slice(&self.prev_state_root);
        out.extend_from_slice(&self.outcome_root);
        write_u64(&mut out, self.timestamp);
        out.extend_from_slice(&self.next_bp_hash);
        out.extend_from_slice(&self.block_merkle_root);
        out
    }

    /// Decodes from a reader without checking for trailing bytes.
    pub fn read_from(r: &mut BorshReader<'_>) -> Result<Self, LampNearError> {
        Ok(BlockHeaderInnerLite {
            height: r.read_u64()?,
            epoch_id: r.read_array32()?,
            next_epoch_id: r.read_array32()?,
            prev_state_root: r.read_array32()?,
            outcome_root: r.read_array32()?,
            timestamp: r.read_u64()?,
            next_bp_hash: r.read_array32()?,
            block_merkle_root: r.read_array32()?,
        })
    }

    /// Decodes exactly 208 bytes; any other length is rejected.
    pub fn decode(bytes: &[u8]) -> Result<Self, LampNearError> {
        if bytes.len() != INNER_LITE_LEN {
            return Err(LampNearError::InnerLiteLength { got: bytes.len() });
        }
        let mut r = BorshReader::new(bytes);
        let v = Self::read_from(&mut r)?;
        r.finish()?;
        Ok(v)
    }

    /// SHA-256 of the Borsh encoding.
    pub fn hash(&self) -> Hash32 {
        sha256(&self.encode())
    }
}

/// A NEAR block header as needed for hashing and chain tracking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NearBlockHeader {
    /// Hash of the previous block.
    pub prev_hash: Hash32,
    /// Light-client part.
    pub inner_lite: BlockHeaderInnerLite,
    /// SHA-256 of the Borsh encoding of inner_rest.
    pub inner_rest_hash: Hash32,
    /// inner_rest bytes, when supplied.
    pub inner_rest_bytes: Option<Vec<u8>>,
}

impl NearBlockHeader {
    /// Header from a pre-hashed inner_rest_hash (as in light client RPC views).
    pub fn from_inner_rest_hash(
        prev_hash: Hash32,
        inner_lite: BlockHeaderInnerLite,
        inner_rest_hash: Hash32,
    ) -> Self {
        NearBlockHeader {
            prev_hash,
            inner_lite,
            inner_rest_hash,
            inner_rest_bytes: None,
        }
    }

    /// Header from full inner_rest bytes; the hash is computed from them.
    pub fn from_inner_rest_bytes(
        prev_hash: Hash32,
        inner_lite: BlockHeaderInnerLite,
        inner_rest_bytes: Vec<u8>,
    ) -> Result<Self, LampNearError> {
        if inner_rest_bytes.len() > MAX_INNER_REST_LEN {
            return Err(LampNearError::InnerRestTooLong {
                got: inner_rest_bytes.len(),
            });
        }
        let inner_rest_hash = sha256(&inner_rest_bytes);
        Ok(NearBlockHeader {
            prev_hash,
            inner_lite,
            inner_rest_hash,
            inner_rest_bytes: Some(inner_rest_bytes),
        })
    }

    /// Header with both inner_rest bytes and the expected inner_rest_hash; they must agree.
    pub fn from_inner_rest_bytes_and_hash(
        prev_hash: Hash32,
        inner_lite: BlockHeaderInnerLite,
        inner_rest_bytes: Vec<u8>,
        inner_rest_hash: Hash32,
    ) -> Result<Self, LampNearError> {
        let h = Self::from_inner_rest_bytes(prev_hash, inner_lite, inner_rest_bytes)?;
        if h.inner_rest_hash != inner_rest_hash {
            return Err(LampNearError::InnerRestHashMismatch);
        }
        Ok(h)
    }

    /// Height.
    pub fn height(&self) -> u64 {
        self.inner_lite.height
    }

    /// Timestamp in nanoseconds.
    pub fn timestamp(&self) -> u64 {
        self.inner_lite.timestamp
    }

    /// inner_lite_hash = SHA-256(borsh(inner_lite)).
    pub fn inner_lite_hash(&self) -> Hash32 {
        self.inner_lite.hash()
    }

    /// inner_hash = SHA-256(inner_lite_hash || inner_rest_hash).
    pub fn inner_hash(&self) -> Hash32 {
        combine_hash(&self.inner_lite_hash(), &self.inner_rest_hash)
    }

    /// block_hash = SHA-256(inner_hash || prev_hash).
    pub fn block_hash(&self) -> Hash32 {
        combine_hash(&self.inner_hash(), &self.prev_hash)
    }

    /// If inner_rest bytes are stored, checks that they hash to inner_rest_hash.
    pub fn check_inner_rest_bytes(&self) -> Result<(), LampNearError> {
        match &self.inner_rest_bytes {
            Some(b) if sha256(b) != self.inner_rest_hash => {
                Err(LampNearError::InnerRestHashMismatch)
            }
            _ => Ok(()),
        }
    }

    /// Canonical encoding used by this crate:
    /// `prev_hash || borsh(inner_lite) || inner_rest_hash || tag`, where tag is 0 (no bytes)
    /// or 1 followed by a u32 length and the inner_rest bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + INNER_LITE_LEN + 33);
        out.extend_from_slice(&self.prev_hash);
        out.extend_from_slice(&self.inner_lite.encode());
        out.extend_from_slice(&self.inner_rest_hash);
        match &self.inner_rest_bytes {
            None => out.push(0),
            Some(b) => {
                out.push(1);
                crate::borsh::write_byte_vec(&mut out, b);
            }
        }
        out
    }

    /// Decodes the canonical encoding from [NearBlockHeader::encode], rejecting trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, LampNearError> {
        let mut r = BorshReader::new(bytes);
        let prev_hash = r.read_array32()?;
        let inner_lite = BlockHeaderInnerLite::read_from(&mut r)?;
        let inner_rest_hash = r.read_array32()?;
        let inner_rest_bytes = match r.read_u8()? {
            0 => None,
            1 => Some(r.read_byte_vec(MAX_INNER_REST_LEN)?),
            got => return Err(LampNearError::BorshInvalidEnum { got }),
        };
        r.finish()?;
        let h = NearBlockHeader {
            prev_hash,
            inner_lite,
            inner_rest_hash,
            inner_rest_bytes,
        };
        h.check_inner_rest_bytes()?;
        Ok(h)
    }
}
// יְהֹוָה יִרְאֶה
