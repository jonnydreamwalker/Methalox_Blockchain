// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Ethereum block header codec and Keccak-256 block hash.
//!
//! A header is an RLP list of 15 fields (through the 8-byte nonce), plus, by fork:
//! London base_fee_per_gas (16), Shanghai withdrawals_root (17), Cancun blob_gas_used,
//! excess_blob_gas and parent_beacon_block_root (20), Prague requests_hash (21). The block
//! hash is Keccak-256 of the exact canonical header RLP, so decoding keeps the raw bytes and
//! checks that re-encoding the decoded fields reproduces them byte for byte.

use sha3::{Digest, Keccak256};

use crate::error::LampEthError;
use crate::rlp::{
    self, decode, encode_bytes_into, encode_list_payload_into, encode_uint_be_into, fixed_bytes,
    RlpItem,
};

/// 32-byte hash.
pub type Hash32 = [u8; 32];

/// Keccak-256 (the Ethereum hash, not NIST SHA3-256).
pub fn keccak256(data: &[u8]) -> Hash32 {
    let mut h = Keccak256::new();
    h.update(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    out
}

/// Root of the empty trie: Keccak-256 of RLP empty string (0x80).
pub const EMPTY_TRIE_ROOT: Hash32 = [
    0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e,
    0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21,
];

/// Largest extra_data length allowed by the Ethereum consensus rules.
pub const MAX_EXTRA_DATA_LEN: usize = 32;

/// Largest accepted encoded header, in bytes.
pub const MAX_HEADER_LEN: usize = 4096;

/// A decoded Ethereum block header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EthHeader {
    /// Parent block hash.
    pub parent_hash: Hash32,
    /// Ommers list hash.
    pub ommers_hash: Hash32,
    /// Fee recipient.
    pub beneficiary: [u8; 20],
    /// State root.
    pub state_root: Hash32,
    /// Transactions root.
    pub transactions_root: Hash32,
    /// Receipts root.
    pub receipts_root: Hash32,
    /// Logs bloom.
    pub logs_bloom: Vec<u8>,
    /// Difficulty, 32 big-endian bytes (zero after the Merge).
    pub difficulty: Hash32,
    /// Block number.
    pub number: u64,
    /// Gas limit, 32 big-endian bytes.
    pub gas_limit: Hash32,
    /// Gas used, 32 big-endian bytes.
    pub gas_used: Hash32,
    /// Timestamp in seconds.
    pub timestamp: u64,
    /// Extra data (at most 32 bytes).
    pub extra_data: Vec<u8>,
    /// Mix hash (prevRandao after the Merge).
    pub mix_hash: Hash32,
    /// Nonce, 8 bytes.
    pub nonce: [u8; 8],
    /// London base fee per gas, 32 big-endian bytes.
    pub base_fee_per_gas: Option<Hash32>,
    /// Shanghai withdrawals root.
    pub withdrawals_root: Option<Hash32>,
    /// Cancun blob gas used.
    pub blob_gas_used: Option<u64>,
    /// Cancun excess blob gas.
    pub excess_blob_gas: Option<u64>,
    /// Cancun parent beacon block root.
    pub parent_beacon_block_root: Option<Hash32>,
    /// Prague requests hash.
    pub requests_hash: Option<Hash32>,
    raw: Vec<u8>,
}

fn field(fields: &[RlpItem], i: usize) -> Result<&RlpItem, LampEthError> {
    fields
        .get(i)
        .ok_or(LampEthError::HeaderMalformed("missing field"))
}

impl EthHeader {
    /// Decodes a canonical RLP block header.
    pub fn decode(raw: &[u8]) -> Result<EthHeader, LampEthError> {
        if raw.len() > MAX_HEADER_LEN {
            return Err(LampEthError::RlpOversize {
                got: raw.len(),
                max: MAX_HEADER_LEN,
            });
        }
        let item = decode(raw)?;
        let f = item.as_list()?;
        let n = f.len();
        if !matches!(n, 15 | 16 | 17 | 20 | 21) {
            return Err(LampEthError::HeaderFieldCount { got: n });
        }
        let logs_bloom = field(f, 6)?.as_bytes()?.to_vec();
        if logs_bloom.len() != 256 {
            return Err(LampEthError::RlpWrongLength {
                expected: 256,
                got: logs_bloom.len(),
            });
        }
        let extra_data = field(f, 12)?.as_bytes()?.to_vec();
        if extra_data.len() > MAX_EXTRA_DATA_LEN {
            return Err(LampEthError::HeaderMalformed("extra_data over 32 bytes"));
        }
        let mut h = EthHeader {
            parent_hash: fixed_bytes(field(f, 0)?)?,
            ommers_hash: fixed_bytes(field(f, 1)?)?,
            beneficiary: fixed_bytes(field(f, 2)?)?,
            state_root: fixed_bytes(field(f, 3)?)?,
            transactions_root: fixed_bytes(field(f, 4)?)?,
            receipts_root: fixed_bytes(field(f, 5)?)?,
            logs_bloom,
            difficulty: rlp::decode_u256_be(field(f, 7)?)?,
            number: rlp::decode_u64(field(f, 8)?)?,
            gas_limit: rlp::decode_u256_be(field(f, 9)?)?,
            gas_used: rlp::decode_u256_be(field(f, 10)?)?,
            timestamp: rlp::decode_u64(field(f, 11)?)?,
            extra_data,
            mix_hash: fixed_bytes(field(f, 13)?)?,
            nonce: fixed_bytes(field(f, 14)?)?,
            base_fee_per_gas: None,
            withdrawals_root: None,
            blob_gas_used: None,
            excess_blob_gas: None,
            parent_beacon_block_root: None,
            requests_hash: None,
            raw: raw.to_vec(),
        };
        if n >= 16 {
            h.base_fee_per_gas = Some(rlp::decode_u256_be(field(f, 15)?)?);
        }
        if n >= 17 {
            h.withdrawals_root = Some(fixed_bytes(field(f, 16)?)?);
        }
        if n >= 20 {
            h.blob_gas_used = Some(rlp::decode_u64(field(f, 17)?)?);
            h.excess_blob_gas = Some(rlp::decode_u64(field(f, 18)?)?);
            h.parent_beacon_block_root = Some(fixed_bytes(field(f, 19)?)?);
        }
        if n >= 21 {
            h.requests_hash = Some(fixed_bytes(field(f, 20)?)?);
        }
        if h.encode() != raw {
            return Err(LampEthError::HeaderMalformed(
                "re-encoded header differs from input",
            ));
        }
        Ok(h)
    }

    /// Number of RLP fields.
    pub fn field_count(&self) -> usize {
        15 + usize::from(self.base_fee_per_gas.is_some())
            + usize::from(self.withdrawals_root.is_some())
            + 3 * usize::from(self.blob_gas_used.is_some())
            + usize::from(self.requests_hash.is_some())
    }

    /// Canonical RLP encoding rebuilt from the decoded fields.
    pub fn encode(&self) -> Vec<u8> {
        let mut p = Vec::with_capacity(self.raw.len());
        encode_bytes_into(&self.parent_hash, &mut p);
        encode_bytes_into(&self.ommers_hash, &mut p);
        encode_bytes_into(&self.beneficiary, &mut p);
        encode_bytes_into(&self.state_root, &mut p);
        encode_bytes_into(&self.transactions_root, &mut p);
        encode_bytes_into(&self.receipts_root, &mut p);
        encode_bytes_into(&self.logs_bloom, &mut p);
        encode_uint_be_into(&self.difficulty, &mut p);
        encode_uint_be_into(&self.number.to_be_bytes(), &mut p);
        encode_uint_be_into(&self.gas_limit, &mut p);
        encode_uint_be_into(&self.gas_used, &mut p);
        encode_uint_be_into(&self.timestamp.to_be_bytes(), &mut p);
        encode_bytes_into(&self.extra_data, &mut p);
        encode_bytes_into(&self.mix_hash, &mut p);
        encode_bytes_into(&self.nonce, &mut p);
        if let Some(b) = &self.base_fee_per_gas {
            encode_uint_be_into(b, &mut p);
        }
        if let Some(w) = &self.withdrawals_root {
            encode_bytes_into(w, &mut p);
        }
        if let (Some(u), Some(e), Some(r)) = (
            self.blob_gas_used,
            self.excess_blob_gas,
            &self.parent_beacon_block_root,
        ) {
            encode_uint_be_into(&u.to_be_bytes(), &mut p);
            encode_uint_be_into(&e.to_be_bytes(), &mut p);
            encode_bytes_into(r, &mut p);
        }
        if let Some(r) = &self.requests_hash {
            encode_bytes_into(r, &mut p);
        }
        let mut out = Vec::with_capacity(p.len() + 4);
        encode_list_payload_into(&p, &mut out);
        out
    }

    /// The exact RLP bytes the header was decoded from.
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// Block hash: Keccak-256 of the header RLP.
    pub fn block_hash(&self) -> Hash32 {
        keccak256(&self.raw)
    }
}

/// Lowercase hex of bytes, without 0x prefix.
pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}
// יְהֹוָה יִרְאֶה
