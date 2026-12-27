// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Strict XRPL ledger header codec: the 118-byte big-endian header and its ledger hash.
//!
//! Layout (118 bytes):
//!
//! | offset | size | field |
//! | --- | --- | --- |
//! | 0 | 4 | ledger_seq (u32) |
//! | 4 | 8 | total_coins (u64, drops) |
//! | 12 | 32 | parent_hash |
//! | 44 | 32 | transaction_hash (tx_hash, SHAMap root of transactions) |
//! | 76 | 32 | account_hash (SHAMap root of state) |
//! | 108 | 4 | parent_close_time (u32) |
//! | 112 | 4 | close_time (u32) |
//! | 116 | 1 | close_time_resolution (u8) |
//! | 117 | 1 | close_flags (u8) |
//!
//! The ledger hash is `SHA-512-Half(LWR\0 || header)`.

use crate::error::LampXrpError;
use crate::hash::{ledger_hash, Hash32};

/// Exact encoded length of an XRPL ledger header.
pub const LEDGER_HEADER_LEN: usize = 118;

/// A decoded XRPL ledger header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XrpLedgerHeader {
    /// Ledger sequence number.
    pub ledger_seq: u32,
    /// Total XRP in drops.
    pub total_coins: u64,
    /// Hash of the parent ledger.
    pub parent_hash: Hash32,
    /// Root hash of the transaction SHAMap.
    pub tx_hash: Hash32,
    /// Root hash of the account-state SHAMap.
    pub account_hash: Hash32,
    /// Close time of the parent ledger.
    pub parent_close_time: u32,
    /// Close time of this ledger.
    pub close_time: u32,
    /// Close time resolution in seconds.
    pub close_time_resolution: u8,
    /// Close flags (lsfCloseFlag 0x01 means the close time is not exact).
    pub close_flags: u8,
}

fn read_u32(b: &[u8], at: usize) -> u32 {
    let mut a = [0u8; 4];
    a.copy_from_slice(&b[at..at + 4]);
    u32::from_be_bytes(a)
}

fn read_hash(b: &[u8], at: usize) -> Hash32 {
    let mut a = [0u8; 32];
    a.copy_from_slice(&b[at..at + 32]);
    a
}

impl XrpLedgerHeader {
    /// Decodes exactly 118 bytes. Any other length is rejected.
    pub fn decode(bytes: &[u8]) -> Result<XrpLedgerHeader, LampXrpError> {
        if bytes.len() != LEDGER_HEADER_LEN {
            return Err(LampXrpError::HeaderLength { got: bytes.len() });
        }
        let mut coins = [0u8; 8];
        coins.copy_from_slice(&bytes[4..12]);
        Ok(XrpLedgerHeader {
            ledger_seq: read_u32(bytes, 0),
            total_coins: u64::from_be_bytes(coins),
            parent_hash: read_hash(bytes, 12),
            tx_hash: read_hash(bytes, 44),
            account_hash: read_hash(bytes, 76),
            parent_close_time: read_u32(bytes, 108),
            close_time: read_u32(bytes, 112),
            close_time_resolution: bytes[116],
            close_flags: bytes[117],
        })
    }

    /// Encodes the header as its 118 canonical bytes.
    pub fn encode(&self) -> [u8; LEDGER_HEADER_LEN] {
        let mut out = [0u8; LEDGER_HEADER_LEN];
        out[0..4].copy_from_slice(&self.ledger_seq.to_be_bytes());
        out[4..12].copy_from_slice(&self.total_coins.to_be_bytes());
        out[12..44].copy_from_slice(&self.parent_hash);
        out[44..76].copy_from_slice(&self.tx_hash);
        out[76..108].copy_from_slice(&self.account_hash);
        out[108..112].copy_from_slice(&self.parent_close_time.to_be_bytes());
        out[112..116].copy_from_slice(&self.close_time.to_be_bytes());
        out[116] = self.close_time_resolution;
        out[117] = self.close_flags;
        out
    }

    /// Ledger hash: `SHA-512-Half(LWR\0 || header)`.
    pub fn ledger_hash(&self) -> Hash32 {
        ledger_hash(&self.encode())
    }
}
// יְהֹוָה יִרְאֶה
