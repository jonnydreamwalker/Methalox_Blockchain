// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Ethereum receipt decoding: legacy RLP receipts and EIP-2718 typed receipts
//! (type || rlp([status_or_root, cumulative_gas_used, logs_bloom, logs])).

use crate::error::LampEthError;
use crate::header::Hash32;
use crate::rlp::{self, decode, fixed_bytes, RlpItem};

/// Largest accepted encoded receipt, in bytes.
pub const MAX_RECEIPT_LEN: usize = 4 * 1024 * 1024;
/// Largest number of topics in one log.
pub const MAX_TOPICS: usize = 4;

/// An Ethereum log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Log {
    /// Emitting contract address.
    pub address: [u8; 20],
    /// Topics (topic0 is the event signature), at most 4.
    pub topics: Vec<Hash32>,
    /// Unindexed data.
    pub data: Vec<u8>,
}

/// Receipt status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptStatus {
    /// Post-state root (pre-Byzantium receipts).
    PostState(Hash32),
    /// Success flag (Byzantium and later).
    Status(bool),
}

/// A decoded receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    /// EIP-2718 type byte; None for a legacy receipt.
    pub tx_type: Option<u8>,
    /// Status or post-state root.
    pub status: ReceiptStatus,
    /// Cumulative gas used, 32 big-endian bytes.
    pub cumulative_gas_used: Hash32,
    /// Logs bloom.
    pub logs_bloom: Vec<u8>,
    /// Logs.
    pub logs: Vec<Log>,
}

impl Receipt {
    /// True unless the receipt explicitly records a failed status.
    pub fn succeeded(&self) -> bool {
        !matches!(self.status, ReceiptStatus::Status(false))
    }
}

fn decode_log(item: &RlpItem) -> Result<Log, LampEthError> {
    let f = item
        .as_list()
        .map_err(|_| LampEthError::ReceiptMalformed("log is not a list"))?;
    if f.len() != 3 {
        return Err(LampEthError::ReceiptMalformed("log does not have 3 items"));
    }
    let topics_list = f[1]
        .as_list()
        .map_err(|_| LampEthError::ReceiptMalformed("log topics is not a list"))?;
    if topics_list.len() > MAX_TOPICS {
        return Err(LampEthError::ReceiptMalformed("log has more than 4 topics"));
    }
    let mut topics = Vec::with_capacity(topics_list.len());
    for t in topics_list {
        topics.push(fixed_bytes::<32>(t)?);
    }
    Ok(Log {
        address: fixed_bytes::<20>(&f[0])?,
        topics,
        data: f[2].as_bytes()?.to_vec(),
    })
}

/// Decodes a receipt as stored in the receipts trie.
pub fn decode_receipt(encoded: &[u8]) -> Result<Receipt, LampEthError> {
    if encoded.is_empty() {
        return Err(LampEthError::ReceiptMalformed("empty receipt"));
    }
    if encoded.len() > MAX_RECEIPT_LEN {
        return Err(LampEthError::RlpOversize {
            got: encoded.len(),
            max: MAX_RECEIPT_LEN,
        });
    }
    let (tx_type, body) = if encoded[0] >= 0xc0 {
        (None, encoded)
    } else if (1..=4).contains(&encoded[0]) {
        (Some(encoded[0]), &encoded[1..])
    } else {
        return Err(LampEthError::ReceiptMalformed("unknown receipt type"));
    };
    let item = decode(body)?;
    let f = item
        .as_list()
        .map_err(|_| LampEthError::ReceiptMalformed("receipt is not a list"))?;
    if f.len() != 4 {
        return Err(LampEthError::ReceiptMalformed(
            "receipt does not have 4 items",
        ));
    }
    let sb = f[0]
        .as_bytes()
        .map_err(|_| LampEthError::ReceiptMalformed("status is not bytes"))?;
    let status = match sb.len() {
        32 => ReceiptStatus::PostState(fixed_bytes::<32>(&f[0])?),
        0 => ReceiptStatus::Status(false),
        1 if sb[0] == 1 => ReceiptStatus::Status(true),
        _ => return Err(LampEthError::ReceiptMalformed("invalid status")),
    };
    let logs_bloom = f[2].as_bytes()?.to_vec();
    if logs_bloom.len() != 256 {
        return Err(LampEthError::RlpWrongLength {
            expected: 256,
            got: logs_bloom.len(),
        });
    }
    let logs_list = f[3]
        .as_list()
        .map_err(|_| LampEthError::ReceiptMalformed("logs is not a list"))?;
    let mut logs = Vec::with_capacity(logs_list.len());
    for l in logs_list {
        logs.push(decode_log(l)?);
    }
    Ok(Receipt {
        tx_type,
        status,
        cumulative_gas_used: rlp::decode_u256_be(&f[1])?,
        logs_bloom,
        logs,
    })
}
// יְהֹוָה יִרְאֶה
