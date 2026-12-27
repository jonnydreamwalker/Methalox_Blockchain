// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! NEAR execution outcome types and the light-client outcome leaf hash.
//!
//! The light-client proof commits to an outcome through `ExecutionOutcomeWithId::to_hashes`:
//!
//! ```text
//! hashes = [id, SHA-256(borsh(PartialExecutionOutcome))] ++ [SHA-256(log) for log in logs]
//! leaf   = SHA-256(borsh(hashes))
//! ```
//!
//! `PartialExecutionOutcome` is `receipt_ids, gas_burnt, tokens_burnt, executor_id, status`,
//! where the status is a `PartialExecutionStatus`: Failure carries no error details. Logs are
//! committed one hash each, and metadata is not committed at all. So the leaf depends on the
//! logs, the executor and the status, which is what the stamp check needs, and a proof can be
//! built from the JSON outcome that NEAR RPC returns.

use crate::borsh::{
    write_byte_vec, write_string, write_u128, write_u64, write_vec_len, BorshReader, Hash32,
};
use crate::error::LampNearError;
use crate::header::sha256;

/// Largest number of logs in one outcome.
pub const MAX_LOGS: usize = 4096;
/// Largest byte length of one log line.
pub const MAX_LOG_LEN: usize = 16 * 1024;
/// Largest number of receipt ids in one outcome.
pub const MAX_RECEIPT_IDS: usize = 4096;
/// Largest success value length.
pub const MAX_VALUE_LEN: usize = 16 * 1024;
/// Largest account id length (NEAR allows 2 to 64 bytes).
pub const MAX_ACCOUNT_ID_LEN: usize = 64;

/// Execution status as committed by the light-client proof (PartialExecutionStatus).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecutionStatus {
    /// Pending or unknown (discriminant 0).
    Unknown,
    /// Failed (discriminant 1); error details are not committed.
    Failure,
    /// Succeeded with a return value (discriminant 2).
    SuccessValue(Vec<u8>),
    /// Succeeded and created a receipt (discriminant 3).
    SuccessReceiptId(Hash32),
}

impl ExecutionStatus {
    /// True for SuccessValue or SuccessReceiptId.
    pub fn is_success(&self) -> bool {
        matches!(
            self,
            ExecutionStatus::SuccessValue(_) | ExecutionStatus::SuccessReceiptId(_)
        )
    }

    /// Borsh encoding of PartialExecutionStatus.
    pub fn encode_partial(&self, out: &mut Vec<u8>) {
        match self {
            ExecutionStatus::Unknown => out.push(0),
            ExecutionStatus::Failure => out.push(1),
            ExecutionStatus::SuccessValue(v) => {
                out.push(2);
                write_byte_vec(out, v);
            }
            ExecutionStatus::SuccessReceiptId(id) => {
                out.push(3);
                out.extend_from_slice(id);
            }
        }
    }

    /// Reads a PartialExecutionStatus.
    pub fn read_partial(r: &mut BorshReader<'_>) -> Result<Self, LampNearError> {
        match r.read_u8()? {
            0 => Ok(ExecutionStatus::Unknown),
            1 => Ok(ExecutionStatus::Failure),
            2 => Ok(ExecutionStatus::SuccessValue(
                r.read_byte_vec(MAX_VALUE_LEN)?,
            )),
            3 => Ok(ExecutionStatus::SuccessReceiptId(r.read_array32()?)),
            got => Err(LampNearError::BorshInvalidEnum { got }),
        }
    }
}

/// An execution outcome with its id, holding the fields the light-client proof commits to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionOutcomeWithId {
    /// Transaction hash or receipt id.
    pub id: Hash32,
    /// Logs emitted by the execution.
    pub logs: Vec<String>,
    /// Receipts created by the execution.
    pub receipt_ids: Vec<Hash32>,
    /// Gas burnt.
    pub gas_burnt: u64,
    /// Tokens burnt.
    pub tokens_burnt: u128,
    /// Account on which the execution happened (signer for a transaction, receiver for a receipt).
    pub executor_id: String,
    /// Execution status.
    pub status: ExecutionStatus,
}

impl ExecutionOutcomeWithId {
    /// Borsh encoding of PartialExecutionOutcome.
    pub fn encode_partial(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_vec_len(&mut out, self.receipt_ids.len());
        for id in &self.receipt_ids {
            out.extend_from_slice(id);
        }
        write_u64(&mut out, self.gas_burnt);
        write_u128(&mut out, self.tokens_burnt);
        write_string(&mut out, &self.executor_id);
        self.status.encode_partial(&mut out);
        out
    }

    /// The committed hash list: id, partial outcome hash, then one hash per log.
    pub fn to_hashes(&self) -> Vec<Hash32> {
        let mut v = Vec::with_capacity(2 + self.logs.len());
        v.push(self.id);
        v.push(sha256(&self.encode_partial()));
        for log in &self.logs {
            v.push(sha256(log.as_bytes()));
        }
        v
    }

    /// Leaf hash in the shard outcome Merkle tree: SHA-256(borsh(to_hashes())).
    pub fn leaf_hash(&self) -> Hash32 {
        let hashes = self.to_hashes();
        let mut buf = Vec::with_capacity(4 + 32 * hashes.len());
        write_vec_len(&mut buf, hashes.len());
        for h in &hashes {
            buf.extend_from_slice(h);
        }
        sha256(&buf)
    }

    /// Canonical encoding of the committed fields, used to carry an outcome with a proof:
    /// `id || logs || receipt_ids || gas_burnt || tokens_burnt || executor_id || partial status`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.id);
        write_vec_len(&mut out, self.logs.len());
        for l in &self.logs {
            write_string(&mut out, l);
        }
        out.extend_from_slice(&self.encode_partial());
        out
    }

    /// Strictly decodes [ExecutionOutcomeWithId::encode], rejecting trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, LampNearError> {
        let mut r = BorshReader::new(bytes);
        let id = r.read_array32()?;
        let logs = r.read_vec(MAX_LOGS, |r| r.read_string(MAX_LOG_LEN))?;
        let receipt_ids = r.read_vec(MAX_RECEIPT_IDS, |r| r.read_array32())?;
        let gas_burnt = r.read_u64()?;
        let tokens_burnt = r.read_u128()?;
        let executor_id = r.read_string(MAX_ACCOUNT_ID_LEN)?;
        let status = ExecutionStatus::read_partial(&mut r)?;
        r.finish()?;
        Ok(ExecutionOutcomeWithId {
            id,
            logs,
            receipt_ids,
            gas_burnt,
            tokens_burnt,
            executor_id,
            status,
        })
    }
}
// יְהֹוָה יִרְאֶה
