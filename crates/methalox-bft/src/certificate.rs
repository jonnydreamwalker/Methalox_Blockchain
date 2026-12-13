// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! The commit certificate kept beside each finalized block (engine-neutral).

use std::collections::BTreeSet;

use crate::types::*;

/// Budget for one encoded certificate. With MAX_VALIDATORS = 21 the largest possible
/// certificate is 49 + 21 x 2,440 = 51,289 bytes. MAX_BLOCK_BYTES is 600 KiB.
pub const CERTIFICATE_BUDGET_BYTES: usize = 64 * 1024;
pub const CERTIFICATE_VERSION: u8 = 1;
/// Fixed part of the encoding: version, engine, height, round, block id, count.
pub const CERTIFICATE_HEADER_BYTES: usize = 1 + 2 + 8 + 4 + 32 + 2;
pub const CERTIFICATE_ENTRY_BYTES: usize = 20 + SIGNATURE_BYTES;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitSignature {
    pub validator: ValidatorId,
    pub signature: Vec<u8>,
}

/// Commit-vote signatures for (engine, height, round, block) from more than 2/3 of stake.
/// For Simplex engines `height` is the view (see [`VoteKind`]); the chain height is in
/// [`crate::engine::FinalizedBlock`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitCertificate {
    pub engine: EngineId,
    pub height: Height,
    pub round: Round,
    pub block: BlockId,
    pub signatures: Vec<CommitSignature>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateError {
    UnknownValidator(ValidatorId),
    DuplicateValidator(ValidatorId),
    BadSignature(ValidatorId),
    NotEnoughPower { signed: u64, total: u64 },
    OverBudget(usize),
    Malformed(&'static str),
}

impl CommitCertificate {
    /// The commit vote a signer must have signed (precommit for Tendermint engines, finalize for
    /// Simplex; see [`VoteKind::commit_kind`]).
    pub fn precommit_for(&self, validator: ValidatorId) -> Vote {
        Vote {
            engine: self.engine,
            kind: VoteKind::commit_kind(self.engine),
            height: self.height,
            round: self.round,
            block: Some(self.block),
            validator,
        }
    }

    /// Full check: known signers, no duplicates, every ML-DSA-44 signature valid, more than
    /// 2/3 of stake, within the byte budget.
    pub fn verify(&self, domain: &Domain, set: &ValidatorSet) -> Result<(), CertificateError> {
        let size = self.encoded_len();
        if size > CERTIFICATE_BUDGET_BYTES {
            return Err(CertificateError::OverBudget(size));
        }
        let mut seen = BTreeSet::new();
        let mut signed: u64 = 0;
        for s in &self.signatures {
            let v = set
                .get(&s.validator)
                .ok_or(CertificateError::UnknownValidator(s.validator))?;
            if !seen.insert(s.validator) {
                return Err(CertificateError::DuplicateValidator(s.validator));
            }
            let msg = self.precommit_for(s.validator).signing_bytes(domain);
            if !verify_signature(&v.public_key, &msg, &s.signature) {
                return Err(CertificateError::BadSignature(s.validator));
            }
            // Cannot overflow: the set's total fits in u64 and each signer counts once.
            signed += v.power;
        }
        if !set.is_quorum(signed) {
            return Err(CertificateError::NotEnoughPower {
                signed,
                total: set.total_power(),
            });
        }
        Ok(())
    }

    pub fn encoded_len(&self) -> usize {
        CERTIFICATE_HEADER_BYTES + self.signatures.len() * CERTIFICATE_ENTRY_BYTES
    }

    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        out.push(CERTIFICATE_VERSION);
        out.extend_from_slice(&self.engine.0.to_be_bytes());
        out.extend_from_slice(&self.height.0.to_be_bytes());
        out.extend_from_slice(&self.round.0.to_be_bytes());
        out.extend_from_slice(&self.block.0);
        out.extend_from_slice(&(self.signatures.len() as u16).to_be_bytes());
        for s in &self.signatures {
            out.extend_from_slice(&s.validator.0);
            out.extend_from_slice(&s.signature);
        }
        out
    }

    /// Strict decoding: exact length, known version, fixed-size signatures, no trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CertificateError> {
        if bytes.len() < CERTIFICATE_HEADER_BYTES {
            return Err(CertificateError::Malformed("short"));
        }
        if bytes[0] != CERTIFICATE_VERSION {
            return Err(CertificateError::Malformed("version"));
        }
        let mut a2 = [0u8; 2];
        let mut a4 = [0u8; 4];
        let mut a8 = [0u8; 8];
        let mut a32 = [0u8; 32];
        a2.copy_from_slice(&bytes[1..3]);
        let engine = EngineId(u16::from_be_bytes(a2));
        a8.copy_from_slice(&bytes[3..11]);
        let height = Height(u64::from_be_bytes(a8));
        a4.copy_from_slice(&bytes[11..15]);
        let round = Round(u32::from_be_bytes(a4));
        a32.copy_from_slice(&bytes[15..47]);
        let block = BlockId(a32);
        a2.copy_from_slice(&bytes[47..49]);
        let count = u16::from_be_bytes(a2) as usize;
        if bytes.len() != CERTIFICATE_HEADER_BYTES + count * CERTIFICATE_ENTRY_BYTES {
            return Err(CertificateError::Malformed("length"));
        }
        let signatures = (0..count)
            .map(|i| {
                let at = CERTIFICATE_HEADER_BYTES + i * CERTIFICATE_ENTRY_BYTES;
                let mut id = [0u8; 20];
                id.copy_from_slice(&bytes[at..at + 20]);
                CommitSignature {
                    validator: ValidatorId(id),
                    signature: bytes[at + 20..at + CERTIFICATE_ENTRY_BYTES].to_vec(),
                }
            })
            .collect();
        Ok(CommitCertificate {
            engine,
            height,
            round,
            block,
            signatures,
        })
    }
}
// יְהֹוָה יִרְאֶה
