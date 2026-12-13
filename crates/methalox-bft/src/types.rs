// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Engine-neutral consensus types and their canonical signing bytes.
//!
//! Every engine (Malachite today, Commonware next) signs and verifies these exact bytes, so
//! certificates, evidence, the write-ahead log and the switch logic never depend on an engine.

use core::fmt;
use sha2::{Digest, Sha256};

/// ML-DSA-44 public key and signature sizes (FIPS 204), from methalox-crypto.
pub const PUBLIC_KEY_BYTES: usize = methalox_crypto::MLDSA44_PUBLIC_KEY_BYTES;
pub const SIGNATURE_BYTES: usize = methalox_crypto::MLDSA44_SIGNATURE_BYTES;

/// PROPOSED cap on the validator set (spec 5.2 risk 4): keeps the certificate within budget.
pub const MAX_VALIDATORS: usize = 21;

pub const VOTE_DOMAIN: &[u8] = b"METHALOX-BFT-VOTE-V1\0";
pub const PROPOSAL_DOMAIN: &[u8] = b"METHALOX-BFT-PROPOSAL-V1\0";
pub const BLOCK_ID_DOMAIN: &[u8] = b"METHALOX-BFT-BLOCK-ID-V1\0";
pub const VALIDATOR_ID_DOMAIN: &[u8] = b"METHALOX-BFT-VALIDATOR-ID-V1\0";
pub const SWITCH_DOMAIN: &[u8] = b"METHALOX-BFT-ENGINE-SWITCH-V1\0";

/// Which engine produced a vote, proposal or certificate. It is part of every signed message,
/// so a vote cast under one engine can never be replayed into another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EngineId(pub u16);

impl EngineId {
    pub const MALACHITE: EngineId = EngineId(1);
    pub const COMMONWARE: EngineId = EngineId(2);
    /// Test-only mock engine. Never in a live chain's allowed list.
    pub const TEST_MOCK: EngineId = EngineId(0xFFFF);
}

impl fmt::Display for EngineId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            EngineId::MALACHITE => f.write_str("malachite"),
            EngineId::COMMONWARE => f.write_str("commonware"),
            EngineId::TEST_MOCK => f.write_str("test-mock"),
            EngineId(n) => write!(f, "engine-{n}"),
        }
    }
}

/// The chain a signature belongs to. The new chain id is OPEN; tests use a test-only id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Domain {
    pub chain_id: String,
}

impl Domain {
    pub fn new(chain_id: impl Into<String>) -> Self {
        Domain {
            chain_id: chain_id.into(),
        }
    }

    pub(crate) fn header(&self, tag: &[u8], engine: EngineId, out: &mut Vec<u8>) {
        out.extend_from_slice(tag);
        out.extend_from_slice(&(self.chain_id.len() as u16).to_be_bytes());
        out.extend_from_slice(self.chain_id.as_bytes());
        out.extend_from_slice(&engine.0.to_be_bytes());
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Height(pub u64);

impl fmt::Display for Height {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Round within a height (0, 1, 2, ...).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Round(pub u32);

/// 20-byte validator id: domain-separated SHA-256 of the ML-DSA-44 public key, truncated.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatorId(pub [u8; 20]);

impl ValidatorId {
    pub fn from_public_key(public_key: &[u8]) -> Self {
        let d = Sha256::new()
            .chain_update(VALIDATOR_ID_DOMAIN)
            .chain_update(public_key)
            .finalize();
        let mut a = [0u8; 20];
        a.copy_from_slice(&d[..20]);
        ValidatorId(a)
    }
}

impl fmt::Debug for ValidatorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ValidatorId({})", hex::encode(&self.0[..6]))
    }
}

impl fmt::Display for ValidatorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// Id of a proposed block: domain-separated SHA-256 over height and the opaque payload.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlockId(pub [u8; 32]);

impl BlockId {
    pub fn of(height: Height, payload: &[u8]) -> Self {
        let d = Sha256::new()
            .chain_update(BLOCK_ID_DOMAIN)
            .chain_update(height.0.to_be_bytes())
            .chain_update((payload.len() as u64).to_be_bytes())
            .chain_update(payload)
            .finalize();
        BlockId(d.into())
    }
}

impl fmt::Debug for BlockId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BlockId({})", hex::encode(&self.0[..6]))
    }
}

impl fmt::Display for BlockId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(&self.0[..8]))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Validator {
    pub id: ValidatorId,
    pub public_key: Vec<u8>,
    pub power: u64,
}

impl Validator {
    pub fn new(public_key: Vec<u8>, power: u64) -> Self {
        Validator {
            id: ValidatorId::from_public_key(&public_key),
            public_key,
            power,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidatorSetError {
    Empty,
    TooMany(usize),
    ZeroPower(ValidatorId),
    BadPublicKey(ValidatorId),
    Duplicate(ValidatorId),
    PowerOverflow,
}

/// Validators sorted by id. Invariants checked on construction: non-empty, at most
/// MAX_VALIDATORS, unique ids, ML-DSA-44-sized keys, non-zero power, total fits in u64.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorSet {
    validators: Vec<Validator>,
    total: u64,
}

impl ValidatorSet {
    pub fn new(mut validators: Vec<Validator>) -> Result<Self, ValidatorSetError> {
        if validators.is_empty() {
            return Err(ValidatorSetError::Empty);
        }
        if validators.len() > MAX_VALIDATORS {
            return Err(ValidatorSetError::TooMany(validators.len()));
        }
        validators.sort_by_key(|v| v.id);
        let mut total: u64 = 0;
        for (i, v) in validators.iter().enumerate() {
            if v.power == 0 {
                return Err(ValidatorSetError::ZeroPower(v.id));
            }
            if v.public_key.len() != PUBLIC_KEY_BYTES
                || ValidatorId::from_public_key(&v.public_key) != v.id
            {
                return Err(ValidatorSetError::BadPublicKey(v.id));
            }
            if i > 0 && validators[i - 1].id == v.id {
                return Err(ValidatorSetError::Duplicate(v.id));
            }
            total = total
                .checked_add(v.power)
                .ok_or(ValidatorSetError::PowerOverflow)?;
        }
        Ok(ValidatorSet { validators, total })
    }

    pub fn validators(&self) -> &[Validator] {
        &self.validators
    }
    pub fn len(&self) -> usize {
        self.validators.len()
    }
    pub fn is_empty(&self) -> bool {
        self.validators.is_empty()
    }
    pub fn total_power(&self) -> u64 {
        self.total
    }
    pub fn get(&self, id: &ValidatorId) -> Option<&Validator> {
        self.validators
            .binary_search_by_key(id, |v| v.id)
            .ok()
            .map(|i| &self.validators[i])
    }
    /// Equal when every validator has the same power (what Simplex assumes), else Stake.
    pub fn weighting(&self) -> ValidatorWeighting {
        if self
            .validators
            .iter()
            .all(|v| v.power == self.validators[0].power)
        {
            ValidatorWeighting::Equal
        } else {
            ValidatorWeighting::Stake
        }
    }
    /// True when `power` is strictly more than 2/3 of the total (integer math, no rounding).
    pub fn is_quorum(&self, power: u64) -> bool {
        u128::from(power) * 3 > u128::from(self.total) * 2
    }
    /// True when `power` is strictly more than 1/3 of the total.
    pub fn is_one_third_plus(&self, power: u64) -> bool {
        u128::from(power) * 3 > u128::from(self.total)
    }
}

/// Vote kinds of both engine families, in one neutral enum.
///
/// - Tendermint (Malachite): `Prevote`, `Precommit`. A commit is precommits from more than
///   2/3 of stake for one block in one round.
/// - Simplex (Commonware): `Notarize`, `Nullify` (always `block: None`), `Finalize`. A
///   commit is finalize votes from the quorum for one block in one view.
///
/// **Height vs view rule.** For Tendermint, `Vote::height` is the block height and
/// `Vote::round` the round within it. For Simplex, views are global, so `Vote::height` carries
/// the **view** and `Vote::round` is always 0; the finalized block's chain height is carried by
/// [`crate::engine::FinalizedBlock::height`]. The engine id in the signing bytes keeps the two
/// meanings apart. The block id is always [`BlockId::of`] (domain-separated SHA-256 of the
/// height and payload), the same for every engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VoteKind {
    Prevote,
    Precommit,
    Notarize,
    Nullify,
    Finalize,
}

impl VoteKind {
    pub fn tag(self) -> u8 {
        match self {
            VoteKind::Prevote => 1,
            VoteKind::Precommit => 2,
            VoteKind::Notarize => 3,
            VoteKind::Nullify => 4,
            VoteKind::Finalize => 5,
        }
    }
    pub fn from_tag(t: u8) -> Option<Self> {
        Some(match t {
            1 => VoteKind::Prevote,
            2 => VoteKind::Precommit,
            3 => VoteKind::Notarize,
            4 => VoteKind::Nullify,
            5 => VoteKind::Finalize,
            _ => return None,
        })
    }
    /// The vote kind a commit certificate of this engine family is made of.
    pub fn commit_kind(engine: EngineId) -> VoteKind {
        if engine == EngineId::COMMONWARE {
            VoteKind::Finalize
        } else {
            VoteKind::Precommit
        }
    }
}

/// How a validator set's powers are spread. **[DECIDED] Dec 13, 2026 (founder):** every engine,
/// Malachite and the Commonware backup alike, is **stake-weighted**: quorum is always more than
/// 2/3 of total stake ([`ValidatorSet::is_quorum`]), never a head count. `Equal` only describes a
/// set whose stakes happen to be equal; it is not a separate voting rule. An engine adapter whose
/// engine counts validators equally (Commonware Simplex out of the box) must be made to count
/// stake before it may run; nothing converts one rule into the other silently.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidatorWeighting {
    Stake,
    Equal,
}

/// A consensus vote. `block: None` is a vote for nil.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vote {
    pub engine: EngineId,
    pub kind: VoteKind,
    pub height: Height,
    pub round: Round,
    pub block: Option<BlockId>,
    pub validator: ValidatorId,
}

impl Vote {
    /// Canonical signing bytes: domain tag, chain id, engine, kind, height, round, block, validator.
    pub fn signing_bytes(&self, domain: &Domain) -> Vec<u8> {
        let mut out = Vec::with_capacity(112);
        domain.header(VOTE_DOMAIN, self.engine, &mut out);
        out.push(self.kind.tag());
        out.extend_from_slice(&self.height.0.to_be_bytes());
        out.extend_from_slice(&self.round.0.to_be_bytes());
        match &self.block {
            None => out.push(0),
            Some(b) => {
                out.push(1);
                out.extend_from_slice(&b.0);
            }
        }
        out.extend_from_slice(&self.validator.0);
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedVote {
    pub vote: Vote,
    pub signature: Vec<u8>,
}

impl SignedVote {
    pub fn verify(&self, domain: &Domain, set: &ValidatorSet) -> bool {
        set.get(&self.vote.validator).is_some_and(|v| {
            verify_signature(
                &v.public_key,
                &self.vote.signing_bytes(domain),
                &self.signature,
            )
        })
    }
}

/// The signed part of a block proposal; the payload is bound by its block id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalHeader {
    pub engine: EngineId,
    pub height: Height,
    pub round: Round,
    pub block: BlockId,
    /// Proof-of-lock round, if the proposer re-proposes a locked block.
    pub pol_round: Option<Round>,
    pub proposer: ValidatorId,
}

impl ProposalHeader {
    pub fn signing_bytes(&self, domain: &Domain) -> Vec<u8> {
        let mut out = Vec::with_capacity(112);
        domain.header(PROPOSAL_DOMAIN, self.engine, &mut out);
        out.extend_from_slice(&self.height.0.to_be_bytes());
        out.extend_from_slice(&self.round.0.to_be_bytes());
        out.extend_from_slice(&self.block.0);
        match self.pol_round {
            None => out.push(0),
            Some(r) => {
                out.push(1);
                out.extend_from_slice(&r.0.to_be_bytes());
            }
        }
        out.extend_from_slice(&self.proposer.0);
        out
    }
}

/// A signed proposal with its payload, as engines exchange it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedProposal {
    pub header: ProposalHeader,
    pub signature: Vec<u8>,
    pub payload: Vec<u8>,
}

impl SignedProposal {
    /// Signature by the named proposer and payload matching the block id.
    pub fn verify(&self, domain: &Domain, set: &ValidatorSet) -> bool {
        BlockId::of(self.header.height, &self.payload) == self.header.block
            && set.get(&self.header.proposer).is_some_and(|v| {
                verify_signature(
                    &v.public_key,
                    &self.header.signing_bytes(domain),
                    &self.signature,
                )
            })
    }
}

/// ML-DSA-44 verification through methalox-crypto (RustCrypto ml-dsa underneath).
pub fn verify_signature(public_key: &[u8], msg: &[u8], signature: &[u8]) -> bool {
    signature.len() == SIGNATURE_BYTES
        && methalox_crypto::verify_mldsa44(public_key, msg, signature)
}
// יְהֹוָה יִרְאֶה
