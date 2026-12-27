// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! v6 record stream signature files (`.rcd_sig`) and stake-weighted threshold attestation.
//!
//! A v6 signature file is one version byte (6) followed by a protobuf `SignatureFile`:
//! file_signature (1) and metadata_signature (2). Each `SignatureObject` holds type (1,
//! 1 = SHA_384_WITH_RSA), length (2), checksum (3), signature (4) and hash_object (5).
//!
//! Each consensus node writes its own signature file. A record file is attested when the
//! nodes with valid signatures hold more than a configured fraction of the address book
//! stake (Hedera mirror nodes require at least one third of the nodes). All arithmetic is
//! integer: signed * denominator > total * numerator.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::LampHederaError;
use crate::hash::Hash48;
use crate::proto::{hash_object, ProtoReader, WireValue};
use crate::record::{metadata_hash, parse_record_file, record_file_hash, RecordFile};
use crate::rsa::RsaPublicKey;

/// Signature type SHA_384_WITH_RSA.
pub const SIGNATURE_TYPE_SHA384_WITH_RSA: u64 = 1;

/// One signature object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureObject {
    /// Signature type.
    pub signature_type: u64,
    /// RSA signature bytes.
    pub signature: Vec<u8>,
    /// Hash claimed by the signer.
    pub hash: Hash48,
}

/// Parsed v6 signature file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureFile {
    /// Signature over the record file hash.
    pub file_signature: SignatureObject,
    /// Signature over the metadata hash, if present.
    pub metadata_signature: Option<SignatureObject>,
}

fn parse_signature_object(bytes: &[u8]) -> Result<SignatureObject, LampHederaError> {
    let mut r = ProtoReader::new(bytes);
    let mut signature_type = 0;
    let mut signature = Vec::new();
    let mut hash = None;
    while let Some((f, v)) = r.next_field()? {
        match (f, v) {
            (1, WireValue::Varint(t)) => signature_type = t,
            (4, WireValue::Bytes(b)) => signature = b.to_vec(),
            (5, WireValue::Bytes(b)) => hash = Some(hash_object(b)?),
            _ => {}
        }
    }
    Ok(SignatureObject {
        signature_type,
        signature,
        hash: hash.ok_or(LampHederaError::MissingField("SignatureObject.hash_object"))?,
    })
}

/// Parses a v6 `.rcd_sig` file.
pub fn parse_signature_file(bytes: &[u8]) -> Result<SignatureFile, LampHederaError> {
    if bytes.len() < 2 {
        return Err(LampHederaError::Truncated);
    }
    if bytes[0] != 6 {
        return Err(LampHederaError::UnsupportedVersion(u32::from(bytes[0])));
    }
    let mut r = ProtoReader::new(&bytes[1..]);
    let mut file_signature = None;
    let mut metadata_signature = None;
    while let Some((f, v)) = r.next_field()? {
        match (f, v) {
            (1, WireValue::Bytes(b)) => file_signature = Some(parse_signature_object(b)?),
            (2, WireValue::Bytes(b)) => metadata_signature = Some(parse_signature_object(b)?),
            _ => {}
        }
    }
    Ok(SignatureFile {
        file_signature: file_signature.ok_or(LampHederaError::MissingField(
            "SignatureFile.file_signature",
        ))?,
        metadata_signature,
    })
}

/// A consensus node in the address book.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeEntry {
    /// Node account number (the `n` in 0.0.n).
    pub account_num: u64,
    /// Stake weight in tinybar (or 1 per node for a count-based threshold).
    pub stake: u64,
    /// RSA public key.
    pub key: RsaPublicKey,
}

/// Address book of consensus nodes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddressBook {
    nodes: BTreeMap<u64, NodeEntry>,
}

impl AddressBook {
    /// Empty address book.
    pub fn new() -> AddressBook {
        AddressBook {
            nodes: BTreeMap::new(),
        }
    }

    /// Adds or replaces a node.
    pub fn insert(&mut self, entry: NodeEntry) {
        self.nodes.insert(entry.account_num, entry);
    }

    /// Node by account number.
    pub fn get(&self, account_num: u64) -> Option<&NodeEntry> {
        self.nodes.get(&account_num)
    }

    /// Number of nodes.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Total stake.
    pub fn total_stake(&self) -> u128 {
        self.nodes.values().map(|n| u128::from(n.stake)).sum()
    }
}

/// One node's signature file for a record file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeSignature {
    /// Node account number (0.0.n).
    pub account_num: u64,
    /// Raw `.rcd_sig` bytes.
    pub bytes: Vec<u8>,
}

/// Stake threshold as a fraction numerator/denominator, checked as
/// signed * denominator > total * numerator (strictly greater).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StakeThreshold {
    /// Numerator.
    pub numerator: u32,
    /// Denominator.
    pub denominator: u32,
}

impl StakeThreshold {
    /// More than one third of the stake (Hedera record stream attestation).
    pub const ONE_THIRD: StakeThreshold = StakeThreshold {
        numerator: 1,
        denominator: 3,
    };
    /// More than two thirds of the stake.
    pub const TWO_THIRDS: StakeThreshold = StakeThreshold {
        numerator: 2,
        denominator: 3,
    };

    /// True if `signed` is strictly more than numerator/denominator of `total`.
    pub fn is_met(&self, signed: u128, total: u128) -> bool {
        signed.saturating_mul(u128::from(self.denominator))
            > total.saturating_mul(u128::from(self.numerator))
    }
}

/// Result of threshold attestation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attestation {
    /// SHA-384 of the record file.
    pub file_hash: Hash48,
    /// Metadata hash of the record file.
    pub metadata_hash: Hash48,
    /// Node accounts whose file and metadata signatures both verify.
    pub signers: Vec<u64>,
    /// Stake of the signers.
    pub signed_stake: u128,
    /// Total stake of the address book.
    pub total_stake: u128,
}

/// Verifies one node's signature file against a record file and its parsed contents.
pub fn verify_node_signature(
    record_file_bytes: &[u8],
    file: &RecordFile,
    sig: &NodeSignature,
    book: &AddressBook,
) -> Result<(), LampHederaError> {
    let node = book
        .get(sig.account_num)
        .ok_or(LampHederaError::UnknownNode(sig.account_num))?;
    let parsed = parse_signature_file(&sig.bytes)?;
    let fh = record_file_hash(record_file_bytes);
    if parsed.file_signature.hash != fh {
        return Err(LampHederaError::FileHashMismatch);
    }
    if parsed.file_signature.signature_type != SIGNATURE_TYPE_SHA384_WITH_RSA {
        return Err(LampHederaError::BadSignature);
    }
    node.key
        .verify_sha384(&fh, &parsed.file_signature.signature)?;
    let meta = parsed
        .metadata_signature
        .ok_or(LampHederaError::MissingField("metadata_signature"))?;
    let mh = metadata_hash(file);
    if meta.hash != mh {
        return Err(LampHederaError::MetadataHashMismatch);
    }
    if meta.signature_type != SIGNATURE_TYPE_SHA384_WITH_RSA {
        return Err(LampHederaError::BadSignature);
    }
    node.key.verify_sha384(&mh, &meta.signature)?;
    Ok(())
}

/// Verifies a record file: parses it, replays its running hash, verifies every provided
/// node signature (file and metadata), rejects duplicate or unknown nodes, and requires the
/// valid signers' stake to exceed `threshold`.
///
/// Any invalid signature fails the whole attestation, so a forged signature cannot be
/// hidden among valid ones.
pub fn attest_record_file(
    record_file_bytes: &[u8],
    signatures: &[NodeSignature],
    book: &AddressBook,
    threshold: StakeThreshold,
) -> Result<Attestation, LampHederaError> {
    if threshold.denominator == 0 || threshold.numerator >= threshold.denominator {
        return Err(LampHederaError::InvalidConfig(
            "threshold must satisfy 0 < denominator and numerator < denominator",
        ));
    }
    let file = parse_record_file(record_file_bytes)?;
    crate::record::verify_running_hash(&file)?;
    let mut seen = BTreeSet::new();
    let mut signers = Vec::new();
    let mut signed_stake: u128 = 0;
    for sig in signatures {
        if !seen.insert(sig.account_num) {
            return Err(LampHederaError::DuplicateNode(sig.account_num));
        }
        verify_node_signature(record_file_bytes, &file, sig, book)?;
        let node = book
            .get(sig.account_num)
            .ok_or(LampHederaError::UnknownNode(sig.account_num))?;
        signed_stake = signed_stake.saturating_add(u128::from(node.stake));
        signers.push(sig.account_num);
    }
    let total_stake = book.total_stake();
    if total_stake == 0 || !threshold.is_met(signed_stake, total_stake) {
        return Err(LampHederaError::InsufficientStake {
            signed: signed_stake,
            total: total_stake,
        });
    }
    Ok(Attestation {
        file_hash: record_file_hash(record_file_bytes),
        metadata_hash: metadata_hash(&file),
        signers,
        signed_stake,
        total_stake,
    })
}
// יְהֹוָה יִרְאֶה
