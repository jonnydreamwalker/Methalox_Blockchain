// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
// Copyright (c) 2026 Jonathan B. Roberts. Licensed under BUSL-1.1 (see LICENSE).
//! Seven-Certificate record format and bounded inclusion proofs (spec section 8).
//!
//! One Seven-Certificate covers **exactly 7 WITNESSED Demiurges**, links to the preceding
//! certificate's `body_hash`, and commits only to Demiurge roots and witness attestation hashes.
//! It never holds or re-aggregates transactions.

use crate::alg_suite::AlgSuiteId;
use crate::codec::{Reader, Writer};
use crate::dual_hash::{DualHash, DUAL_HASH_BYTES};
use crate::error::CertError;
use crate::outside_print::LampId;

/// 4-byte canonical magic for Seven-Certificate records.
pub const CERT_MAGIC: [u8; 4] = *b"MX7C";

/// Current canonical Seven-Certificate wire format version.
pub const CERT_VERSION: u8 = 1;

/// Exact number of WITNESSED Demiurges covered by one Seven-Certificate.
pub const DEMIURGES_PER_CERT: usize = 7;

/// Number of padded leaves in the certificate Merkle tree (`2^3 = 8`).
const CERT_TREE_LEAVES: usize = 8;

/// Exact Merkle path length inside one Demiurge (spec: "about 18 hash steps inside one Demiurge").
pub const DEMIURGE_MERKLE_DEPTH: usize = 18;

/// Exact Merkle path length inside one Seven-Certificate (spec: "plus about 3 for the seven").
pub const CERT_MERKLE_DEPTH: usize = 3;

/// Exact combined inclusion-proof step count from one transaction to the certificate root.
pub const TOTAL_INCLUSION_STEPS: usize = DEMIURGE_MERKLE_DEPTH + CERT_MERKLE_DEPTH;

/// Maximum outside-chain print receipts attached to one certificate.
pub const MAX_RECEIPTS: usize = 16;

/// Maximum byte length of an outside-chain anchor reference inside a receipt.
pub const MAX_ANCHOR_REF_BYTES: usize = 256;

/// Maximum canonical byte size allowed when decoding a `SevenCertificate`.
pub const MAX_CERT_BYTES: usize = 16 * 1024;

const DOMAIN_CERT_LEAF: &[u8] = b"METHALOX-CERT-LEAF-V1";
const DOMAIN_CERT_EMPTY_LEAF: &[u8] = b"METHALOX-CERT-EMPTY-LEAF-V1";
const DOMAIN_MERKLE_NODE: &[u8] = b"METHALOX-MERKLE-NODE-V1";
const DOMAIN_CERT_BODY: &[u8] = b"METHALOX-SEVEN-CERT-BODY-V1";
const DOMAIN_CERT_RECORD: &[u8] = b"METHALOX-SEVEN-CERT-RECORD-V1";
const DOMAIN_TX_LEAF: &[u8] = b"METHALOX-TX-LEAF-V1";

/// Lifecycle state of a Demiurge record. Only `Witnessed` may enter a Seven-Certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DemiurgeState {
    Draft = 0x01,
    Sealed = 0x02,
    Crowned = 0x03,
    Witnessed = 0x04,
}

impl DemiurgeState {
    pub const fn tag(self) -> u8 {
        self as u8
    }

    pub const fn from_tag(tag: u8) -> Result<Self, CertError> {
        match tag {
            0x01 => Ok(DemiurgeState::Draft),
            0x02 => Ok(DemiurgeState::Sealed),
            0x03 => Ok(DemiurgeState::Crowned),
            0x04 => Ok(DemiurgeState::Witnessed),
            other => Err(CertError::UnknownDemiurgeState(other)),
        }
    }
}

/// Compact reference to one WITNESSED Demiurge inside a Seven-Certificate.
/// Contains only identifiers, root hashes, and the witness attestation hash — never transactions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WitnessedDemiurgeRef {
    pub demiurge_id: u64,
    pub root: DualHash,
    pub witness_attestation_hash: DualHash,
    pub state: DemiurgeState,
}

impl WitnessedDemiurgeRef {
    /// Creates a witnessed Demiurge reference.
    pub const fn witnessed(
        demiurge_id: u64,
        root: DualHash,
        witness_attestation_hash: DualHash,
    ) -> Self {
        Self {
            demiurge_id,
            root,
            witness_attestation_hash,
            state: DemiurgeState::Witnessed,
        }
    }

    /// Computes the canonical dual-family leaf hash for this Demiurge reference.
    pub fn leaf_hash(&self) -> DualHash {
        DualHash::hash_parts(
            DOMAIN_CERT_LEAF,
            &[
                &self.demiurge_id.to_be_bytes(),
                &self.root.to_bytes(),
                &self.witness_attestation_hash.to_bytes(),
                &[self.state.tag()],
            ],
        )
    }
}

/// Receipt proving a certificate's `body_hash` was printed on an outside lamp chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutsidePrintReceipt {
    pub lamp_chain: LampId,
    pub is_winning_pick: bool,
    pub anchor_ref: Vec<u8>,
    pub chain_height: u64,
    pub committed_cert_hash: DualHash,
}

impl OutsidePrintReceipt {
    pub fn new(
        lamp_chain: LampId,
        is_winning_pick: bool,
        anchor_ref: Vec<u8>,
        chain_height: u64,
        committed_cert_hash: DualHash,
    ) -> Result<Self, CertError> {
        if anchor_ref.is_empty() || anchor_ref.len() > MAX_ANCHOR_REF_BYTES {
            return Err(CertError::InvalidAnchorRefLength(anchor_ref.len()));
        }
        Ok(Self {
            lamp_chain,
            is_winning_pick,
            anchor_ref,
            chain_height,
            committed_cert_hash,
        })
    }

    fn write_to(&self, w: &mut Writer) -> Result<(), CertError> {
        w.u8(self.lamp_chain.number());
        w.bool(self.is_winning_pick);
        w.bytes_u16(&self.anchor_ref)?;
        w.u64(self.chain_height);
        w.raw(&self.committed_cert_hash.to_bytes());
        Ok(())
    }

    fn read_from(r: &mut Reader<'_>) -> Result<Self, CertError> {
        let lamp_chain = LampId::from_number(r.u8()?)?;
        let is_winning_pick = r.bool()?;
        let anchor_ref = r.bytes_u16(MAX_ANCHOR_REF_BYTES)?.to_vec();
        if anchor_ref.is_empty() {
            return Err(CertError::InvalidAnchorRefLength(0));
        }
        let chain_height = r.u64()?;
        let committed_cert_hash = DualHash::from_bytes(&r.array::<DUAL_HASH_BYTES>()?)?;
        Ok(Self {
            lamp_chain,
            is_winning_pick,
            anchor_ref,
            chain_height,
            committed_cert_hash,
        })
    }
}

/// Canonical Seven-Certificate record covering exactly 7 WITNESSED Demiurges.
///
/// The record stores only Demiurge roots and outside-chain print receipts; it contains no
/// transaction list and never re-aggregates transactions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SevenCertificate {
    pub version: u8,
    pub alg_suite: AlgSuiteId,
    pub cert_index: u64,
    pub prev_cert_hash: DualHash,
    pub demiurges: [WitnessedDemiurgeRef; DEMIURGES_PER_CERT],
    pub demiurge_merkle_root: DualHash,
    pub receipts: Vec<OutsidePrintReceipt>,
}

impl SevenCertificate {
    /// Builds and validates a new Seven-Certificate from exactly 7 WITNESSED Demiurges.
    pub fn build(
        alg_suite: AlgSuiteId,
        cert_index: u64,
        prev_cert_hash: DualHash,
        demiurges: Vec<WitnessedDemiurgeRef>,
    ) -> Result<Self, CertError> {
        if cert_index == 0 && !prev_cert_hash.is_zero() {
            return Err(CertError::GenesisMustHaveZeroPrevHash);
        }
        if cert_index > 0 && prev_cert_hash.is_zero() {
            return Err(CertError::NonGenesisZeroPrevHash);
        }
        if demiurges.len() != DEMIURGES_PER_CERT {
            return Err(CertError::InvalidDemiurgeCount(demiurges.len()));
        }

        let mut prev_id: Option<u64> = None;
        for d in &demiurges {
            if d.state != DemiurgeState::Witnessed {
                return Err(CertError::DemiurgeNotWitnessed {
                    demiurge_id: d.demiurge_id,
                    state_tag: d.state.tag(),
                });
            }
            if let Some(pid) = prev_id {
                if d.demiurge_id <= pid {
                    return Err(CertError::DemiurgeIdsNotStrictlyAscending);
                }
            }
            prev_id = Some(d.demiurge_id);
        }

        let arr: [WitnessedDemiurgeRef; DEMIURGES_PER_CERT] = demiurges
            .try_into()
            .map_err(|v: Vec<WitnessedDemiurgeRef>| CertError::InvalidDemiurgeCount(v.len()))?;
        let demiurge_merkle_root = compute_cert_merkle_root(&arr);

        Ok(Self {
            version: CERT_VERSION,
            alg_suite,
            cert_index,
            prev_cert_hash,
            demiurges: arr,
            demiurge_merkle_root,
            receipts: Vec::new(),
        })
    }

    /// Builds the next certificate linked directly to `self.body_hash()`.
    pub fn link_next(
        &self,
        alg_suite: AlgSuiteId,
        demiurges: Vec<WitnessedDemiurgeRef>,
    ) -> Result<Self, CertError> {
        let next_index = self
            .cert_index
            .checked_add(1)
            .ok_or(CertError::InvalidField("cert_index overflow"))?;
        Self::build(alg_suite, next_index, self.body_hash(), demiurges)
    }

    /// Verifies that `self` links cleanly to `prev` (`None` for genesis index 0).
    pub fn verify_link(&self, prev: Option<&SevenCertificate>) -> Result<(), CertError> {
        match (self.cert_index, prev) {
            (0, None) => {
                if !self.prev_cert_hash.is_zero() {
                    return Err(CertError::GenesisMustHaveZeroPrevHash);
                }
                Ok(())
            }
            (idx, Some(p)) if idx > 0 => {
                let expected_idx = p
                    .cert_index
                    .checked_add(1)
                    .ok_or(CertError::BrokenCertificateLink)?;
                if idx != expected_idx || !self.prev_cert_hash.ct_eq(&p.body_hash()) {
                    return Err(CertError::BrokenCertificateLink);
                }
                Ok(())
            }
            _ => Err(CertError::BrokenCertificateLink),
        }
    }

    /// Canonical hash of the certificate body (linked by `prev_cert_hash` and printed on outside
    /// chains). Excludes attached receipts so printing receipts never mutates the printed hash.
    pub fn body_hash(&self) -> DualHash {
        let mut w = Writer::new();
        self.write_body(&mut w);
        DualHash::hash_domain(DOMAIN_CERT_BODY, &w.finish())
    }

    /// Canonical hash of the full record including all attached outside-chain receipts.
    pub fn record_hash(&self) -> Result<DualHash, CertError> {
        let encoded = self.encode()?;
        Ok(DualHash::hash_domain(DOMAIN_CERT_RECORD, &encoded))
    }

    /// Attaches a verified outside-chain print receipt matching `self.body_hash()`.
    pub fn add_receipt(&mut self, receipt: OutsidePrintReceipt) -> Result<(), CertError> {
        if self.receipts.len() >= MAX_RECEIPTS {
            return Err(CertError::TooManyReceipts(self.receipts.len() + 1));
        }
        if !receipt.committed_cert_hash.ct_eq(&self.body_hash()) {
            return Err(CertError::ReceiptCertHashMismatch);
        }
        self.receipts.push(receipt);
        Ok(())
    }

    /// Generates the exact 3-step Merkle inclusion path for one of the 7 Demiurges (`0..7`).
    pub fn prove_demiurge(&self, leaf_index: usize) -> Result<Vec<MerkleStep>, CertError> {
        if leaf_index >= DEMIURGES_PER_CERT {
            return Err(CertError::InvalidLeafIndex(leaf_index as u8));
        }
        let leaves = cert_tree_leaves(&self.demiurges);
        let path = build_binary_path(&leaves, leaf_index);
        debug_assert_eq!(path.len(), CERT_MERKLE_DEPTH);
        Ok(path)
    }

    /// Verifies a complete `18 + 3 = 21`-step inclusion proof from one transaction hash all the
    /// way to `self.demiurge_merkle_root`.
    pub fn verify_tx_inclusion(&self, proof: &TxToCertInclusionProof) -> Result<(), CertError> {
        if proof.tx_path.len() != DEMIURGE_MERKLE_DEPTH {
            return Err(CertError::InvalidTxPathLength {
                expected: DEMIURGE_MERKLE_DEPTH,
                actual: proof.tx_path.len(),
            });
        }
        if proof.demiurge_path.len() != CERT_MERKLE_DEPTH {
            return Err(CertError::InvalidCertPathLength {
                expected: CERT_MERKLE_DEPTH,
                actual: proof.demiurge_path.len(),
            });
        }
        let idx = proof.demiurge_index as usize;
        if idx >= DEMIURGES_PER_CERT {
            return Err(CertError::InvalidLeafIndex(proof.demiurge_index));
        }

        let tx_leaf = hash_tx_leaf(&proof.tx_hash);
        let recomputed_demiurge_root = fold_merkle_path(tx_leaf, &proof.tx_path);
        if !recomputed_demiurge_root.ct_eq(&self.demiurges[idx].root) {
            return Err(CertError::InclusionProofMismatch);
        }

        let demiurge_leaf = self.demiurges[idx].leaf_hash();
        let recomputed_cert_root = fold_merkle_path(demiurge_leaf, &proof.demiurge_path);
        if !recomputed_cert_root.ct_eq(&self.demiurge_merkle_root) {
            return Err(CertError::InclusionProofMismatch);
        }
        Ok(())
    }

    /// Strict canonical binary encoding.
    pub fn encode(&self) -> Result<Vec<u8>, CertError> {
        if self.receipts.len() > MAX_RECEIPTS {
            return Err(CertError::TooManyReceipts(self.receipts.len()));
        }
        let mut w = Writer::new();
        w.raw(&CERT_MAGIC);
        self.write_body(&mut w);
        w.u8(self.receipts.len() as u8);
        for receipt in &self.receipts {
            receipt.write_to(&mut w)?;
        }
        let out = w.finish();
        if out.len() > MAX_CERT_BYTES {
            return Err(CertError::Oversize {
                actual: out.len(),
                max: MAX_CERT_BYTES,
            });
        }
        Ok(out)
    }

    /// Strict canonical binary decoder with full invariant verification.
    pub fn decode(input: &[u8]) -> Result<Self, CertError> {
        if input.len() > MAX_CERT_BYTES {
            return Err(CertError::Oversize {
                actual: input.len(),
                max: MAX_CERT_BYTES,
            });
        }
        let mut r = Reader::new(input);
        if r.array::<4>()? != CERT_MAGIC {
            return Err(CertError::BadMagic);
        }
        let version = r.u8()?;
        if version != CERT_VERSION {
            return Err(CertError::UnsupportedVersion(version));
        }
        let alg_suite = AlgSuiteId::from_u16(r.u16()?)?;
        let cert_index = r.u64()?;
        let prev_cert_hash = DualHash::from_bytes(&r.array::<DUAL_HASH_BYTES>()?)?;

        let count = r.u8()? as usize;
        if count != DEMIURGES_PER_CERT {
            return Err(CertError::InvalidDemiurgeCount(count));
        }

        let mut demiurges = Vec::with_capacity(DEMIURGES_PER_CERT);
        for _ in 0..DEMIURGES_PER_CERT {
            let demiurge_id = r.u64()?;
            let root = DualHash::from_bytes(&r.array::<DUAL_HASH_BYTES>()?)?;
            let witness_attestation_hash = DualHash::from_bytes(&r.array::<DUAL_HASH_BYTES>()?)?;
            let state = DemiurgeState::from_tag(r.u8()?)?;
            demiurges.push(WitnessedDemiurgeRef {
                demiurge_id,
                root,
                witness_attestation_hash,
                state,
            });
        }

        let claimed_root = DualHash::from_bytes(&r.array::<DUAL_HASH_BYTES>()?)?;
        let mut cert = Self::build(alg_suite, cert_index, prev_cert_hash, demiurges)?;
        if !claimed_root.ct_eq(&cert.demiurge_merkle_root) {
            return Err(CertError::MerkleRootMismatch);
        }

        let receipt_count = r.u8()? as usize;
        if receipt_count > MAX_RECEIPTS {
            return Err(CertError::TooManyReceipts(receipt_count));
        }
        for _ in 0..receipt_count {
            let receipt = OutsidePrintReceipt::read_from(&mut r)?;
            cert.add_receipt(receipt)?;
        }
        r.finish()?;
        Ok(cert)
    }

    fn write_body(&self, w: &mut Writer) {
        w.u8(self.version);
        w.u16(self.alg_suite.to_u16());
        w.u64(self.cert_index);
        w.raw(&self.prev_cert_hash.to_bytes());
        w.u8(DEMIURGES_PER_CERT as u8);
        for d in &self.demiurges {
            w.u64(d.demiurge_id);
            w.raw(&d.root.to_bytes());
            w.raw(&d.witness_attestation_hash.to_bytes());
            w.u8(d.state.tag());
        }
        w.raw(&self.demiurge_merkle_root.to_bytes());
    }
}

/// One step in a domain-separated binary dual-hash Merkle proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MerkleStep {
    pub sibling: DualHash,
    /// True if `sibling` sits on the left of the current hash when hashing upward.
    pub sibling_is_left: bool,
}

impl MerkleStep {
    fn write_to(&self, w: &mut Writer) {
        w.bool(self.sibling_is_left);
        w.raw(&self.sibling.to_bytes());
    }

    fn read_from(r: &mut Reader<'_>) -> Result<Self, CertError> {
        let sibling_is_left = r.bool()?;
        let sibling = DualHash::from_bytes(&r.array::<DUAL_HASH_BYTES>()?)?;
        Ok(Self {
            sibling,
            sibling_is_left,
        })
    }
}

/// Full inclusion proof from one transaction hash through a Demiurge (18 steps) and
/// Seven-Certificate (3 steps) — exactly 21 hash steps total.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxToCertInclusionProof {
    pub tx_hash: DualHash,
    pub tx_path: Vec<MerkleStep>,
    pub demiurge_index: u8,
    pub demiurge_path: Vec<MerkleStep>,
}

impl TxToCertInclusionProof {
    pub const MAGIC: [u8; 4] = *b"MXIP";
    pub const VERSION: u8 = 1;

    /// Total number of Merkle steps in this proof (`tx_path.len() + demiurge_path.len()`).
    pub fn total_steps(&self) -> usize {
        self.tx_path.len() + self.demiurge_path.len()
    }

    /// Strict canonical encoding.
    pub fn encode(&self) -> Result<Vec<u8>, CertError> {
        if self.tx_path.len() != DEMIURGE_MERKLE_DEPTH {
            return Err(CertError::InvalidTxPathLength {
                expected: DEMIURGE_MERKLE_DEPTH,
                actual: self.tx_path.len(),
            });
        }
        if self.demiurge_path.len() != CERT_MERKLE_DEPTH {
            return Err(CertError::InvalidCertPathLength {
                expected: CERT_MERKLE_DEPTH,
                actual: self.demiurge_path.len(),
            });
        }
        if (self.demiurge_index as usize) >= DEMIURGES_PER_CERT {
            return Err(CertError::InvalidLeafIndex(self.demiurge_index));
        }

        let mut w = Writer::new();
        w.raw(&Self::MAGIC);
        w.u8(Self::VERSION);
        w.raw(&self.tx_hash.to_bytes());
        w.u8(self.tx_path.len() as u8);
        for step in &self.tx_path {
            step.write_to(&mut w);
        }
        w.u8(self.demiurge_index);
        w.u8(self.demiurge_path.len() as u8);
        for step in &self.demiurge_path {
            step.write_to(&mut w);
        }
        Ok(w.finish())
    }

    /// Strict canonical decoder enforcing exact `18` and `3` path lengths.
    pub fn decode(input: &[u8]) -> Result<Self, CertError> {
        let mut r = Reader::new(input);
        if r.array::<4>()? != Self::MAGIC {
            return Err(CertError::BadMagic);
        }
        let version = r.u8()?;
        if version != Self::VERSION {
            return Err(CertError::UnsupportedVersion(version));
        }
        let tx_hash = DualHash::from_bytes(&r.array::<DUAL_HASH_BYTES>()?)?;
        let tx_len = r.u8()? as usize;
        if tx_len != DEMIURGE_MERKLE_DEPTH {
            return Err(CertError::InvalidTxPathLength {
                expected: DEMIURGE_MERKLE_DEPTH,
                actual: tx_len,
            });
        }
        let mut tx_path = Vec::with_capacity(tx_len);
        for _ in 0..tx_len {
            tx_path.push(MerkleStep::read_from(&mut r)?);
        }
        let demiurge_index = r.u8()?;
        if (demiurge_index as usize) >= DEMIURGES_PER_CERT {
            return Err(CertError::InvalidLeafIndex(demiurge_index));
        }
        let cert_len = r.u8()? as usize;
        if cert_len != CERT_MERKLE_DEPTH {
            return Err(CertError::InvalidCertPathLength {
                expected: CERT_MERKLE_DEPTH,
                actual: cert_len,
            });
        }
        let mut demiurge_path = Vec::with_capacity(cert_len);
        for _ in 0..cert_len {
            demiurge_path.push(MerkleStep::read_from(&mut r)?);
        }
        r.finish()?;
        Ok(Self {
            tx_hash,
            tx_path,
            demiurge_index,
            demiurge_path,
        })
    }
}

/// Computes the canonical dual-family leaf hash for a transaction digest inside a Demiurge.
pub fn hash_tx_leaf(tx_hash: &DualHash) -> DualHash {
    DualHash::hash_domain(DOMAIN_TX_LEAF, &tx_hash.to_bytes())
}

/// Computes one domain-separated dual-family Merkle internal node hash.
pub fn hash_merkle_node(left: &DualHash, right: &DualHash) -> DualHash {
    DualHash::hash_parts(DOMAIN_MERKLE_NODE, &[&left.to_bytes(), &right.to_bytes()])
}

/// Folds a leaf hash upward through `steps`.
pub fn fold_merkle_path(mut current: DualHash, steps: &[MerkleStep]) -> DualHash {
    for step in steps {
        current = if step.sibling_is_left {
            hash_merkle_node(&step.sibling, &current)
        } else {
            hash_merkle_node(&current, &step.sibling)
        };
    }
    current
}

/// Deterministic empty-leaf hash used to pad the 7 Demiurge leaves to `8 = 2^3` leaves.
pub fn cert_empty_leaf_hash() -> DualHash {
    DualHash::hash_domain(DOMAIN_CERT_EMPTY_LEAF, b"PAD")
}

fn cert_tree_leaves(
    demiurges: &[WitnessedDemiurgeRef; DEMIURGES_PER_CERT],
) -> [DualHash; CERT_TREE_LEAVES] {
    let mut leaves = [cert_empty_leaf_hash(); CERT_TREE_LEAVES];
    for (i, d) in demiurges.iter().enumerate() {
        leaves[i] = d.leaf_hash();
    }
    leaves
}

fn compute_cert_merkle_root(demiurges: &[WitnessedDemiurgeRef; DEMIURGES_PER_CERT]) -> DualHash {
    let mut level = cert_tree_leaves(demiurges).to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(hash_merkle_node(&pair[0], &pair[1]));
        }
        level = next;
    }
    level[0]
}

fn build_binary_path(leaves: &[DualHash; CERT_TREE_LEAVES], mut idx: usize) -> Vec<MerkleStep> {
    let mut level = leaves.to_vec();
    let mut path = Vec::with_capacity(CERT_MERKLE_DEPTH);
    while level.len() > 1 {
        let sibling_is_left = (idx & 1) == 1;
        let sibling_idx = idx ^ 1;
        path.push(MerkleStep {
            sibling: level[sibling_idx],
            sibling_is_left,
        });
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(hash_merkle_node(&pair[0], &pair[1]));
        }
        level = next;
        idx /= 2;
    }
    path
}

// יְהֹוָה יִרְאֶה
