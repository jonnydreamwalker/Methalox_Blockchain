// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
// Provenance and copyright marking (spec section 19). This notice is a comment only: it does not
// carry the license (BUSL-1.1, see LICENSE); it only states the copyright claim and the origin mark.
//! Provenance and copyright marking for a NEW chain (spec 19). Evidence only.
//!
//! What it does: a new chain's genesis carries a copyright notice and a fingerprint, the genesis
//! hash commits to both, and every later block hash commits to the fingerprint. If a copycat
//! chain is launched from this code, its genesis and blocks can be checked against the published
//! fingerprint, and a match is evidence of copying.
//!
//! What it does NOT do: it never contacts, probes, scans or disrupts any other network or machine,
//! it sends nothing anywhere (no telemetry, no phone-home), and it has no kill switch or remote
//! control. It is pure functions over data the caller already holds. A copier who rewrites the
//! constants and recomputes every hash removes the marking; the strongest evidence is then the
//! published, timestamped fingerprint and the source history, not this code alone.
//!
//! Applies from the NEW chain's genesis forward. The live methalox-v13 genesis and blocks are not
//! changed: nothing here is called by methalox-consensus, the node or any live path, and the v13
//! block hash (`MethaloxChain::hash_block`) and the frozen Transaction layout are untouched.
//! Module only, not wired into the chain: wiring needs a new chain id and an activation rule, both [OPEN].

use methalox_types::Block;
use sha2::{Digest, Sha256};

/// Copyright holder named in the notice (DECIDED, Jonny, Dec 13 2026: his legal name). Changing
/// it changes the fingerprint, so it must stay fixed from the new chain's genesis onward.
pub const COPYRIGHT_HOLDER: &str = "Jonathan B. Roberts";

/// First year of the copyright claim.
pub const COPYRIGHT_YEAR: u16 = 2026;

/// The notice line as printed in NOTICE and file headers. It states the claim only; it does not
/// carry the license (BUSL-1.1, see LICENSE).
pub const COPYRIGHT_LINE: &str = "Copyright (c) 2026 Jonathan B. Roberts. All rights reserved.";

/// Fixed provenance statement carried in every notice. It states origin only; it does not grant or
/// withhold any license (the project license is BUSL-1.1, see LICENSE).
pub const PROVENANCE_STRING: &str = "METHALOX-PROVENANCE-V1: this chain was started from software written for Methalox, which is covered by copyright. This mark is evidence of origin only.";

/// Domain tag of the fingerprint hash.
pub const FINGERPRINT_DOMAIN: &[u8] = b"METHALOX-PROVENANCE-FINGERPRINT-V1";
/// Domain tag of the genesis hash of a marked chain.
pub const GENESIS_HASH_DOMAIN: &[u8] = b"METHALOX-PROVENANCE-GENESIS-HASH-V1";
/// Domain tag of the block hash of a marked chain.
pub const BLOCK_HASH_DOMAIN: &[u8] = b"METHALOX-PROVENANCE-BLOCK-HASH-V1";

fn put_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

/// The copyright notice: holder, first year and the fixed provenance statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopyrightNotice {
    pub holder: String,
    pub year: u16,
    pub provenance: String,
}

impl CopyrightNotice {
    /// The project notice: the decided holder, the first year and the fixed statement.
    pub fn project() -> Self {
        Self::with_holder(COPYRIGHT_HOLDER)
    }

    /// The same notice for an explicit holder (tests).
    pub fn with_holder(holder: &str) -> Self {
        Self {
            holder: holder.to_string(),
            year: COPYRIGHT_YEAR,
            provenance: PROVENANCE_STRING.to_string(),
        }
    }

    /// Canonical bytes: len-prefixed holder, year (u16 LE), len-prefixed provenance statement.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_lp(&mut out, self.holder.as_bytes());
        out.extend_from_slice(&self.year.to_le_bytes());
        put_lp(&mut out, self.provenance.as_bytes());
        out
    }

    /// The notice carries the fixed provenance statement and a non-empty holder.
    pub fn is_intact(&self) -> bool {
        self.provenance == PROVENANCE_STRING && !self.holder.trim().is_empty()
    }
}

/// The genesis parameters the fingerprint covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisParams {
    /// The NEW chain's id. Not chosen yet ([OPEN]); the live id methalox-v13 is not reused.
    pub chain_id: String,
    pub genesis_timestamp: u64,
    pub founder_pubkey_hex: String,
    /// Validator id recorded on the genesis block.
    pub genesis_validator: String,
    pub initial_supply: u64,
}

impl GenesisParams {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_lp(&mut out, self.chain_id.as_bytes());
        out.extend_from_slice(&self.genesis_timestamp.to_le_bytes());
        put_lp(&mut out, self.founder_pubkey_hex.as_bytes());
        put_lp(&mut out, self.genesis_validator.as_bytes());
        out.extend_from_slice(&self.initial_supply.to_le_bytes());
        out
    }
}

/// A 32-byte provenance fingerprint.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fingerprint(pub [u8; 32]);

impl Fingerprint {
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Option<Self> {
        let bytes = hex::decode(s).ok()?;
        let arr: [u8; 32] = bytes.try_into().ok()?;
        Some(Self(arr))
    }
}

/// Fingerprint = SHA-256(FINGERPRINT_DOMAIN ‖ lp(notice) ‖ lp(genesis parameters)).
pub fn fingerprint(notice: &CopyrightNotice, params: &GenesisParams) -> Fingerprint {
    let mut h = Sha256::new();
    h.update(FINGERPRINT_DOMAIN);
    let mut body = Vec::new();
    put_lp(&mut body, &notice.canonical_bytes());
    put_lp(&mut body, &params.canonical_bytes());
    h.update(&body);
    Fingerprint(h.finalize().into())
}

/// The block with its own hash and signature cleared, serialized the same way the live chain
/// does (bincode 1), so the marked hash covers every other field.
fn block_body(block: &Block) -> Vec<u8> {
    let mut temp = block.clone();
    temp.hash = String::new();
    temp.validator_signature = Vec::new();
    bincode::serialize(&temp).expect("block serialization cannot fail")
}

/// Hash of a block of a marked chain: SHA-256(BLOCK_HASH_DOMAIN ‖ fingerprint ‖ lp(chain id) ‖ body).
/// `hash_chain_id` is the id the chain being examined hashes with; for a copycat that
/// renamed its chain it differs from the chain id inside the fingerprint, and the fingerprint
/// still shows.
pub fn marked_block_hash(fp: &Fingerprint, hash_chain_id: &str, block: &Block) -> String {
    let mut h = Sha256::new();
    h.update(BLOCK_HASH_DOMAIN);
    h.update(fp.0);
    h.update((hash_chain_id.len() as u64).to_le_bytes());
    h.update(hash_chain_id.as_bytes());
    h.update(block_body(block));
    hex::encode(h.finalize())
}

/// Why a provenance check failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProvenanceError {
    /// The notice is missing its provenance statement or holder (stripped or altered).
    NoticeStripped,
    /// The stored fingerprint does not equal the fingerprint of the notice and genesis parameters.
    FingerprintMismatch,
    /// The block hash is empty.
    EmptyHash,
    /// The block hash does not commit to this fingerprint (marking absent, stripped or altered, or
    /// the block was changed after hashing).
    HashDoesNotCommitToFingerprint,
    /// Not block 0, or not the block the genesis record describes.
    NotTheGenesisBlock,
    /// The notice holder is not the project's copyright holder.
    HolderMismatch,
}

/// A new chain's genesis record: the notice, the parameters and the fingerprint over them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewChainGenesis {
    pub notice: CopyrightNotice,
    pub params: GenesisParams,
    pub fingerprint: Fingerprint,
}

impl NewChainGenesis {
    pub fn new(notice: CopyrightNotice, params: GenesisParams) -> Self {
        let fingerprint = fingerprint(&notice, &params);
        Self {
            notice,
            params,
            fingerprint,
        }
    }

    /// Launch gate: refuses a damaged notice and a holder other than the project's.
    pub fn launch_check(&self) -> Result<(), ProvenanceError> {
        if !self.notice.is_intact() {
            return Err(ProvenanceError::NoticeStripped);
        }
        if self.notice.holder != COPYRIGHT_HOLDER {
            return Err(ProvenanceError::HolderMismatch);
        }
        Ok(())
    }

    /// Genesis hash: SHA-256(GENESIS_HASH_DOMAIN ‖ fingerprint ‖ lp(notice) ‖ lp(params) ‖ body),
    /// so it commits to the notice, the parameters and the fingerprint, not only to the block.
    pub fn genesis_hash(&self, block: &Block) -> String {
        let mut h = Sha256::new();
        h.update(GENESIS_HASH_DOMAIN);
        h.update(self.fingerprint.0);
        let mut body = Vec::new();
        put_lp(&mut body, &self.notice.canonical_bytes());
        put_lp(&mut body, &self.params.canonical_bytes());
        h.update(&body);
        h.update(block_body(block));
        hex::encode(h.finalize())
    }

    /// The unsigned genesis block (index 0, previous hash "0") with its marked hash set.
    pub fn genesis_block(&self) -> Block {
        let mut b = Block {
            index: 0,
            timestamp: self.params.genesis_timestamp,
            transactions: vec![],
            prev_hash: "0".to_string(),
            hash: String::new(),
            validator_signature: Vec::new(),
            validator: self.params.genesis_validator.clone(),
            fees_collected: Default::default(),
            vrf_proof: vec![],
            vrf_output: vec![],
        };
        b.hash = self.genesis_hash(&b);
        b
    }

    /// Court-evidence check for genesis: the notice is intact, the stored fingerprint is the one
    /// the notice and parameters produce, and the block's hash commits to all of them.
    pub fn verify_genesis(&self, block: &Block) -> Result<(), ProvenanceError> {
        if !self.notice.is_intact() {
            return Err(ProvenanceError::NoticeStripped);
        }
        if fingerprint(&self.notice, &self.params) != self.fingerprint {
            return Err(ProvenanceError::FingerprintMismatch);
        }
        if block.index != 0 || block.timestamp != self.params.genesis_timestamp {
            return Err(ProvenanceError::NotTheGenesisBlock);
        }
        if block.hash.is_empty() {
            return Err(ProvenanceError::EmptyHash);
        }
        if self.genesis_hash(block) != block.hash {
            return Err(ProvenanceError::HashDoesNotCommitToFingerprint);
        }
        Ok(())
    }

    /// The check context for the blocks after genesis.
    pub fn context(&self) -> ProvenanceContext {
        ProvenanceContext {
            fingerprint: self.fingerprint,
            hash_chain_id: self.params.chain_id.clone(),
        }
    }
}

/// What a block check needs: the published fingerprint and the chain id the examined chain hashes with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvenanceContext {
    pub fingerprint: Fingerprint,
    pub hash_chain_id: String,
}

impl ProvenanceContext {
    /// The hash a block of the marked chain must carry.
    pub fn block_hash(&self, block: &Block) -> String {
        marked_block_hash(&self.fingerprint, &self.hash_chain_id, block)
    }

    /// Court-evidence check for a block after genesis: its hash commits to this fingerprint.
    pub fn verify_block(&self, block: &Block) -> Result<(), ProvenanceError> {
        if block.hash.is_empty() {
            return Err(ProvenanceError::EmptyHash);
        }
        if self.block_hash(block) != block.hash {
            return Err(ProvenanceError::HashDoesNotCommitToFingerprint);
        }
        Ok(())
    }
}

/// Result of checking a whole chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceReport {
    pub blocks_checked: u64,
    pub blocks_marked: u64,
    /// Index (position in the list) and reason of the first block that does not carry the marking.
    pub first_failure: Option<(u64, ProvenanceError)>,
}

impl EvidenceReport {
    /// Every block carries the fingerprint (and there was at least the genesis block).
    pub fn all_marked(&self) -> bool {
        self.first_failure.is_none() && self.blocks_checked > 0
    }
}

/// Check a chain given as a list of blocks starting at genesis, against this genesis record.
pub fn check_chain(genesis: &NewChainGenesis, blocks: &[Block]) -> EvidenceReport {
    let ctx = genesis.context();
    let mut marked = 0u64;
    let mut first_failure = None;
    for (i, b) in blocks.iter().enumerate() {
        let r = if i == 0 {
            genesis.verify_genesis(b)
        } else {
            ctx.verify_block(b)
        };
        match r {
            Ok(()) => marked += 1,
            Err(e) => {
                if first_failure.is_none() {
                    first_failure = Some((i as u64, e));
                }
            }
        }
    }
    EvidenceReport {
        blocks_checked: blocks.len() as u64,
        blocks_marked: marked,
        first_failure,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use methalox_consensus::MethaloxChain;

    const TEST_HOLDER: &str = "TEST HOLDER (not the real copyright holder)";

    fn params() -> GenesisParams {
        GenesisParams {
            chain_id: "provenance-test-chain".to_string(),
            genesis_timestamp: 1_800_000_000,
            founder_pubkey_hex: "ab".repeat(32),
            genesis_validator: "cd".repeat(16),
            initial_supply: 21_000_000_000,
        }
    }

    fn genesis() -> NewChainGenesis {
        NewChainGenesis::new(CopyrightNotice::with_holder(TEST_HOLDER), params())
    }

    fn next_block(prev: &Block, ctx: &ProvenanceContext) -> Block {
        let mut b = Block {
            index: prev.index + 1,
            timestamp: prev.timestamp + 10,
            transactions: vec![],
            prev_hash: prev.hash.clone(),
            hash: String::new(),
            validator_signature: vec![1, 2, 3],
            validator: prev.validator.clone(),
            fees_collected: Default::default(),
            vrf_proof: vec![],
            vrf_output: vec![],
        };
        b.hash = ctx.block_hash(&b);
        b
    }

    fn chain(n: usize) -> (NewChainGenesis, Vec<Block>) {
        let g = genesis();
        let ctx = g.context();
        let mut blocks = vec![g.genesis_block()];
        for _ in 0..n {
            let b = next_block(blocks.last().unwrap(), &ctx);
            blocks.push(b);
        }
        (g, blocks)
    }

    #[test]
    fn golden_vectors() {
        let g = genesis();
        assert_eq!(g.fingerprint.to_hex(), GOLDEN_TEST_FINGERPRINT);
        assert_eq!(g.genesis_block().hash, GOLDEN_TEST_GENESIS_HASH);
        let (_, blocks) = chain(1);
        assert_eq!(blocks[1].hash, GOLDEN_TEST_BLOCK1_HASH);
    }

    /// Pins the fingerprint of the real project notice over the test genesis parameters.
    #[test]
    fn golden_project_notice_fingerprint() {
        let fp = fingerprint(&CopyrightNotice::project(), &params());
        assert_eq!(fp.to_hex(), GOLDEN_PROJECT_FINGERPRINT);
        assert_ne!(fp, genesis().fingerprint);
        assert_eq!(CopyrightNotice::project().holder, "Jonathan B. Roberts");
        assert_eq!(
            COPYRIGHT_LINE,
            format!("Copyright (c) {COPYRIGHT_YEAR} {COPYRIGHT_HOLDER}. All rights reserved.")
        );
    }

    #[test]
    fn fingerprint_is_deterministic_and_covers_every_input() {
        let base = genesis().fingerprint;
        assert_eq!(base, genesis().fingerprint);
        let n = CopyrightNotice::with_holder(TEST_HOLDER);
        let mut variants: Vec<Fingerprint> = vec![];
        variants.push(fingerprint(
            &CopyrightNotice::with_holder("OTHER"),
            &params(),
        ));
        let mut y = n.clone();
        y.year += 1;
        variants.push(fingerprint(&y, &params()));
        let mut p = params();
        p.chain_id.push('x');
        variants.push(fingerprint(&n, &p));
        let mut p = params();
        p.genesis_timestamp += 1;
        variants.push(fingerprint(&n, &p));
        let mut p = params();
        p.founder_pubkey_hex.push('0');
        variants.push(fingerprint(&n, &p));
        let mut p = params();
        p.genesis_validator.push('0');
        variants.push(fingerprint(&n, &p));
        let mut p = params();
        p.initial_supply += 1;
        variants.push(fingerprint(&n, &p));
        for v in &variants {
            assert_ne!(*v, base);
        }
        for i in 0..variants.len() {
            for j in i + 1..variants.len() {
                assert_ne!(variants[i], variants[j]);
            }
        }
    }

    #[test]
    fn fingerprint_hex_round_trip() {
        let fp = genesis().fingerprint;
        assert_eq!(Fingerprint::from_hex(&fp.to_hex()), Some(fp));
        assert_eq!(Fingerprint::from_hex("zz"), None);
        assert_eq!(Fingerprint::from_hex("abcd"), None);
    }

    #[test]
    fn genesis_verifies_and_hash_changes_when_notice_or_fingerprint_is_stripped() {
        let g = genesis();
        let b = g.genesis_block();
        assert_eq!(g.verify_genesis(&b), Ok(()));
        let reference = b.hash.clone();

        // notice stripped (empty holder, empty provenance statement)
        let mut stripped = g.clone();
        stripped.notice.holder = String::new();
        stripped.notice.provenance = String::new();
        assert_ne!(stripped.genesis_hash(&b), reference);
        assert_eq!(
            stripped.verify_genesis(&b),
            Err(ProvenanceError::NoticeStripped)
        );

        // fingerprint zeroed
        let mut no_fp = g.clone();
        no_fp.fingerprint = Fingerprint([0; 32]);
        assert_ne!(no_fp.genesis_hash(&b), reference);
        assert_eq!(
            no_fp.verify_genesis(&b),
            Err(ProvenanceError::FingerprintMismatch)
        );

        // holder swapped for another name, fingerprint recomputed: the genesis hash differs
        let other = NewChainGenesis::new(CopyrightNotice::with_holder("SOMEONE ELSE"), params());
        assert_ne!(other.genesis_hash(&b), reference);
        assert_eq!(
            other.verify_genesis(&b),
            Err(ProvenanceError::HashDoesNotCommitToFingerprint)
        );

        // the genesis block alone, with the legacy-style hash, is not enough either
        let mut legacy = b.clone();
        legacy.hash = MethaloxChain::hash_block(&b);
        assert_eq!(
            g.verify_genesis(&legacy),
            Err(ProvenanceError::HashDoesNotCommitToFingerprint)
        );

        // not the genesis block
        let mut not_genesis = b.clone();
        not_genesis.index = 1;
        assert_eq!(
            g.verify_genesis(&not_genesis),
            Err(ProvenanceError::NotTheGenesisBlock)
        );
    }

    #[test]
    fn launch_check_needs_an_intact_notice_and_the_project_holder() {
        let g = NewChainGenesis::new(CopyrightNotice::project(), params());
        assert_eq!(g.launch_check(), Ok(()));
        assert_eq!(
            genesis().launch_check(),
            Err(ProvenanceError::HolderMismatch)
        );
        let mut damaged = genesis();
        damaged.notice.provenance = "edited".into();
        assert_eq!(damaged.launch_check(), Err(ProvenanceError::NoticeStripped));
    }

    #[test]
    fn block_with_stripped_or_altered_fingerprint_fails_the_check() {
        let (g, blocks) = chain(2);
        let ctx = g.context();
        assert_eq!(ctx.verify_block(&blocks[1]), Ok(()));
        assert_eq!(ctx.verify_block(&blocks[2]), Ok(()));

        // hashed with no marking at all: the live v13 block hash
        let mut v13 = blocks[1].clone();
        v13.hash = MethaloxChain::hash_block(&v13);
        assert_eq!(
            ctx.verify_block(&v13),
            Err(ProvenanceError::HashDoesNotCommitToFingerprint)
        );

        // hashed with a one-bit-different fingerprint
        let mut fp = g.fingerprint;
        fp.0[0] ^= 1;
        let altered = ProvenanceContext {
            fingerprint: fp,
            hash_chain_id: ctx.hash_chain_id.clone(),
        };
        let mut b = blocks[1].clone();
        b.hash = altered.block_hash(&b);
        assert_eq!(
            ctx.verify_block(&b),
            Err(ProvenanceError::HashDoesNotCommitToFingerprint)
        );

        // block changed after hashing
        let mut tampered = blocks[1].clone();
        tampered.timestamp += 1;
        assert_eq!(
            ctx.verify_block(&tampered),
            Err(ProvenanceError::HashDoesNotCommitToFingerprint)
        );

        // empty hash
        let mut empty = blocks[1].clone();
        empty.hash = String::new();
        assert_eq!(ctx.verify_block(&empty), Err(ProvenanceError::EmptyHash));

        // the signature is not part of the hash input, as in the live chain
        let mut resigned = blocks[1].clone();
        resigned.validator_signature = vec![9; 8];
        assert_eq!(ctx.verify_block(&resigned), Ok(()));
    }

    #[test]
    fn a_renamed_copycat_chain_still_shows_the_fingerprint() {
        let g = genesis();
        // a copycat renames the chain but keeps the fingerprint constant in its code
        let copycat = ProvenanceContext {
            fingerprint: g.fingerprint,
            hash_chain_id: "copycat-chain".to_string(),
        };
        let genesis_block = g.genesis_block();
        let b = next_block(&genesis_block, &copycat);
        // checking with their chain id and our published fingerprint finds the marking
        assert_eq!(copycat.verify_block(&b), Ok(()));
        // checking with the wrong chain id does not
        assert_eq!(
            g.context().verify_block(&b),
            Err(ProvenanceError::HashDoesNotCommitToFingerprint)
        );
    }

    #[test]
    fn check_chain_reports_the_first_unmarked_block() {
        let (g, mut blocks) = chain(4);
        let report = check_chain(&g, &blocks);
        assert!(report.all_marked());
        assert_eq!((report.blocks_checked, report.blocks_marked), (5, 5));

        blocks[3].hash = MethaloxChain::hash_block(&blocks[3]);
        let report = check_chain(&g, &blocks);
        assert!(!report.all_marked());
        assert_eq!(report.blocks_marked, 4);
        assert_eq!(
            report.first_failure,
            Some((3, ProvenanceError::HashDoesNotCommitToFingerprint))
        );
        assert!(!check_chain(&g, &[]).all_marked());
    }

    #[test]
    fn marked_hash_differs_from_the_live_v13_hash() {
        let (g, blocks) = chain(1);
        let b = &blocks[1];
        assert_ne!(g.context().block_hash(b), MethaloxChain::hash_block(b));
    }

    #[test]
    fn provenance_text_has_no_overclaiming_words() {
        let banned = [
            ["un", "hackable"].concat(),
            ["quantum", "-proof"].concat(),
            ["never ", "wrong"].concat(),
            ["fully post", "-quantum"].concat(),
        ];
        let text = PROVENANCE_STRING.to_lowercase();
        for w in banned {
            assert!(!text.contains(&w));
        }
    }

    #[test]
    fn source_files_keep_the_first_and_last_line_convention() {
        // The reference lines are read from methalox-types, which already carries them.
        let reference = include_str!("../../methalox-types/src/lib.rs");
        let ref_lines: Vec<&str> = reference.lines().collect();
        let src = include_str!("lib.rs");
        let lines: Vec<&str> = src.lines().collect();
        assert_eq!(lines[0], ref_lines[0]);
        assert_eq!(lines[lines.len() - 1], ref_lines[ref_lines.len() - 1]);
        assert!(lines[0].starts_with("// \u{5d1}"));
    }

    // Golden values, captured from the first run of this code and pinned.
    const GOLDEN_TEST_FINGERPRINT: &str =
        "e539a8781438ddc874bf8893d343c2d16cd51fb149e9ecbb86e965ea60d7357a";
    const GOLDEN_TEST_GENESIS_HASH: &str =
        "c426bb6899b79ea5e4b5e07aa7807ac2a2eb949589d6e960e165b9f30c401937";
    const GOLDEN_TEST_BLOCK1_HASH: &str =
        "516da43d50ab0b02eb81ea1400e663eb47fc9e3694d9a8ee50cd76b24336b7fc";
    const GOLDEN_PROJECT_FINGERPRINT: &str =
        "60cd1da2494df8e695446182cc51b6ac12273a8d70b8dac137b7d125cdf775cc";
}
// יְהֹוָה יִרְאֶה
