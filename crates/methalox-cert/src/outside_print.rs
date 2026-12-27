// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
// Copyright (c) 2026 Jonathan B. Roberts. Licensed under BUSL-1.1 (see LICENSE).
//! Commit-reveal outside-print random draw across the seven lamps (spec section 8).
//!
//! All seven lamps must submit commitments before the draw can finalize. Each reveal is verified
//! strictly against its commitment. If one or more lamps withhold their reveal, those lamps are
//! explicitly flagged in `DrawOutcome` while a deterministic pick still forms from the valid
//! revealed contributions (bounded bias from withheld reveals, stated explicitly). If all seven
//! lamps withhold, finalization fails with `CertError::NoRevealsSubmitted`.

use crate::alg_suite::AlgSuiteId;
use crate::codec::{Reader, Writer};
use crate::dual_hash::{DualHash, DUAL_HASH_BYTES};
use crate::error::CertError;
use std::collections::BTreeMap;

/// Domain tag for lamp commit-reveal commitments.
pub const COMMIT_DOMAIN: &[u8] = b"METHALOX-OUTSIDE-PRINT-COMMIT-V1";

/// Domain tag for the final outside-print draw hash.
pub const DRAW_DOMAIN: &[u8] = b"METHALOX-OUTSIDE-PRINT-DRAW-V1";

/// Exact number of lamps participating in every outside-print draw.
pub const LAMP_COUNT: usize = 7;

/// Bitmask covering all seven lamps (bits 0..7 set = `0x7f`).
pub const ALL_LAMPS_MASK: u8 = 0x7f;

/// The seven external lamp chains (matches `methalox-spiritgraph::lamps::Lamp`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum LampId {
    Btc = 1,
    Eth = 2,
    Xrp = 3,
    Near = 4,
    Hbar = 5,
    Algo = 6,
    Iota = 7,
}

impl LampId {
    /// All seven lamps in canonical order.
    pub const ALL: [LampId; LAMP_COUNT] = [
        LampId::Btc,
        LampId::Eth,
        LampId::Xrp,
        LampId::Near,
        LampId::Hbar,
        LampId::Algo,
        LampId::Iota,
    ];

    /// 1-based lamp number (`1..=7`).
    pub const fn number(self) -> u8 {
        self as u8
    }

    /// Single-bit mask (`1 << (number - 1)`).
    pub const fn bit(self) -> u8 {
        1u8 << (self.number() - 1)
    }

    /// Strict parser from a 1-based lamp number.
    pub const fn from_number(n: u8) -> Result<Self, CertError> {
        match n {
            1 => Ok(LampId::Btc),
            2 => Ok(LampId::Eth),
            3 => Ok(LampId::Xrp),
            4 => Ok(LampId::Near),
            5 => Ok(LampId::Hbar),
            6 => Ok(LampId::Algo),
            7 => Ok(LampId::Iota),
            other => Err(CertError::UnknownLampId(other)),
        }
    }

    /// Short uppercase chain label.
    pub const fn name(self) -> &'static str {
        match self {
            LampId::Btc => "BTC",
            LampId::Eth => "ETH",
            LampId::Xrp => "XRP",
            LampId::Near => "NEAR",
            LampId::Hbar => "HBAR",
            LampId::Algo => "ALGO",
            LampId::Iota => "IOTA",
        }
    }
}

/// Computes the canonical commitment digest for one lamp's 32-byte draw contribution.
pub fn commit_contribution(draw_epoch: u64, lamp: LampId, contribution: &[u8; 32]) -> DualHash {
    DualHash::hash_parts(
        COMMIT_DOMAIN,
        &[&draw_epoch.to_be_bytes(), &[lamp.number()], contribution],
    )
}

/// A lamp's published commitment for an outside-print random draw.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LampCommitment {
    pub draw_epoch: u64,
    pub lamp: LampId,
    pub commitment: DualHash,
}

impl LampCommitment {
    pub fn from_contribution(draw_epoch: u64, lamp: LampId, contribution: &[u8; 32]) -> Self {
        Self {
            draw_epoch,
            lamp,
            commitment: commit_contribution(draw_epoch, lamp, contribution),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.draw_epoch);
        w.u8(self.lamp.number());
        w.raw(&self.commitment.to_bytes());
        w.finish()
    }

    pub fn decode(input: &[u8]) -> Result<Self, CertError> {
        let mut r = Reader::new(input);
        let draw_epoch = r.u64()?;
        let lamp = LampId::from_number(r.u8()?)?;
        let commitment = DualHash::from_bytes(&r.array::<DUAL_HASH_BYTES>()?)?;
        r.finish()?;
        Ok(Self {
            draw_epoch,
            lamp,
            commitment,
        })
    }
}

/// A lamp's revealed 32-byte draw contribution matching a prior `LampCommitment`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LampReveal {
    pub draw_epoch: u64,
    pub lamp: LampId,
    pub contribution: [u8; 32],
}

impl LampReveal {
    pub fn verify(&self, commit: &LampCommitment) -> bool {
        self.draw_epoch == commit.draw_epoch
            && self.lamp == commit.lamp
            && commit.commitment.ct_eq(&commit_contribution(
                self.draw_epoch,
                self.lamp,
                &self.contribution,
            ))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.draw_epoch);
        w.u8(self.lamp.number());
        w.raw(&self.contribution);
        w.finish()
    }

    pub fn decode(input: &[u8]) -> Result<Self, CertError> {
        let mut r = Reader::new(input);
        let draw_epoch = r.u64()?;
        let lamp = LampId::from_number(r.u8()?)?;
        let contribution = r.array::<32>()?;
        r.finish()?;
        Ok(Self {
            draw_epoch,
            lamp,
            contribution,
        })
    }
}

/// Finalized output of a 7-lamp commit-reveal outside-print draw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrawOutcome {
    pub alg_suite: AlgSuiteId,
    pub draw_epoch: u64,
    pub target_hash: DualHash,
    pub winning_lamp: LampId,
    /// Deterministic order of all 7 lamp chains (index 0 is `winning_lamp`; remaining chains
    /// serve as secondary print targets so records print on several chains, not only the winner).
    pub ranked_chains: [LampId; LAMP_COUNT],
    pub entropy: DualHash,
    /// Bitmask of lamps that submitted a valid reveal.
    pub revealed_mask: u8,
    /// Bitmask of lamps that committed but withheld their reveal.
    pub withheld_mask: u8,
    /// Explicit list of lamps that withheld their reveal (empty when all 7 revealed).
    pub withheld_lamps: Vec<LampId>,
    /// True iff one or more lamps withheld their reveal.
    pub had_withheld_reveals: bool,
}

impl DrawOutcome {
    pub const MAGIC: [u8; 4] = *b"MXPD";
    pub const VERSION: u8 = 1;

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(&Self::MAGIC);
        w.u8(Self::VERSION);
        w.u16(self.alg_suite.to_u16());
        w.u64(self.draw_epoch);
        w.raw(&self.target_hash.to_bytes());
        w.u8(self.winning_lamp.number());
        for lamp in self.ranked_chains {
            w.u8(lamp.number());
        }
        w.raw(&self.entropy.to_bytes());
        w.u8(self.revealed_mask);
        w.u8(self.withheld_mask);
        w.finish()
    }

    pub fn decode(input: &[u8]) -> Result<Self, CertError> {
        let mut r = Reader::new(input);
        if r.array::<4>()? != Self::MAGIC {
            return Err(CertError::BadMagic);
        }
        let version = r.u8()?;
        if version != Self::VERSION {
            return Err(CertError::UnsupportedVersion(version));
        }
        let alg_suite = AlgSuiteId::from_u16(r.u16()?)?;
        let draw_epoch = r.u64()?;
        let target_hash = DualHash::from_bytes(&r.array::<DUAL_HASH_BYTES>()?)?;
        let winning_lamp = LampId::from_number(r.u8()?)?;

        let mut ranked_chains = [LampId::Btc; LAMP_COUNT];
        let mut seen_ranked = 0u8;
        for slot in &mut ranked_chains {
            let lamp = LampId::from_number(r.u8()?)?;
            if (seen_ranked & lamp.bit()) != 0 {
                return Err(CertError::InvalidLampBitmap);
            }
            seen_ranked |= lamp.bit();
            *slot = lamp;
        }
        if seen_ranked != ALL_LAMPS_MASK || ranked_chains[0] != winning_lamp {
            return Err(CertError::InvalidLampBitmap);
        }

        let entropy = DualHash::from_bytes(&r.array::<DUAL_HASH_BYTES>()?)?;
        let revealed_mask = r.u8()?;
        let withheld_mask = r.u8()?;
        r.finish()?;

        if (revealed_mask & withheld_mask) != 0
            || (revealed_mask | withheld_mask) != ALL_LAMPS_MASK
            || revealed_mask == 0
        {
            return Err(CertError::InvalidLampBitmap);
        }

        let withheld_lamps: Vec<LampId> = LampId::ALL
            .iter()
            .copied()
            .filter(|l| (withheld_mask & l.bit()) != 0)
            .collect();
        let had_withheld_reveals = !withheld_lamps.is_empty();

        Ok(Self {
            alg_suite,
            draw_epoch,
            target_hash,
            winning_lamp,
            ranked_chains,
            entropy,
            revealed_mask,
            withheld_mask,
            withheld_lamps,
            had_withheld_reveals,
        })
    }
}

/// Stateful 7-lamp commit-reveal coordinator for choosing the principal outside-print chain.
///
/// Bound to a specific `draw_epoch` and `target_hash` (e.g., certificate `body_hash` or Demiurge
/// pair hash) so contributions cannot be replayed across draws.
#[derive(Clone, Debug)]
pub struct OutsidePrintDraw {
    alg_suite: AlgSuiteId,
    draw_epoch: u64,
    target_hash: DualHash,
    commits: BTreeMap<LampId, LampCommitment>,
    reveals: BTreeMap<LampId, [u8; 32]>,
}

impl OutsidePrintDraw {
    pub fn new(alg_suite: AlgSuiteId, draw_epoch: u64, target_hash: DualHash) -> Self {
        Self {
            alg_suite,
            draw_epoch,
            target_hash,
            commits: BTreeMap::new(),
            reveals: BTreeMap::new(),
        }
    }

    pub fn draw_epoch(&self) -> u64 {
        self.draw_epoch
    }

    pub fn target_hash(&self) -> DualHash {
        self.target_hash
    }

    pub fn commit_count(&self) -> usize {
        self.commits.len()
    }

    pub fn reveal_count(&self) -> usize {
        self.reveals.len()
    }

    pub fn commit_phase_complete(&self) -> bool {
        self.commits.len() == LAMP_COUNT
    }

    /// Records a commitment from one of the 7 lamps.
    pub fn submit_commit(&mut self, commit: LampCommitment) -> Result<(), CertError> {
        if commit.draw_epoch != self.draw_epoch {
            return Err(CertError::WrongDrawEpoch {
                expected: self.draw_epoch,
                actual: commit.draw_epoch,
            });
        }
        if self.commits.contains_key(&commit.lamp) {
            return Err(CertError::DuplicateCommitment(commit.lamp.number()));
        }
        self.commits.insert(commit.lamp, commit);
        Ok(())
    }

    /// Records and strictly verifies a reveal against its lamp's commitment.
    pub fn submit_reveal(&mut self, reveal: LampReveal) -> Result<(), CertError> {
        if reveal.draw_epoch != self.draw_epoch {
            return Err(CertError::WrongDrawEpoch {
                expected: self.draw_epoch,
                actual: reveal.draw_epoch,
            });
        }
        let commit = self
            .commits
            .get(&reveal.lamp)
            .ok_or(CertError::MissingCommitment(reveal.lamp.number()))?;
        if self.reveals.contains_key(&reveal.lamp) {
            return Err(CertError::DuplicateReveal(reveal.lamp.number()));
        }
        if !reveal.verify(commit) {
            return Err(CertError::CommitmentMismatch(reveal.lamp.number()));
        }
        self.reveals.insert(reveal.lamp, reveal.contribution);
        Ok(())
    }

    /// Finalizes the draw after all 7 lamps have committed.
    ///
    /// Withheld reveals are explicitly recorded in `withheld_lamps` and `withheld_mask` while
    /// still producing a deterministic pick from all valid reveals.
    pub fn finalize(&self) -> Result<DrawOutcome, CertError> {
        if self.commits.len() != LAMP_COUNT {
            return Err(CertError::IncompleteCommitments {
                count: self.commits.len(),
            });
        }
        if self.reveals.is_empty() {
            return Err(CertError::NoRevealsSubmitted);
        }

        let mut revealed_mask = 0u8;
        let mut withheld_mask = 0u8;
        let mut withheld_lamps = Vec::new();
        let mut parts: Vec<Vec<u8>> = Vec::with_capacity(5 + self.reveals.len() * 2);

        parts.push(self.alg_suite.as_bytes().to_vec());
        parts.push(self.draw_epoch.to_be_bytes().to_vec());
        parts.push(self.target_hash.to_bytes().to_vec());

        for lamp in LampId::ALL {
            if self.reveals.contains_key(&lamp) {
                revealed_mask |= lamp.bit();
            } else {
                withheld_mask |= lamp.bit();
                withheld_lamps.push(lamp);
            }
        }
        parts.push(vec![revealed_mask, withheld_mask]);

        // BTreeMap iterates in canonical ascending LampId order regardless of reveal arrival order.
        for (lamp, contrib) in &self.reveals {
            parts.push(vec![lamp.number()]);
            parts.push(contrib.to_vec());
        }

        let part_refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        let entropy = DualHash::hash_parts(DRAW_DOMAIN, &part_refs);

        let mixed = u64::from_be_bytes([
            entropy.sha256[0],
            entropy.sha256[1],
            entropy.sha256[2],
            entropy.sha256[3],
            entropy.sha256[4],
            entropy.sha256[5],
            entropy.sha256[6],
            entropy.sha256[7],
        ]) ^ u64::from_be_bytes([
            entropy.sha3_256[0],
            entropy.sha3_256[1],
            entropy.sha3_256[2],
            entropy.sha3_256[3],
            entropy.sha3_256[4],
            entropy.sha3_256[5],
            entropy.sha3_256[6],
            entropy.sha3_256[7],
        ]);
        let winner_idx = (mixed % (LAMP_COUNT as u64)) as usize;
        let winning_lamp = LampId::ALL[winner_idx];

        let mut ranked_chains = [LampId::Btc; LAMP_COUNT];
        for (i, slot) in ranked_chains.iter_mut().enumerate() {
            *slot = LampId::ALL[(winner_idx + i) % LAMP_COUNT];
        }

        let had_withheld_reveals = !withheld_lamps.is_empty();
        Ok(DrawOutcome {
            alg_suite: self.alg_suite,
            draw_epoch: self.draw_epoch,
            target_hash: self.target_hash,
            winning_lamp,
            ranked_chains,
            entropy,
            revealed_mask,
            withheld_mask,
            withheld_lamps,
            had_withheld_reveals,
        })
    }
}

// יְהֹוָה יִרְאֶה
