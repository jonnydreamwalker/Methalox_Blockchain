// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Scroll deals for any lamp set: n lamps, threshold t, and a deal epoch (spec 6.7 point 5,
//! DECIDED Dec 13 2026).
//!
//! - Epoch 0 is the normal 6-of-7 deal over lamps 1..=7.
//! - When a lamp is retired, the next records are dealt fresh as 5-of-6 among the remaining six
//!   lamps (epoch + 1). When the replacement lamp joins, the next records are dealt fresh as
//!   6-of-7 again (epoch + 1). Nothing else is DECIDED: a second retirement during a gap, or any
//!   other lamp count, is refused here ([OPEN]); there is no pre-dealt backup set (spec 6.8,
//!   gating [OPEN]).
//! - A re-deal is a NEW dealing for the records sealed after it. It never re-shares an earlier
//!   record's release key, so an earlier record keeps its own deal and threshold.
//! - The epoch, the threshold and the exact lamp set are bound into every dealer and share
//!   commitment (tags "dealer-secret-v2" / "share-v2"), and opening checks every share against
//!   the commitments of its own epoch. So a share from another epoch, or from a retired lamp,
//!   cannot be combined with the new shares.
//! - Both witness halves are still required, exactly as for epoch 0.
//!
//! The epoch-0 functions in the parent module (simulated_ceremony, open_scroll, the capsules)
//! keep their V1 commitments and byte formats unchanged; golden vectors pin them. Carrying a
//! re-dealt piece in a capsule needs a capsule version with an epoch field and a variable piece
//! length; that is not built yet.

use super::{
    check_halves, combine, derive_seeds, eval_share, scroll_hash, RevealedHalf, ScrollBinding,
    ScrollError, ScrollSeeds,
};
use methalox_env::InjectedRng;
use rand::RngCore;
use zeroize::{Zeroize, Zeroizing};

/// The lamp set and threshold of one deal epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DealConfig {
    pub epoch: u32,
    /// Lamp numbers (GF(256) x-coordinates), distinct and non-zero, ascending.
    pub lamps: Vec<u8>,
    pub threshold: u8,
}

/// Normal deal: 7 lamps, any 6 open (DECIDED).
pub const NORMAL_LAMPS: usize = 7;
pub const NORMAL_THRESHOLD: u8 = 6;
/// Gap deal after one retirement: 6 lamps, any 5 open (DECIDED).
pub const GAP_LAMPS: usize = 6;
pub const GAP_THRESHOLD: u8 = 5;

impl DealConfig {
    /// Epoch 0: lamps 1..=7, 6-of-7.
    pub fn genesis() -> Self {
        DealConfig {
            epoch: 0,
            lamps: (1..=NORMAL_LAMPS as u8).collect(),
            threshold: NORMAL_THRESHOLD,
        }
    }

    /// Fresh 5-of-6 deal among the lamps that remain after retired is retired.
    pub fn after_retirement(&self, retired: u8) -> Result<Self, ScrollError> {
        if self.lamps.len() != NORMAL_LAMPS || self.threshold != NORMAL_THRESHOLD {
            return Err(ScrollError::RedealNotDecided(
                "a retirement while a lamp is already out (only 7 -> 6 is decided)",
            ));
        }
        if !self.lamps.contains(&retired) {
            return Err(ScrollError::LampNotInDeal(retired));
        }
        Ok(DealConfig {
            epoch: self.next_epoch()?,
            lamps: self
                .lamps
                .iter()
                .copied()
                .filter(|&l| l != retired)
                .collect(),
            threshold: GAP_THRESHOLD,
        })
    }

    /// Fresh 6-of-7 deal once the replacement lamp joins. The replacement takes a new lamp
    /// number, never the retired one, so no old share can ever line up with it.
    pub fn after_replacement(&self, new_lamp: u8, retired: &[u8]) -> Result<Self, ScrollError> {
        if self.lamps.len() != GAP_LAMPS || self.threshold != GAP_THRESHOLD {
            return Err(ScrollError::RedealNotDecided(
                "a replacement is only decided from the 5-of-6 gap deal",
            ));
        }
        if new_lamp == 0 || self.lamps.contains(&new_lamp) || retired.contains(&new_lamp) {
            return Err(ScrollError::WrongLamp);
        }
        let mut lamps = self.lamps.clone();
        lamps.push(new_lamp);
        lamps.sort_unstable();
        Ok(DealConfig {
            epoch: self.next_epoch()?,
            lamps,
            threshold: NORMAL_THRESHOLD,
        })
    }

    fn next_epoch(&self) -> Result<u32, ScrollError> {
        self.epoch
            .checked_add(1)
            .ok_or(ScrollError::Malformed("deal epoch overflow"))
    }

    fn validate(&self) -> Result<(), ScrollError> {
        let n = self.lamps.len();
        if n == 0 || self.threshold < 2 || self.threshold as usize > n {
            return Err(ScrollError::Malformed("deal threshold"));
        }
        if self.lamps.contains(&0) || self.lamps.windows(2).any(|w| w[0] >= w[1]) {
            return Err(ScrollError::Malformed("deal lamp set"));
        }
        Ok(())
    }

    /// Canonical bytes bound into every commitment: epoch, threshold, n, lamp numbers.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(6 + self.lamps.len());
        v.extend_from_slice(&self.epoch.to_be_bytes());
        v.push(self.threshold);
        v.push(self.lamps.len() as u8);
        v.extend_from_slice(&self.lamps);
        v
    }

    fn position_of(&self, lamp: u8) -> Option<usize> {
        self.lamps.iter().position(|&l| l == lamp)
    }
}

fn dealer_commit_v2(b: &ScrollBinding, c: &DealConfig, dealer: u8, s: &[u8; 32]) -> [u8; 32] {
    scroll_hash(
        "dealer-secret-v2",
        &[&b.to_bytes(), &c.to_bytes(), &[dealer], s],
    )
}

fn share_commit_v2(
    b: &ScrollBinding,
    c: &DealConfig,
    dealer: u8,
    lamp: u8,
    y: &[u8; 32],
) -> [u8; 32] {
    scroll_hash(
        "share-v2",
        &[&b.to_bytes(), &c.to_bytes(), &[dealer, lamp], y],
    )
}

/// Public commitments of one epoch's deal. dealer[i] and shares[i][j] are for the i-th and j-th
/// lamp of config.lamps (every lamp of the set deals once).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochCommitments {
    pub config: DealConfig,
    pub dealer: Vec<[u8; 32]>,
    pub shares: Vec<Vec<[u8; 32]>>,
}

/// Opaque: one lamp's piece in one epoch (one 32-byte share from each of the n dealings).
pub struct EpochPiece {
    epoch: u32,
    lamp: u8,
    shares: Zeroizing<Vec<[u8; 32]>>,
}

impl std::fmt::Debug for EpochPiece {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "EpochPiece(epoch {}, lamp {}, <redacted>)",
            self.epoch, self.lamp
        )
    }
}

impl EpochPiece {
    pub fn epoch(&self) -> u32 {
        self.epoch
    }
    pub fn lamp(&self) -> u8 {
        self.lamp
    }
}

/// SIMULATED deal for one epoch: every lamp of the set deals its own secret t-of-n in this
/// process. K_rel = XOR of the n dealer secrets is never formed here.
pub fn simulated_deal(
    binding: &ScrollBinding,
    config: &DealConfig,
) -> Result<(Vec<EpochPiece>, EpochCommitments), ScrollError> {
    config.validate()?;
    let n = config.lamps.len();
    let t = config.threshold as usize;
    let mut pieces: Vec<EpochPiece> = config
        .lamps
        .iter()
        .map(|&l| EpochPiece {
            epoch: config.epoch,
            lamp: l,
            shares: Zeroizing::new(vec![[0u8; 32]; n]),
        })
        .collect();
    let mut com = EpochCommitments {
        config: config.clone(),
        dealer: vec![[0; 32]; n],
        shares: vec![vec![[0; 32]; n]; n],
    };
    for (d, &dealer) in config.lamps.iter().enumerate() {
        let mut s = Zeroizing::new([0u8; 32]);
        InjectedRng.fill_bytes(&mut s[..]);
        let mut coeffs = Zeroizing::new(vec![[0u8; 32]; t - 1]);
        for c in coeffs.iter_mut() {
            InjectedRng.fill_bytes(c);
        }
        com.dealer[d] = dealer_commit_v2(binding, config, dealer, &s);
        for (j, piece) in pieces.iter_mut().enumerate() {
            let mut y = eval_share(&s, &coeffs[..], piece.lamp);
            com.shares[d][j] = share_commit_v2(binding, config, dealer, piece.lamp, &y);
            piece.shares[d] = y;
            y.zeroize();
        }
    }
    Ok((pieces, com))
}

/// Check one piece against the commitments of an epoch: same epoch, lamp in that epoch's set,
/// every share matching its published commitment.
pub fn verify_piece(
    binding: &ScrollBinding,
    piece: &EpochPiece,
    com: &EpochCommitments,
) -> Result<(), ScrollError> {
    if piece.epoch != com.config.epoch {
        return Err(ScrollError::EpochMismatch {
            expected: com.config.epoch,
            got: piece.epoch,
        });
    }
    let j = com
        .config
        .position_of(piece.lamp)
        .ok_or(ScrollError::LampNotInDeal(piece.lamp))?;
    if piece.shares.len() != com.config.lamps.len() {
        return Err(ScrollError::Malformed("piece share count"));
    }
    for (d, &dealer) in com.config.lamps.iter().enumerate() {
        if share_commit_v2(binding, &com.config, dealer, piece.lamp, &piece.shares[d])
            != com.shares[d][j]
        {
            return Err(ScrollError::ShareCommitmentMismatch {
                dealer,
                lamp: piece.lamp,
            });
        }
    }
    Ok(())
}

/// Published after an epoch scroll is opened: the n dealer secrets and both halves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochOpeningReveal {
    pub binding: ScrollBinding,
    pub config: DealConfig,
    pub dealer_secrets: Vec<[u8; 32]>,
    pub enoch: RevealedHalf,
    pub elijah: RevealedHalf,
}

/// Open an epoch scroll: at least t verified pieces of THIS epoch plus both witness halves.
pub fn open_scroll_epoch(
    binding: &ScrollBinding,
    pieces: &[EpochPiece],
    com: &EpochCommitments,
    enoch: &RevealedHalf,
    elijah: &RevealedHalf,
    enoch_commitment: &[u8; 32],
    elijah_commitment: &[u8; 32],
) -> Result<EpochOpeningReveal, ScrollError> {
    com.config.validate()?;
    let t = com.config.threshold as usize;
    let mut seen: Vec<u8> = Vec::with_capacity(pieces.len());
    for p in pieces {
        if seen.contains(&p.lamp) {
            return Err(ScrollError::DuplicateLamp(p.lamp));
        }
        seen.push(p.lamp);
        verify_piece(binding, p, com)?;
    }
    if pieces.len() < t {
        return Err(ScrollError::InsufficientPieces {
            valid: pieces.len(),
            required: t,
        });
    }
    check_halves(binding, enoch, elijah, enoch_commitment, elijah_commitment)?;
    let first: Vec<&EpochPiece> = pieces.iter().take(t).collect();
    let last: Vec<&EpochPiece> = pieces.iter().rev().take(t).collect();
    let mut secrets = vec![[0u8; 32]; com.config.lamps.len()];
    for (d, &dealer) in com.config.lamps.iter().enumerate() {
        let rebuild = |set: &[&EpochPiece]| {
            let xs: Vec<u8> = set.iter().map(|p| p.lamp).collect();
            let ys: Vec<&[u8; 32]> = set.iter().map(|p| &p.shares[d]).collect();
            combine(&xs, &ys)
        };
        let s = rebuild(&first);
        if pieces.len() > t && *rebuild(&last) != *s {
            return Err(ScrollError::InconsistentDealing { dealer });
        }
        if dealer_commit_v2(binding, &com.config, dealer, &s) != com.dealer[d] {
            return Err(ScrollError::DealerCommitmentMismatch { dealer });
        }
        secrets[d] = *s;
    }
    Ok(EpochOpeningReveal {
        binding: binding.clone(),
        config: com.config.clone(),
        dealer_secrets: secrets,
        enoch: enoch.clone(),
        elijah: elijah.clone(),
    })
}

/// Anyone can check a published epoch reveal and derive the seeds (public data only).
pub fn verify_opening_epoch(
    reveal: &EpochOpeningReveal,
    com: &EpochCommitments,
    enoch_commitment: &[u8; 32],
    elijah_commitment: &[u8; 32],
) -> Result<ScrollSeeds, ScrollError> {
    if reveal.config != com.config || reveal.dealer_secrets.len() != com.config.lamps.len() {
        return Err(ScrollError::EpochMismatch {
            expected: com.config.epoch,
            got: reveal.config.epoch,
        });
    }
    let b = &reveal.binding;
    check_halves(
        b,
        &reveal.enoch,
        &reveal.elijah,
        enoch_commitment,
        elijah_commitment,
    )?;
    let mut k_rel = Zeroizing::new([0u8; 32]);
    for (d, &dealer) in com.config.lamps.iter().enumerate() {
        if dealer_commit_v2(b, &com.config, dealer, &reveal.dealer_secrets[d]) != com.dealer[d] {
            return Err(ScrollError::DealerCommitmentMismatch { dealer });
        }
        for i in 0..32 {
            k_rel[i] ^= reveal.dealer_secrets[d][i];
        }
    }
    derive_seeds(&b.to_bytes(), &k_rel, &reveal.enoch.r, &reveal.elijah.r)
}

/// The threshold arithmetic alone, for bounded checks: does a set of lamps open a deal?
pub fn subset_opens(config: &DealConfig, present: &[u8]) -> bool {
    let mut distinct: Vec<u8> = present
        .iter()
        .copied()
        .filter(|l| config.lamps.contains(l))
        .collect();
    distinct.sort_unstable();
    distinct.dedup();
    distinct.len() >= config.threshold as usize
}

#[cfg(test)]
mod tests {
    use super::super::Witness;
    use super::super::WitnessHalf;
    use super::*;
    use methalox_env::{with_entropy, SeededEntropy};

    fn binding(n: u8) -> ScrollBinding {
        ScrollBinding {
            record_id: [n; 32],
            record_hash: [n ^ 0x55; 32],
            position: n as u64,
            session: [7; 16],
        }
    }

    struct Halves {
        e: RevealedHalf,
        l: RevealedHalf,
        ce: [u8; 32],
        cl: [u8; 32],
    }

    fn halves(b: &ScrollBinding) -> Halves {
        let e = WitnessHalf::generate(Witness::Enoch);
        let l = WitnessHalf::generate(Witness::Elijah);
        Halves {
            ce: e.commitment(b),
            cl: l.commitment(b),
            e: e.reveal(),
            l: l.reveal(),
        }
    }

    fn open(
        b: &ScrollBinding,
        pieces: &[EpochPiece],
        com: &EpochCommitments,
        h: &Halves,
    ) -> Result<EpochOpeningReveal, ScrollError> {
        open_scroll_epoch(b, pieces, com, &h.e, &h.l, &h.ce, &h.cl)
    }

    fn pick(all: &[EpochPiece], mask: u32) -> Vec<EpochPiece> {
        all.iter()
            .enumerate()
            .filter(|(i, _)| mask & (1 << i) != 0)
            .map(|(_, p)| EpochPiece {
                epoch: p.epoch,
                lamp: p.lamp,
                shares: p.shares.clone(),
            })
            .collect()
    }

    fn copy(p: &EpochPiece) -> EpochPiece {
        EpochPiece {
            epoch: p.epoch,
            lamp: p.lamp,
            shares: p.shares.clone(),
        }
    }

    #[test]
    fn genesis_deal_is_6_of_7() {
        with_entropy(SeededEntropy::new(11), || {
            let b = binding(1);
            let h = halves(&b);
            let (pieces, com) = simulated_deal(&b, &DealConfig::genesis()).unwrap();
            for mask in 0u32..128 {
                let r = open(&b, &pick(&pieces, mask), &com, &h);
                assert_eq!(r.is_ok(), mask.count_ones() >= 6, "mask {mask:07b}");
            }
        });
    }

    #[test]
    fn redeal_after_retirement_any_5_of_6_open_every_4_refused() {
        with_entropy(SeededEntropy::new(12), || {
            let b = binding(2);
            let h = halves(&b);
            let gap = DealConfig::genesis().after_retirement(3).unwrap();
            assert_eq!(gap.lamps, vec![1, 2, 4, 5, 6, 7]);
            assert_eq!((gap.epoch, gap.threshold), (1, 5));
            let (pieces, com) = simulated_deal(&b, &gap).unwrap();
            let (mut opened, mut refused) = (0, 0);
            for mask in 0u32..64 {
                let r = open(&b, &pick(&pieces, mask), &com, &h);
                if mask.count_ones() >= 5 {
                    let rev = r.unwrap();
                    assert!(verify_opening_epoch(&rev, &com, &h.ce, &h.cl).is_ok());
                    opened += 1;
                } else {
                    assert!(
                        matches!(r, Err(ScrollError::InsufficientPieces { .. })),
                        "mask {mask:06b}"
                    );
                    refused += 1;
                }
            }
            assert_eq!(opened, 7); // 6 five-subsets + the full set
            assert_eq!(refused, 57);
        });
    }

    #[test]
    fn old_epoch_shares_rejected() {
        with_entropy(SeededEntropy::new(13), || {
            let b = binding(3);
            let h = halves(&b);
            let g = DealConfig::genesis();
            let (old, _old_com) = simulated_deal(&b, &g).unwrap();
            let gap = g.after_retirement(7).unwrap();
            let (new, com) = simulated_deal(&b, &gap).unwrap();
            // an epoch-0 piece offered to the epoch-1 deal
            assert_eq!(
                verify_piece(&b, &old[0], &com),
                Err(ScrollError::EpochMismatch {
                    expected: 1,
                    got: 0
                })
            );
            // even relabelled as epoch 1 it is refused (wrong shape: 7 shares for a 6-lamp deal)
            let forged = EpochPiece {
                epoch: 1,
                lamp: old[0].lamp,
                shares: old[0].shares.clone(),
            };
            assert!(verify_piece(&b, &forged, &com).is_err());
            // a same-shape piece from another epoch-1 dealing does not match these commitments
            let (other_deal, _) = simulated_deal(&b, &gap).unwrap();
            assert!(matches!(
                verify_piece(&b, &other_deal[0], &com),
                Err(ScrollError::ShareCommitmentMismatch { .. })
            ));
            // 4 new pieces plus one old piece never open
            let mut mixed = pick(&new, 0b0000_1111);
            mixed.push(forged);
            assert!(open(&b, &mixed, &com, &h).is_err());
            let mut mixed = pick(&new, 0b0000_1111);
            mixed.push(copy(&other_deal[5]));
            assert!(open(&b, &mixed, &com, &h).is_err());
        });
    }

    #[test]
    fn retired_lamps_old_share_is_useless() {
        with_entropy(SeededEntropy::new(14), || {
            let b = binding(4);
            let h = halves(&b);
            let g = DealConfig::genesis();
            let (old, _) = simulated_deal(&b, &g).unwrap();
            let gap = g.after_retirement(5).unwrap();
            let (new, com) = simulated_deal(&b, &gap).unwrap();
            let retired_old = old.iter().find(|p| p.lamp == 5).unwrap();
            assert_eq!(
                verify_piece(
                    &b,
                    &EpochPiece {
                        epoch: 1,
                        ..copy(retired_old)
                    },
                    &com
                ),
                Err(ScrollError::LampNotInDeal(5))
            );
            let mut four_plus_retired = pick(&new, 0b0000_1111);
            four_plus_retired.push(copy(retired_old));
            assert!(open(&b, &four_plus_retired, &com, &h).is_err());
        });
    }

    #[test]
    fn back_to_6_of_7_after_replacement() {
        with_entropy(SeededEntropy::new(15), || {
            let b = binding(5);
            let h = halves(&b);
            let gap = DealConfig::genesis().after_retirement(2).unwrap();
            assert_eq!(gap.after_replacement(2, &[2]), Err(ScrollError::WrongLamp)); // never reuse the retired number
            let full = gap.after_replacement(8, &[2]).unwrap();
            assert_eq!(full.lamps, vec![1, 3, 4, 5, 6, 7, 8]);
            assert_eq!((full.epoch, full.threshold), (2, 6));
            let (pieces, com) = simulated_deal(&b, &full).unwrap();
            for mask in 0u32..128 {
                let r = open(&b, &pick(&pieces, mask), &com, &h);
                assert_eq!(r.is_ok(), mask.count_ones() >= 6, "mask {mask:07b}");
            }
            // gap-epoch pieces do not open the new deal
            let (gap_pieces, _) = simulated_deal(&b, &gap).unwrap();
            assert!(matches!(
                verify_piece(&b, &gap_pieces[0], &com),
                Err(ScrollError::EpochMismatch { .. })
            ));
        });
    }

    #[test]
    fn both_witness_halves_still_required() {
        with_entropy(SeededEntropy::new(16), || {
            let b = binding(6);
            let h = halves(&b);
            let gap = DealConfig::genesis().after_retirement(1).unwrap();
            let (pieces, com) = simulated_deal(&b, &gap).unwrap();
            let other = WitnessHalf::generate(Witness::Elijah).reveal();
            assert_eq!(
                open_scroll_epoch(&b, &pieces, &com, &h.e, &other, &h.ce, &h.cl).unwrap_err(),
                ScrollError::HalfCommitmentMismatch(Witness::Elijah)
            );
        });
    }

    #[test]
    fn undecided_redeals_are_refused() {
        let gap = DealConfig::genesis().after_retirement(4).unwrap();
        assert!(matches!(
            gap.after_retirement(1),
            Err(ScrollError::RedealNotDecided(_))
        ));
        assert!(matches!(
            DealConfig::genesis().after_replacement(8, &[]),
            Err(ScrollError::RedealNotDecided(_))
        ));
        assert_eq!(
            DealConfig::genesis().after_retirement(9),
            Err(ScrollError::LampNotInDeal(9))
        );
    }

    #[test]
    fn same_record_different_epochs_give_different_commitments() {
        with_entropy(SeededEntropy::new(17), || {
            let b = binding(7);
            let g = DealConfig::genesis();
            let gap = g.after_retirement(6).unwrap();
            // same randomness, different epoch/config: the commitments still differ
            let (_, c0) = with_entropy(SeededEntropy::new(99), || simulated_deal(&b, &g).unwrap());
            let (_, c1) =
                with_entropy(SeededEntropy::new(99), || simulated_deal(&b, &gap).unwrap());
            assert_ne!(c0.dealer[0], c1.dealer[0]);
        });
    }

    #[test]
    fn threshold_arithmetic_bounded_exhaustive() {
        // every subset of lamps 1..=8 against the three decided configs
        let g = DealConfig::genesis();
        let gap = g.after_retirement(3).unwrap();
        let full = gap.after_replacement(8, &[3]).unwrap();
        for mask in 0u32..256 {
            let present: Vec<u8> = (1..=8u8).filter(|l| mask & (1 << (l - 1)) != 0).collect();
            let count = |c: &DealConfig| present.iter().filter(|l| c.lamps.contains(l)).count();
            assert_eq!(subset_opens(&g, &present), count(&g) >= 6);
            assert_eq!(subset_opens(&gap, &present), count(&gap) >= 5);
            assert_eq!(subset_opens(&full, &present), count(&full) >= 6);
            assert!(!subset_opens(&gap, &[3]) || present.is_empty());
        }
    }
}

// יְהֹוָה יִרְאֶה
