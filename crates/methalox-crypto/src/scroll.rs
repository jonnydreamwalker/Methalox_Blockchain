// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! The scroll lock's secret side (feature "scroll"): the 6-of-7 lamp release key made as a sum of
//! seven Shamir dealings over GF(256) with hash commitments published up front, the witness halves
//! (Enoch and Elijah), ML-KEM-1024 capsules that carry a lamp's piece to one witness, and the
//! domain-separated KDF that combines the lamp key with both halves.
//!
//! Every secret (dealer secrets, shares, pieces, witness halves, ML-KEM-1024 seeds, shared keys)
//! stays inside this module behind opaque handles. What leaves is public: commitments, capsules
//! (ciphertext), and, only after a scroll is opened, the opening reveal.
//!
//! Honest limits (spec 7.2): hash commitments do not prove that a dealer's shares fit one
//! polynomial (no verifiable secret sharing); inconsistency is detected by reconstructing from two
//! different 6-lamp subsets when all 7 pieces are present. The ceremony here runs all seven
//! dealers in one process (SIMULATED); the pairwise ML-KEM-1024 channels between operators are
//! not built yet. Standard threshold methods (Pedersen, FROST) rely on math a quantum computer
//! breaks; nothing here uses them.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use methalox_env::InjectedRng;
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem1024, TryKeyInit};
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

/// AlgSuiteId carried by every capsule: ML-KEM-1024 + HKDF-SHA256 + XChaCha20-Poly1305 + SHA-256.
pub const SCROLL_ALG_SUITE: u16 = 0x0001;
/// The seven lamps (BTC, ETH, XRP, NEAR, HBAR, ALGO, IOTA), numbered 1..=7.
pub const LAMP_COUNT: usize = 7;
/// Any 6 lamp pieces rebuild the release key.
pub const OPEN_THRESHOLD: usize = 6;
/// Bytes of one lamp piece: one 32-byte share from each of the 7 dealings.
pub const PIECE_LEN: usize = LAMP_COUNT * 32;
/// ML-KEM-1024 encapsulation key and ciphertext lengths.
pub const MLKEM1024_EK_LEN: usize = 1568;
pub const MLKEM1024_CT_LEN: usize = 1568;
const MAGIC: &[u8; 8] = b"MLXSCAP1";
/// Header: magic, alg suite, record id, record hash, position, session, lamp, share, witness.
pub const CAPSULE_HEADER_LEN: usize = 8 + 2 + 32 + 32 + 8 + 16 + 3;
/// Fixed capsule length: header, ML-KEM-1024 ciphertext, 24-byte nonce, piece plus 16-byte tag.
pub const CAPSULE_LEN: usize = CAPSULE_HEADER_LEN + MLKEM1024_CT_LEN + 24 + PIECE_LEN + 16;

/// Errors. Every failure is a refusal; nothing is partially opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScrollError {
    Malformed(&'static str),
    WrongRecord,
    WrongLamp,
    WrongWitness,
    AuthenticationFailed,
    ShareCommitmentMismatch {
        dealer: u8,
        lamp: u8,
    },
    DealerCommitmentMismatch {
        dealer: u8,
    },
    InconsistentDealing {
        dealer: u8,
    },
    DuplicateLamp(u8),
    InsufficientPieces {
        valid: usize,
        required: usize,
    },
    HalfCommitmentMismatch(Witness),
    BadKey,
    /// A piece or reveal from another deal epoch.
    EpochMismatch {
        expected: u32,
        got: u32,
    },
    /// A lamp that is not part of this epoch's deal (for example a retired lamp).
    LampNotInDeal(u8),
    /// A re-deal the founder has not decided ([OPEN]); refused instead of guessed.
    RedealNotDecided(&'static str),
}

impl std::fmt::Display for ScrollError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ScrollError {}

/// Enoch and Elijah, the two witnesses (people, never AI). Each holds one half of the unlock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Witness {
    /// Enoch: witness 1.
    Enoch = 1,
    /// Elijah: witness 2.
    Elijah = 2,
}

impl Witness {
    pub fn from_u8(b: u8) -> Option<Witness> {
        match b {
            1 => Some(Witness::Enoch),
            2 => Some(Witness::Elijah),
            _ => None,
        }
    }
}

/// What a scroll is bound to: the Demiurge id, its record hash, its position and the session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrollBinding {
    pub record_id: [u8; 32],
    pub record_hash: [u8; 32],
    pub position: u64,
    pub session: [u8; 16],
}

impl ScrollBinding {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(88);
        v.extend_from_slice(&self.record_id);
        v.extend_from_slice(&self.record_hash);
        v.extend_from_slice(&self.position.to_be_bytes());
        v.extend_from_slice(&self.session);
        v
    }
}

/// Domain-separated SHA-256: tag and every part are length-prefixed (u64 big endian).
pub fn scroll_hash(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"METHALOX/SCROLL/V1/");
    h.update((tag.len() as u64).to_be_bytes());
    h.update(tag.as_bytes());
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}

// ---------------------------------------------------------------- GF(256), constant time
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        p ^= a & 0u8.wrapping_sub(b & 1);
        let carry = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1B & carry);
        b >>= 1;
    }
    p
}

fn gf_inv(a: u8) -> u8 {
    // a^254 (a != 0 for every use here: lamp numbers 1..=7 and their differences).
    let mut r = 1u8;
    let mut base = a;
    let mut e = 254u8;
    while e > 0 {
        if e & 1 == 1 {
            r = gf_mul(r, base);
        }
        base = gf_mul(base, base);
        e >>= 1;
    }
    r
}

/// Lagrange basis at x = 0 for the lamp numbers xs.
fn lagrange_at_zero(xs: &[u8]) -> Vec<u8> {
    xs.iter()
        .enumerate()
        .map(|(j, &xj)| {
            let (mut num, mut den) = (1u8, 1u8);
            for (m, &xm) in xs.iter().enumerate() {
                if m != j {
                    num = gf_mul(num, xm);
                    den = gf_mul(den, xm ^ xj);
                }
            }
            gf_mul(num, gf_inv(den))
        })
        .collect()
}

fn combine(xs: &[u8], ys: &[&[u8; 32]]) -> Zeroizing<[u8; 32]> {
    let basis = lagrange_at_zero(xs);
    let mut out = Zeroizing::new([0u8; 32]);
    for (b, y) in basis.iter().zip(ys) {
        for i in 0..32 {
            out[i] ^= gf_mul(y[i], *b);
        }
    }
    out
}

/// Evaluate the sharing polynomial s + c_1 x + ... + c_(t-1) x^(t-1) at lamp number x, bytewise
/// over GF(256) (Horner). coeffs has t - 1 entries.
fn eval_share(s: &[u8; 32], coeffs: &[[u8; 32]], x: u8) -> [u8; 32] {
    let mut y = [0u8; 32];
    for i in 0..32 {
        let mut acc = 0u8;
        for c in coeffs.iter().rev() {
            acc = gf_mul(acc, x) ^ c[i];
        }
        y[i] = gf_mul(acc, x) ^ s[i];
    }
    y
}

/// Re-deals for a changed lamp set (spec 6.7 point 5): n lamps, threshold t, epoch bound in.
pub mod epoch;

// ---------------------------------------------------------------- the ceremony (Plan A)
/// Public commitments published before the record fills: dealer[i] = H(s_i), shares[i][j] = H(share of dealer i+1 for lamp j+1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DealingCommitments {
    pub dealer: [[u8; 32]; LAMP_COUNT],
    pub shares: [[[u8; 32]; LAMP_COUNT]; LAMP_COUNT],
}

fn dealer_commit(b: &ScrollBinding, dealer: u8, s: &[u8; 32]) -> [u8; 32] {
    scroll_hash("dealer-secret", &[&b.to_bytes(), &[dealer], s])
}
fn share_commit(b: &ScrollBinding, dealer: u8, lamp: u8, y: &[u8; 32]) -> [u8; 32] {
    scroll_hash("share", &[&b.to_bytes(), &[dealer, lamp], y])
}

/// Opaque: one lamp's piece of the release key (the 7 shares it received, one per dealing).
pub struct LampPiece {
    lamp: u8,
    shares: Zeroizing<[[u8; 32]; LAMP_COUNT]>,
}

impl std::fmt::Debug for LampPiece {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LampPiece(lamp {}, <redacted>)", self.lamp)
    }
}

impl LampPiece {
    pub fn lamp(&self) -> u8 {
        self.lamp
    }
}

/// SIMULATED ceremony: all seven operators deal in this process. Operator i picks s_i from the
/// injected randomness and Shamir-shares it 6-of-7; lamp j's piece is the 7 shares addressed to it.
/// The release key K_rel = s_1 ^ ... ^ s_7 is never formed here.
pub fn simulated_ceremony(binding: &ScrollBinding) -> (Vec<LampPiece>, DealingCommitments) {
    let mut pieces: Vec<LampPiece> = (1..=LAMP_COUNT as u8)
        .map(|l| LampPiece {
            lamp: l,
            shares: Zeroizing::new([[0u8; 32]; LAMP_COUNT]),
        })
        .collect();
    let mut com = DealingCommitments {
        dealer: [[0; 32]; LAMP_COUNT],
        shares: [[[0; 32]; LAMP_COUNT]; LAMP_COUNT],
    };
    for d in 0..LAMP_COUNT {
        let mut s = Zeroizing::new([0u8; 32]);
        InjectedRng.fill_bytes(&mut s[..]);
        let mut coeffs = Zeroizing::new([[0u8; 32]; OPEN_THRESHOLD - 1]);
        for c in coeffs.iter_mut() {
            InjectedRng.fill_bytes(c);
        }
        com.dealer[d] = dealer_commit(binding, d as u8 + 1, &s);
        for (j, piece) in pieces.iter_mut().enumerate() {
            let x = j as u8 + 1;
            let mut y = eval_share(&s, &coeffs[..], x);
            com.shares[d][j] = share_commit(binding, d as u8 + 1, x, &y);
            piece.shares[d] = y;
            y.zeroize();
        }
    }
    (pieces, com)
}

// ---------------------------------------------------------------- witness halves
/// Opaque: a witness's random 32-byte half (r_E or r_L), made on the witness's own device.
pub struct WitnessHalf {
    witness: Witness,
    r: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for WitnessHalf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WitnessHalf({:?}, <redacted>)", self.witness)
    }
}

/// A half after the witness chose to reveal it at opening. Public from then on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevealedHalf {
    pub witness: Witness,
    pub r: [u8; 32],
}

/// The fingerprint a witness publishes at seal time: c = H("half", binding, witness, r).
pub fn half_commitment(binding: &ScrollBinding, witness: Witness, r: &[u8; 32]) -> [u8; 32] {
    scroll_hash("witness-half", &[&binding.to_bytes(), &[witness as u8], r])
}

impl WitnessHalf {
    pub fn generate(witness: Witness) -> Self {
        let mut r = Zeroizing::new([0u8; 32]);
        InjectedRng.fill_bytes(&mut r[..]);
        WitnessHalf { witness, r }
    }
    pub fn witness(&self) -> Witness {
        self.witness
    }
    pub fn commitment(&self, binding: &ScrollBinding) -> [u8; 32] {
        half_commitment(binding, self.witness, &self.r)
    }
    /// Reveal the half (an explicit act of the witness at opening).
    pub fn reveal(&self) -> RevealedHalf {
        RevealedHalf {
            witness: self.witness,
            r: *self.r,
        }
    }
}

// ---------------------------------------------------------------- ML-KEM-1024 witness keys
/// Opaque ML-KEM-1024 witness secret (64-byte seed). No accessor for the bytes.
pub struct WitnessKemSecret {
    seed: Zeroizing<[u8; 64]>,
}

impl std::fmt::Debug for WitnessKemSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WitnessKemSecret(<redacted>)")
    }
}

impl WitnessKemSecret {
    /// New key from the injected randomness; returns the secret and the 1568-byte public key.
    pub fn generate() -> (Self, Vec<u8>) {
        let mut seed = Zeroizing::new([0u8; 64]);
        InjectedRng.fill_bytes(&mut seed[..]);
        let s = WitnessKemSecret { seed };
        let ek = s.public_key();
        (s, ek)
    }
    fn dk(&self) -> DecapsulationKey<MlKem1024> {
        DecapsulationKey::<MlKem1024>::from_seed(ml_kem::Seed::from(*self.seed))
    }
    pub fn public_key(&self) -> Vec<u8> {
        self.dk().encapsulation_key().to_bytes().as_slice().to_vec()
    }

    /// Open a capsule addressed to this witness. Checks, in order: strict decoding, binding to
    /// this record, lamp and witness, ML-KEM-1024 decapsulation plus AEAD (any flipped bit fails),
    /// then every share against the commitments published up front.
    pub fn open_capsule(
        &self,
        witness: Witness,
        capsule: &[u8],
        binding: &ScrollBinding,
        lamp: u8,
        carrier_pad: &[u8; 32],
        commitments: &DealingCommitments,
    ) -> Result<LampPiece, ScrollError> {
        let v = decode_capsule(capsule)?;
        if v.record_id != binding.record_id
            || v.record_hash != binding.record_hash
            || v.position != binding.position
            || v.session != binding.session
        {
            return Err(ScrollError::WrongRecord);
        }
        if v.lamp != lamp || v.share != lamp {
            return Err(ScrollError::WrongLamp);
        }
        if v.witness != witness {
            return Err(ScrollError::WrongWitness);
        }
        let ct = ml_kem::Ciphertext::<MlKem1024>::try_from(v.kem_ct)
            .map_err(|_| ScrollError::Malformed("ciphertext length"))?;
        let ss = self.dk().decapsulate(&ct);
        let key = capsule_key(ss.as_slice(), carrier_pad, &capsule[..CAPSULE_HEADER_LEN])?;
        let aad = &capsule[..CAPSULE_HEADER_LEN + MLKEM1024_CT_LEN + 24];
        let cipher =
            XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| ScrollError::BadKey)?;
        let pt = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(v.nonce),
                    Payload {
                        msg: v.ciphertext,
                        aad,
                    },
                )
                .map_err(|_| ScrollError::AuthenticationFailed)?,
        );
        let mut shares = Zeroizing::new([[0u8; 32]; LAMP_COUNT]);
        for d in 0..LAMP_COUNT {
            shares[d].copy_from_slice(&pt[d * 32..d * 32 + 32]);
            if share_commit(binding, d as u8 + 1, lamp, &shares[d])
                != commitments.shares[d][lamp as usize - 1]
            {
                return Err(ScrollError::ShareCommitmentMismatch {
                    dealer: d as u8 + 1,
                    lamp,
                });
            }
        }
        Ok(LampPiece { lamp, shares })
    }
}

fn capsule_key(
    ss: &[u8],
    pad: &[u8; 32],
    header: &[u8],
) -> Result<Zeroizing<[u8; 32]>, ScrollError> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(ss);
    ikm.extend_from_slice(pad);
    let hk = Hkdf::<Sha256>::new(Some(b"METHALOX_SCROLL_CAPSULE_SALT_V1"), &ikm);
    let mut info = b"METHALOX_SCROLL_CAPSULE_KEY_V1".to_vec();
    info.extend_from_slice(header);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut out[..])
        .map_err(|_| ScrollError::BadKey)?;
    Ok(out)
}

/// Public view of a strictly decoded capsule (no secrets).
#[derive(Debug, PartialEq, Eq)]
pub struct CapsuleView<'a> {
    pub alg_suite: u16,
    pub record_id: [u8; 32],
    pub record_hash: [u8; 32],
    pub position: u64,
    pub session: [u8; 16],
    pub lamp: u8,
    pub share: u8,
    pub witness: Witness,
    pub kem_ct: &'a [u8],
    pub nonce: &'a [u8],
    pub ciphertext: &'a [u8],
}

/// Strict, canonical decoding: exact length, magic, suite, lamp 1..=7, share = lamp, witness 1 or 2.
pub fn decode_capsule(b: &[u8]) -> Result<CapsuleView<'_>, ScrollError> {
    if b.len() != CAPSULE_LEN {
        return Err(ScrollError::Malformed("capsule length"));
    }
    if &b[..8] != MAGIC {
        return Err(ScrollError::Malformed("capsule magic"));
    }
    let alg_suite = u16::from_be_bytes([b[8], b[9]]);
    if alg_suite != SCROLL_ALG_SUITE {
        return Err(ScrollError::Malformed("unknown AlgSuiteId"));
    }
    let a32 = |o: usize| -> [u8; 32] { b[o..o + 32].try_into().expect("32") };
    let mut position = [0u8; 8];
    position.copy_from_slice(&b[74..82]);
    let mut session = [0u8; 16];
    session.copy_from_slice(&b[82..98]);
    let (lamp, share) = (b[98], b[99]);
    if !(1..=LAMP_COUNT as u8).contains(&lamp) || share != lamp {
        return Err(ScrollError::Malformed("lamp or share number"));
    }
    let witness = Witness::from_u8(b[100]).ok_or(ScrollError::Malformed("witness"))?;
    let o = CAPSULE_HEADER_LEN;
    Ok(CapsuleView {
        alg_suite,
        record_id: a32(10),
        record_hash: a32(42),
        position: u64::from_be_bytes(position),
        session,
        lamp,
        share,
        witness,
        kem_ct: &b[o..o + MLKEM1024_CT_LEN],
        nonce: &b[o + MLKEM1024_CT_LEN..o + MLKEM1024_CT_LEN + 24],
        ciphertext: &b[o + MLKEM1024_CT_LEN + 24..],
    })
}

/// Seal a lamp's piece to one witness's ML-KEM-1024 public key. Randomness (encapsulation and
/// nonce) comes from the injected source, so tests and golden vectors are repeatable.
pub fn seal_capsule(
    piece: &LampPiece,
    witness: Witness,
    witness_public_key: &[u8],
    binding: &ScrollBinding,
    carrier_pad: &[u8; 32],
) -> Result<Vec<u8>, ScrollError> {
    let ek = EncapsulationKey::<MlKem1024>::new_from_slice(witness_public_key)
        .map_err(|_| ScrollError::BadKey)?;
    let mut m = Zeroizing::new([0u8; 32]);
    InjectedRng.fill_bytes(&mut m[..]);
    let (ct, ss) = ek.encapsulate_deterministic(&ml_kem::B32::from(*m));
    let mut out = Vec::with_capacity(CAPSULE_LEN);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&SCROLL_ALG_SUITE.to_be_bytes());
    out.extend_from_slice(&binding.to_bytes());
    out.extend_from_slice(&[piece.lamp, piece.lamp, witness as u8]);
    let key = capsule_key(ss.as_slice(), carrier_pad, &out)?;
    out.extend_from_slice(ct.as_slice());
    let mut nonce = [0u8; 24];
    InjectedRng.fill_bytes(&mut nonce);
    out.extend_from_slice(&nonce);
    let mut pt = Zeroizing::new(Vec::with_capacity(PIECE_LEN));
    for s in piece.shares.iter() {
        pt.extend_from_slice(s);
    }
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| ScrollError::BadKey)?;
    let ctext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &pt,
                aad: &out,
            },
        )
        .map_err(|_| ScrollError::BadKey)?;
    out.extend_from_slice(&ctext);
    debug_assert_eq!(out.len(), CAPSULE_LEN);
    Ok(out)
}

// ---------------------------------------------------------------- opening
/// Published by the witnesses after opening: the seven dealer secrets and both halves. All
/// public from then on (each sharing is used for one Demiurge only, spec 7.2 item 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpeningReveal {
    pub binding: ScrollBinding,
    pub dealer_secrets: [[u8; 32]; LAMP_COUNT],
    pub enoch: RevealedHalf,
    pub elijah: RevealedHalf,
}

/// The render seeds the opened scroll yields (the scroll's contents).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrollSeeds {
    /// Seed for the left half of the face image: H(binding, K_rel, r_E).
    pub left: [u8; 32],
    /// Seed for the right half: H(binding, K_rel, r_L).
    pub right: [u8; 32],
    /// Seed for the revealed sound: HKDF(K_rel || r_E || r_L, binding), needs all three.
    pub sound: [u8; 32],
}

/// Lock 1 plus lock 2: rebuild K_rel from at least 6 verified lamp pieces and combine it with both
/// revealed halves (each checked against the fingerprint its witness published at seal time).
pub fn open_scroll(
    binding: &ScrollBinding,
    pieces: &[LampPiece],
    commitments: &DealingCommitments,
    enoch: &RevealedHalf,
    elijah: &RevealedHalf,
    enoch_commitment: &[u8; 32],
    elijah_commitment: &[u8; 32],
) -> Result<OpeningReveal, ScrollError> {
    let mut seen = [false; LAMP_COUNT + 1];
    for p in pieces {
        if p.lamp == 0 || p.lamp as usize > LAMP_COUNT {
            return Err(ScrollError::WrongLamp);
        }
        if seen[p.lamp as usize] {
            return Err(ScrollError::DuplicateLamp(p.lamp));
        }
        seen[p.lamp as usize] = true;
    }
    if pieces.len() < OPEN_THRESHOLD {
        return Err(ScrollError::InsufficientPieces {
            valid: pieces.len(),
            required: OPEN_THRESHOLD,
        });
    }
    check_halves(binding, enoch, elijah, enoch_commitment, elijah_commitment)?;
    let mut secrets = [[0u8; 32]; LAMP_COUNT];
    let first: Vec<&LampPiece> = pieces.iter().take(OPEN_THRESHOLD).collect();
    let last: Vec<&LampPiece> = pieces.iter().rev().take(OPEN_THRESHOLD).collect();
    for d in 0..LAMP_COUNT {
        let rebuild = |set: &[&LampPiece]| {
            let xs: Vec<u8> = set.iter().map(|p| p.lamp).collect();
            let ys: Vec<&[u8; 32]> = set.iter().map(|p| &p.shares[d]).collect();
            combine(&xs, &ys)
        };
        let s = rebuild(&first);
        if pieces.len() > OPEN_THRESHOLD && *rebuild(&last) != *s {
            return Err(ScrollError::InconsistentDealing {
                dealer: d as u8 + 1,
            });
        }
        if dealer_commit(binding, d as u8 + 1, &s) != commitments.dealer[d] {
            return Err(ScrollError::DealerCommitmentMismatch {
                dealer: d as u8 + 1,
            });
        }
        secrets[d] = *s;
    }
    Ok(OpeningReveal {
        binding: binding.clone(),
        dealer_secrets: secrets,
        enoch: enoch.clone(),
        elijah: elijah.clone(),
    })
}

fn check_halves(
    binding: &ScrollBinding,
    enoch: &RevealedHalf,
    elijah: &RevealedHalf,
    ce: &[u8; 32],
    cl: &[u8; 32],
) -> Result<(), ScrollError> {
    if enoch.witness != Witness::Enoch || half_commitment(binding, Witness::Enoch, &enoch.r) != *ce
    {
        return Err(ScrollError::HalfCommitmentMismatch(Witness::Enoch));
    }
    if elijah.witness != Witness::Elijah
        || half_commitment(binding, Witness::Elijah, &elijah.r) != *cl
    {
        return Err(ScrollError::HalfCommitmentMismatch(Witness::Elijah));
    }
    Ok(())
}

/// Anyone can check a published reveal against the commitments from seal time and derive the
/// seeds. Uses only public data.
pub fn verify_opening(
    reveal: &OpeningReveal,
    commitments: &DealingCommitments,
    enoch_commitment: &[u8; 32],
    elijah_commitment: &[u8; 32],
) -> Result<ScrollSeeds, ScrollError> {
    let b = &reveal.binding;
    check_halves(
        b,
        &reveal.enoch,
        &reveal.elijah,
        enoch_commitment,
        elijah_commitment,
    )?;
    let mut k_rel = Zeroizing::new([0u8; 32]);
    for d in 0..LAMP_COUNT {
        if dealer_commit(b, d as u8 + 1, &reveal.dealer_secrets[d]) != commitments.dealer[d] {
            return Err(ScrollError::DealerCommitmentMismatch {
                dealer: d as u8 + 1,
            });
        }
        for i in 0..32 {
            k_rel[i] ^= reveal.dealer_secrets[d][i];
        }
    }
    derive_seeds(&b.to_bytes(), &k_rel, &reveal.enoch.r, &reveal.elijah.r)
}

/// The scroll's render seeds from K_rel and both halves (shared by every deal epoch).
fn derive_seeds(
    bb: &[u8],
    k_rel: &[u8; 32],
    r_e: &[u8; 32],
    r_l: &[u8; 32],
) -> Result<ScrollSeeds, ScrollError> {
    let left = scroll_hash("face-left", &[bb, &k_rel[..], r_e]);
    let right = scroll_hash("face-right", &[bb, &k_rel[..], r_l]);
    let mut ikm = Zeroizing::new(Vec::with_capacity(96));
    ikm.extend_from_slice(&k_rel[..]);
    ikm.extend_from_slice(r_e);
    ikm.extend_from_slice(r_l);
    let hk = Hkdf::<Sha256>::new(Some(b"METHALOX_SCROLL_KEY_SALT_V1"), &ikm);
    let mut info = b"METHALOX_SCROLL_KEY_V1/sound".to_vec();
    info.extend_from_slice(bb);
    let mut sound = [0u8; 32];
    hk.expand(&info, &mut sound)
        .map_err(|_| ScrollError::BadKey)?;
    Ok(ScrollSeeds { left, right, sound })
}

#[cfg(test)]
mod tests {
    use super::*;
    use methalox_env::{with_entropy, SeededEntropy};

    #[test]
    fn gf_inverse_is_correct() {
        for a in 1..=255u8 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1);
        }
    }

    #[test]
    fn capsule_roundtrip_and_wrong_key() {
        with_entropy(SeededEntropy::new(1), || {
            let b = ScrollBinding {
                record_id: [1; 32],
                record_hash: [2; 32],
                position: 3,
                session: [4; 16],
            };
            let (pieces, com) = simulated_ceremony(&b);
            let (sk, pk) = WitnessKemSecret::generate();
            let (other, _) = WitnessKemSecret::generate();
            let pad = [9u8; 32];
            let cap = seal_capsule(&pieces[0], Witness::Enoch, &pk, &b, &pad).unwrap();
            assert_eq!(cap.len(), CAPSULE_LEN);
            assert!(sk
                .open_capsule(Witness::Enoch, &cap, &b, 1, &pad, &com)
                .is_ok());
            assert_eq!(
                other
                    .open_capsule(Witness::Enoch, &cap, &b, 1, &pad, &com)
                    .unwrap_err(),
                ScrollError::AuthenticationFailed
            );
            assert!(sk
                .open_capsule(Witness::Enoch, &cap, &b, 1, &[8u8; 32], &com)
                .is_err());
        });
    }
}

// יְהֹוָה יִרְאֶה
