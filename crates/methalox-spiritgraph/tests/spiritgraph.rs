// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Spiritgraph and scroll-lock tests: thresholds, witnesses, capsules, carriers, damage, noise
//! (SIMULATED white noise only), golden vectors and the SPEC-002 display rules.

use methalox_crypto::scroll::*;
use methalox_env::{with_entropy, SeededEntropy};
use methalox_spiritgraph::display::*;
use methalox_spiritgraph::lamps::{Lamp, ALL_LAMPS};
use methalox_spiritgraph::lock::*;
use methalox_spiritgraph::stream::{self, Kind};
use methalox_spiritgraph::{face, fsk, grid, png, sg_hash, trig, wav, SgError};
use sha2::{Digest, Sha256};

struct World {
    record: RecordPublic,
    #[allow(dead_code)]
    pieces: Vec<LampPiece>,
    enoch: WitnessKemSecret,
    elijah: WitnessKemSecret,
    he: WitnessHalf,
    hl: WitnessHalf,
    files: Vec<LampFiles>,
}

fn world(seed: u64, id: u8) -> World {
    with_entropy(SeededEntropy::new(seed), || {
        let binding = ScrollBinding {
            record_id: [id; 32],
            record_hash: sg_hash("rh", &[&[id]]),
            position: id as u64,
            session: [id ^ 0x5a; 16],
        };
        let (pieces, commitments) = simulated_ceremony(&binding);
        let (enoch, ek) = WitnessKemSecret::generate();
        let (elijah, lk) = WitnessKemSecret::generate();
        let (he, hl) = (
            WitnessHalf::generate(Witness::Enoch),
            WitnessHalf::generate(Witness::Elijah),
        );
        let record = RecordPublic {
            enoch_commitment: he.commitment(&binding),
            elijah_commitment: hl.commitment(&binding),
            binding,
            commitments,
            enoch_key: ek,
            elijah_key: lk,
        };
        let files = pieces
            .iter()
            .map(|p| make_lamp_files(&record, p).unwrap())
            .collect();
        World {
            record,
            pieces,
            enoch,
            elijah,
            he,
            hl,
            files,
        }
    })
}

fn opened(w: &World, witness: Witness) -> Vec<LampPiece> {
    let sk = if witness == Witness::Enoch {
        &w.enoch
    } else {
        &w.elijah
    };
    w.files
        .iter()
        .map(|f| read_lamp_files(&w.record, witness, sk, f.lamp, &f.wav, &f.png).unwrap())
        .collect()
}

fn open(w: &World, pieces: &[LampPiece]) -> Result<OpeningReveal, ScrollError> {
    let r = &w.record;
    open_scroll(
        &r.binding,
        pieces,
        &r.commitments,
        &w.he.reveal(),
        &w.hl.reveal(),
        &r.enoch_commitment,
        &r.elijah_commitment,
    )
}

fn subset(all: &[LampPiece], w: &World, witness: Witness, mask: u8) -> Vec<LampPiece> {
    let _ = all;
    let sk = if witness == Witness::Enoch {
        &w.enoch
    } else {
        &w.elijah
    };
    w.files
        .iter()
        .filter(|f| mask & (1 << (f.lamp.number() - 1)) != 0)
        .map(|f| read_lamp_files(&w.record, witness, sk, f.lamp, &f.wav, &f.png).unwrap())
        .collect()
}

fn hx(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

#[test]
fn every_six_of_seven_subset_opens_and_all_agree() {
    let w = world(1, 1);
    let all = opened(&w, Witness::Enoch);
    let full = open(&w, &all).unwrap();
    for drop in 0..7 {
        let s = subset(&all, &w, Witness::Elijah, 0x7f & !(1 << drop));
        assert_eq!(s.len(), 6);
        assert_eq!(
            open(&w, &s).unwrap(),
            full,
            "subset without lamp {}",
            drop + 1
        );
    }
}

#[test]
fn five_pieces_are_refused() {
    let w = world(2, 2);
    for a in 0..7 {
        for b in a + 1..7 {
            let s = subset(&[], &w, Witness::Enoch, 0x7f & !(1 << a) & !(1 << b));
            assert_eq!(
                open(&w, &s).unwrap_err(),
                ScrollError::InsufficientPieces {
                    valid: 5,
                    required: 6
                }
            );
        }
    }
}

#[test]
fn only_one_witness_half_is_refused() {
    let w = world(3, 3);
    let all = opened(&w, Witness::Enoch);
    let r = &w.record;
    let fake = RevealedHalf {
        witness: Witness::Elijah,
        r: [0u8; 32],
    };
    assert_eq!(
        open_scroll(
            &r.binding,
            &all,
            &r.commitments,
            &w.he.reveal(),
            &fake,
            &r.enoch_commitment,
            &r.elijah_commitment
        )
        .unwrap_err(),
        ScrollError::HalfCommitmentMismatch(Witness::Elijah)
    );
    let enoch_twice = RevealedHalf {
        witness: Witness::Elijah,
        r: w.he.reveal().r,
    };
    assert!(open_scroll(
        &r.binding,
        &all,
        &r.commitments,
        &w.he.reveal(),
        &enoch_twice,
        &r.enoch_commitment,
        &r.elijah_commitment
    )
    .is_err());
    let fake_e = RevealedHalf {
        witness: Witness::Enoch,
        r: [1u8; 32],
    };
    assert_eq!(
        open_scroll(
            &r.binding,
            &all,
            &r.commitments,
            &fake_e,
            &w.hl.reveal(),
            &r.enoch_commitment,
            &r.elijah_commitment
        )
        .unwrap_err(),
        ScrollError::HalfCommitmentMismatch(Witness::Enoch)
    );
}

#[test]
fn wrong_witness_key_is_refused() {
    let w = world(4, 4);
    let f = &w.files[0];
    // Elijah's key on Enoch's capsule: the KEM gives a different key, the AEAD fails.
    let (cap, _) = read_image(&w.record, f.lamp, Witness::Enoch, &f.png).unwrap();
    let (items, _) = read_sound(&w.record, f.lamp, &f.wav).unwrap();
    assert_eq!(
        w.elijah
            .open_capsule(
                Witness::Enoch,
                &cap,
                &w.record.binding,
                1,
                &items.carrier_pad,
                &w.record.commitments
            )
            .unwrap_err(),
        ScrollError::AuthenticationFailed
    );
    // A stranger's key.
    let (stranger, _) = with_entropy(SeededEntropy::new(99), WitnessKemSecret::generate);
    assert!(read_lamp_files(&w.record, Witness::Enoch, &stranger, f.lamp, &f.wav, &f.png).is_err());
    // Enoch reading Elijah's capsule is refused by the binding.
    let (capl, _) = read_image(&w.record, f.lamp, Witness::Elijah, &f.png).unwrap();
    assert_eq!(
        w.enoch
            .open_capsule(
                Witness::Enoch,
                &capl,
                &w.record.binding,
                1,
                &items.carrier_pad,
                &w.record.commitments
            )
            .unwrap_err(),
        ScrollError::WrongWitness
    );
}

#[test]
fn every_single_bit_flip_in_a_capsule_fails() {
    let w = world(5, 5);
    let f = &w.files[2];
    let (cap, _) = read_image(&w.record, f.lamp, Witness::Enoch, &f.png).unwrap();
    let (items, _) = read_sound(&w.record, f.lamp, &f.wav).unwrap();
    let r = &w.record;
    assert!(w
        .enoch
        .open_capsule(
            Witness::Enoch,
            &cap,
            &r.binding,
            3,
            &items.carrier_pad,
            &r.commitments
        )
        .is_ok());
    let mut tried = 0;
    for bit in 0..cap.len() * 8 {
        let mut c = cap.clone();
        c[bit / 8] ^= 1 << (bit % 8);
        assert!(
            w.enoch
                .open_capsule(
                    Witness::Enoch,
                    &c,
                    &r.binding,
                    3,
                    &items.carrier_pad,
                    &r.commitments
                )
                .is_err(),
            "bit {bit}"
        );
        tried += 1;
    }
    let mut longer = cap.clone();
    longer.push(0);
    assert!(decode_capsule(&longer).is_err());
    assert!(decode_capsule(&cap[..cap.len() - 1]).is_err());
    let mut pad = items.carrier_pad;
    pad[0] ^= 1;
    assert!(w
        .enoch
        .open_capsule(Witness::Enoch, &cap, &r.binding, 3, &pad, &r.commitments)
        .is_err());
    println!(
        "bit flips tried: {tried} of {} bits, all refused",
        cap.len() * 8
    );
}

#[test]
fn files_from_another_record_or_wrong_lamp_are_refused() {
    let a = world(6, 6);
    let b = world(7, 7);
    let (fa, fb) = (&a.files[1], &b.files[1]);
    assert_eq!(
        read_lamp_files(
            &a.record,
            Witness::Enoch,
            &a.enoch,
            Lamp::Eth,
            &fb.wav,
            &fa.png
        )
        .unwrap_err(),
        SgError::WrongRecord
    );
    assert_eq!(
        read_lamp_files(
            &a.record,
            Witness::Enoch,
            &a.enoch,
            Lamp::Eth,
            &fa.wav,
            &fb.png
        )
        .unwrap_err(),
        SgError::WrongRecord
    );
    let fx = &a.files[2];
    assert_eq!(
        read_lamp_files(
            &a.record,
            Witness::Enoch,
            &a.enoch,
            Lamp::Eth,
            &fx.wav,
            &fa.png
        )
        .unwrap_err(),
        SgError::WrongLamp
    );
    assert_eq!(
        read_lamp_files(
            &a.record,
            Witness::Enoch,
            &a.enoch,
            Lamp::Eth,
            &fa.wav,
            &fx.png
        )
        .unwrap_err(),
        SgError::WrongLamp
    );
    // A sound file given where an image is expected, and the other way round.
    assert!(read_lamp_files(
        &a.record,
        Witness::Enoch,
        &a.enoch,
        Lamp::Eth,
        &fa.png,
        &fa.wav
    )
    .is_err());
}

fn noisy(x: &[i16], sd: i64, seed: u64) -> Vec<i16> {
    let mut s = seed;
    let mut uni = || {
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        ((s >> 33) & 0xFFFF) as i64 - 32768
    };
    // Irwin-Hall: sum of 12 uniforms has variance 12 * (65536^2 / 12) = 65536^2.
    x.iter()
        .map(|&v| {
            let g: i64 = (0..12).map(|_| uni()).sum();
            (v as i64 + g * sd / 65536).clamp(-32768, 32767) as i16
        })
        .collect()
}

#[test]
fn damaged_audio_is_corrected_or_rejected_never_wrong() {
    let w = world(8, 8);
    let f = &w.files[3];
    let x = wav::read(&f.wav).unwrap();
    let good = read_sound(&w.record, Lamp::Near, &f.wav).unwrap().0;
    // 30 ms wiped in the middle: corrected by Reed-Solomon.
    let mut y = x.clone();
    let mid = y.len() / 2;
    y[mid..mid + 480].fill(0);
    let (s, fixed) = read_sound(&w.record, Lamp::Near, &wav::write(&y)).unwrap();
    assert_eq!(s, good);
    assert!(fixed > 0);
    // Leading silence and a trimmed lead-in are tolerated.
    let mut z = vec![0i16; 700];
    z.extend_from_slice(&x);
    assert_eq!(
        read_sound(&w.record, Lamp::Near, &wav::write(&z))
            .unwrap()
            .0,
        good
    );
    assert_eq!(
        read_sound(&w.record, Lamp::Near, &wav::write(&x[300..]))
            .unwrap()
            .0,
        good
    );
    // 600 ms wiped: too much; refused, never a wrong answer.
    let mut y = x.clone();
    y[mid..mid + 9600].fill(0);
    assert!(read_sound(&w.record, Lamp::Near, &wav::write(&y)).is_err());
    // Truncated file.
    assert!(read_sound(&w.record, Lamp::Near, &wav::write(&x[..x.len() / 2])).is_err());
}

#[test]
fn simulated_white_noise_robustness_is_measured() {
    let w = world(9, 9);
    let f = &w.files[0];
    let x = wav::read(&f.wav).unwrap();
    let good = read_sound(&w.record, Lamp::Btc, &f.wav).unwrap().0;
    // Noise sd for SNR = signal power (AMP^2/2) / noise power, AMP = 19660.
    let levels: [(i32, i64); 6] = [
        (6, 6_968),
        (0, 13_902),
        (-3, 19_637),
        (-6, 27_738),
        (-9, 39_181),
        (-12, 55_345),
    ];
    let mut ok0 = 0;
    println!("SIMULATED white noise only (not speakers, microphones, echo or compression):");
    for (snr, sd) in levels {
        let (mut ok, mut wrong, mut fixed) = (0, 0, 0usize);
        for t in 0..4 {
            if let Ok((s, c)) =
                read_sound(&w.record, Lamp::Btc, &wav::write(&noisy(&x, sd, 1000 + t)))
            {
                if s == good {
                    ok += 1;
                    fixed += c
                } else {
                    wrong += 1
                }
            }
        }
        println!(
            "  SNR {snr:>3} dB: {ok}/4 decoded exactly, {wrong} wrong, RS byte corrections {fixed}"
        );
        assert_eq!(wrong, 0);
        if snr == 0 {
            ok0 = ok;
        }
    }
    assert_eq!(ok0, 4, "0 dB must decode");
}

#[test]
fn damaged_image_is_corrected_or_rejected() {
    let w = world(10, 10);
    let f = &w.files[4];
    let mut img = png::read(&f.png).unwrap();
    let good = read_image(&w.record, Lamp::Hbar, Witness::Enoch, &f.png)
        .unwrap()
        .0;
    // A blot of 6 cell rows by 40 cell columns.
    let width = img.width as usize;
    for y in 200..224 {
        for x in 100..260 {
            img.pixels[y * width + x] = 255 - img.pixels[y * width + x];
        }
    }
    let (cap, fixed) =
        read_image(&w.record, Lamp::Hbar, Witness::Enoch, &png::write(&img)).unwrap();
    assert_eq!(cap, good);
    assert!(fixed > 0);
    println!("image blot 24x160 px: corrected {fixed} bytes");
    // A huge blot: refused.
    for y in 200..700 {
        for x in 0..width {
            img.pixels[y * width + x] = 0;
        }
    }
    assert!(read_image(&w.record, Lamp::Hbar, Witness::Enoch, &png::write(&img)).is_err());
    // A flipped byte in the PNG file itself is caught by the chunk CRC.
    let mut raw = f.png.clone();
    let n = raw.len() / 2;
    raw[n] ^= 0x10;
    assert!(png::read(&raw).is_err());
}

#[test]
fn frames_missing_duplicated_misordered_or_foreign_fail() {
    let tag = [1u8; 8];
    let p: Vec<u8> = (0..500u32).map(|i| i as u8).collect();
    let frames: Vec<stream::Frame> = p
        .chunks(stream::MAX_FRAME_PAYLOAD)
        .enumerate()
        .map(|(i, c)| {
            stream::parse_frame(&stream::build_frame(Kind::Sound, &tag, i as u16, 3, c)).unwrap()
        })
        .collect();
    assert_eq!(stream::join(Kind::Sound, &frames).unwrap().1, p);
    let take = |idx: &[usize]| {
        idx.iter()
            .map(|&i| {
                stream::parse_frame(&stream::build_frame(
                    Kind::Sound,
                    &tag,
                    frames[i].index,
                    3,
                    &frames[i].payload,
                ))
                .unwrap()
            })
            .collect::<Vec<_>>()
    };
    assert!(stream::join(Kind::Sound, &take(&[0, 1])).is_err());
    assert!(stream::join(Kind::Sound, &take(&[0, 1, 1])).is_err());
    assert!(stream::join(Kind::Sound, &take(&[0, 2, 1])).is_err());
    assert!(stream::join(Kind::Image, &take(&[0, 1, 2])).is_err());
    let mut other = take(&[0, 1, 2]);
    other[1].tag = [2u8; 8];
    assert!(stream::join(Kind::Sound, &other).is_err());
    let mut fr = stream::build_frame(Kind::Sound, &tag, 0, 1, b"abc");
    fr[21] ^= 1;
    assert!(stream::parse_frame(&fr).is_err());
}

#[test]
fn voices_missing_altered_duplicated_or_misordered_fail_deterministically() {
    let rh = [42u8; 32];
    let b = FaceState::Building;
    let v = voices(&rh, b);
    assert_eq!(v.len(), 7);
    assert!(verify_voices(&rh, b, &v).is_ok());
    assert_eq!(
        verify_voices(&rh, b, &v[..6]),
        Err(VoiceError::Missing {
            expected: 7,
            got: 6
        })
    );
    let mut a = v.clone();
    a[3].freq_mhz += 1;
    assert_eq!(verify_voices(&rh, b, &a), Err(VoiceError::Altered(4)));
    let mut d = v.clone();
    d[4] = d[3];
    assert_eq!(verify_voices(&rh, b, &d), Err(VoiceError::Duplicated(4)));
    let mut m = v.clone();
    m.swap(1, 2);
    assert_eq!(
        verify_voices(&rh, b, &m),
        Err(VoiceError::Misordered { at: 2 })
    );
    let v8 = voices(&rh, FaceState::Sealed);
    assert_eq!(v8.len(), 8);
    assert_eq!(v8[7].k, 8);
    assert!(v8[7].freq_mhz > 878_000 && v8[7].freq_mhz < 882_000);
    for x in &v8 {
        let base = 110_000 * x.k as u64;
        assert!(x.freq_mhz * 1000 >= base * 998 && x.freq_mhz * 1000 <= base * 1002);
    }
}

const STAMPED: [FaceState; 4] = [
    FaceState::Sealed,
    FaceState::AwaitingCrown,
    FaceState::Crowned,
    FaceState::Witnessed,
];

#[test]
fn methalox_eighth_voice_in_every_stamped_state_and_separate_from_lamps() {
    let rh = [42u8; 32];
    let seven = voices(&rh, FaceState::Building);
    let eight = voices(&rh, FaceState::Sealed);
    assert_eq!(seven.len(), 7);
    for st in STAMPED {
        assert_eq!(voices(&rh, st), eight, "{st:?}");
        let f = face(&rh, st, &[]);
        // Data model: the 7 lamp voices and the Methalox voice are separate fields.
        assert_eq!(f.lamp_voices.to_vec(), seven);
        assert_eq!(f.methalox_voice, Some(eight[7]));
        assert_eq!(f.all_voices(), eight);
        assert!(verify_voices(&rh, st, &eight).is_ok());
        let t = text(&f);
        assert!(t.contains("voice k=8 lamp=METHALOX") && t.contains("methalox_8th_voice=present"));
        // 28 lamp pulses + 8 Methalox pulses (+ the apex pulse once crowned).
        let taps = if st == FaceState::AwaitingCrown { 8 } else { 0 };
        assert_eq!(
            haptic(&f).len(),
            28 + 8 + taps + apex_lit(st) as usize,
            "{st:?}"
        );
    }
    let f = face(&rh, FaceState::Building, &[]);
    assert_eq!(f.methalox_voice, None);
    assert_eq!(haptic(&f).len(), 28);
    assert!(text(&f).contains("methalox_8th_voice=absent") && !text(&f).contains("k=8"));
    // RecordState converts to the matching face state.
    assert_eq!(FaceState::from(RecordState::Sealed), FaceState::Sealed);
    assert_eq!(
        FaceState::from(RecordState::Witnessed),
        FaceState::Witnessed
    );
}

#[test]
fn methalox_eighth_voice_missing_or_altered_in_stamped_state_fails_deterministically() {
    let rh = [42u8; 32];
    let seven = voices(&rh, FaceState::Building);
    let eight = voices(&rh, FaceState::Sealed);
    for st in STAMPED {
        let missing = verify_voices(&rh, st, &seven);
        assert_eq!(
            missing,
            Err(VoiceError::Missing {
                expected: 8,
                got: 7
            })
        );
        assert_eq!(verify_voices(&rh, st, &seven), missing, "deterministic");
        for change in 0..4 {
            let mut alt = eight.clone();
            match change {
                0 => alt[7].freq_mhz += 1,
                1 => alt[7].phase ^= 1,
                2 => alt[7].amp_q16 += 1,
                _ => alt[7].m = 3,
            }
            let e = verify_voices(&rh, st, &alt);
            assert_eq!(e, Err(VoiceError::Altered(8)), "{st:?} change {change}");
            assert_eq!(verify_voices(&rh, st, &alt), e);
        }
        let mut dup = eight.clone();
        dup.push(eight[7]);
        assert_eq!(verify_voices(&rh, st, &dup), Err(VoiceError::Duplicated(8)));
    }
}

#[test]
fn methalox_eighth_voice_present_while_building_fails() {
    let rh = [42u8; 32];
    let eight = voices(&rh, FaceState::Sealed);
    assert_eq!(
        verify_voices(&rh, FaceState::Building, &eight),
        Err(VoiceError::Extra {
            expected: 7,
            got: 8
        })
    );
}

#[test]
fn golden_apex_only_when_crowned_and_sour_only_on_real_failure() {
    let rh = [7u8; 32];
    for (s, lit) in [
        (FaceState::Building, false),
        (FaceState::Sealed, false),
        (FaceState::AwaitingCrown, false),
        (FaceState::Crowned, true),
        (FaceState::Witnessed, true),
    ] {
        assert_eq!(face(&rh, s, &[]).shape.apex.is_some(), lit, "{s:?}");
    }
    assert!(face(
        &rh,
        FaceState::Sealed,
        &[CheckOutcome::Passed, CheckOutcome::Pending]
    )
    .sour_mhz
    .is_none());
    let f = face(&rh, FaceState::Sealed, &[CheckOutcome::Failed("x")]);
    assert_eq!(f.sour_mhz, Some(f.lamp_voices[0].freq_mhz * 45 / 32));
}

#[test]
fn text_and_haptic_match_the_render() {
    let rh = [9u8; 32];
    let f = face(&rh, FaceState::Crowned, &[]);
    let t = text(&f);
    let parsed = parse_text_voices(&t).unwrap();
    assert!(verify_voices(&rh, FaceState::Crowned, &parsed).is_ok());
    assert!(t.contains(&hex::encode(face_numbers_hash(&f))));
    let h = haptic(&f);
    assert_eq!(h.len(), 28 + 8 + 1);
    assert_eq!(h.last().unwrap().0, 600);
}

#[test]
fn revealed_face_verifies_and_tampering_fails() {
    let w = world(11, 11);
    let pieces = opened(&w, Witness::Elijah);
    let reveal = open(&w, &pieces).unwrap();
    let r = &w.record;
    let seeds = verify_opening(
        &reveal,
        &r.commitments,
        &r.enoch_commitment,
        &r.elijah_commitment,
    )
    .unwrap();
    let img = face::render(&seeds);
    let bytes = png::write(&img);
    assert_eq!(
        face::verify_revealed_face(&bytes, r, &reveal).unwrap(),
        face::fingerprint(&img)
    );
    let mut t = img.clone();
    t.pixels[5000] ^= 1;
    assert_eq!(
        face::verify_revealed_face(&png::write(&t), r, &reveal).unwrap_err(),
        SgError::FaceMismatch
    );
    let mut bad = reveal.clone();
    bad.dealer_secrets[3][0] ^= 1;
    assert!(face::verify_revealed_face(&bytes, r, &bad).is_err());
    let mut bad = reveal.clone();
    bad.enoch.r[0] ^= 1;
    assert!(face::verify_revealed_face(&bytes, r, &bad).is_err());
    // Left half depends only on Enoch's half side, right on Elijah's.
    let mut s2 = seeds.clone();
    s2.right[0] ^= 0xff;
    let i2 = face::render(&s2);
    assert_eq!(i2.pixels[..64], img.pixels[..64]);
    assert_ne!(i2.pixels, img.pixels);
}

#[test]
fn golden_vectors() {
    // Bit-exact trig.
    let tv: Vec<(i32, i32)> = [0u32, 1, 12345, 1 << 29, 0x9E37_79B9, u32::MAX]
        .iter()
        .map(|&p| trig::cos_sin_q16(p))
        .collect();
    let trig_s = format!("{tv:?}");
    // Capsule bytes under seeded entropy.
    let cap = with_entropy(SeededEntropy::new(77), || {
        let b = ScrollBinding {
            record_id: [1; 32],
            record_hash: [2; 32],
            position: 3,
            session: [4; 16],
        };
        let (pieces, _) = simulated_ceremony(&b);
        let (_, pk) = WitnessKemSecret::generate();
        seal_capsule(&pieces[0], Witness::Enoch, &pk, &b, &[5; 32]).unwrap()
    });
    let frame = stream::build_frame(Kind::Sound, &[3; 8], 0, 1, b"spiritgraph");
    let st = stream::encode(Kind::Image, &[4; 8], &[0xAB; 300]);
    let sound = fsk::modulate(&stream::encode(Kind::Sound, &[5; 8], b"hi"));
    let grid_png = png::write(&grid::render(&st));
    let rh = [0x11u8; 32];
    let f = face(&rh, FaceState::Crowned, &[]);
    let voices_s = format!("{:?}", f.all_voices());
    let got = [
        ("trig", hx(trig_s.as_bytes())),
        ("capsule", hx(&cap)),
        ("frame", hex::encode(&frame)),
        ("stream", hx(&st)),
        ("fsk", hx(&wav::write(&sound))),
        ("grid_png", hx(&grid_png)),
        ("voices_crowned", hx(voices_s.as_bytes())),
        ("face_numbers_crowned", hex::encode(face_numbers_hash(&f))),
        (
            "voices_building",
            hx(format!("{:?}", voices(&rh, FaceState::Building)).as_bytes()),
        ),
        (
            "face_numbers_sealed",
            hex::encode(face_numbers_hash(&face(&rh, FaceState::Sealed, &[]))),
        ),
        (
            "face_numbers_awaiting_crown",
            hex::encode(face_numbers_hash(&face(&rh, FaceState::AwaitingCrown, &[]))),
        ),
        (
            "face_numbers_witnessed",
            hex::encode(face_numbers_hash(&face(&rh, FaceState::Witnessed, &[]))),
        ),
        (
            "pulse_envelope",
            hx(&(0..METHALOX_PULSE_PERIOD_SAMPLES as u64)
                .map(pulse_envelope_q16)
                .flat_map(u32::to_be_bytes)
                .collect::<Vec<u8>>()),
        ),
        (
            "chord_awaiting_crown_pcm",
            hx(&wav::write(&render_chord(
                &face(&rh, FaceState::AwaitingCrown, &[]),
                48_000,
            ))),
        ),
    ];
    let want: [(&str, &str); 14] = [
        (
            "trig",
            "f8c5af9bcdbaad50e4d73427dd670d774e5bb0d7570c8fc92859f6b941839a12",
        ),
        (
            "capsule",
            "c4bbcf49a92736b77b748f5683b7bec62d87870d729ee1e66d6de5fe37144fed",
        ),
        (
            "frame",
            "4d4c58460101030303030303030300000001000b73706972697467726170682c7e610563d7a21e",
        ),
        (
            "stream",
            "afad491e32612c88349bb3f413c3c3f23073ed186fa7767028b98e7e2b854d69",
        ),
        (
            "fsk",
            "d2f115e2a6b58b3d6956fedd25da584b288e02572f8800e37764f37722627373",
        ),
        (
            "grid_png",
            "e03a49b70c29f000a68e82acdd21fafbb40886f639e71a380c19511f7de554cb",
        ),
        (
            "voices_crowned",
            "fcd0ef8e4e76292bfba8fb68f5971dceecd7ced88e3da6677215700b937d7748",
        ),
        (
            "face_numbers_crowned",
            "b887503c1b792b13126a6c5b807863ab4248c30b48b57564ee0720af157c7bc7",
        ),
        (
            "voices_building",
            "9102a8c0eb846ff2f7e8c284a3f3ba578d0c9f1ad5165fb356f069b7e4d52b64",
        ),
        (
            "face_numbers_sealed",
            "61f447fd330bb39a0cd94d4217d673ba50597f8e620d7f67d26f706127ed1afc",
        ),
        (
            "face_numbers_awaiting_crown",
            "13e7f35b0a380cbeedc1b4714f4f7b17364d07d42924378ad51064f733882841",
        ),
        (
            "face_numbers_witnessed",
            "5e282543d09aab87a605749d0902cc745358d6823347de04b312aee8e6449c70",
        ),
        (
            "pulse_envelope",
            "70b8360336554e6bc87d713397634056d0b5daf308f5f0686cb6751f9a807b7b",
        ),
        (
            "chord_awaiting_crown_pcm",
            "fa5a5bf21acc4dd5448f2a05bf42346522c992eb800462b53ced0b182af4c8f3",
        ),
    ];
    for (n, g) in got.iter() {
        println!("GOLDEN (\"{n}\", \"{g}\"),");
    }
    for ((n, g), (wn, wv)) in got.iter().zip(want.iter()) {
        assert_eq!(n, wn);
        assert_eq!(g, wv, "golden vector {n} changed");
    }
    assert_eq!(cap.len(), CAPSULE_LEN);
    assert_eq!(
        &f.lamp_voices[0],
        &Voice {
            k: 1,
            freq_mhz: f.lamp_voices[0].freq_mhz,
            phase: f.lamp_voices[0].phase,
            amp_q16: 65536,
            l: 2,
            m: 0
        }
    );
}

#[test]
fn no_floating_point_in_the_crate_sources() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    let mut stack = vec![std::path::PathBuf::from(dir)];
    let mut n = 0;
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let t = std::fs::read_to_string(&p).unwrap();
            for (i, l) in t.lines().enumerate() {
                let code = l.split("//").next().unwrap_or("");
                assert!(
                    !code.contains("f32") && !code.contains("f64"),
                    "{}:{}",
                    p.display(),
                    i + 1
                );
            }
            n += 1;
        }
    }
    assert!(n >= 10);
}

#[test]
fn every_lamp_name_and_number() {
    let names: Vec<&str> = ALL_LAMPS.iter().map(|l| l.name()).collect();
    assert_eq!(names, ["BTC", "ETH", "XRP", "NEAR", "HBAR", "ALGO", "IOTA"]);
    assert!(Lamp::from_number(0).is_none() && Lamp::from_number(8).is_none());
}

#[test]
fn methalox_pulse_only_while_awaiting_crown() {
    let rh = [5u8; 32];
    let a = face(&rh, FaceState::AwaitingCrown, &[]);
    assert_eq!(a.methalox_tone, Some(MethaloxTone::Pulsing));
    assert!(a.shape.apex.is_none());
    for st in [FaceState::Sealed, FaceState::Crowned, FaceState::Witnessed] {
        assert_eq!(face(&rh, st, &[]).methalox_tone, Some(MethaloxTone::Steady));
        // A pulse outside awaiting crown fails; the steady tone passes.
        assert_eq!(
            verify_methalox_tone(st, Some(MethaloxTone::Pulsing)),
            Err(ToneError::PulseOutsideAwaitingCrown)
        );
        assert!(verify_methalox_tone(st, Some(MethaloxTone::Steady)).is_ok());
    }
    // A steady tone while awaiting crown fails; pulsing passes.
    assert_eq!(
        verify_methalox_tone(FaceState::AwaitingCrown, Some(MethaloxTone::Steady)),
        Err(ToneError::SteadyWhileAwaitingCrown)
    );
    assert!(verify_methalox_tone(FaceState::AwaitingCrown, Some(MethaloxTone::Pulsing)).is_ok());
    assert_eq!(
        verify_methalox_tone(FaceState::AwaitingCrown, None),
        Err(ToneError::MissingTone)
    );
    assert_eq!(
        verify_methalox_tone(FaceState::Building, Some(MethaloxTone::Steady)),
        Err(ToneError::UnexpectedTone(MethaloxTone::Steady))
    );
    assert_eq!(
        verify_methalox_tone(FaceState::Building, Some(MethaloxTone::Pulsing)),
        Err(ToneError::UnexpectedTone(MethaloxTone::Pulsing))
    );
    assert!(verify_methalox_tone(FaceState::Building, None).is_ok());
    // Text carries the tone and can be read back and checked.
    for st in [
        FaceState::Building,
        FaceState::Sealed,
        FaceState::AwaitingCrown,
        FaceState::Crowned,
        FaceState::Witnessed,
    ] {
        let f = face(&rh, st, &[]);
        let claimed = parse_text_methalox_tone(&text(&f)).expect("tone line");
        assert_eq!(claimed, f.methalox_tone);
        assert!(verify_methalox_tone(st, claimed).is_ok());
    }
    assert!(text(&a).contains("tone=pulsing period_samples=16000 floor_q16=16384"));
    // A text that claims pulsing for a crowned record is refused.
    let fake = text(&face(&rh, FaceState::Crowned, &[])).replace(
        "tone=steady",
        "tone=pulsing period_samples=16000 floor_q16=16384",
    );
    assert_eq!(
        verify_methalox_tone(FaceState::Crowned, parse_text_methalox_tone(&fake).unwrap()),
        Err(ToneError::PulseOutsideAwaitingCrown)
    );
    // Haptic: 8 repeating taps only while awaiting crown.
    let taps = haptic(&a).iter().filter(|p| **p == (80, 920)).count();
    assert_eq!(taps, 8);
    assert_eq!(haptic(&a).len(), 28 + 8 + 8);
    for st in [FaceState::Sealed, FaceState::Crowned, FaceState::Witnessed] {
        assert_eq!(
            haptic(&face(&rh, st, &[]))
                .iter()
                .filter(|p| **p == (80, 920))
                .count(),
            0
        );
    }
    // Envelope: integer triangle, floor at the period start, full at the middle.
    assert_eq!(METHALOX_PULSE_PERIOD_SAMPLES, 16_000);
    assert_eq!(pulse_envelope_q16(0), METHALOX_PULSE_FLOOR_Q16);
    assert_eq!(pulse_envelope_q16(8_000), 65_536);
    assert_eq!(pulse_envelope_q16(16_000), METHALOX_PULSE_FLOOR_Q16);
    assert!(
        (0..32_000).all(|n| (METHALOX_PULSE_FLOOR_Q16..=65_536).contains(&pulse_envelope_q16(n)))
    );
    // Rendered audio: awaiting crown differs from sealed; the sealed chord is all steady.
    let sealed = face(&rh, FaceState::Sealed, &[]);
    assert_ne!(render_chord(&a, 48_000), render_chord(&sealed, 48_000));
    assert_eq!(
        render_chord(&sealed, 48_000),
        chord(&sealed.all_voices(), None, 48_000)
    );
}

// יְהֹוָה יִרְאֶה
