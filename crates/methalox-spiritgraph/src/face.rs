// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! The revealed face: an image and a sound that can only be rendered from the opened scroll.
//! The left half of the image comes from (record, K_rel, Enoch's half), the right half from
//! (record, K_rel, Elijah's half), the sound from all three. Every input is fixed by commitments
//! published at seal time (dealer commitments and both witnesses' half fingerprints), so the face
//! is committed before anyone can render it, and verify_revealed_face checks a revealed image.

use crate::display;
use crate::lock::RecordPublic;
use crate::{png, sg_hash, trig, SgError};
use methalox_crypto::scroll::{verify_opening, OpeningReveal, ScrollSeeds};

pub const SIZE: usize = 128;

fn half(seed: &[u8; 32], u: usize, v: usize) -> u8 {
    let a = 1 + (seed[0] % 6) as u32;
    let b = a + 1 + (seed[1] % 5) as u32;
    let p1 = u32::from_be_bytes([seed[2], seed[3], seed[4], seed[5]]);
    let p2 = u32::from_be_bytes([seed[6], seed[7], seed[8], seed[9]]);
    let (u, v) = (u as u32, v as u32);
    let c1 = trig::cos_q16(((a * u) << 25).wrapping_add(p1)) as i64;
    let c2 = trig::cos_q16((b * v) << 24) as i64;
    let c3 = trig::cos_q16((b * u) << 25) as i64;
    let c4 = trig::cos_q16(((a * v) << 24).wrapping_add(p2)) as i64;
    let val = ((c1 * c2) >> 16) - ((c3 * c4) >> 16);
    255 - (val.unsigned_abs() * 255 / 131_072).min(255) as u8
}

/// Render the face image (128 x 128 gray) from opened seeds.
pub fn render(seeds: &ScrollSeeds) -> png::Image {
    let mut px = vec![0u8; SIZE * SIZE];
    for y in 0..SIZE {
        for x in 0..SIZE {
            px[y * SIZE + x] = if x < SIZE / 2 {
                half(&seeds.left, x, y)
            } else {
                half(&seeds.right, x - SIZE / 2, y)
            };
        }
    }
    png::Image {
        width: SIZE as u32,
        height: SIZE as u32,
        channels: 1,
        pixels: px,
    }
}

pub fn fingerprint(img: &png::Image) -> [u8; 32] {
    sg_hash(
        "revealed-face",
        &[
            &img.width.to_be_bytes(),
            &img.height.to_be_bytes(),
            &img.pixels,
        ],
    )
}

/// The revealed sound: the completed chord (7 lamp voices plus the Methalox 8th voice, as at
/// CROWNED and WITNESSED, the only states in which a scroll is opened), from the sound seed.
pub fn sound(seeds: &ScrollSeeds, samples: usize) -> Vec<i16> {
    display::chord(
        &display::voices(&seeds.sound, display::FaceState::Witnessed),
        None,
        samples,
    )
}

/// Check a revealed face PNG against the record: the reveal must match every commitment from
/// seal time, and the image must equal the one those values render, pixel for pixel.
pub fn verify_revealed_face(
    png_bytes: &[u8],
    record: &RecordPublic,
    reveal: &OpeningReveal,
) -> Result<[u8; 32], SgError> {
    if reveal.binding != record.binding {
        return Err(SgError::WrongRecord);
    }
    let seeds = verify_opening(
        reveal,
        &record.commitments,
        &record.enoch_commitment,
        &record.elijah_commitment,
    )?;
    let want = render(&seeds);
    let got = png::read(png_bytes)?;
    if got != want {
        return Err(SgError::FaceMismatch);
    }
    Ok(fingerprint(&want))
}

// יְהֹוָה יִרְאֶה
