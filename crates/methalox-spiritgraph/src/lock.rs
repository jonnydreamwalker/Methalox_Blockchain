// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Lamp files: per lamp one PNG (the two ML-KEM-1024 capsules, to Enoch and to Elijah) and one
//! WAV (short items: record id, position, session, lamp and share number, both capsule
//! fingerprints, and a 32-byte carrier pad). The pad is mixed into each capsule's key, so the
//! unlock is split across the two carriers: the image alone or the sound alone opens nothing.
//! Files are copyable; protection comes from encryption to the witnesses' keys, not from hiding.

use crate::lamps::Lamp;
use crate::stream::{self, Kind};
use crate::{fsk, grid, png, sg_hash, wav, SgError};
use methalox_crypto::scroll::{
    decode_capsule, seal_capsule, DealingCommitments, LampPiece, ScrollBinding, Witness,
    WitnessKemSecret, CAPSULE_LEN,
};
use methalox_env::InjectedRng;
use rand::RngCore;

/// Everything about a record that is public at seal time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordPublic {
    pub binding: ScrollBinding,
    pub commitments: DealingCommitments,
    pub enoch_commitment: [u8; 32],
    pub elijah_commitment: [u8; 32],
    pub enoch_key: Vec<u8>,
    pub elijah_key: Vec<u8>,
}

/// One lamp's two files.
#[derive(Clone, Debug)]
pub struct LampFiles {
    pub lamp: Lamp,
    pub wav: Vec<u8>,
    pub png: Vec<u8>,
}

pub const SOUND_PAYLOAD_LEN: usize = 4 + 1 + 32 + 8 + 16 + 1 + 1 + 32 + 32 + 32;
pub const IMAGE_PAYLOAD_LEN: usize = 4 + 1 + 1 + 2 * CAPSULE_LEN;

pub fn stream_tag(b: &ScrollBinding, lamp: Lamp, kind: Kind) -> [u8; 8] {
    sg_hash("stream", &[&b.to_bytes(), &[lamp.number(), kind as u8]])[..8]
        .try_into()
        .expect("8")
}

/// The short items carried by sound.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SoundItems {
    pub record_id: [u8; 32],
    pub position: u64,
    pub session: [u8; 16],
    pub lamp: u8,
    pub share: u8,
    pub enoch_capsule_fp: [u8; 32],
    pub elijah_capsule_fp: [u8; 32],
    pub carrier_pad: [u8; 32],
}

pub fn encode_sound_items(s: &SoundItems) -> Vec<u8> {
    let mut v = b"MLXA".to_vec();
    v.push(1);
    v.extend_from_slice(&s.record_id);
    v.extend_from_slice(&s.position.to_be_bytes());
    v.extend_from_slice(&s.session);
    v.extend_from_slice(&[s.lamp, s.share]);
    v.extend_from_slice(&s.enoch_capsule_fp);
    v.extend_from_slice(&s.elijah_capsule_fp);
    v.extend_from_slice(&s.carrier_pad);
    v
}

pub fn decode_sound_items(b: &[u8]) -> Result<SoundItems, SgError> {
    if b.len() != SOUND_PAYLOAD_LEN || &b[..4] != b"MLXA" || b[4] != 1 {
        return Err(SgError::Carrier("not a lamp sound payload"));
    }
    let a32 = |o: usize| -> [u8; 32] { b[o..o + 32].try_into().expect("32") };
    let s = SoundItems {
        record_id: a32(5),
        position: u64::from_be_bytes(b[37..45].try_into().expect("8")),
        session: b[45..61].try_into().expect("16"),
        lamp: b[61],
        share: b[62],
        enoch_capsule_fp: a32(63),
        elijah_capsule_fp: a32(95),
        carrier_pad: a32(127),
    };
    if Lamp::from_number(s.lamp).is_none() || s.share != s.lamp {
        return Err(SgError::Carrier("lamp or share number"));
    }
    Ok(s)
}

fn capsule_fp(c: &[u8]) -> [u8; 32] {
    sg_hash("capsule", &[c])
}

/// Seal one lamp's piece into its two files (randomness from the injected source).
pub fn make_lamp_files(record: &RecordPublic, piece: &LampPiece) -> Result<LampFiles, SgError> {
    let lamp = Lamp::from_number(piece.lamp()).ok_or(SgError::WrongLamp)?;
    let b = &record.binding;
    let mut pad = [0u8; 32];
    InjectedRng.fill_bytes(&mut pad);
    let ce = seal_capsule(piece, Witness::Enoch, &record.enoch_key, b, &pad)?;
    let cl = seal_capsule(piece, Witness::Elijah, &record.elijah_key, b, &pad)?;
    let mut img = b"MLXI".to_vec();
    img.extend_from_slice(&[1, lamp.number()]);
    img.extend_from_slice(&ce);
    img.extend_from_slice(&cl);
    let items = SoundItems {
        record_id: b.record_id,
        position: b.position,
        session: b.session,
        lamp: lamp.number(),
        share: lamp.number(),
        enoch_capsule_fp: capsule_fp(&ce),
        elijah_capsule_fp: capsule_fp(&cl),
        carrier_pad: pad,
    };
    let sound_stream = stream::encode(
        Kind::Sound,
        &stream_tag(b, lamp, Kind::Sound),
        &encode_sound_items(&items),
    );
    let image_stream = stream::encode(Kind::Image, &stream_tag(b, lamp, Kind::Image), &img);
    Ok(LampFiles {
        lamp,
        wav: wav::write(&fsk::modulate(&sound_stream)),
        png: png::write(&grid::render(&image_stream)),
    })
}

/// Decode and check a lamp's sound file. Returns the items and the RS corrections made.
pub fn read_sound(
    record: &RecordPublic,
    lamp: Lamp,
    wav_bytes: &[u8],
) -> Result<(SoundItems, usize), SgError> {
    let x = wav::read(wav_bytes)?;
    let d = stream::decode(Kind::Sound, &fsk::demodulate(&x, Kind::Sound)?)?;
    let s = decode_sound_items(&d.payload)?;
    let b = &record.binding;
    if s.record_id != b.record_id || s.position != b.position || s.session != b.session {
        return Err(SgError::WrongRecord);
    }
    if s.lamp != lamp.number() {
        return Err(SgError::WrongLamp);
    }
    if d.tag != stream_tag(b, lamp, Kind::Sound) {
        return Err(SgError::Frame("stream tag"));
    }
    Ok((s, d.corrected))
}

/// Decode a lamp's image file and return the capsule addressed to the witness.
pub fn read_image(
    record: &RecordPublic,
    lamp: Lamp,
    witness: Witness,
    png_bytes: &[u8],
) -> Result<(Vec<u8>, usize), SgError> {
    let img = png::read(png_bytes)?;
    let d = stream::decode(Kind::Image, &grid::read(&img, Kind::Image)?)?;
    let p = &d.payload;
    if p.len() != IMAGE_PAYLOAD_LEN || &p[..4] != b"MLXI" || p[4] != 1 {
        return Err(SgError::Carrier("not a lamp image payload"));
    }
    let caps = [&p[6..6 + CAPSULE_LEN], &p[6 + CAPSULE_LEN..]];
    for c in caps {
        let v = decode_capsule(c)?;
        if v.record_id != record.binding.record_id
            || v.session != record.binding.session
            || v.position != record.binding.position
        {
            return Err(SgError::WrongRecord);
        }
    }
    if p[5] != lamp.number() || decode_capsule(caps[0])?.lamp != lamp.number() {
        return Err(SgError::WrongLamp);
    }
    if d.tag != stream_tag(&record.binding, lamp, Kind::Image) {
        return Err(SgError::Frame("stream tag"));
    }
    let c = match witness {
        Witness::Enoch => caps[0],
        Witness::Elijah => caps[1],
    };
    Ok((c.to_vec(), d.corrected))
}

/// A witness reads both files of one lamp and opens its capsule. The sound gives the pad and the
/// capsule fingerprint; the image gives the capsule; the crypto check is the final word.
pub fn read_lamp_files(
    record: &RecordPublic,
    witness: Witness,
    secret: &WitnessKemSecret,
    lamp: Lamp,
    wav_bytes: &[u8],
    png_bytes: &[u8],
) -> Result<LampPiece, SgError> {
    let (items, _) = read_sound(record, lamp, wav_bytes)?;
    let (capsule, _) = read_image(record, lamp, witness, png_bytes)?;
    let fp = match witness {
        Witness::Enoch => items.enoch_capsule_fp,
        Witness::Elijah => items.elijah_capsule_fp,
    };
    if capsule_fp(&capsule) != fp {
        return Err(SgError::Carrier("sound and image disagree"));
    }
    Ok(secret.open_capsule(
        witness,
        &capsule,
        &record.binding,
        lamp.number(),
        &items.carrier_pad,
        &record.commitments,
    )?)
}

// יְהֹוָה יִרְאֶה
