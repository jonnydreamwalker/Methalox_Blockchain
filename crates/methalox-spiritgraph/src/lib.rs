// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Spiritgraph: the record's face and the scroll's carriers.
//!
//! - [display]: SPEC-002 voices and shape from the committed record, integer only (millihertz,
//!   Q16), a bit-exact sine defined in [trig], golden apex only at CROWNED, a sour note only when a
//!   real check fails, and a text and haptic version. DECIDED (Jonny, Dec 13 2026): the Methalox
//!   8th voice (near 880 Hz) sings in every state with a Methalox stamp (SEALED, awaiting crown,
//!   CROWNED, WITNESSED) and pulses only while awaiting crown; the golden apex lights only at
//!   CROWNED. A DISPLAY of the record, not extra security:
//!   a fake record makes its own matching chord.
//! - [lock]: the lamp files. Each lamp's piece rides to Enoch and Elijah in ML-KEM-1024 capsules
//!   (methalox-crypto, feature "scroll") inside a PNG; the short items (fingerprints, numbers, the
//!   carrier pad) ride in a WAV. Both carriers use Reed-Solomon plus a hash frame check, and
//!   everything recovered must still pass the cryptographic check.
//! - [face]: the revealed face image and sound, rendered only from the opened scroll.
//!
//! No floating point is used anywhere in this crate.

pub mod display;
pub mod face;
pub mod fsk;
pub mod grid;
/// Lamp retirement rule and lamp DOWN / censorship detection (spec 6.7 point 5, 6.9).
pub mod lamp_rules;
pub mod lamps;
pub mod lock;
pub mod png;
pub mod rs;
pub mod stream;
pub mod trig;
pub mod wav;

/// Every refusal in this crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SgError {
    Carrier(&'static str),
    Uncorrectable,
    Frame(&'static str),
    WrongRecord,
    WrongLamp,
    Voice(display::VoiceError),
    Scroll(methalox_crypto::scroll::ScrollError),
    FaceMismatch,
}

impl From<methalox_crypto::scroll::ScrollError> for SgError {
    fn from(e: methalox_crypto::scroll::ScrollError) -> Self {
        SgError::Scroll(e)
    }
}

impl std::fmt::Display for SgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for SgError {}

/// Domain-separated SHA-256 for this crate.
pub fn sg_hash(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"METHALOX/SPIRITGRAPH/V1/");
    h.update((tag.len() as u64).to_be_bytes());
    h.update(tag.as_bytes());
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}

// יְהֹוָה יִרְאֶה
