// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! SPEC-002 display: the Spiritgraph's face, computed from the committed record hash with integer
//! math only. Frequencies are in millihertz, amplitudes and trig in Q16, sine and cosine from
//! trig::cos_sin_q16. Compare these numbers, never recorded audio.
//!
//! DECIDED (Jonny, Dec 13 2026): the Methalox 8th voice (near 880 Hz) sings in every state that
//! carries a Methalox stamp: SEALED (including SEALED awaiting crown), CROWNED and WITNESSED.
//! SEAL requires the Methalox stamp, so its voice stands for a real check. It is kept apart
//! from the 7 lamp voices in the data model. The golden apex lights only at CROWNED and stays
//! lit at WITNESSED. DECIDED (Jonny, Dec 13 2026): only in SEALED awaiting crown does the
//! Methalox voice pulse, an integer-defined amplitude envelope meaning "calling the 7th"; in
//! SEALED with all 7, CROWNED and WITNESSED it is a steady tone.
//!
//! This is a DISPLAY of the committed record, not extra security: a fake record makes its own
//! matching chord. It catches corrupted or mixed-up files and faulty renderers.
//!
//! The full SPEC-002 text was not supplied; these formulas are this crate's definition and are
//! pinned by golden vectors. A second, separately written implementation is still needed (spec
//! Phase 5 gate); the same code run twice is one witness.

use crate::lamps::Lamp;
use crate::{png, sg_hash, trig};

/// Record states (brief section 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RecordState {
    Building,
    Sealed,
    Crowned,
    Witnessed,
}

/// The state a face is drawn for. Record states (brief section 3) plus SEALED awaiting crown
/// (spec O3: SEALED with Methalox plus 6 lamps, waiting for the 7th lamp).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaceState {
    Building,
    Sealed,
    /// SEALED awaiting crown.
    AwaitingCrown,
    Crowned,
    Witnessed,
}

impl From<RecordState> for FaceState {
    fn from(s: RecordState) -> FaceState {
        match s {
            RecordState::Building => FaceState::Building,
            RecordState::Sealed => FaceState::Sealed,
            RecordState::Crowned => FaceState::Crowned,
            RecordState::Witnessed => FaceState::Witnessed,
        }
    }
}

/// Methalox in the face (DECIDED by Jonny, Dec 13 2026): the Methalox 8th voice (k = 8, near
/// 880 Hz) sings in every state that carries a Methalox stamp: SEALED, SEALED awaiting crown,
/// CROWNED and WITNESSED. While BUILDING there is no stamp and only the 7 lamp voices play.
/// Methalox is not a lamp. The golden apex is separate: it lights only at CROWNED (and WITNESSED).
pub fn has_methalox_stamp(state: FaceState) -> bool {
    state != FaceState::Building
}

/// Whether the golden apex is lit: only once CROWNED (stays lit at WITNESSED).
pub fn apex_lit(state: FaceState) -> bool {
    matches!(state, FaceState::Crowned | FaceState::Witnessed)
}

/// How the Methalox 8th voice sounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MethaloxTone {
    /// Pulsing, only while SEALED awaiting crown: "calling the 7th".
    Pulsing,
    /// A steady tone: SEALED with all 7, CROWNED, WITNESSED.
    Steady,
}

/// Pulse period of the Methalox voice while awaiting crown, in samples at 16 kHz: 1 second.
pub const METHALOX_PULSE_PERIOD_SAMPLES: u32 = 16_000;
/// Lowest point of the pulse envelope, Q16 (1/4 of full amplitude).
pub const METHALOX_PULSE_FLOOR_Q16: u32 = 16_384;

/// The Methalox tone for a state, or None while BUILDING (no Methalox voice).
pub fn methalox_tone(state: FaceState) -> Option<MethaloxTone> {
    match state {
        FaceState::Building => None,
        FaceState::AwaitingCrown => Some(MethaloxTone::Pulsing),
        FaceState::Sealed | FaceState::Crowned | FaceState::Witnessed => Some(MethaloxTone::Steady),
    }
}

/// Integer pulse envelope at sample n (16 kHz), Q16: a triangle from the floor up to 65536 at
/// the middle of each period and back. A steady tone has envelope 65536 at every sample.
pub fn pulse_envelope_q16(n: u64) -> u32 {
    let p = METHALOX_PULSE_PERIOD_SAMPLES as u64;
    let half = p / 2;
    let x = n % p;
    let tri = if x < half { x } else { p - x }; // 0..=half
    METHALOX_PULSE_FLOOR_Q16 + ((65_536 - METHALOX_PULSE_FLOOR_Q16) as u64 * tri / half) as u32
}

/// Why a claimed Methalox tone or claimed voices were refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToneError {
    /// A Methalox voice (with a tone) claimed while BUILDING.
    UnexpectedTone(MethaloxTone),
    /// No Methalox voice claimed in a state that carries a Methalox stamp.
    MissingTone,
    /// Pulsing claimed in a state that is not awaiting crown.
    PulseOutsideAwaitingCrown,
    /// A steady tone claimed while awaiting crown.
    SteadyWhileAwaitingCrown,
}

/// Check a claimed Methalox tone against the state. Deterministic.
pub fn verify_methalox_tone(
    state: FaceState,
    claimed: Option<MethaloxTone>,
) -> Result<(), ToneError> {
    match (methalox_tone(state), claimed) {
        (None, None) => Ok(()),
        (None, Some(t)) => Err(ToneError::UnexpectedTone(t)),
        (Some(_), None) => Err(ToneError::MissingTone),
        (Some(a), Some(b)) if a == b => Ok(()),
        (Some(MethaloxTone::Steady), Some(MethaloxTone::Pulsing)) => {
            Err(ToneError::PulseOutsideAwaitingCrown)
        }
        (Some(MethaloxTone::Pulsing), Some(MethaloxTone::Steady)) => {
            Err(ToneError::SteadyWhileAwaitingCrown)
        }
        _ => unreachable!(),
    }
}

/// Parse the Methalox line of a text version: absent, present steady or present pulsing.
pub fn parse_text_methalox_tone(t: &str) -> Option<Option<MethaloxTone>> {
    let line = t.lines().find(|l| l.starts_with("methalox_8th_voice="))?;
    match line {
        "methalox_8th_voice=absent" => Some(None),
        "methalox_8th_voice=present tone=steady" => Some(Some(MethaloxTone::Steady)),
        l if l.starts_with("methalox_8th_voice=present tone=pulsing ") => {
            let ok = l.ends_with(&format!(
                "period_samples={METHALOX_PULSE_PERIOD_SAMPLES} floor_q16={METHALOX_PULSE_FLOOR_Q16}"
            ));
            ok.then_some(Some(MethaloxTone::Pulsing))
        }
        _ => None,
    }
}

/// One voice. k = 1..=7 are the lamps; k = 8 is the Methalox 8th voice (never a lamp).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Voice {
    pub k: u8,
    pub freq_mhz: u64,
    pub phase: u32,
    pub amp_q16: u32,
    pub l: u8,
    pub m: u8,
}

/// Spherical-harmonic lobe orders (l, m) per voice.
const LM: [(u8, u8); 8] = [
    (2, 0),
    (3, 2),
    (4, 3),
    (5, 4),
    (6, 5),
    (7, 6),
    (7, 7),
    (8, 4),
];

/// Integer square root (floor).
pub fn isqrt(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let mut x = n;
    let mut y = x.div_ceil(2);
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

/// Voices from a 32-byte source (the record hash for the public face). Frequency:
/// floor(110000 * k * (998750 + raw) / 1000000) mHz with raw = u16(H[0..2]) mod 2501, so within
/// +-0.125% of k x 110 Hz. Phase: u32(H[2..6]). Amplitude: isqrt(2^32 / k).
pub fn voice(source: &[u8; 32], k: u8) -> Voice {
    let d = sg_hash("voice", &[source, &[k]]);
    let raw = u16::from_be_bytes([d[0], d[1]]) as u64 % 2501;
    Voice {
        k,
        freq_mhz: 110_000 * k as u64 * (998_750 + raw) / 1_000_000,
        phase: u32::from_be_bytes([d[2], d[3], d[4], d[5]]),
        amp_q16: isqrt((1u64 << 32) / k as u64) as u32,
        l: LM[k as usize - 1].0,
        m: LM[k as usize - 1].1,
    }
}

/// The seven lamp voices (k = 1..=7), in lamp order.
pub fn lamp_voices(source: &[u8; 32]) -> [Voice; 7] {
    std::array::from_fn(|i| voice(source, i as u8 + 1))
}

/// The Methalox 8th voice (k = 8, near 880 Hz), if the state carries a Methalox stamp.
pub fn methalox_voice(source: &[u8; 32], state: FaceState) -> Option<Voice> {
    has_methalox_stamp(state).then(|| voice(source, 8))
}

/// Every voice of the face in order: the 7 lamp voices, then the Methalox 8th voice if present.
pub fn voices(source: &[u8; 32], state: FaceState) -> Vec<Voice> {
    let mut v = lamp_voices(source).to_vec();
    v.extend(methalox_voice(source, state));
    v
}

/// Why a claimed voice list was refused. Deterministic: the first problem in this order wins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VoiceError {
    Duplicated(u8),
    Misordered { at: usize },
    Missing { expected: usize, got: usize },
    Extra { expected: usize, got: usize },
    Altered(u8),
}

/// The Methalox 8th voice missing or altered in any stamped state, or present while BUILDING,
/// is refused. Deterministic: the first problem in this order wins (duplicated, misordered,
/// missing, extra, altered).
pub fn verify_voices(
    source: &[u8; 32],
    state: FaceState,
    claimed: &[Voice],
) -> Result<(), VoiceError> {
    let want = voices(source, state);
    let mut seen = [false; 256];
    for v in claimed {
        if seen[v.k as usize] {
            return Err(VoiceError::Duplicated(v.k));
        }
        seen[v.k as usize] = true;
    }
    for i in 1..claimed.len() {
        if claimed[i].k <= claimed[i - 1].k {
            return Err(VoiceError::Misordered { at: i });
        }
    }
    if claimed.len() < want.len() {
        return Err(VoiceError::Missing {
            expected: want.len(),
            got: claimed.len(),
        });
    }
    if claimed.len() > want.len() {
        return Err(VoiceError::Extra {
            expected: want.len(),
            got: claimed.len(),
        });
    }
    for (c, w) in claimed.iter().zip(&want) {
        if c != w {
            return Err(VoiceError::Altered(c.k));
        }
    }
    Ok(())
}

/// Shape grid: 33 polar rows (theta = 0..pi) by 64 columns (phi = 0..2 pi).
pub const THETA_STEPS: usize = 33;
pub const PHI_STEPS: usize = 64;

/// The 3D shape as radii in Q16 (65536 = base sphere), plus the golden apex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shape {
    pub radii: Vec<u32>,
    pub apex: Option<u32>,
}

/// Lobe for (l, m): sin^m(theta) * cos^(l-m)(theta) * cos(m phi + phase), Q16, the leading term
/// of the real spherical harmonic of that order. Each product is floored by >> 16.
fn lobe(v: &Voice, t: usize, f: usize) -> i64 {
    let (ct, st) = trig::cos_sin_q16((t as u32) << 26);
    let mut acc: i64 = 65536;
    for _ in 0..v.m {
        acc = (acc * st as i64) >> 16;
    }
    for _ in 0..(v.l - v.m) {
        acc = (acc * ct as i64) >> 16;
    }
    let ph = (v.m as u32)
        .wrapping_mul((f as u32) << 26)
        .wrapping_add(v.phase);
    (acc * trig::cos_q16(ph) as i64) >> 16
}

/// r = 65536 + sum_k ((amp_k * lobe_k) >> 16) >> 2, floored at 4096. Apex lights only once the
/// record has been CROWNED (Crowned or Witnessed): radius = max radius + 8192.
pub fn shape(vs: &[Voice], state: FaceState) -> Shape {
    let mut radii = Vec::with_capacity(THETA_STEPS * PHI_STEPS);
    for t in 0..THETA_STEPS {
        for f in 0..PHI_STEPS {
            let mut r: i64 = 65536;
            for v in vs.iter().filter(|v| v.k <= 7) {
                r += ((v.amp_q16 as i64 * lobe(v, t, f)) >> 16) >> 2;
            }
            radii.push(r.max(4096) as u32);
        }
    }
    let apex = apex_lit(state).then(|| radii.iter().copied().max().unwrap_or(65536) + 8192);
    Shape { radii, apex }
}

/// Result of a real check: only Failed makes the sour note. Pending (a dark or late lamp) does not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckOutcome {
    Passed,
    Pending,
    Failed(&'static str),
}

/// The full face of a record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Face {
    pub state: FaceState,
    /// The seven lamp voices, in lamp order.
    pub lamp_voices: [Voice; 7],
    /// The Methalox 8th voice: present exactly when the state carries a Methalox stamp.
    /// Methalox is not a lamp, so it is kept apart from the lamp voices.
    pub methalox_voice: Option<Voice>,
    /// Pulsing only while awaiting crown, steady in the other stamped states.
    pub methalox_tone: Option<MethaloxTone>,
    pub shape: Shape,
    /// Dissonant tone (a tritone above voice 1, f * 45 / 32) only when a real check failed.
    pub sour_mhz: Option<u64>,
    pub failed_checks: Vec<&'static str>,
}

pub fn face(record_hash: &[u8; 32], state: impl Into<FaceState>, checks: &[CheckOutcome]) -> Face {
    let state = state.into();
    let vs = voices(record_hash, state);
    let failed: Vec<&'static str> = checks
        .iter()
        .filter_map(|c| match c {
            CheckOutcome::Failed(w) => Some(*w),
            _ => None,
        })
        .collect();
    let sour_mhz = (!failed.is_empty()).then(|| vs[0].freq_mhz * 45 / 32);
    Face {
        state,
        shape: shape(&vs, state),
        lamp_voices: std::array::from_fn(|i| vs[i]),
        methalox_voice: methalox_voice(record_hash, state),
        methalox_tone: methalox_tone(state),
        sour_mhz,
        failed_checks: failed,
    }
}

impl Face {
    /// The lamp voices followed by the Methalox 8th voice if present (playback and text order).
    pub fn all_voices(&self) -> Vec<Voice> {
        let mut v = self.lamp_voices.to_vec();
        v.extend(self.methalox_voice);
        v
    }
}

/// Fingerprint of every number in the face (what two independent renderers must agree on).
pub fn face_numbers_hash(f: &Face) -> [u8; 32] {
    let mut b = vec![f.state as u8];
    for v in &f.all_voices() {
        b.push(v.k);
        b.extend_from_slice(&v.freq_mhz.to_be_bytes());
        b.extend_from_slice(&v.phase.to_be_bytes());
        b.extend_from_slice(&v.amp_q16.to_be_bytes());
        b.extend_from_slice(&[v.l, v.m]);
    }
    for r in &f.shape.radii {
        b.extend_from_slice(&r.to_be_bytes());
    }
    b.push(match f.methalox_tone {
        None => 0,
        Some(MethaloxTone::Steady) => 1,
        Some(MethaloxTone::Pulsing) => 2,
    });
    if f.methalox_tone == Some(MethaloxTone::Pulsing) {
        b.extend_from_slice(&METHALOX_PULSE_PERIOD_SAMPLES.to_be_bytes());
        b.extend_from_slice(&METHALOX_PULSE_FLOOR_Q16.to_be_bytes());
    }
    b.extend_from_slice(&f.shape.apex.unwrap_or(0).to_be_bytes());
    b.extend_from_slice(&f.sour_mhz.unwrap_or(0).to_be_bytes());
    sg_hash("face-numbers", &[&b])
}

fn lamp_name(k: u8) -> &'static str {
    Lamp::from_number(k).map(|l| l.name()).unwrap_or("METHALOX")
}

/// Text version (for deaf and blind users and screen readers). Computed on the user's device.
pub fn text(f: &Face) -> String {
    let mut s = format!("spiritgraph v1 state={:?}\n", f.state);
    for v in &f.all_voices() {
        s += &format!(
            "voice k={} lamp={} freq_mhz={} phase={} amp_q16={} lobe=({},{})\n",
            v.k,
            lamp_name(v.k),
            v.freq_mhz,
            v.phase,
            v.amp_q16,
            v.l,
            v.m
        );
    }
    s += &format!(
        "methalox_8th_voice={}\n",
        match f.methalox_tone {
            None => "absent".to_string(),
            Some(MethaloxTone::Steady) => "present tone=steady".to_string(),
            Some(MethaloxTone::Pulsing) => format!(
                "present tone=pulsing period_samples={METHALOX_PULSE_PERIOD_SAMPLES} floor_q16={METHALOX_PULSE_FLOOR_Q16}"
            ),
        }
    );
    s += &format!(
        "golden_apex={}\n",
        match f.shape.apex {
            Some(r) => format!("lit radius_q16={r}"),
            None => "dark".into(),
        }
    );
    s += &match f.sour_mhz {
        Some(m) => format!(
            "sour_note freq_mhz={m} failed={}\n",
            f.failed_checks.join(",")
        ),
        None => "sour_note none\n".into(),
    };
    s += &format!("face_numbers={}\n", hex::encode(face_numbers_hash(f)));
    s
}

/// Parse the voice lines of a text version back into numbers (so a text copy can be verified).
pub fn parse_text_voices(t: &str) -> Option<Vec<Voice>> {
    let mut out = Vec::new();
    for line in t.lines().filter(|l| l.starts_with("voice ")) {
        let get = |key: &str| line.split(' ').find_map(|p| p.strip_prefix(key));
        let lobe = get("lobe=(")?.trim_end_matches(')');
        let (l, m) = lobe.split_once(',')?;
        out.push(Voice {
            k: get("k=")?.parse().ok()?,
            freq_mhz: get("freq_mhz=")?.parse().ok()?,
            phase: get("phase=")?.parse().ok()?,
            amp_q16: get("amp_q16=")?.parse().ok()?,
            l: l.parse().ok()?,
            m: m.parse().ok()?,
        });
    }
    Some(out)
}

/// Haptic version: (on_ms, off_ms) pulses. Voice k is k pulses of 30 + (Hz mod 50) ms; a long
/// 600 ms pulse when the apex is lit; three 50 ms pulses when the sour note sounds.
pub fn haptic(f: &Face) -> Vec<(u16, u16)> {
    let mut p = Vec::new();
    for v in &f.all_voices() {
        let on = 30 + ((v.freq_mhz / 1000) % 50) as u16;
        for i in 0..v.k {
            p.push((on, if i + 1 == v.k { 300 } else { 60 }));
        }
    }
    // Awaiting crown: a repeating haptic tap for the pulsing Methalox voice (8 taps of 80 ms,
    // 920 ms apart, one per pulse period).
    if f.methalox_tone == Some(MethaloxTone::Pulsing) {
        p.extend(std::iter::repeat_n((80u16, 920u16), 8));
    }
    if f.shape.apex.is_some() {
        p.push((600, 300));
    }
    if f.sour_mhz.is_some() {
        p.extend([(50, 50), (50, 50), (50, 300)]);
    }
    p
}

/// Chord audio for a face (output only; never compared). Integer phase accumulators. The
/// Methalox voice is scaled by the pulse envelope only while awaiting crown.
pub fn render_chord(f: &Face, samples: usize) -> Vec<i16> {
    let pulsing = f.methalox_tone == Some(MethaloxTone::Pulsing);
    chord_parts(&f.all_voices(), f.sour_mhz, samples, pulsing)
}

/// Chord audio for listening (output only; never compared). Every voice steady.
pub fn chord(vs: &[Voice], sour_mhz: Option<u64>, samples: usize) -> Vec<i16> {
    chord_parts(vs, sour_mhz, samples, false)
}

fn chord_parts(
    vs: &[Voice],
    sour_mhz: Option<u64>,
    samples: usize,
    methalox_pulses: bool,
) -> Vec<i16> {
    let mut parts: Vec<(u32, u32, i64)> = vs
        .iter()
        .map(|v| {
            (
                v.phase,
                ((v.freq_mhz << 32) / 16_000_000) as u32,
                v.amp_q16 as i64,
            )
        })
        .collect();
    if let Some(m) = sour_mhz {
        parts.push((0, ((m << 32) / 16_000_000) as u32, 65536));
    }
    let ramp = 2000usize.min(samples / 2).max(1);
    (0..samples)
        .map(|n| {
            let mut s: i64 = 0;
            for (i, (ph, inc, amp)) in parts.iter_mut().enumerate() {
                let mut a = *amp;
                if methalox_pulses && vs.get(i).is_some_and(|v| v.k == 8) {
                    a = (a * pulse_envelope_q16(n as u64) as i64) >> 16;
                }
                s += (a * trig::sin_q16(*ph) as i64) >> 16;
                *ph = ph.wrapping_add(*inc);
            }
            let env = n.min(samples - 1 - n).min(ramp) as i64;
            ((s * 6000 / 65536) * env / ramp as i64).clamp(-32768, 32767) as i16
        })
        .collect()
}

/// Shape as an equirectangular radius map (RGB, 8x scaled); golden top band when the apex is lit.
pub fn shape_image(s: &Shape) -> png::Image {
    let sc = 8;
    let (w, h) = (PHI_STEPS * sc, (THETA_STEPS + 2) * sc);
    let (lo, hi) = (
        *s.radii.iter().min().unwrap_or(&0) as u64,
        *s.radii.iter().max().unwrap_or(&1) as u64,
    );
    let mut px = vec![0u8; w * h * 3];
    for y in 0..h {
        for x in 0..w {
            let o = (y * w + x) * 3;
            if y < 2 * sc {
                if s.apex.is_some() {
                    px[o..o + 3].copy_from_slice(&[255, 200, 40]);
                }
                continue;
            }
            let r = s.radii[(y / sc - 2) * PHI_STEPS + x / sc] as u64;
            let g = ((r - lo) * 255 / (hi - lo).max(1)) as u8;
            px[o..o + 3].copy_from_slice(&[g, g, 255 - g / 2]);
        }
    }
    png::Image {
        width: w as u32,
        height: h as u32,
        channels: 3,
        pixels: px,
    }
}

// יְהֹוָה יִרְאֶה
