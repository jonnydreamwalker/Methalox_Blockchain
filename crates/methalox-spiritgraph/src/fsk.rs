// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Sound carrier: 16-tone FSK, 16 kHz, 10 ms symbols (160 samples), tones 1000..2500 Hz every
//! 100 Hz (orthogonal over one symbol), 4 bits per symbol, so 50 bytes per second before coding.
//! Fixed point throughout: tone tables come from trig::cos_sin_q16; the demodulator correlates in
//! i64 and compares energies in i128. Its output is a coded stream (Reed-Solomon, frame check)
//! and then a cryptographic check, so a wrong symbol decision can never pass silently.

use crate::{stream, trig, SgError};
use std::sync::OnceLock;

pub const N: usize = 160;
pub const TONES: usize = 16;
pub const F0: u64 = 1000;
pub const STEP: u64 = 100;
pub const AMP: i64 = 19_660;
pub const LEAD: usize = 800;
const PREAMBLE: [u8; 8] = [0, 15, 0, 15, 0, 15, 0, 15];

struct Tables {
    cos: Vec<[i32; N]>,
    sin: Vec<[i32; N]>,
    wave: Vec<[i16; N]>,
}

fn tables() -> &'static Tables {
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| {
        let mut t = Tables {
            cos: vec![],
            sin: vec![],
            wave: vec![],
        };
        for i in 0..TONES as u64 {
            let f = F0 + STEP * i;
            let (mut c, mut s, mut w) = ([0i32; N], [0i32; N], [0i16; N]);
            for n in 0..N {
                let ph = ((((f * n as u64) % 16_000) << 32) / 16_000) as u32;
                let (cv, sv) = trig::cos_sin_q16(ph);
                c[n] = cv;
                s[n] = sv;
                w[n] = ((sv as i64 * AMP) >> 16) as i16;
            }
            t.cos.push(c);
            t.sin.push(s);
            t.wave.push(w);
        }
        t
    })
}

/// Modulate a coded stream: 50 ms silence, preamble, nibbles (high first), 50 ms silence.
pub fn modulate(stream_bytes: &[u8]) -> Vec<i16> {
    let t = tables();
    let mut out = vec![0i16; LEAD];
    let mut syms: Vec<u8> = PREAMBLE.to_vec();
    for b in stream_bytes {
        syms.push(b >> 4);
        syms.push(b & 15);
    }
    for s in syms {
        out.extend_from_slice(&t.wave[s as usize]);
    }
    out.extend(std::iter::repeat_n(0i16, LEAD));
    out
}

fn mags(w: &[i16]) -> [u128; TONES] {
    let t = tables();
    let mut m = [0u128; TONES];
    for (i, mi) in m.iter_mut().enumerate() {
        let (mut a, mut b) = (0i64, 0i64);
        for n in 0..N {
            a += w[n] as i64 * t.cos[i][n] as i64;
            b += w[n] as i64 * t.sin[i][n] as i64;
        }
        *mi = (a as i128 * a as i128 + b as i128 * b as i128) as u128;
    }
    m
}

fn score(x: &[i16], off: usize) -> Option<u128> {
    let mut s = 0u128;
    for (k, &want) in PREAMBLE.iter().enumerate() {
        let a = off + k * N;
        if a + N > x.len() {
            return None;
        }
        let m = mags(&x[a..a + N]);
        let tot: u128 = m.iter().sum();
        s += m[want as usize] * 1000 / (tot + 1);
    }
    Some(s)
}

fn find_start(x: &[i16]) -> Result<usize, SgError> {
    let limit = x.len().saturating_sub(8 * N).min(4800);
    let mut best = (0u128, 0usize);
    let mut o = 0;
    while o <= limit {
        if let Some(s) = score(x, o) {
            if s > best.0 {
                best = (s, o);
            }
        }
        o += 16;
    }
    let lo = best.1.saturating_sub(16);
    for o in lo..=best.1 + 16 {
        if let Some(s) = score(x, o) {
            if s > best.0 {
                best = (s, o);
            }
        }
    }
    if best.0 < 4000 {
        return Err(SgError::Carrier("no sound preamble found"));
    }
    Ok(best.1)
}

fn read_bytes(x: &[i16], start: usize, count: usize) -> Result<Vec<u8>, SgError> {
    let mut out = Vec::with_capacity(count);
    for k in 0..count {
        let mut nib = [0u8; 2];
        for (h, slot) in nib.iter_mut().enumerate() {
            let a = start + (2 * k + h) * N;
            if a + N > x.len() {
                return Err(SgError::Carrier("sound ends too early"));
            }
            let m = mags(&x[a..a + N]);
            let mut best = 0;
            for i in 1..TONES {
                if m[i] > m[best] {
                    best = i;
                }
            }
            *slot = best as u8;
        }
        out.push((nib[0] << 4) | nib[1]);
    }
    Ok(out)
}

/// Demodulate a sound into the raw coded stream bytes (header plus blocks).
pub fn demodulate(x: &[i16], kind: stream::Kind) -> Result<Vec<u8>, SgError> {
    let start = find_start(x)? + PREAMBLE.len() * N;
    let mut s = read_bytes(x, start, stream::HEADER_LEN)?;
    let n = stream::decode_header(kind, &s)?;
    let rest = read_bytes(
        x,
        start + stream::HEADER_LEN * 2 * N,
        stream::stream_len(n) - stream::HEADER_LEN,
    )?;
    s.extend_from_slice(&rest);
    Ok(s)
}

// יְהֹוָה יִרְאֶה
