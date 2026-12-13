// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Strict WAV: RIFF/WAVE, PCM, mono, 16-bit, 16 kHz. Unknown chunks are skipped; sizes must add up.

use crate::SgError;

pub const RATE: u32 = 16_000;
const MAX_SAMPLES: usize = 16_000 * 600;

pub fn write(samples: &[i16]) -> Vec<u8> {
    let data_len = (samples.len() * 2) as u32;
    let mut v = Vec::with_capacity(44 + samples.len() * 2);
    v.extend_from_slice(b"RIFF");
    v.extend_from_slice(&(36 + data_len).to_le_bytes());
    v.extend_from_slice(b"WAVEfmt ");
    v.extend_from_slice(&16u32.to_le_bytes());
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&RATE.to_le_bytes());
    v.extend_from_slice(&(RATE * 2).to_le_bytes());
    v.extend_from_slice(&2u16.to_le_bytes());
    v.extend_from_slice(&16u16.to_le_bytes());
    v.extend_from_slice(b"data");
    v.extend_from_slice(&data_len.to_le_bytes());
    for s in samples {
        v.extend_from_slice(&s.to_le_bytes());
    }
    v
}

pub fn read(b: &[u8]) -> Result<Vec<i16>, SgError> {
    if b.len() < 12 || &b[..4] != b"RIFF" || &b[8..12] != b"WAVE" {
        return Err(SgError::Carrier("not a WAV file"));
    }
    if u32::from_le_bytes(b[4..8].try_into().expect("4")) as usize != b.len() - 8 {
        return Err(SgError::Carrier("RIFF size"));
    }
    let mut pos = 12;
    let mut fmt_ok = false;
    while pos + 8 <= b.len() {
        let id = &b[pos..pos + 4];
        let len = u32::from_le_bytes(b[pos + 4..pos + 8].try_into().expect("4")) as usize;
        let start = pos + 8;
        let end = start
            .checked_add(len)
            .ok_or(SgError::Carrier("chunk size"))?;
        if end > b.len() {
            return Err(SgError::Carrier("chunk runs past end"));
        }
        if id == b"fmt " {
            let f = &b[start..end];
            if len != 16
                || f[0..2] != 1u16.to_le_bytes()
                || f[2..4] != 1u16.to_le_bytes()
                || f[4..8] != RATE.to_le_bytes()
                || f[8..12] != (RATE * 2).to_le_bytes()
                || f[12..14] != 2u16.to_le_bytes()
                || f[14..16] != 16u16.to_le_bytes()
            {
                return Err(SgError::Carrier("WAV must be PCM mono 16-bit 16 kHz"));
            }
            fmt_ok = true;
        } else if id == b"data" {
            if !fmt_ok {
                return Err(SgError::Carrier("data before fmt"));
            }
            if !len.is_multiple_of(2) || len / 2 > MAX_SAMPLES {
                return Err(SgError::Carrier("data size"));
            }
            return Ok(b[start..end]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| i16::from_le_bytes(*c))
                .collect());
        }
        pos = end + (len & 1);
    }
    Err(SgError::Carrier("no data chunk"))
}

// יְהֹוָה יִרְאֶה
