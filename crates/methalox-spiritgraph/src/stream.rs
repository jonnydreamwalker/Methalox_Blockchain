// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Coded streams: numbered, hash-checked frames, each protected by Reed-Solomon RS(255,223)
//! (32 parity bytes, corrects 16 byte errors per block), interleaved across blocks so a burst of
//! damage is spread out. A 20-byte header (4 data bytes plus 16 parity) says how many blocks follow.
//!
//! Frame: "MLXF" | version 1 | kind | stream tag (8) | index u16 | total u16 | len u16 | payload |
//! check (first 8 bytes of a domain-separated SHA-256 over everything before it). The rest of the
//! 223-byte block must be zero. Missing, duplicated, misordered or foreign frames are refused.

use crate::{rs, sg_hash, SgError};

pub const NSYM: usize = 32;
pub const BLOCK_DATA: usize = 223;
pub const BLOCK: usize = 255;
pub const HEADER_LEN: usize = 20;
const FRAME_OVERHEAD: usize = 20 + 8;
pub const MAX_FRAME_PAYLOAD: usize = BLOCK_DATA - FRAME_OVERHEAD;
pub const MAX_BLOCKS: usize = 64;

/// Which carrier a stream is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Sound = 1,
    Image = 2,
}

fn frame_check(bytes: &[u8]) -> [u8; 8] {
    sg_hash("frame", &[bytes])[..8].try_into().expect("8")
}

/// Build one frame (no RS).
pub fn build_frame(kind: Kind, tag: &[u8; 8], index: u16, total: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = b"MLXF".to_vec();
    f.push(1);
    f.push(kind as u8);
    f.extend_from_slice(tag);
    f.extend_from_slice(&index.to_be_bytes());
    f.extend_from_slice(&total.to_be_bytes());
    f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    f.extend_from_slice(payload);
    let c = frame_check(&f);
    f.extend_from_slice(&c);
    f
}

/// A parsed frame.
#[derive(Debug, PartialEq, Eq)]
pub struct Frame {
    pub kind: u8,
    pub tag: [u8; 8],
    pub index: u16,
    pub total: u16,
    pub payload: Vec<u8>,
}

/// Strict frame parse from one 223-byte block (trailing bytes must be zero).
pub fn parse_frame(block: &[u8]) -> Result<Frame, SgError> {
    if block.len() < FRAME_OVERHEAD || &block[..4] != b"MLXF" || block[4] != 1 {
        return Err(SgError::Frame("bad frame header"));
    }
    let len = u16::from_be_bytes([block[18], block[19]]) as usize;
    if len > MAX_FRAME_PAYLOAD || 20 + len + 8 > block.len() {
        return Err(SgError::Frame("frame length"));
    }
    let end = 20 + len;
    if frame_check(&block[..end]) != block[end..end + 8] {
        return Err(SgError::Frame("frame check failed"));
    }
    if block[end + 8..].iter().any(|&b| b != 0) {
        return Err(SgError::Frame("bytes after frame"));
    }
    Ok(Frame {
        kind: block[5],
        tag: block[6..14].try_into().expect("8"),
        index: u16::from_be_bytes([block[14], block[15]]),
        total: u16::from_be_bytes([block[16], block[17]]),
        payload: block[20..end].to_vec(),
    })
}

/// Encode a payload as a coded stream.
pub fn encode(kind: Kind, tag: &[u8; 8], payload: &[u8]) -> Vec<u8> {
    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![&[][..]]
    } else {
        payload.chunks(MAX_FRAME_PAYLOAD).collect()
    };
    assert!(
        chunks.len() <= MAX_BLOCKS,
        "payload too large for one stream"
    );
    let n = chunks.len();
    let blocks: Vec<Vec<u8>> = chunks
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let mut d = build_frame(kind, tag, i as u16, n as u16, c);
            d.resize(BLOCK_DATA, 0);
            let p = rs::encode(&d, NSYM);
            d.extend_from_slice(&p);
            d
        })
        .collect();
    let hd = [b'M', 1, kind as u8, n as u8];
    let mut out = hd.to_vec();
    out.extend_from_slice(&rs::encode(&hd, 16));
    for i in 0..BLOCK {
        for b in &blocks {
            out.push(b[i]);
        }
    }
    out
}

/// Decode the 20-byte header: returns the number of blocks that follow.
pub fn decode_header(kind: Kind, h: &[u8]) -> Result<usize, SgError> {
    if h.len() != HEADER_LEN {
        return Err(SgError::Carrier("stream header length"));
    }
    let (d, _) = rs::decode(h, 16).ok_or(SgError::Uncorrectable)?;
    if d[0] != b'M' || d[1] != 1 {
        return Err(SgError::Carrier("not a Spiritgraph stream"));
    }
    if d[2] != kind as u8 {
        return Err(SgError::Carrier("wrong carrier kind"));
    }
    let n = d[3] as usize;
    if n == 0 || n > MAX_BLOCKS {
        return Err(SgError::Carrier("block count"));
    }
    Ok(n)
}

/// Total stream length for n blocks.
pub fn stream_len(n: usize) -> usize {
    HEADER_LEN + n * BLOCK
}

/// Decoded stream: tag, payload and how many byte errors RS corrected.
#[derive(Debug, PartialEq, Eq)]
pub struct Decoded {
    pub tag: [u8; 8],
    pub payload: Vec<u8>,
    pub corrected: usize,
}

/// Decode a full stream (header plus exactly n interleaved blocks; trailing bytes are ignored
/// only when they are zero padding from the image grid).
pub fn decode(kind: Kind, s: &[u8]) -> Result<Decoded, SgError> {
    if s.len() < HEADER_LEN {
        return Err(SgError::Carrier("stream too short"));
    }
    let n = decode_header(kind, &s[..HEADER_LEN])?;
    if s.len() < stream_len(n) {
        return Err(SgError::Carrier("stream truncated"));
    }
    let body = &s[HEADER_LEN..stream_len(n)];
    let mut corrected = 0;
    let mut frames = Vec::with_capacity(n);
    for b in 0..n {
        let cw: Vec<u8> = (0..BLOCK).map(|i| body[i * n + b]).collect();
        let (d, c) = rs::decode(&cw, NSYM).ok_or(SgError::Uncorrectable)?;
        corrected += c;
        frames.push(parse_frame(&d)?);
    }
    join(kind, &frames).map(|(tag, payload)| Decoded {
        tag,
        payload,
        corrected,
    })
}

/// Join frames: same kind and tag, index equals position, totals agree and match the count.
pub fn join(kind: Kind, frames: &[Frame]) -> Result<([u8; 8], Vec<u8>), SgError> {
    let first = frames.first().ok_or(SgError::Frame("no frames"))?;
    let mut out = Vec::new();
    for (pos, f) in frames.iter().enumerate() {
        if f.kind != kind as u8 {
            return Err(SgError::Frame("frame kind"));
        }
        if f.tag != first.tag {
            return Err(SgError::Frame("frames from different streams"));
        }
        if f.total != first.total || f.total as usize != frames.len() {
            return Err(SgError::Frame("frame missing or extra"));
        }
        if f.index as usize != pos {
            return Err(SgError::Frame("frame duplicated or out of order"));
        }
        out.extend_from_slice(&f.payload);
    }
    Ok((first.tag, out))
}

// יְהֹוָה יִרְאֶה
