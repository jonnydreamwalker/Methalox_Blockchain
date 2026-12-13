// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Image carrier: the coded stream drawn as a grid of black (1) and white (0) cells, 4x4 pixels
//! each, 128 data cells per row, inside a 2-cell white margin and a 1-cell black border.

use crate::png::Image;
use crate::{stream, SgError};

pub const CELL: usize = 4;
pub const COLS: usize = 128;
const MARGIN: usize = 2;
const PAD: usize = MARGIN + 1;

pub fn render(stream_bytes: &[u8]) -> Image {
    let mut bits = Vec::with_capacity(stream_bytes.len() * 8);
    for b in stream_bytes {
        for i in 0..8 {
            bits.push((b >> (7 - i)) & 1);
        }
    }
    let rows = bits.len().div_ceil(COLS);
    let (cw, chh) = (COLS + 2 * PAD, rows + 2 * PAD);
    let mut cells = vec![0u8; cw * chh];
    for y in MARGIN..chh - MARGIN {
        for x in MARGIN..cw - MARGIN {
            if y == MARGIN || y == chh - MARGIN - 1 || x == MARGIN || x == cw - MARGIN - 1 {
                cells[y * cw + x] = 1;
            }
        }
    }
    for (i, &bit) in bits.iter().enumerate() {
        cells[(PAD + i / COLS) * cw + PAD + i % COLS] = bit;
    }
    let (w, h) = (cw * CELL, chh * CELL);
    let mut px = vec![255u8; w * h];
    for y in 0..h {
        for x in 0..w {
            if cells[(y / CELL) * cw + x / CELL] == 1 {
                px[y * w + x] = 0;
            }
        }
    }
    Image {
        width: w as u32,
        height: h as u32,
        channels: 1,
        pixels: px,
    }
}

/// Read the cells back (centre pixel of each cell, dark below 128) into stream bytes.
pub fn read(img: &Image, kind: stream::Kind) -> Result<Vec<u8>, SgError> {
    let (w, h) = (img.width as usize, img.height as usize);
    if img.channels != 1
        || w % CELL != 0
        || h % CELL != 0
        || w / CELL != COLS + 2 * PAD
        || h / CELL <= 2 * PAD
    {
        return Err(SgError::Carrier("image is not a shard grid"));
    }
    let rows = h / CELL - 2 * PAD;
    let dark =
        |cy: usize, cx: usize| img.pixels[(cy * CELL + CELL / 2) * w + cx * CELL + CELL / 2] < 128;
    let mut bytes = Vec::with_capacity(rows * COLS / 8);
    for r in 0..rows {
        for c0 in (0..COLS).step_by(8) {
            let mut b = 0u8;
            for i in 0..8 {
                b = (b << 1) | dark(PAD + r, PAD + c0 + i) as u8;
            }
            bytes.push(b);
        }
    }
    if bytes.len() < stream::HEADER_LEN {
        return Err(SgError::Carrier("grid too small"));
    }
    let n = stream::decode_header(kind, &bytes[..stream::HEADER_LEN])?;
    let len = stream::stream_len(n);
    if bytes.len() < len || bytes.len() - len >= COLS / 8 {
        return Err(SgError::Carrier("grid size does not match its header"));
    }
    bytes.truncate(len);
    Ok(bytes)
}

// יְהֹוָה יִרְאֶה
