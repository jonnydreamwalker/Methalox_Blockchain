// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Minimal strict PNG: 8-bit grayscale or RGB, no interlace, filter 0 on every row, zlib with
//! stored (uncompressed) deflate blocks only. Written here to avoid a new dependency. The reader
//! accepts exactly what the writer produces (plus skipped ancillary chunks); a PNG re-saved by
//! another tool with compression is refused, which is a stated limit.

use crate::SgError;

const SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const MAX_PIXELS: usize = 1 << 24;

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 == 1 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
    }
    !c
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &x in data {
        a = (a + x as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

fn chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let mut t = tag.to_vec();
    t.extend_from_slice(data);
    out.extend_from_slice(&t);
    out.extend_from_slice(&crc32(&t).to_be_bytes());
}

/// Image: width, height, channels (1 gray or 3 RGB), pixels row by row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub width: u32,
    pub height: u32,
    pub channels: u8,
    pub pixels: Vec<u8>,
}

pub fn write(img: &Image) -> Vec<u8> {
    let row = img.width as usize * img.channels as usize;
    let mut raw = Vec::with_capacity((row + 1) * img.height as usize);
    for r in img.pixels.chunks(row) {
        raw.push(0);
        raw.extend_from_slice(r);
    }
    let mut z = vec![0x78, 0x01];
    let blocks: Vec<&[u8]> = raw.chunks(65_535).collect();
    for (i, b) in blocks.iter().enumerate() {
        z.push(if i + 1 == blocks.len() { 1 } else { 0 });
        z.extend_from_slice(&(b.len() as u16).to_le_bytes());
        z.extend_from_slice(&(!(b.len() as u16)).to_le_bytes());
        z.extend_from_slice(b);
    }
    z.extend_from_slice(&adler32(&raw).to_be_bytes());
    let mut out = SIG.to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&img.width.to_be_bytes());
    ihdr.extend_from_slice(&img.height.to_be_bytes());
    ihdr.extend_from_slice(&[8, if img.channels == 3 { 2 } else { 0 }, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &z);
    chunk(&mut out, b"IEND", &[]);
    out
}

pub fn read(b: &[u8]) -> Result<Image, SgError> {
    let e = |m| Err(SgError::Carrier(m));
    if b.len() < 8 || &b[..8] != SIG {
        return e("not a PNG");
    }
    let mut pos = 8;
    let (mut w, mut h, mut ch) = (0u32, 0u32, 0u8);
    let mut z = Vec::new();
    let mut seen_end = false;
    let mut first = true;
    while pos + 12 <= b.len() {
        let len = u32::from_be_bytes(b[pos..pos + 4].try_into().expect("4")) as usize;
        let end = (pos + 8)
            .checked_add(len)
            .ok_or(SgError::Carrier("chunk"))?;
        if end + 4 > b.len() {
            return e("chunk runs past end");
        }
        let tag = &b[pos + 4..pos + 8];
        if crc32(&b[pos + 4..end]) != u32::from_be_bytes(b[end..end + 4].try_into().expect("4")) {
            return e("chunk CRC");
        }
        let data = &b[pos + 8..end];
        if first != (tag == b"IHDR") {
            return e("IHDR must come first");
        }
        first = false;
        match tag {
            b"IHDR" => {
                if len != 13 {
                    return e("IHDR length");
                }
                w = u32::from_be_bytes(data[0..4].try_into().expect("4"));
                h = u32::from_be_bytes(data[4..8].try_into().expect("4"));
                ch = match (data[8], data[9]) {
                    (8, 0) => 1,
                    (8, 2) => 3,
                    _ => return e("only 8-bit gray or RGB"),
                };
                if data[10..13] != [0, 0, 0] {
                    return e("interlace or method");
                }
                if w == 0 || h == 0 || (w as usize).saturating_mul(h as usize) > MAX_PIXELS {
                    return e("image size");
                }
            }
            b"IDAT" => z.extend_from_slice(data),
            b"IEND" => {
                seen_end = true;
                pos = end + 4;
                break;
            }
            _ => {
                if tag[0] & 0x20 == 0 {
                    return e("unknown critical chunk");
                }
            }
        }
        pos = end + 4;
    }
    if !seen_end || pos != b.len() || ch == 0 {
        return e("PNG structure");
    }
    let row = w as usize * ch as usize;
    let want = (row + 1) * h as usize;
    if z.len() < 6 || z[0] != 0x78 || z[1] != 0x01 {
        return e("zlib header");
    }
    let mut raw = Vec::with_capacity(want);
    let mut p = 2;
    loop {
        if p + 5 > z.len() {
            return e("deflate truncated");
        }
        let hdr = z[p];
        if hdr & !1 != 0 {
            return e("only stored deflate blocks");
        }
        let l = u16::from_le_bytes([z[p + 1], z[p + 2]]);
        if !l != u16::from_le_bytes([z[p + 3], z[p + 4]]) {
            return e("stored block length");
        }
        p += 5;
        if p + l as usize > z.len() || raw.len() + l as usize > want {
            return e("stored block size");
        }
        raw.extend_from_slice(&z[p..p + l as usize]);
        p += l as usize;
        if hdr & 1 == 1 {
            break;
        }
    }
    if p + 4 != z.len() || adler32(&raw).to_be_bytes() != z[p..p + 4] || raw.len() != want {
        return e("zlib trailer");
    }
    let mut pixels = Vec::with_capacity(row * h as usize);
    for r in raw.chunks(row + 1) {
        if r[0] != 0 {
            return e("row filter must be 0");
        }
        pixels.extend_from_slice(&r[1..]);
    }
    Ok(Image {
        width: w,
        height: h,
        channels: ch,
        pixels,
    })
}

// יְהֹוָה יִרְאֶה
