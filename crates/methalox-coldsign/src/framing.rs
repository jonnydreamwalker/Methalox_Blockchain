// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Device-independent transport framing: split one message into numbered, checksummed frames and
//! put it back together on the other side. The same frames travel as animated QR codes, USB
//! reports or NFC APDU payloads; only the frame size changes (`FrameProfile`).
//!
//! Frame layout (big-endian), `FRAME_OVERHEAD_BYTES` = 17 bytes around the payload:
//!   magic "MF" (2) ‖ version (1) ‖ message id (4) ‖ sequence (2) ‖ total (2) ‖ payload length (2)
//!   ‖ payload ‖ CRC-32 (4) over everything before it.
//!
//! The CRC-32 catches accidental corruption (a misread QR, a dropped USB byte). It is not
//! authentication. Integrity against a hostile link rests on the envelope: the device re-derives
//! what it shows from the bytes it signs, and the wallet verifies the signature over its own bytes.

use crate::consts::*;
use crate::error::FramingError;

/// CRC-32/ISO-HDLC (the common "CRC-32": reflected polynomial 0xEDB88320, init and final XOR
/// 0xFFFFFFFF). Check value over ASCII "123456789" is 0xCBF43926.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// How large one whole frame (header, payload and checksum) may be on a given link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameProfile {
    max_frame_bytes: usize,
}

impl FrameProfile {
    /// Animated QR codes.
    pub const QR: FrameProfile = FrameProfile {
        max_frame_bytes: FRAME_BYTES_QR,
    };
    /// NFC short APDUs (255 data bytes).
    pub const NFC_SHORT_APDU: FrameProfile = FrameProfile {
        max_frame_bytes: FRAME_BYTES_NFC_SHORT_APDU,
    };
    /// 64-byte USB HID reports.
    pub const USB_HID: FrameProfile = FrameProfile {
        max_frame_bytes: FRAME_BYTES_USB_HID,
    };

    /// A custom link. The frame must leave room for at least one payload byte and fit the format.
    pub fn new(max_frame_bytes: usize) -> Result<Self, FramingError> {
        if max_frame_bytes <= FRAME_OVERHEAD_BYTES || max_frame_bytes > MAX_FRAME_BYTES {
            return Err(FramingError::BadFrameSize(max_frame_bytes));
        }
        Ok(FrameProfile { max_frame_bytes })
    }

    pub const fn max_frame_bytes(self) -> usize {
        self.max_frame_bytes
    }

    /// Payload bytes one frame carries.
    pub const fn payload_capacity(self) -> usize {
        self.max_frame_bytes - FRAME_OVERHEAD_BYTES
    }
}

/// One parsed, checksum-verified frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub message_id: u32,
    pub seq: u16,
    pub total: u16,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FRAME_OVERHEAD_BYTES + self.payload.len());
        out.extend_from_slice(&FRAME_MAGIC);
        out.push(FRAME_VERSION);
        out.extend_from_slice(&self.message_id.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.total.to_be_bytes());
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.payload);
        let crc = crc32(&out);
        out.extend_from_slice(&crc.to_be_bytes());
        out
    }

    /// Strict parse: magic, version, exact length, checksum, and a sequence inside the total.
    pub fn parse(bytes: &[u8]) -> Result<Self, FramingError> {
        if bytes.len() < FRAME_OVERHEAD_BYTES {
            return Err(FramingError::Truncated);
        }
        if bytes[..2] != FRAME_MAGIC {
            return Err(FramingError::BadMagic);
        }
        if bytes[2] != FRAME_VERSION {
            return Err(FramingError::UnsupportedVersion(bytes[2]));
        }
        let (body, crc_bytes) = bytes.split_at(bytes.len() - FRAME_CRC_BYTES);
        let stored = u32::from_be_bytes([crc_bytes[0], crc_bytes[1], crc_bytes[2], crc_bytes[3]]);
        if crc32(body) != stored {
            return Err(FramingError::BadChecksum);
        }
        let message_id = u32::from_be_bytes([bytes[3], bytes[4], bytes[5], bytes[6]]);
        let seq = u16::from_be_bytes([bytes[7], bytes[8]]);
        let total = u16::from_be_bytes([bytes[9], bytes[10]]);
        let payload_len = u16::from_be_bytes([bytes[11], bytes[12]]) as usize;
        let payload = &body[FRAME_HEADER_BYTES..];
        if payload.len() != payload_len {
            return Err(FramingError::BadLength);
        }
        if total == 0 || total as usize > MAX_FRAMES_PER_MESSAGE || seq >= total {
            return Err(FramingError::InvalidSequence { seq, total });
        }
        Ok(Frame {
            message_id,
            seq,
            total,
            payload: payload.to_vec(),
        })
    }
}

/// Split `message` into encoded frames for `profile`. Every frame but the last is full.
pub fn split_message(
    profile: FrameProfile,
    message_id: u32,
    message: &[u8],
) -> Result<Vec<Vec<u8>>, FramingError> {
    if message.is_empty() {
        return Err(FramingError::EmptyMessage);
    }
    if message.len() > MAX_MESSAGE_BYTES {
        return Err(FramingError::MessageTooLarge {
            max: MAX_MESSAGE_BYTES,
            got: message.len(),
        });
    }
    let chunks: Vec<&[u8]> = message.chunks(profile.payload_capacity()).collect();
    if chunks.len() > MAX_FRAMES_PER_MESSAGE {
        return Err(FramingError::TooManyFrames {
            max: MAX_FRAMES_PER_MESSAGE,
            got: chunks.len(),
        });
    }
    let total = chunks.len() as u16;
    Ok(chunks
        .into_iter()
        .enumerate()
        .map(|(i, c)| {
            Frame {
                message_id,
                seq: i as u16,
                total,
                payload: c.to_vec(),
            }
            .encode()
        })
        .collect())
}

/// What `Reassembler::push` reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Progress {
    /// Frames are still missing.
    Incomplete { received: u16, total: u16 },
    /// The last frame arrived; the whole message, in order.
    Complete(Vec<u8>),
}

struct InProgress {
    message_id: u32,
    total: u16,
    slots: Vec<Option<Vec<u8>>>,
    received: u16,
    bytes: usize,
}

/// Collects frames of one message in any order. A frame that fails to parse or conflicts with
/// the message is rejected and changes nothing, so the caller can simply wait for a resend.
pub struct Reassembler {
    max_message_bytes: usize,
    current: Option<InProgress>,
}

impl Reassembler {
    /// `max_message_bytes` is the largest message accepted (at most MAX_MESSAGE_BYTES).
    pub fn new(max_message_bytes: usize) -> Self {
        Reassembler {
            max_message_bytes: max_message_bytes.min(MAX_MESSAGE_BYTES),
            current: None,
        }
    }

    pub fn push(&mut self, frame_bytes: &[u8]) -> Result<Progress, FramingError> {
        let frame = Frame::parse(frame_bytes)?;
        if self.current.is_none() {
            self.current = Some(InProgress {
                message_id: frame.message_id,
                total: frame.total,
                slots: vec![None; frame.total as usize],
                received: 0,
                bytes: 0,
            });
        }
        let cur = self.current.as_mut().expect("set just above");
        if frame.message_id != cur.message_id {
            return Err(FramingError::MessageIdMismatch {
                expected: cur.message_id,
                got: frame.message_id,
            });
        }
        if frame.total != cur.total {
            return Err(FramingError::TotalMismatch {
                expected: cur.total,
                got: frame.total,
            });
        }
        let slot = &mut cur.slots[frame.seq as usize];
        match slot {
            Some(existing) if *existing == frame.payload => {
                return Ok(Progress::Incomplete {
                    received: cur.received,
                    total: cur.total,
                });
            }
            Some(_) => return Err(FramingError::ConflictingDuplicate { seq: frame.seq }),
            None => {}
        }
        let new_bytes = cur.bytes + frame.payload.len();
        if new_bytes > self.max_message_bytes {
            let max = self.max_message_bytes;
            // A message that is too large can never complete: drop it so the next one starts clean.
            self.current = None;
            return Err(FramingError::MessageTooLarge {
                max,
                got: new_bytes,
            });
        }
        *slot = Some(frame.payload);
        cur.bytes = new_bytes;
        cur.received += 1;
        if cur.received < cur.total {
            return Ok(Progress::Incomplete {
                received: cur.received,
                total: cur.total,
            });
        }
        let done = self.current.take().expect("in progress");
        let mut message = Vec::with_capacity(done.bytes);
        for part in done.slots.into_iter().flatten() {
            message.extend_from_slice(&part);
        }
        Ok(Progress::Complete(message))
    }

    /// Sequence numbers not yet received (empty when idle).
    pub fn missing(&self) -> Vec<u16> {
        match &self.current {
            None => Vec::new(),
            Some(c) => c
                .slots
                .iter()
                .enumerate()
                .filter(|(_, s)| s.is_none())
                .map(|(i, _)| i as u16)
                .collect(),
        }
    }

    /// True when no message is in progress.
    pub fn is_idle(&self) -> bool {
        self.current.is_none()
    }

    /// The error to report if the link gives up now.
    pub fn incomplete_error(&self) -> FramingError {
        FramingError::Incomplete {
            missing: self.missing(),
        }
    }

    /// Abandon the message in progress.
    pub fn reset(&mut self) {
        self.current = None;
    }
}

// יְהֹוָה יִרְאֶה
