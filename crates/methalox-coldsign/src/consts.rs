// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Every number the cold-signing protocol fixes, in one place. The spec
//! (docs/HARDWARE_WALLET_SPEC.md) quotes these values; the tests pin them.

use methalox_crypto::slhdsa::{
    SLH_DSA_SHA2_192S_PUBLIC_KEY_BYTES, SLH_DSA_SHA2_192S_SIGNATURE_BYTES,
};
use methalox_crypto::{MLDSA44_PUBLIC_KEY_BYTES, MLDSA44_SIGNATURE_BYTES};

/// First four bytes of every request and response envelope: "MXCS" (Methalox Cold Signing).
pub const ENVELOPE_MAGIC: [u8; 4] = *b"MXCS";
/// The only envelope version this crate reads or writes. Anything else is rejected.
pub const ENVELOPE_VERSION: u8 = 1;
/// Envelope message type: wallet to device.
pub const MSG_TYPE_REQUEST: u8 = 0x01;
/// Envelope message type: device to wallet.
pub const MSG_TYPE_RESPONSE: u8 = 0x02;

/// Domain prefix of the request hash a response is bound to.
pub const REQUEST_HASH_DOMAIN: &[u8] = b"METHALOX-COLDSIGN-REQUEST-V1\0";

/// Longest chain ID the envelope can carry (the accepted value is exactly methalox_types::CHAIN_ID).
pub const MAX_CHAIN_ID_BYTES: usize = 32;
/// Longest key reference (device-defined slot or derivation path bytes).
pub const MAX_KEY_REF_BYTES: usize = 32;
/// Longest single display string (an address is 64 hex characters).
pub const MAX_DISPLAY_TEXT_BYTES: usize = 128;
/// Longest transaction signing-bytes payload a request may carry.
pub const MAX_SIGNING_BYTES: usize = 16 * 1024;

/// Signature flag: ML-DSA-44 is required / present. Always set.
pub const SIG_FLAG_MLDSA44: u8 = 0b01;
/// Signature flag: SLH-DSA-SHA2-192s is required / present (major actions only).
pub const SIG_FLAG_SLHDSA192S: u8 = 0b10;
/// Every flag bit this version defines; any other bit is rejected.
pub const SIG_FLAGS_KNOWN: u8 = SIG_FLAG_MLDSA44 | SIG_FLAG_SLHDSA192S;

/// Fixed part of a request: magic, type, version, then the three one-byte-count fields' counts,
/// flags, major action, kind, amount, fee and the signing-bytes length.
const REQUEST_FIXED_BYTES: usize = 4 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 8 + 8 + 3 + 4;
/// Upper bound on an encoded request; longer input is rejected before any parsing.
pub const MAX_REQUEST_BYTES: usize = REQUEST_FIXED_BYTES
    + MAX_CHAIN_ID_BYTES
    + MAX_KEY_REF_BYTES
    + 3 * MAX_DISPLAY_TEXT_BYTES
    + MAX_SIGNING_BYTES;

/// Response header: magic, type, version, request hash, status.
pub const RESPONSE_HEADER_BYTES: usize = 4 + 1 + 1 + 32 + 1;
/// Length of the request hash a response carries.
pub const REQUEST_HASH_BYTES: usize = 32;
/// Exact length of a signed response with ML-DSA-44 only (header, flags, key, signature).
pub const RESPONSE_MLDSA_ONLY_BYTES: usize =
    RESPONSE_HEADER_BYTES + 1 + MLDSA44_PUBLIC_KEY_BYTES + MLDSA44_SIGNATURE_BYTES;
/// Exact length of a signed response with both signatures.
pub const RESPONSE_DUAL_BYTES: usize = RESPONSE_MLDSA_ONLY_BYTES
    + SLH_DSA_SHA2_192S_PUBLIC_KEY_BYTES
    + SLH_DSA_SHA2_192S_SIGNATURE_BYTES;
/// Upper bound on an encoded response.
pub const MAX_RESPONSE_BYTES: usize = RESPONSE_DUAL_BYTES;

/// Largest message the framing layer will carry (covers the biggest request and response).
pub const MAX_MESSAGE_BYTES: usize = 32 * 1024;

/// Frame magic: "MF".
pub const FRAME_MAGIC: [u8; 2] = *b"MF";
/// The only frame version.
pub const FRAME_VERSION: u8 = 1;
/// Magic, version, message id, sequence, total, payload length.
pub const FRAME_HEADER_BYTES: usize = 2 + 1 + 4 + 2 + 2 + 2;
/// CRC-32 trailer.
pub const FRAME_CRC_BYTES: usize = 4;
/// Bytes a frame spends on header and checksum.
pub const FRAME_OVERHEAD_BYTES: usize = FRAME_HEADER_BYTES + FRAME_CRC_BYTES;
/// Most frames one message may span (sequence numbers are 16 bits).
pub const MAX_FRAMES_PER_MESSAGE: usize = 4096;
/// Largest frame the format can express (16-bit payload length).
pub const MAX_FRAME_BYTES: usize = u16::MAX as usize + FRAME_OVERHEAD_BYTES;

/// Suggested whole-frame size for an animated QR stream. A design choice for readable codes,
/// not a measurement; a QR code can hold more, a camera reads small codes more reliably.
pub const FRAME_BYTES_QR: usize = 800;
/// Whole-frame size for a short-APDU NFC link: ISO 7816-4 short APDUs carry at most 255 data bytes.
pub const FRAME_BYTES_NFC_SHORT_APDU: usize = 255;
/// Whole-frame size for a 64-byte USB HID report.
pub const FRAME_BYTES_USB_HID: usize = 64;

// יְהֹוָה יִרְאֶה
