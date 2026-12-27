// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Strict OP_RETURN Demiurge stamp extractor.
//!
//! ## Stamp encoding (Phase 4a, version 1)
//!
//! The stamp carries the Demiurge position (Demiurge index i and rolling-checkpoint number k,
//! spec 6.5), the root R_i the lamp approved, and the verdict. The verifier can recompute the
//! spec 6.4 stamp fingerprint SHA-256("METHALOX-STAMP-V1" || lp(chain_id) || u64 i || R_i ||
//! commit_cert_hash) (lp = u64 little-endian length prefix, as in the Phase 2 lampstand) from
//! the stamped index and root plus the Methalox record's chain id and commit-certificate hash.
//!
//! payload = "MTHX" (4 bytes, Bitcoin anchor tag from the Methalox_Witness draft)
//!        || version (1 byte, 0x01)
//!        || verdict (1 byte, 0x01 = VALID, 0x00 = SEEN)
//!        || demiurge_index (8 bytes, u64 little-endian)
//!        || checkpoint (8 bytes, u64 little-endian, 0 for the record itself)
//!        || root (32 bytes, R_i)
//!
//! The script is OP_RETURN (0x6a) || push(payload). The payload is 54 bytes; the script is 56
//! bytes, within the 80-byte standard OP_RETURN policy. The push must use the minimal direct
//! push opcode (0x36).

use sha2::{Digest, Sha256};

use crate::error::LampBtcError;
use crate::header::Hash32;
use crate::tx::ParsedTx;

/// OP_RETURN opcode.
pub const OP_RETURN: u8 = 0x6a;
/// Largest standard OP_RETURN scriptPubKey, in bytes.
pub const MAX_OP_RETURN_SCRIPT_LEN: usize = 80;
/// Bitcoin anchor tag.
pub const ANCHOR_TAG: &[u8; 4] = b"MTHX";
/// Stamp encoding version.
pub const STAMP_VERSION: u8 = 0x01;
/// Verdict byte: VALID.
pub const VERDICT_VALID: u8 = 0x01;
/// Verdict byte: SEEN.
pub const VERDICT_SEEN: u8 = 0x00;
/// Length of the stamp payload.
pub const STAMP_PAYLOAD_LEN: usize = 4 + 1 + 1 + 8 + 8 + 32;
/// Domain of the stamp fingerprint (spec 6.4).
pub const STAMP_DOMAIN: &[u8] = b"METHALOX-STAMP-V1";

/// A Crown Lock position: Demiurge index i and rolling-checkpoint number k (spec 6.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Position {
    /// Demiurge index.
    pub demiurge_index: u64,
    /// Rolling-checkpoint number; 0 for the Demiurge record itself.
    pub checkpoint: u64,
}

impl Position {
    /// The position of Demiurge record i.
    pub const fn record(i: u64) -> Position {
        Position {
            demiurge_index: i,
            checkpoint: 0,
        }
    }
}

/// What the anchor states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StampVerdict {
    /// The lamp checked the record and found it VALID.
    Valid,
    /// The anchor only shows the record was seen, not checked.
    Seen,
}

/// A decoded Demiurge stamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DemiurgeStamp {
    /// Encoding version (always 1 for this decoder).
    pub version: u8,
    /// Verdict stated by the anchor.
    pub verdict: StampVerdict,
    /// Position the stamp is for.
    pub position: Position,
    /// Root R_i the stamp names.
    pub root: Hash32,
}

/// Spec 6.4 stamp fingerprint:
/// SHA-256("METHALOX-STAMP-V1" || lp(chain_id) || u64 LE i || R_i || commit_cert_hash).
pub fn stamp_fingerprint(
    chain_id: &str,
    demiurge_index: u64,
    root: &Hash32,
    commit_cert_hash: &Hash32,
) -> Hash32 {
    let mut h = Sha256::new();
    h.update(STAMP_DOMAIN);
    h.update((chain_id.len() as u64).to_le_bytes());
    h.update(chain_id.as_bytes());
    h.update(demiurge_index.to_le_bytes());
    h.update(root);
    h.update(commit_cert_hash);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    out
}

/// Encodes the 54-byte stamp payload.
pub fn encode_stamp_payload(stamp: &DemiurgeStamp) -> Vec<u8> {
    let mut p = Vec::with_capacity(STAMP_PAYLOAD_LEN);
    p.extend_from_slice(ANCHOR_TAG);
    p.push(stamp.version);
    p.push(match stamp.verdict {
        StampVerdict::Valid => VERDICT_VALID,
        StampVerdict::Seen => VERDICT_SEEN,
    });
    p.extend_from_slice(&stamp.position.demiurge_index.to_le_bytes());
    p.extend_from_slice(&stamp.position.checkpoint.to_le_bytes());
    p.extend_from_slice(&stamp.root);
    p
}

/// Encodes the full OP_RETURN scriptPubKey for a stamp, using the minimal direct push.
pub fn encode_stamp_script(stamp: &DemiurgeStamp) -> Vec<u8> {
    let payload = encode_stamp_payload(stamp);
    let mut s = Vec::with_capacity(2 + payload.len());
    s.push(OP_RETURN);
    s.push(payload.len() as u8);
    s.extend_from_slice(&payload);
    s
}

/// Extracts the single data push of an OP_RETURN script, enforcing minimal push encoding and
/// rejecting trailing bytes and scripts over 80 bytes.
pub fn op_return_payload(script: &[u8]) -> Result<&[u8], LampBtcError> {
    if script.len() > MAX_OP_RETURN_SCRIPT_LEN {
        return Err(LampBtcError::StampMalformed(
            "OP_RETURN script over 80 bytes",
        ));
    }
    if script.first() != Some(&OP_RETURN) {
        return Err(LampBtcError::StampMalformed(
            "script does not start with OP_RETURN",
        ));
    }
    let op = *script
        .get(1)
        .ok_or(LampBtcError::StampMalformed("OP_RETURN without data"))?;
    let (len, start) = match op {
        0x01..=0x4b => (op as usize, 2usize),
        0x4c => {
            let n = *script
                .get(2)
                .ok_or(LampBtcError::StampMalformed("truncated OP_PUSHDATA1"))?;
            if n < 0x4c {
                return Err(LampBtcError::StampMalformed("non-minimal OP_PUSHDATA1"));
            }
            (n as usize, 3)
        }
        0x4d => {
            let b = script
                .get(2..4)
                .ok_or(LampBtcError::StampMalformed("truncated OP_PUSHDATA2"))?;
            let n = u16::from_le_bytes([b[0], b[1]]) as usize;
            if n <= 0xff {
                return Err(LampBtcError::StampMalformed("non-minimal OP_PUSHDATA2"));
            }
            (n, 4)
        }
        0x4e => {
            let b = script
                .get(2..6)
                .ok_or(LampBtcError::StampMalformed("truncated OP_PUSHDATA4"))?;
            let n = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize;
            if n <= 0xffff {
                return Err(LampBtcError::StampMalformed("non-minimal OP_PUSHDATA4"));
            }
            (n, 6)
        }
        _ => {
            return Err(LampBtcError::StampMalformed(
                "OP_RETURN data is not a data push",
            ))
        }
    };
    let end = start
        .checked_add(len)
        .ok_or(LampBtcError::StampMalformed("push length overflow"))?;
    if end > script.len() {
        return Err(LampBtcError::StampMalformed("push runs past end of script"));
    }
    if end != script.len() {
        return Err(LampBtcError::StampMalformed(
            "trailing bytes after stamp push",
        ));
    }
    Ok(&script[start..end])
}

/// Decodes a stamp payload.
pub fn decode_stamp_payload(payload: &[u8]) -> Result<DemiurgeStamp, LampBtcError> {
    if payload.len() != STAMP_PAYLOAD_LEN {
        return Err(LampBtcError::StampMalformed(
            "stamp payload length is not 54",
        ));
    }
    if &payload[..4] != ANCHOR_TAG {
        return Err(LampBtcError::StampMalformed("wrong anchor tag"));
    }
    if payload[4] != STAMP_VERSION {
        return Err(LampBtcError::StampMalformed("unknown stamp version"));
    }
    let verdict = match payload[5] {
        VERDICT_VALID => StampVerdict::Valid,
        VERDICT_SEEN => StampVerdict::Seen,
        _ => return Err(LampBtcError::StampMalformed("unknown verdict byte")),
    };
    let mut idx = [0u8; 8];
    idx.copy_from_slice(&payload[6..14]);
    let mut cp = [0u8; 8];
    cp.copy_from_slice(&payload[14..22]);
    let mut root = [0u8; 32];
    root.copy_from_slice(&payload[22..54]);
    Ok(DemiurgeStamp {
        version: payload[4],
        verdict,
        position: Position {
            demiurge_index: u64::from_le_bytes(idx),
            checkpoint: u64::from_le_bytes(cp),
        },
        root,
    })
}

/// Extracts and decodes a Methalox Demiurge stamp from an OP_RETURN scriptPubKey.
pub fn extract_stamp(script: &[u8]) -> Result<DemiurgeStamp, LampBtcError> {
    decode_stamp_payload(op_return_payload(script)?)
}

/// True if the script is an OP_RETURN whose payload starts with the Methalox anchor tag.
pub fn is_methalox_anchor(script: &[u8]) -> bool {
    script.first() == Some(&OP_RETURN)
        && op_return_payload(script)
            .map(|p| p.len() >= 4 && &p[..4] == ANCHOR_TAG)
            .unwrap_or(false)
}

/// Finds the single Methalox stamp output of a transaction. Outputs that are not Methalox
/// anchors are ignored; a Methalox-tagged output that fails strict decoding is an error; zero
/// or several Methalox stamp outputs are errors.
pub fn stamp_from_tx(tx: &ParsedTx) -> Result<(usize, DemiurgeStamp), LampBtcError> {
    let mut found: Option<(usize, DemiurgeStamp)> = None;
    for (i, out) in tx.outputs.iter().enumerate() {
        if is_methalox_anchor(&out.script_pubkey) {
            let stamp = extract_stamp(&out.script_pubkey)?;
            if found.is_some() {
                return Err(LampBtcError::MultipleStampOutputs);
            }
            found = Some((i, stamp));
        }
    }
    found.ok_or(LampBtcError::NoStampOutput)
}
// יְהֹוָה יִרְאֶה
