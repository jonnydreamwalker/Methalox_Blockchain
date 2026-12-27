// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Minimal, strict Bitcoin transaction parser: computes the txid (witness data excluded) and
//! lists the outputs, so a stamp proof can be checked end to end from raw transaction bytes.

use crate::error::LampBtcError;
use crate::header::{sha256d, Hash32};

/// Largest raw transaction accepted (Bitcoin's block size bound is far below this).
pub const MAX_TX_LEN: usize = 4_000_000;

/// A transaction output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOut {
    /// Value in satoshis.
    pub value: u64,
    /// scriptPubKey bytes.
    pub script_pubkey: Vec<u8>,
}

/// A parsed transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedTx {
    /// Transaction version.
    pub version: i32,
    /// True if the serialization carried the segwit marker and flag.
    pub segwit: bool,
    /// Number of inputs.
    pub input_count: usize,
    /// Outputs, in order.
    pub outputs: Vec<TxOut>,
    /// Lock time.
    pub lock_time: u32,
    /// txid: double SHA-256 of the non-witness serialization, internal byte order.
    pub txid: Hash32,
    /// Length of the non-witness serialization.
    pub base_len: usize,
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], LampBtcError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(LampBtcError::TxMalformed("length overflow"))?;
        if end > self.b.len() {
            return Err(LampBtcError::TxMalformed("unexpected end of transaction"));
        }
        let s = &self.b[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, LampBtcError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, LampBtcError> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn u64(&mut self) -> Result<u64, LampBtcError> {
        let s = self.take(8)?;
        let mut w = [0u8; 8];
        w.copy_from_slice(s);
        Ok(u64::from_le_bytes(w))
    }

    /// CompactSize, rejecting non-minimal encodings.
    fn compact_size(&mut self) -> Result<u64, LampBtcError> {
        let first = self.u8()?;
        match first {
            0xfd => {
                let s = self.take(2)?;
                let v = u64::from(u16::from_le_bytes([s[0], s[1]]));
                if v < 0xfd {
                    return Err(LampBtcError::TxMalformed("non-minimal CompactSize"));
                }
                Ok(v)
            }
            0xfe => {
                let v = u64::from(self.u32()?);
                if v <= 0xffff {
                    return Err(LampBtcError::TxMalformed("non-minimal CompactSize"));
                }
                Ok(v)
            }
            0xff => {
                let v = self.u64()?;
                if v <= 0xffff_ffff {
                    return Err(LampBtcError::TxMalformed("non-minimal CompactSize"));
                }
                Ok(v)
            }
            v => Ok(u64::from(v)),
        }
    }

    fn len_usize(&mut self) -> Result<usize, LampBtcError> {
        let v = self.compact_size()?;
        usize::try_from(v).map_err(|_| LampBtcError::TxMalformed("length too large"))
    }
}

/// Parses a raw transaction (legacy or segwit serialization) strictly: trailing bytes,
/// non-minimal CompactSize values, zero inputs or outputs, and truncated data are rejected.
/// 64-byte non-witness serializations are refused (CVE-2017-12842).
pub fn parse_tx(raw: &[u8]) -> Result<ParsedTx, LampBtcError> {
    if raw.len() > MAX_TX_LEN {
        return Err(LampBtcError::TxMalformed("transaction too large"));
    }
    let mut r = Reader { b: raw, pos: 0 };
    let version = r.u32()? as i32;
    let mut segwit = false;
    if r.pos + 2 <= raw.len() && raw[r.pos] == 0x00 {
        if raw[r.pos + 1] != 0x01 {
            return Err(LampBtcError::TxMalformed("bad segwit flag"));
        }
        segwit = true;
        r.pos += 2;
    }
    let base_start_inputs = r.pos;
    let input_count = r.len_usize()?;
    if input_count == 0 {
        return Err(LampBtcError::TxMalformed("transaction has no inputs"));
    }
    for _ in 0..input_count {
        r.take(36)?;
        let script_len = r.len_usize()?;
        r.take(script_len)?;
        r.take(4)?;
    }
    let inputs_end = r.pos;
    let output_count = r.len_usize()?;
    if output_count == 0 {
        return Err(LampBtcError::TxMalformed("transaction has no outputs"));
    }
    let mut outputs = Vec::new();
    for _ in 0..output_count {
        let value = r.u64()?;
        let script_len = r.len_usize()?;
        let script_pubkey = r.take(script_len)?.to_vec();
        outputs.push(TxOut {
            value,
            script_pubkey,
        });
    }
    let outputs_end = r.pos;
    if segwit {
        let mut any_witness = false;
        for _ in 0..input_count {
            let items = r.len_usize()?;
            if items > 0 {
                any_witness = true;
            }
            for _ in 0..items {
                let n = r.len_usize()?;
                r.take(n)?;
            }
        }
        if !any_witness {
            return Err(LampBtcError::TxMalformed(
                "segwit marker with no witness data",
            ));
        }
    }
    let lock_time = r.u32()?;
    if r.pos != raw.len() {
        return Err(LampBtcError::TxMalformed(
            "trailing bytes after transaction",
        ));
    }

    // Non-witness serialization: version || inputs || outputs || lock_time.
    let mut base = Vec::with_capacity(raw.len());
    base.extend_from_slice(&(version as u32).to_le_bytes());
    base.extend_from_slice(&raw[base_start_inputs..inputs_end]);
    base.extend_from_slice(&raw[inputs_end..outputs_end]);
    base.extend_from_slice(&lock_time.to_le_bytes());
    if base.len() == 64 {
        return Err(LampBtcError::TxIs64Bytes);
    }
    Ok(ParsedTx {
        version,
        segwit,
        input_count,
        outputs,
        lock_time,
        txid: sha256d(&base),
        base_len: base.len(),
    })
}
// יְהֹוָה יִרְאֶה
