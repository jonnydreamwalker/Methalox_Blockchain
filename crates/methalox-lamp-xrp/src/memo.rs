// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Strict parser for the XRPL canonical binary format, limited to what stamp extraction
//! needs: the top-level Account and Memos fields of a transaction, and the
//! TransactionResult field of its metadata.
//!
//! Field IDs use the XRPL header rules (1 byte when type and field codes are below 16,
//! otherwise 2 or 3 bytes). Fields are walked in canonical order, which is strictly
//! increasing by (type code, field code); a repeated or out-of-order field is rejected.
//! Every field type that can appear in a transaction or its metadata is skipped by its own
//! length rule, so unknown fields never hide or fake a later field. Objects end with 0xE1 and
//! arrays end with 0xF1.

use crate::error::LampXrpError;
use crate::hash::decode_vl;

/// Type code of STObject.
const STI_OBJECT: u16 = 14;
/// Type code of STArray.
const STI_ARRAY: u16 = 15;
/// Field code of the object end marker (0xE1).
const OBJECT_END: u16 = 1;
/// Field code of the array end marker (0xF1).
const ARRAY_END: u16 = 1;

const FIELD_TRANSACTION_RESULT: (u16, u16) = (16, 3);
const FIELD_ACCOUNT: (u16, u16) = (8, 1);
const FIELD_MEMOS: (u16, u16) = (15, 9);
const FIELD_MEMO: (u16, u16) = (14, 10);
const FIELD_MEMO_TYPE: (u16, u16) = (7, 12);
const FIELD_MEMO_DATA: (u16, u16) = (7, 13);
const FIELD_MEMO_FORMAT: (u16, u16) = (7, 14);

/// Deepest object/array nesting accepted.
const MAX_DEPTH: usize = 16;
/// tesSUCCESS result code.
pub const TES_SUCCESS: u8 = 0;

/// One decoded Memo.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct XrpMemo {
    /// MemoType bytes, if present.
    pub memo_type: Option<Vec<u8>>,
    /// MemoData bytes, if present.
    pub memo_data: Option<Vec<u8>>,
    /// MemoFormat bytes, if present.
    pub memo_format: Option<Vec<u8>>,
}

/// Fields extracted from a transaction blob.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedTransaction {
    /// Account (sender) AccountID.
    pub account: [u8; 20],
    /// Memos, in transaction order. Empty if the transaction has no Memos field.
    pub memos: Vec<XrpMemo>,
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Cursor<'a> {
        Cursor { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], LampXrpError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(LampXrpError::BinaryMalformed("length overflow"))?;
        if end > self.data.len() {
            return Err(LampXrpError::BinaryMalformed("truncated field"));
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn byte(&mut self) -> Result<u8, LampXrpError> {
        Ok(self.take(1)?[0])
    }

    /// Reads a field ID.
    fn field_id(&mut self) -> Result<(u16, u16), LampXrpError> {
        let b0 = self.byte()?;
        let mut type_code = (b0 >> 4) as u16;
        let mut field_code = (b0 & 0x0f) as u16;
        if type_code == 0 {
            type_code = self.byte()? as u16;
            if type_code < 16 {
                return Err(LampXrpError::BinaryMalformed(
                    "non-canonical field ID type code",
                ));
            }
        }
        if field_code == 0 {
            field_code = self.byte()? as u16;
            if field_code < 16 {
                return Err(LampXrpError::BinaryMalformed(
                    "non-canonical field ID field code",
                ));
            }
        }
        Ok((type_code, field_code))
    }

    fn vl(&mut self) -> Result<&'a [u8], LampXrpError> {
        let (payload, used) = decode_vl(&self.data[self.pos..])?;
        self.pos += used;
        Ok(payload)
    }
}

fn fixed_len(type_code: u16) -> Option<usize> {
    match type_code {
        1 => Some(2),        // UInt16
        2 | 10 => Some(4),   // UInt32, Int32
        3 | 11 => Some(8),   // UInt64, Int64
        4 => Some(16),       // UInt128
        5 => Some(32),       // UInt256
        9 => Some(12),       // Number
        16 => Some(1),       // UInt8
        17 | 26 => Some(20), // UInt160, Currency
        20 => Some(12),      // UInt96
        21 => Some(24),      // UInt192
        22 => Some(48),      // UInt384
        23 => Some(64),      // UInt512
        _ => None,
    }
}

/// Skips an Issue (STIssue): 20-byte currency, plus a 20-byte issuer unless the currency is
/// XRP (all zero).
fn skip_issue(c: &mut Cursor<'_>) -> Result<(), LampXrpError> {
    let currency = c.take(20)?;
    if currency.iter().any(|b| *b != 0) {
        c.take(20)?;
    }
    Ok(())
}

/// Skips an Amount (STAmount): XRP 8 bytes, issued token 48 bytes, MPT 33 bytes.
fn skip_amount(c: &mut Cursor<'_>) -> Result<(), LampXrpError> {
    let first = c
        .peek()
        .ok_or(LampXrpError::BinaryMalformed("truncated amount"))?;
    let not_xrp = first & 0x80 != 0;
    let mpt = first & 0x20 != 0;
    if not_xrp && mpt {
        return Err(LampXrpError::BinaryMalformed("invalid amount prefix"));
    }
    if not_xrp {
        c.take(48)?;
    } else if mpt {
        if first != 0x60 {
            return Err(LampXrpError::BinaryMalformed("invalid MPT amount prefix"));
        }
        c.take(33)?;
    } else {
        c.take(8)?;
    }
    Ok(())
}

/// Skips a PathSet.
fn skip_pathset(c: &mut Cursor<'_>) -> Result<(), LampXrpError> {
    loop {
        let t = c.byte()?;
        if t == 0x00 {
            return Ok(());
        }
        if t == 0xff {
            continue;
        }
        if t & !0x31 != 0 {
            return Err(LampXrpError::BinaryMalformed("invalid path step type"));
        }
        if t & 0x01 != 0 {
            c.take(20)?;
        }
        if t & 0x10 != 0 {
            c.take(20)?;
        }
        if t & 0x20 != 0 {
            c.take(20)?;
        }
    }
}

/// Skips an XChainBridge: two (length-prefixed door account, Issue) pairs.
fn skip_xchain_bridge(c: &mut Cursor<'_>) -> Result<(), LampXrpError> {
    for _ in 0..2 {
        let acct = c.vl()?;
        if acct.len() != 20 {
            return Err(LampXrpError::BinaryMalformed("bridge door account length"));
        }
        skip_issue(c)?;
    }
    Ok(())
}

/// Reads the fields of an object until its end. `top_level` objects end at the end of input
/// instead of at 0xE1. Calls `on_field` with each field ID and the field body slice.
fn walk_object<'a, F>(
    c: &mut Cursor<'a>,
    depth: usize,
    top_level: bool,
    mut on_field: F,
) -> Result<(), LampXrpError>
where
    F: FnMut((u16, u16), &'a [u8]) -> Result<(), LampXrpError>,
{
    if depth > MAX_DEPTH {
        return Err(LampXrpError::BinaryDepthExceeded);
    }
    let mut prev: Option<(u16, u16)> = None;
    loop {
        if top_level && c.remaining() == 0 {
            return Ok(());
        }
        if c.remaining() == 0 {
            return Err(LampXrpError::BinaryMalformed("unterminated object"));
        }
        let id = c.field_id()?;
        if id == (STI_OBJECT, OBJECT_END) {
            if top_level {
                return Err(LampXrpError::BinaryMalformed(
                    "object end marker at top level",
                ));
            }
            return Ok(());
        }
        if id == (STI_ARRAY, ARRAY_END) {
            return Err(LampXrpError::BinaryMalformed(
                "array end marker inside object",
            ));
        }
        if let Some(p) = prev {
            if id <= p {
                return Err(LampXrpError::BinaryMalformed(
                    "fields out of canonical order or repeated",
                ));
            }
        }
        prev = Some(id);
        let start = c.pos;
        skip_field(c, id.0, depth)?;
        on_field(id, &c.data[start..c.pos])?;
    }
}

/// Skips the body of a field of the given type.
fn skip_field(c: &mut Cursor<'_>, type_code: u16, depth: usize) -> Result<(), LampXrpError> {
    if let Some(n) = fixed_len(type_code) {
        c.take(n)?;
        return Ok(());
    }
    match type_code {
        6 => skip_amount(c),
        7 => {
            c.vl()?;
            Ok(())
        }
        8 => {
            let a = c.vl()?;
            if a.len() != 20 {
                return Err(LampXrpError::BinaryMalformed("AccountID length is not 20"));
            }
            Ok(())
        }
        STI_OBJECT => walk_object(c, depth + 1, false, |_, _| Ok(())),
        STI_ARRAY => walk_array(c, depth + 1, |_, _| Ok(())),
        18 => skip_pathset(c),
        19 => {
            let v = c.vl()?;
            if v.len() % 32 != 0 {
                return Err(LampXrpError::BinaryMalformed(
                    "Vector256 length is not a multiple of 32",
                ));
            }
            Ok(())
        }
        24 => skip_issue(c),
        25 => skip_xchain_bridge(c),
        _ => Err(LampXrpError::BinaryMalformed("unknown field type code")),
    }
}

/// Walks an array. Each element is an object introduced by its own object field ID and ended
/// by 0xE1. Calls `on_element` with the element field ID and the element body.
fn walk_array<'a, F>(
    c: &mut Cursor<'a>,
    depth: usize,
    mut on_element: F,
) -> Result<(), LampXrpError>
where
    F: FnMut((u16, u16), &'a [u8]) -> Result<(), LampXrpError>,
{
    if depth > MAX_DEPTH {
        return Err(LampXrpError::BinaryDepthExceeded);
    }
    loop {
        if c.remaining() == 0 {
            return Err(LampXrpError::BinaryMalformed("unterminated array"));
        }
        let id = c.field_id()?;
        if id == (STI_ARRAY, ARRAY_END) {
            return Ok(());
        }
        if id.0 != STI_OBJECT || id == (STI_OBJECT, OBJECT_END) {
            return Err(LampXrpError::BinaryMalformed(
                "array element is not an object",
            ));
        }
        let start = c.pos;
        walk_object(c, depth + 1, false, |_, _| Ok(()))?;
        // Body excludes the trailing 0xE1 marker.
        let end = c.pos - 1;
        on_element(id, &c.data[start..end])?;
    }
}

fn parse_memo(body: &[u8]) -> Result<XrpMemo, LampXrpError> {
    let mut memo = XrpMemo::default();
    let mut c = Cursor::new(body);
    // The body is an object body without its end marker; walk it as top level.
    walk_object(&mut c, 1, true, |id, field| {
        let target = if id == FIELD_MEMO_TYPE {
            &mut memo.memo_type
        } else if id == FIELD_MEMO_DATA {
            &mut memo.memo_data
        } else if id == FIELD_MEMO_FORMAT {
            &mut memo.memo_format
        } else {
            return Err(LampXrpError::BinaryMalformed(
                "unexpected field inside Memo",
            ));
        };
        let (payload, used) = decode_vl(field)?;
        if used != field.len() {
            return Err(LampXrpError::BinaryMalformed(
                "trailing bytes in Memo field",
            ));
        }
        *target = Some(payload.to_vec());
        Ok(())
    })?;
    Ok(memo)
}

/// Parses a transaction blob and extracts Account and Memos.
pub fn parse_transaction(tx_blob: &[u8]) -> Result<ParsedTransaction, LampXrpError> {
    if tx_blob.is_empty() {
        return Err(LampXrpError::EmptyTxBlob);
    }
    let mut account: Option<[u8; 20]> = None;
    let mut memos: Vec<XrpMemo> = Vec::new();
    let mut c = Cursor::new(tx_blob);
    walk_object(&mut c, 0, true, |id, body| {
        if id == FIELD_ACCOUNT {
            let (payload, used) = decode_vl(body)?;
            if used != body.len() || payload.len() != 20 {
                return Err(LampXrpError::BinaryMalformed("Account length is not 20"));
            }
            let mut a = [0u8; 20];
            a.copy_from_slice(payload);
            account = Some(a);
        } else if id == FIELD_MEMOS {
            let mut mc = Cursor::new(body);
            walk_array(&mut mc, 1, |elem_id, elem_body| {
                if elem_id != FIELD_MEMO {
                    return Err(LampXrpError::BinaryMalformed(
                        "Memos element is not a Memo object",
                    ));
                }
                memos.push(parse_memo(elem_body)?);
                Ok(())
            })?;
            if mc.remaining() != 0 {
                return Err(LampXrpError::BinaryMalformed("trailing bytes after Memos"));
            }
        }
        Ok(())
    })?;
    Ok(ParsedTransaction {
        account: account.ok_or(LampXrpError::AccountMissing)?,
        memos,
    })
}

/// Parses a metadata blob and returns its TransactionResult code (tesSUCCESS is 0).
pub fn metadata_transaction_result(meta_blob: &[u8]) -> Result<u8, LampXrpError> {
    if meta_blob.is_empty() {
        return Err(LampXrpError::EmptyMetaBlob);
    }
    let mut result: Option<u8> = None;
    let mut c = Cursor::new(meta_blob);
    walk_object(&mut c, 0, true, |id, body| {
        if id == FIELD_TRANSACTION_RESULT {
            if body.len() != 1 {
                return Err(LampXrpError::BinaryMalformed("TransactionResult length"));
            }
            result = Some(body[0]);
        }
        Ok(())
    })?;
    result.ok_or(LampXrpError::TransactionResultMissing)
}
// יְהֹוָה יִרְאֶה
