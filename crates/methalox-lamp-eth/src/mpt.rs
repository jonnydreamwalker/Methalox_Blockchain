// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Modified Merkle Patricia Trie proof verifier (Yellow Paper Appendix D).
//!
//! A proof is the list of trie nodes on the path from the root to the key, including nodes
//! that their parent stores inline (encoded form shorter than 32 bytes). Verification starts
//! at the 32-byte root hash and, for each node:
//! - checks the node against the reference that points to it (Keccak-256 hash, or exact
//!   inline bytes),
//! - decodes it as canonical RLP: a 17-item branch, or a 2-item extension or leaf whose
//!   hex-prefix path has valid flags and zero padding,
//! - consumes key nibbles and follows the child reference.
//!   The key must end exactly at a leaf, or at a branch value when no nibbles remain. Unused
//!   proof nodes, missing nodes, bad paths and empty values are rejected.

use crate::error::LampEthError;
use crate::header::{keccak256, Hash32};
use crate::rlp::{decode, encode_u64, RlpItem};

/// Largest accepted trie node, in bytes.
pub const MAX_NODE_LEN: usize = 1024 * 1024;
/// Largest accepted number of proof nodes.
pub const MAX_PROOF_NODES: usize = 128;

/// Trie key for a receipt or transaction index: the canonical RLP of the index.
pub fn index_key(index: u64) -> Vec<u8> {
    encode_u64(index)
}

/// Splits bytes into nibbles, high nibble first.
pub fn to_nibbles(bytes: &[u8]) -> Vec<u8> {
    let mut n = Vec::with_capacity(bytes.len() * 2);
    for b in bytes {
        n.push(b >> 4);
        n.push(b & 0x0f);
    }
    n
}

/// Decodes a hex-prefix path. Returns (is_leaf, nibbles).
pub fn decode_hex_prefix(bytes: &[u8]) -> Result<(bool, Vec<u8>), LampEthError> {
    let first = *bytes
        .first()
        .ok_or(LampEthError::MptMalformed("empty hex-prefix path"))?;
    let flag = first >> 4;
    if flag > 3 {
        return Err(LampEthError::MptMalformed("hex-prefix flag above 3"));
    }
    let odd = flag & 1 == 1;
    let leaf = flag & 2 == 2;
    let mut nibbles = Vec::with_capacity(bytes.len() * 2);
    if odd {
        nibbles.push(first & 0x0f);
    } else if first & 0x0f != 0 {
        return Err(LampEthError::MptMalformed(
            "non-zero hex-prefix padding nibble",
        ));
    }
    for b in &bytes[1..] {
        nibbles.push(b >> 4);
        nibbles.push(b & 0x0f);
    }
    Ok((leaf, nibbles))
}

enum Expect {
    Hash(Hash32),
    Inline(Vec<u8>),
}

fn next_expect(item: &RlpItem) -> Result<Option<Expect>, LampEthError> {
    match child_ref_kind(item)? {
        RefKind::Empty => Ok(None),
        RefKind::Hash(h) => Ok(Some(Expect::Hash(h))),
        RefKind::Inline(b) => Ok(Some(Expect::Inline(b))),
    }
}

enum RefKind {
    Empty,
    Hash(Hash32),
    Inline(Vec<u8>),
}

fn child_ref_kind(item: &RlpItem) -> Result<RefKind, LampEthError> {
    match item {
        RlpItem::Bytes(b) => match b.len() {
            0 => Ok(RefKind::Empty),
            32 => {
                let mut h = [0u8; 32];
                h.copy_from_slice(b);
                Ok(RefKind::Hash(h))
            }
            _ => Err(LampEthError::MptMalformed(
                "child reference is neither empty nor 32 bytes",
            )),
        },
        RlpItem::List(_) => {
            let enc = item.encode();
            if enc.len() >= 32 {
                return Err(LampEthError::MptMalformed(
                    "inline child node is 32 bytes or longer",
                ));
            }
            Ok(RefKind::Inline(enc))
        }
    }
}

fn matches(expect: &Expect, node: &[u8]) -> bool {
    match expect {
        Expect::Hash(h) => keccak256(node) == *h,
        Expect::Inline(b) => b.as_slice() == node,
    }
}

/// Verifies that key maps to a value in the trie with the given root, using proof nodes
/// ordered from the root down. Returns the value.
pub fn verify_mpt_proof(
    root: &Hash32,
    key: &[u8],
    proof: &[Vec<u8>],
) -> Result<Vec<u8>, LampEthError> {
    if proof.len() > MAX_PROOF_NODES {
        return Err(LampEthError::MptMalformed("too many proof nodes"));
    }
    let path = to_nibbles(key);
    let mut pos = 0usize;
    let mut expect = Expect::Hash(*root);
    for (i, node) in proof.iter().enumerate() {
        if node.len() > MAX_NODE_LEN {
            return Err(LampEthError::MptMalformed("proof node too large"));
        }
        if !matches(&expect, node) {
            return Err(LampEthError::MptHashMismatch);
        }
        let item =
            decode(node).map_err(|_| LampEthError::MptMalformed("node is not canonical RLP"))?;
        let items = item
            .as_list()
            .map_err(|_| LampEthError::MptMalformed("node is not a list"))?;
        let last = i + 1 == proof.len();
        match items.len() {
            17 => {
                if pos == path.len() {
                    let v = items[16]
                        .as_bytes()
                        .map_err(|_| LampEthError::MptMalformed("branch value is not bytes"))?;
                    if v.is_empty() {
                        return Err(LampEthError::MptKeyNotFound);
                    }
                    if !last {
                        return Err(LampEthError::MptExtraNodes);
                    }
                    return Ok(v.to_vec());
                }
                let nib = path[pos] as usize;
                pos += 1;
                match next_expect(&items[nib])? {
                    Some(e) => {
                        if last {
                            return Err(LampEthError::MptMalformed("proof ends before the value"));
                        }
                        expect = e;
                    }
                    None => return Err(LampEthError::MptKeyNotFound),
                }
            }
            2 => {
                let hp = items[0]
                    .as_bytes()
                    .map_err(|_| LampEthError::MptMalformed("hex-prefix path is not bytes"))?;
                let (leaf, nibs) = decode_hex_prefix(hp)?;
                if leaf {
                    if path[pos..] != nibs[..] {
                        return Err(LampEthError::MptKeyNotFound);
                    }
                    let v = items[1]
                        .as_bytes()
                        .map_err(|_| LampEthError::MptMalformed("leaf value is not bytes"))?;
                    if v.is_empty() {
                        return Err(LampEthError::MptMalformed("empty leaf value"));
                    }
                    if !last {
                        return Err(LampEthError::MptExtraNodes);
                    }
                    return Ok(v.to_vec());
                }
                if nibs.is_empty() {
                    return Err(LampEthError::MptMalformed("extension with empty path"));
                }
                if path.len() - pos < nibs.len() || path[pos..pos + nibs.len()] != nibs[..] {
                    return Err(LampEthError::MptKeyNotFound);
                }
                pos += nibs.len();
                match next_expect(&items[1])? {
                    Some(e) => {
                        if last {
                            return Err(LampEthError::MptMalformed("proof ends before the value"));
                        }
                        expect = e;
                    }
                    None => {
                        return Err(LampEthError::MptMalformed("extension with empty child"));
                    }
                }
            }
            _ => {
                return Err(LampEthError::MptMalformed(
                    "node has neither 2 nor 17 items",
                ))
            }
        }
    }
    Err(LampEthError::MptKeyNotFound)
}

/// Verifies a receipt inclusion proof against a header's receipts_root. The trie key is the
/// canonical RLP of the transaction index. Returns the encoded receipt (the trie value).
pub fn verify_receipt_proof(
    receipts_root: &Hash32,
    tx_index: u64,
    proof: &[Vec<u8>],
) -> Result<Vec<u8>, LampEthError> {
    verify_mpt_proof(receipts_root, &index_key(tx_index), proof)
}

/// Decodes an RLP list of proof nodes (the usual proof encoding) into node byte strings.
pub fn decode_proof_list(encoded: &[u8]) -> Result<Vec<Vec<u8>>, LampEthError> {
    let item = decode(encoded)?;
    let list = item.as_list()?;
    if list.len() > MAX_PROOF_NODES {
        return Err(LampEthError::MptMalformed("too many proof nodes"));
    }
    let mut out = Vec::with_capacity(list.len());
    for n in list {
        match n {
            RlpItem::List(_) => out.push(n.encode()),
            RlpItem::Bytes(b) => out.push(b.clone()),
        }
    }
    Ok(out)
}
// יְהֹוָה יִרְאֶה
