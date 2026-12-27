// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Hedera v6 record stream files (HIP-435).
//!
//! Layout: 4-byte big-endian version (6), then a protobuf `RecordStreamFile`:
//! hapi_proto_version (1), start_object_running_hash (2), record_stream_items (3),
//! end_object_running_hash (4), block_number (5), sidecars (6).
//!
//! - File hash: SHA-384 of the entire uncompressed file, version header included. This is
//!   the hash each node signs in its `.rcd_sig` file.
//! - Metadata hash: SHA-384 of int32(6) || int32(hapi major) || int32(minor) || int32(patch)
//!   || start running hash || end running hash || int64(block number), all big-endian
//!   (`SignatureWriterV6.writeSignatureFile`).
//! - Running hash: for each item, item_hash = SHA-384(header e370929ba5429d8b00000001 ||
//!   int32(len record) || record || int32(len transaction) || transaction), then
//!   running = SHA-384(HASH_HEADER || previous || HASH_HEADER || item_hash) with
//!   HASH_HEADER = 1e7451a283da22f401000000 (`BlockRecordFormatV6`).
//!
//! The mirror node reports a block's `hash` as the end running hash and `previous_hash` as
//! the start running hash of the record file.

use crate::error::LampHederaError;
use crate::hash::{sha384, sha384_parts, Hash48};
use crate::proto::{hash_object, ProtoReader, WireValue};

/// Record stream file format version supported by this crate.
pub const RECORD_FILE_VERSION: u32 = 6;
/// Maximum accepted uncompressed record file size.
pub const MAX_RECORD_FILE_LEN: usize = 64 * 1024 * 1024;

const HASH_HEADER: [u8; 12] = [
    0x1e, 0x74, 0x51, 0xa2, 0x83, 0xda, 0x22, 0xf4, 0x01, 0x00, 0x00, 0x00,
];
const RECORD_STREAM_OBJECT_HEADER: [u8; 12] = [
    0xe3, 0x70, 0x92, 0x9b, 0xa5, 0x42, 0x9d, 0x8b, 0x00, 0x00, 0x00, 0x01,
];

/// Sidecar metadata entry of a v6 record file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SidecarMetadata {
    /// SHA-384 of the entire sidecar file (uncompressed).
    pub hash: Hash48,
    /// Sidecar id (1 for `_01`).
    pub id: u32,
}

/// A parsed v6 record stream file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordFile {
    /// Record file format version (6).
    pub version: u32,
    /// HAPI version major.
    pub hapi_major: i32,
    /// HAPI version minor.
    pub hapi_minor: i32,
    /// HAPI version patch.
    pub hapi_patch: i32,
    /// Running hash before this file (mirror node `previous_hash`).
    pub start_running_hash: Hash48,
    /// Running hash after this file (mirror node `hash`).
    pub end_running_hash: Hash48,
    /// Block number.
    pub block_number: u64,
    /// Raw protobuf bytes of each record stream item, in file order.
    pub items: Vec<Vec<u8>>,
    /// Sidecar metadata.
    pub sidecars: Vec<SidecarMetadata>,
}

fn as_bytes<'a>(v: WireValue<'a>) -> Result<&'a [u8], LampHederaError> {
    match v {
        WireValue::Bytes(b) => Ok(b),
        _ => Err(LampHederaError::BadProtobuf(
            "expected length-delimited field",
        )),
    }
}

fn as_varint(v: WireValue<'_>) -> Result<u64, LampHederaError> {
    match v {
        WireValue::Varint(x) => Ok(x),
        _ => Err(LampHederaError::BadProtobuf("expected varint field")),
    }
}

fn parse_hapi(bytes: &[u8]) -> Result<(i32, i32, i32), LampHederaError> {
    let mut r = ProtoReader::new(bytes);
    let (mut major, mut minor, mut patch) = (0i32, 0i32, 0i32);
    while let Some((f, v)) = r.next_field()? {
        match f {
            1 => major = as_varint(v)? as i32,
            2 => minor = as_varint(v)? as i32,
            3 => patch = as_varint(v)? as i32,
            _ => {}
        }
    }
    Ok((major, minor, patch))
}

fn parse_sidecar_metadata(bytes: &[u8]) -> Result<SidecarMetadata, LampHederaError> {
    let mut r = ProtoReader::new(bytes);
    let mut hash = None;
    let mut id = 0u32;
    while let Some((f, v)) = r.next_field()? {
        match f {
            1 => hash = Some(hash_object(as_bytes(v)?)?),
            2 => id = as_varint(v)? as u32,
            _ => {}
        }
    }
    Ok(SidecarMetadata {
        hash: hash.ok_or(LampHederaError::MissingField("SidecarMetadata.hash"))?,
        id,
    })
}

/// Parses an uncompressed v6 record stream file.
pub fn parse_record_file(bytes: &[u8]) -> Result<RecordFile, LampHederaError> {
    if bytes.len() > MAX_RECORD_FILE_LEN {
        return Err(LampHederaError::TooLarge("record file"));
    }
    if bytes.len() < 4 {
        return Err(LampHederaError::Truncated);
    }
    let version = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if version != RECORD_FILE_VERSION {
        return Err(LampHederaError::UnsupportedVersion(version));
    }
    let mut r = ProtoReader::new(&bytes[4..]);
    let mut hapi = (0, 0, 0);
    let mut start = None;
    let mut end = None;
    let mut block_number = None;
    let mut items = Vec::new();
    let mut sidecars = Vec::new();
    while let Some((f, v)) = r.next_field()? {
        match f {
            1 => hapi = parse_hapi(as_bytes(v)?)?,
            2 => start = Some(hash_object(as_bytes(v)?)?),
            3 => items.push(as_bytes(v)?.to_vec()),
            4 => end = Some(hash_object(as_bytes(v)?)?),
            5 => block_number = Some(as_varint(v)?),
            6 => sidecars.push(parse_sidecar_metadata(as_bytes(v)?)?),
            _ => {}
        }
    }
    Ok(RecordFile {
        version,
        hapi_major: hapi.0,
        hapi_minor: hapi.1,
        hapi_patch: hapi.2,
        start_running_hash: start
            .ok_or(LampHederaError::MissingField("start_object_running_hash"))?,
        end_running_hash: end.ok_or(LampHederaError::MissingField("end_object_running_hash"))?,
        block_number: block_number.ok_or(LampHederaError::MissingField("block_number"))?,
        items,
        sidecars,
    })
}

/// SHA-384 of the entire uncompressed record file: the hash signed by the nodes.
pub fn record_file_hash(bytes: &[u8]) -> Hash48 {
    sha384(bytes)
}

/// Metadata hash signed by the second signature of a v6 `.rcd_sig` file.
pub fn metadata_hash(file: &RecordFile) -> Hash48 {
    sha384_parts(&[
        &file.version.to_be_bytes(),
        &file.hapi_major.to_be_bytes(),
        &file.hapi_minor.to_be_bytes(),
        &file.hapi_patch.to_be_bytes(),
        &file.start_running_hash,
        &file.end_running_hash,
        &file.block_number.to_be_bytes(),
    ])
}

/// Hash of one record stream item in the v6 running hash format (legacy
/// SelfSerializable header, record before transaction, no protobuf tags).
pub fn record_item_hash(item: &[u8]) -> Result<Hash48, LampHederaError> {
    let mut r = ProtoReader::new(item);
    let mut tx: Option<&[u8]> = None;
    let mut rec: Option<&[u8]> = None;
    while let Some((f, v)) = r.next_field()? {
        match f {
            1 => tx = Some(as_bytes(v)?),
            2 => rec = Some(as_bytes(v)?),
            _ => {}
        }
    }
    let mut buf = Vec::with_capacity(item.len().saturating_add(20));
    buf.extend_from_slice(&RECORD_STREAM_OBJECT_HEADER);
    if let Some(rec) = rec {
        let len = u32::try_from(rec.len()).map_err(|_| LampHederaError::TooLarge("record"))?;
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(rec);
    }
    if let Some(tx) = tx {
        let len = u32::try_from(tx.len()).map_err(|_| LampHederaError::TooLarge("transaction"))?;
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(tx);
    }
    Ok(sha384(&buf))
}

/// Replays the running hash from `start` over `items`.
pub fn replay_running_hash(start: &Hash48, items: &[Vec<u8>]) -> Result<Hash48, LampHederaError> {
    let mut prev = *start;
    for item in items {
        let ih = record_item_hash(item)?;
        prev = sha384_parts(&[&HASH_HEADER, &prev, &HASH_HEADER, &ih]);
    }
    Ok(prev)
}

/// Checks that replaying the items from the start running hash reaches the end running hash.
pub fn verify_running_hash(file: &RecordFile) -> Result<(), LampHederaError> {
    if replay_running_hash(&file.start_running_hash, &file.items)? == file.end_running_hash {
        Ok(())
    } else {
        Err(LampHederaError::RunningHashMismatch)
    }
}

/// Checks that each sidecar file (uncompressed, in id order starting at 1) matches the
/// sidecar metadata recorded in the record file.
pub fn verify_sidecars(file: &RecordFile, sidecars: &[&[u8]]) -> Result<(), LampHederaError> {
    if sidecars.len() != file.sidecars.len() {
        return Err(LampHederaError::SidecarMismatch);
    }
    for (meta, data) in file.sidecars.iter().zip(sidecars.iter()) {
        if sha384(data) != meta.hash {
            return Err(LampHederaError::SidecarMismatch);
        }
    }
    Ok(())
}

/// A record stream item split into its transaction and record bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordItem<'a> {
    /// Serialized `Transaction`.
    pub transaction: &'a [u8],
    /// Serialized `TransactionRecord`.
    pub record: &'a [u8],
}

/// Splits a record stream item.
pub fn split_item(item: &[u8]) -> Result<RecordItem<'_>, LampHederaError> {
    let mut r = ProtoReader::new(item);
    let mut tx: &[u8] = &[];
    let mut rec: &[u8] = &[];
    while let Some((f, v)) = r.next_field()? {
        match f {
            1 => tx = as_bytes(v)?,
            2 => rec = as_bytes(v)?,
            _ => {}
        }
    }
    Ok(RecordItem {
        transaction: tx,
        record: rec,
    })
}

/// Extracts the serialized `TransactionBody` from a serialized `Transaction`
/// (signedTransactionBytes bodyBytes, or the deprecated bodyBytes / body fields).
pub fn transaction_body_bytes(transaction: &[u8]) -> Result<&[u8], LampHederaError> {
    let mut r = ProtoReader::new(transaction);
    let mut signed: Option<&[u8]> = None;
    let mut body_bytes: Option<&[u8]> = None;
    let mut body: Option<&[u8]> = None;
    while let Some((f, v)) = r.next_field()? {
        match f {
            5 => signed = Some(as_bytes(v)?),
            4 => body_bytes = Some(as_bytes(v)?),
            1 => body = Some(as_bytes(v)?),
            _ => {}
        }
    }
    if let Some(s) = signed {
        let mut sr = ProtoReader::new(s);
        while let Some((f, v)) = sr.next_field()? {
            if f == 1 {
                return as_bytes(v);
            }
        }
        return Err(LampHederaError::MissingField("SignedTransaction.bodyBytes"));
    }
    if let Some(b) = body_bytes {
        return Ok(b);
    }
    body.ok_or(LampHederaError::MissingField("Transaction body"))
}

/// A Hedera entity id (shard, realm, number).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntityId {
    /// Shard.
    pub shard: u64,
    /// Realm.
    pub realm: u64,
    /// Entity number.
    pub num: u64,
}

/// Parses an entity id message (AccountID or TopicID: shard 1, realm 2, number 3).
pub fn parse_entity_id(bytes: &[u8]) -> Result<EntityId, LampHederaError> {
    let mut r = ProtoReader::new(bytes);
    let mut id = EntityId::default();
    while let Some((f, v)) = r.next_field()? {
        match f {
            1 => id.shard = as_varint(v)?,
            2 => id.realm = as_varint(v)?,
            3 => id.num = as_varint(v)?,
            _ => {}
        }
    }
    Ok(id)
}

/// Consensus submit message fields of a transaction body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmitMessage {
    /// Topic id.
    pub topic: EntityId,
    /// Message bytes.
    pub message: Vec<u8>,
    /// True if the transaction is part of a chunked message.
    pub chunked: bool,
}

/// Transaction body fields used by the lamp.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BodyInfo {
    /// Payer account from the transaction id.
    pub payer: Option<EntityId>,
    /// Transaction memo.
    pub memo: String,
    /// Consensus submit message, if this body is one.
    pub submit: Option<SubmitMessage>,
}

/// Parses the transaction id payer and memo, and the consensus submit message if present.
pub fn parse_body(body: &[u8]) -> Result<BodyInfo, LampHederaError> {
    let mut r = ProtoReader::new(body);
    let mut payer = None;
    let mut memo = String::new();
    let mut submit = None;
    while let Some((f, v)) = r.next_field()? {
        match f {
            1 => {
                let mut tr = ProtoReader::new(as_bytes(v)?);
                while let Some((tf, tv)) = tr.next_field()? {
                    if tf == 2 {
                        payer = Some(parse_entity_id(as_bytes(tv)?)?);
                    }
                }
            }
            6 => {
                memo = String::from_utf8_lossy(as_bytes(v)?).into_owned();
            }
            27 => {
                let mut sr = ProtoReader::new(as_bytes(v)?);
                let mut topic = EntityId::default();
                let mut message = Vec::new();
                let mut chunked = false;
                while let Some((sf, sv)) = sr.next_field()? {
                    match sf {
                        1 => topic = parse_entity_id(as_bytes(sv)?)?,
                        2 => message = as_bytes(sv)?.to_vec(),
                        3 => {
                            let _ = as_bytes(sv)?;
                            chunked = true;
                        }
                        _ => {}
                    }
                }
                submit = Some(SubmitMessage {
                    topic,
                    message,
                    chunked,
                });
            }
            _ => {}
        }
    }
    Ok(BodyInfo {
        payer,
        memo,
        submit,
    })
}

/// Receipt fields of a consensus submit message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptInfo {
    /// Receipt status (22 = SUCCESS).
    pub status: u64,
    /// Topic sequence number.
    pub topic_sequence_number: u64,
    /// Topic running hash.
    pub topic_running_hash: Option<Hash48>,
    /// Topic running hash version.
    pub topic_running_hash_version: u64,
}

/// Consensus timestamp.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConsensusTime {
    /// Seconds.
    pub seconds: u64,
    /// Nanoseconds.
    pub nanos: u32,
}

/// Record fields used by the lamp.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordInfo {
    /// Receipt.
    pub receipt: ReceiptInfo,
    /// Consensus timestamp.
    pub consensus_time: ConsensusTime,
    /// Record memo.
    pub memo: String,
}

/// Parses a `TransactionRecord`.
pub fn parse_record(record: &[u8]) -> Result<RecordInfo, LampHederaError> {
    let mut r = ProtoReader::new(record);
    let mut receipt = ReceiptInfo {
        status: 0,
        topic_sequence_number: 0,
        topic_running_hash: None,
        topic_running_hash_version: 0,
    };
    let mut consensus_time = ConsensusTime::default();
    let mut memo = String::new();
    while let Some((f, v)) = r.next_field()? {
        match f {
            1 => {
                let mut rr = ProtoReader::new(as_bytes(v)?);
                while let Some((rf, rv)) = rr.next_field()? {
                    match rf {
                        1 => receipt.status = as_varint(rv)?,
                        7 => receipt.topic_sequence_number = as_varint(rv)?,
                        8 => {
                            let b = as_bytes(rv)?;
                            if b.len() != 48 {
                                return Err(LampHederaError::BadHashLength(b.len()));
                            }
                            let mut h = [0u8; 48];
                            h.copy_from_slice(b);
                            receipt.topic_running_hash = Some(h);
                        }
                        9 => receipt.topic_running_hash_version = as_varint(rv)?,
                        _ => {}
                    }
                }
            }
            3 => {
                let mut tr = ProtoReader::new(as_bytes(v)?);
                while let Some((tf, tv)) = tr.next_field()? {
                    match tf {
                        1 => consensus_time.seconds = as_varint(tv)?,
                        2 => consensus_time.nanos = as_varint(tv)? as u32,
                        _ => {}
                    }
                }
            }
            5 => memo = String::from_utf8_lossy(as_bytes(v)?).into_owned(),
            _ => {}
        }
    }
    Ok(RecordInfo {
        receipt,
        consensus_time,
        memo,
    })
}

/// Receipt status SUCCESS.
pub const STATUS_SUCCESS: u64 = 22;
// יְהֹוָה יִרְאֶה
