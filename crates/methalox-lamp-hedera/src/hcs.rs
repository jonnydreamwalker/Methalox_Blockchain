// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! HCS topic running hash, version 3.
//!
//! Version 3 is the SHA-384 of the Java `ObjectOutputStream` serialization written by
//! `ConsensusSubmitMessageHandler.updateRunningHashAndSequenceNumber`:
//!
//! ```text
//! writeObject(previousRunningHash)          // 48-byte array
//! writeLong(3)                              // running hash version
//! writeLong(payer.shard); writeLong(payer.realm); writeLong(payer.num)
//! writeLong(topic.shard); writeLong(topic.realm); writeLong(topic.num)
//! writeLong(consensusSeconds)
//! writeInt(consensusNanos)
//! writeLong(sequenceNumber)
//! writeObject(SHA-384(message))             // 48-byte array, class descriptor by reference
//! ```
//!
//! The stream framing is fixed for 48-byte arrays:
//! `aced0005 75 72 0002 5b42 acf317f8060854e0 02 0000 78 70 00000030` before the previous
//! running hash, block data `77 4c` before the 76 primitive bytes, and
//! `75 71 007e0000 00000030` before the message hash.
//!
//! The formula stated as a raw concatenation of the fields (without Java serialization and
//! without the payer account) is the older version 2 layout and does not reproduce version 3
//! mainnet running hashes. This module implements the version 3 serialization above, which
//! matches mainnet mirror node running hashes.

use crate::error::LampHederaError;
use crate::hash::{sha384, Hash48};
use crate::record::EntityId;

/// Running hash version implemented here.
pub const RUNNING_HASH_VERSION_V3: u64 = 3;

const STREAM_PREFIX: [u8; 23] = [
    0xac, 0xed, 0x00, 0x05, 0x75, 0x72, 0x00, 0x02, 0x5b, 0x42, 0xac, 0xf3, 0x17, 0xf8, 0x06, 0x08,
    0x54, 0xe0, 0x02, 0x00, 0x00, 0x78, 0x70,
];
const SECOND_ARRAY_PREFIX: [u8; 6] = [0x75, 0x71, 0x00, 0x7e, 0x00, 0x00];

/// Inputs of one HCS running hash step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HcsRunningHashInput<'a> {
    /// Running hash of the previous message on the topic.
    pub previous_running_hash: &'a Hash48,
    /// Payer account of the submit transaction.
    pub payer: EntityId,
    /// Topic id.
    pub topic: EntityId,
    /// Consensus timestamp seconds.
    pub consensus_seconds: u64,
    /// Consensus timestamp nanoseconds.
    pub consensus_nanos: u32,
    /// Topic sequence number of this message.
    pub sequence_number: u64,
    /// Message bytes as submitted in this transaction (one chunk, if chunked).
    pub message: &'a [u8],
}

/// Serializes the version 3 running hash preimage.
pub fn hcs_running_hash_preimage(input: &HcsRunningHashInput<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(180);
    out.extend_from_slice(&STREAM_PREFIX);
    out.extend_from_slice(&48u32.to_be_bytes());
    out.extend_from_slice(input.previous_running_hash);
    out.push(0x77);
    out.push(0x4c);
    out.extend_from_slice(&RUNNING_HASH_VERSION_V3.to_be_bytes());
    out.extend_from_slice(&input.payer.shard.to_be_bytes());
    out.extend_from_slice(&input.payer.realm.to_be_bytes());
    out.extend_from_slice(&input.payer.num.to_be_bytes());
    out.extend_from_slice(&input.topic.shard.to_be_bytes());
    out.extend_from_slice(&input.topic.realm.to_be_bytes());
    out.extend_from_slice(&input.topic.num.to_be_bytes());
    out.extend_from_slice(&input.consensus_seconds.to_be_bytes());
    out.extend_from_slice(&input.consensus_nanos.to_be_bytes());
    out.extend_from_slice(&input.sequence_number.to_be_bytes());
    out.extend_from_slice(&SECOND_ARRAY_PREFIX);
    out.extend_from_slice(&48u32.to_be_bytes());
    out.extend_from_slice(&sha384(input.message));
    out
}

/// Computes the version 3 running hash of one HCS message.
pub fn hcs_running_hash_v3(input: &HcsRunningHashInput<'_>) -> Hash48 {
    sha384(&hcs_running_hash_preimage(input))
}

/// One HCS message with the running hash reported for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HcsMessage {
    /// Topic id.
    pub topic: EntityId,
    /// Payer account.
    pub payer: EntityId,
    /// Sequence number.
    pub sequence_number: u64,
    /// Consensus seconds.
    pub consensus_seconds: u64,
    /// Consensus nanoseconds.
    pub consensus_nanos: u32,
    /// Message bytes.
    pub message: Vec<u8>,
    /// Running hash reported by the record receipt or the mirror node.
    pub running_hash: Hash48,
    /// Running hash version.
    pub running_hash_version: u64,
}

/// Verifies that `next` follows `prev` on the same topic: consecutive sequence numbers and
/// the version 3 running hash computed from `prev.running_hash` equals `next.running_hash`.
pub fn verify_hcs_link(prev: &HcsMessage, next: &HcsMessage) -> Result<(), LampHederaError> {
    if prev.topic != next.topic {
        return Err(LampHederaError::WrongTopic);
    }
    if prev.running_hash_version != RUNNING_HASH_VERSION_V3 {
        return Err(LampHederaError::UnsupportedRunningHashVersion(
            prev.running_hash_version,
        ));
    }
    if next.running_hash_version != RUNNING_HASH_VERSION_V3 {
        return Err(LampHederaError::UnsupportedRunningHashVersion(
            next.running_hash_version,
        ));
    }
    if next.sequence_number != prev.sequence_number.saturating_add(1) {
        return Err(LampHederaError::SequenceNotConsecutive);
    }
    let computed = hcs_running_hash_v3(&HcsRunningHashInput {
        previous_running_hash: &prev.running_hash,
        payer: next.payer,
        topic: next.topic,
        consensus_seconds: next.consensus_seconds,
        consensus_nanos: next.consensus_nanos,
        sequence_number: next.sequence_number,
        message: &next.message,
    });
    if computed != next.running_hash {
        return Err(LampHederaError::HcsRunningHashMismatch);
    }
    Ok(())
}

/// Verifies a consecutive chain of HCS messages. At least two messages are required.
pub fn verify_hcs_chain(messages: &[HcsMessage]) -> Result<(), LampHederaError> {
    if messages.len() < 2 {
        return Err(LampHederaError::SequenceNotConsecutive);
    }
    for pair in messages.windows(2) {
        verify_hcs_link(&pair[0], &pair[1])?;
    }
    Ok(())
}
// יְהֹוָה יִרְאֶה
