// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Canonical byte form of engine broadcast messages (Phase 1 network codec support).
//!
//! [`EngineMessage`] is an in-process value: its payload is a typed object that only the engine
//! that produced it understands (a neutral [`SignedVote`] or [`SignedProposal`], or an
//! engine-private liveness certificate). A real network can only carry bytes, so this module
//! turns every broadcast an engine emits into one canonical byte string and back into an
//! [`EngineMessage`] the receiving engine accepts, without exposing any Malachite or Commonware
//! type.
//!
//! Decoding is strict: unknown kinds, wrong engine ids, non-canonical option flags, bad
//! signature lengths, oversized counts and trailing bytes are all rejected. Decoding never
//! verifies signatures; the receiving engine verifies every vote, proposal and certificate it
//! accepts, exactly as it does for in-process messages.

use crate::engine::EngineMessage;
use crate::types::*;

/// Largest payload a proposal may carry on the wire (gossip max_transmit_size is 1 MiB).
pub const MAX_WIRE_PAYLOAD_BYTES: usize = 1024 * 1024;
/// Largest encoded engine message.
pub const MAX_ENGINE_MESSAGE_BYTES: usize = 2 * MAX_WIRE_PAYLOAD_BYTES;
/// Largest number of signatures in one liveness certificate.
pub(crate) const MAX_CERT_SIGNATURES: usize = 4 * MAX_VALIDATORS;

const KIND_VOTE: u8 = 1;
const KIND_PROPOSAL: u8 = 2;
pub(crate) const KIND_MALACHITE_POLKA: u8 = 3;
pub(crate) const KIND_MALACHITE_ROUND: u8 = 4;
const KIND_COMMONWARE_STEP: u8 = 5;

/// Why an engine message could not be encoded or decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireError {
    /// The engine id is neither Malachite nor Commonware.
    UnknownEngine(EngineId),
    /// The message kind byte is not defined for this engine.
    UnknownKind { engine: EngineId, kind: u8 },
    /// The input ended before the message did.
    Truncated,
    /// Bytes remain after the message.
    TrailingBytes,
    /// A field holds a value the format does not allow.
    Malformed(&'static str),
    /// The message or one of its fields exceeds its size bound.
    TooLarge(usize),
    /// This engine message has no wire form.
    UnsupportedMessage(EngineId),
}

pub(crate) fn put_vote(v: &Vote, out: &mut Vec<u8>) {
    out.extend_from_slice(&v.engine.0.to_be_bytes());
    out.push(v.kind.tag());
    out.extend_from_slice(&v.height.0.to_be_bytes());
    out.extend_from_slice(&v.round.0.to_be_bytes());
    match v.block {
        None => out.push(0),
        Some(b) => {
            out.push(1);
            out.extend_from_slice(&b.0);
        }
    }
    out.extend_from_slice(&v.validator.0);
}

pub(crate) fn put_signed_vote(sv: &SignedVote, out: &mut Vec<u8>) {
    put_vote(&sv.vote, out);
    out.extend_from_slice(&sv.signature);
}

pub(crate) fn put_blob(bytes: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Encode a broadcast engine message. Fails only for a message type no engine broadcasts.
pub fn encode_engine_message(msg: &EngineMessage) -> Result<Vec<u8>, WireError> {
    let engine = msg.engine;
    let mut out = Vec::new();
    if let Some(sv) = msg.payload::<SignedVote>(engine) {
        if sv.signature.len() != SIGNATURE_BYTES {
            return Err(WireError::Malformed("vote signature length"));
        }
        out.push(KIND_VOTE);
        put_signed_vote(sv, &mut out);
    } else if let Some(sp) = msg.payload::<SignedProposal>(engine) {
        if sp.payload.len() > MAX_WIRE_PAYLOAD_BYTES {
            return Err(WireError::TooLarge(sp.payload.len()));
        }
        if sp.signature.len() != SIGNATURE_BYTES {
            return Err(WireError::Malformed("proposal signature length"));
        }
        out.push(KIND_PROPOSAL);
        let h = &sp.header;
        out.extend_from_slice(&h.engine.0.to_be_bytes());
        out.extend_from_slice(&h.height.0.to_be_bytes());
        out.extend_from_slice(&h.round.0.to_be_bytes());
        out.extend_from_slice(&h.block.0);
        match h.pol_round {
            None => out.push(0),
            Some(r) => {
                out.push(1);
                out.extend_from_slice(&r.0.to_be_bytes());
            }
        }
        out.extend_from_slice(&h.proposer.0);
        out.extend_from_slice(&sp.signature);
        put_blob(&sp.payload, &mut out);
    } else if engine == EngineId::MALACHITE {
        crate::malachite::encode_extra(msg, &mut out)
            .ok_or(WireError::UnsupportedMessage(engine))?;
    } else if engine == EngineId::COMMONWARE {
        let body =
            crate::commonware::encode_cw_wire(msg).ok_or(WireError::UnsupportedMessage(engine))?;
        out.push(KIND_COMMONWARE_STEP);
        put_blob(&body, &mut out);
    } else {
        return Err(WireError::UnsupportedMessage(engine));
    }
    if out.len() > MAX_ENGINE_MESSAGE_BYTES {
        return Err(WireError::TooLarge(out.len()));
    }
    Ok(out)
}

pub(crate) struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(b: &'a [u8]) -> Self {
        Reader { b, at: 0 }
    }
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let end = self.at.checked_add(n).ok_or(WireError::Truncated)?;
        if end > self.b.len() {
            return Err(WireError::Truncated);
        }
        let s = &self.b[self.at..end];
        self.at = end;
        Ok(s)
    }
    pub(crate) fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }
    pub(crate) fn u16(&mut self) -> Result<u16, WireError> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }
    pub(crate) fn u32(&mut self) -> Result<u32, WireError> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
    pub(crate) fn u64(&mut self) -> Result<u64, WireError> {
        let mut a = [0u8; 8];
        a.copy_from_slice(self.take(8)?);
        Ok(u64::from_be_bytes(a))
    }
    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }
    pub(crate) fn flag(&mut self) -> Result<bool, WireError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(WireError::Malformed("option flag")),
        }
    }
    pub(crate) fn blob(&mut self, max: usize) -> Result<&'a [u8], WireError> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(WireError::TooLarge(n));
        }
        self.take(n)
    }
    pub(crate) fn signature(&mut self) -> Result<Vec<u8>, WireError> {
        Ok(self.take(SIGNATURE_BYTES)?.to_vec())
    }
    pub(crate) fn count(&mut self) -> Result<usize, WireError> {
        let n = self.u16()? as usize;
        if n > MAX_CERT_SIGNATURES {
            return Err(WireError::TooLarge(n));
        }
        Ok(n)
    }
    pub(crate) fn remaining_len(&self) -> usize {
        self.b.len() - self.at
    }
    pub(crate) fn finish(&self) -> Result<(), WireError> {
        if self.at == self.b.len() {
            Ok(())
        } else {
            Err(WireError::TrailingBytes)
        }
    }
}

pub(crate) fn read_signed_vote(r: &mut Reader<'_>) -> Result<SignedVote, WireError> {
    let engine = EngineId(r.u16()?);
    let kind = VoteKind::from_tag(r.u8()?).ok_or(WireError::Malformed("vote kind"))?;
    let height = Height(r.u64()?);
    let round = Round(r.u32()?);
    let block = if r.flag()? {
        Some(BlockId(r.array::<32>()?))
    } else {
        None
    };
    let validator = ValidatorId(r.array::<20>()?);
    let signature = r.signature()?;
    Ok(SignedVote {
        vote: Vote {
            engine,
            kind,
            height,
            round,
            block,
            validator,
        },
        signature,
    })
}

/// Decode a broadcast engine message that was tagged with `engine` by its sender.
pub fn decode_engine_message(engine: EngineId, bytes: &[u8]) -> Result<EngineMessage, WireError> {
    if bytes.len() > MAX_ENGINE_MESSAGE_BYTES {
        return Err(WireError::TooLarge(bytes.len()));
    }
    if engine != EngineId::MALACHITE && engine != EngineId::COMMONWARE {
        return Err(WireError::UnknownEngine(engine));
    }
    let mut r = Reader::new(bytes);
    let kind = r.u8()?;
    let msg = match kind {
        KIND_VOTE => {
            let sv = read_signed_vote(&mut r)?;
            if sv.vote.engine != engine {
                return Err(WireError::Malformed("vote engine"));
            }
            EngineMessage::new(engine, sv)
        }
        KIND_PROPOSAL => {
            let h_engine = EngineId(r.u16()?);
            let height = Height(r.u64()?);
            let round = Round(r.u32()?);
            let block = BlockId(r.array::<32>()?);
            let pol_round = if r.flag()? {
                Some(Round(r.u32()?))
            } else {
                None
            };
            let proposer = ValidatorId(r.array::<20>()?);
            let signature = r.signature()?;
            let payload = r.blob(MAX_WIRE_PAYLOAD_BYTES)?.to_vec();
            if h_engine != engine {
                return Err(WireError::Malformed("proposal engine"));
            }
            EngineMessage::new(
                engine,
                SignedProposal {
                    header: ProposalHeader {
                        engine: h_engine,
                        height,
                        round,
                        block,
                        pol_round,
                        proposer,
                    },
                    signature,
                    payload,
                },
            )
        }
        KIND_MALACHITE_POLKA | KIND_MALACHITE_ROUND if engine == EngineId::MALACHITE => {
            crate::malachite::decode_extra(kind == KIND_MALACHITE_POLKA, &mut r)?
        }
        KIND_COMMONWARE_STEP if engine == EngineId::COMMONWARE => {
            let body = r.blob(MAX_ENGINE_MESSAGE_BYTES)?;
            crate::commonware::decode_cw_wire(body)
                .ok_or(WireError::Malformed("commonware step message"))?
        }
        _ => return Err(WireError::UnknownKind { engine, kind }),
    };
    r.finish()?;
    Ok(msg)
}
// יְהֹוָה יִרְאֶה
