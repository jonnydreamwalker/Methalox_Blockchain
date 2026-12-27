// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Versioned BFT network codec (Phase 1).
//!
//! Carries the `methalox-bft` messages validators exchange for finality:
//! - engine step messages (votes, proposals and engine liveness messages) as broadcast by
//!   Malachite or Commonware,
//! - [`CommitCertificate`]s,
//! - engine-switch proposals and certificates,
//! - equivocation evidence (double votes, and nullify plus finalize in one Simplex view).
//!
//! Frame layout (all integers big-endian):
//! ```text
//! magic "MXBFTNET" (8) | version u16 | tag u8 | body | SHA-256 of everything before (32)
//! ```
//! Decoding is strict: a frame larger than [`MAX_BFT_FRAME_BYTES`], a bad magic, an unknown
//! version or tag, a checksum mismatch, a malformed body, an oversized field, or trailing bytes
//! inside the body are all rejected. Encoding is deterministic, so equal messages give equal
//! bytes. This module does not change the v13.5.1 `SyncMessage` gossip format or the libp2p
//! behaviour; nothing subscribes to BFT frames unless BFT finality is configured.

use methalox_bft::certificate::{CommitCertificate, CERTIFICATE_BUDGET_BYTES};
use methalox_bft::engine::EngineMessage;
use methalox_bft::evidence::{EquivocationEvidence, Misbehavior, NullifyFinalizeEvidence};
use methalox_bft::switch::{SwitchCertificate, SwitchProposal, SwitchReason, SwitchSignature};
use methalox_bft::wire::{decode_engine_message, encode_engine_message, MAX_ENGINE_MESSAGE_BYTES};
use methalox_bft::{EngineId, Height, ValidatorId, MAX_VALIDATORS, SIGNATURE_BYTES};
use sha2::{Digest, Sha256};

/// Frame magic.
pub const BFT_NET_MAGIC: &[u8; 8] = b"MXBFTNET";
/// Only supported frame version.
pub const BFT_NET_VERSION: u16 = 1;
const HEADER_BYTES: usize = 8 + 2 + 1;
const CHECKSUM_BYTES: usize = 32;
/// Largest accepted frame, checksum included.
pub const MAX_BFT_FRAME_BYTES: usize = HEADER_BYTES + MAX_ENGINE_MESSAGE_BYTES + CHECKSUM_BYTES;

const TAG_ENGINE_MESSAGE: u8 = 1;
const TAG_COMMIT_CERTIFICATE: u8 = 2;
const TAG_SWITCH_PROPOSAL: u8 = 3;
const TAG_SWITCH_CERTIFICATE: u8 = 4;
const TAG_EVIDENCE: u8 = 5;

/// One decoded BFT network message.
#[derive(Clone, Debug)]
pub enum BftNetMessage {
    /// A vote, proposal or liveness message broadcast by the engine with this id.
    Engine {
        engine: EngineId,
        message: EngineMessage,
    },
    /// A commit certificate for a finalized block.
    Commit(CommitCertificate),
    /// An engine-switch proposal (validators sign it to build a certificate).
    SwitchProposal(SwitchProposal),
    /// An engine-switch certificate.
    SwitchCertificate(SwitchCertificate),
    /// Equivocation evidence.
    Evidence(Misbehavior),
}

/// Why a frame could not be encoded or decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BftCodecError {
    TooLarge(usize),
    TooShort,
    BadMagic,
    UnknownVersion(u16),
    UnknownTag(u8),
    ChecksumMismatch,
    TrailingBytes,
    Malformed(&'static str),
    EngineMessage(methalox_bft::WireError),
}

impl std::fmt::Display for BftCodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "BFT network frame rejected: {self:?}")
    }
}

impl std::error::Error for BftCodecError {}

fn put_signed_vote(sv: &methalox_bft::SignedVote, out: &mut Vec<u8>) -> Result<(), BftCodecError> {
    if sv.signature.len() != SIGNATURE_BYTES {
        return Err(BftCodecError::Malformed("vote signature length"));
    }
    let v = &sv.vote;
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
    out.extend_from_slice(&sv.signature);
    Ok(())
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], BftCodecError> {
        let end = self
            .at
            .checked_add(n)
            .filter(|e| *e <= self.b.len())
            .ok_or(BftCodecError::TooShort)?;
        let s = &self.b[self.at..end];
        self.at = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, BftCodecError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, BftCodecError> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Result<u32, BftCodecError> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn u64(&mut self) -> Result<u64, BftCodecError> {
        let mut a = [0u8; 8];
        a.copy_from_slice(self.take(8)?);
        Ok(u64::from_be_bytes(a))
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], BftCodecError> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }
    fn flag(&mut self) -> Result<bool, BftCodecError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(BftCodecError::Malformed("option flag")),
        }
    }
    fn signed_vote(&mut self) -> Result<methalox_bft::SignedVote, BftCodecError> {
        let engine = EngineId(self.u16()?);
        let kind = methalox_bft::VoteKind::from_tag(self.u8()?)
            .ok_or(BftCodecError::Malformed("vote kind"))?;
        let height = Height(self.u64()?);
        let round = methalox_bft::Round(self.u32()?);
        let block = if self.flag()? {
            Some(methalox_bft::BlockId(self.array::<32>()?))
        } else {
            None
        };
        let validator = ValidatorId(self.array::<20>()?);
        let signature = self.take(SIGNATURE_BYTES)?.to_vec();
        Ok(methalox_bft::SignedVote {
            vote: methalox_bft::Vote {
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
    fn switch_proposal(&mut self) -> Result<SwitchProposal, BftCodecError> {
        let sequence = self.u64()?;
        let from = EngineId(self.u16()?);
        let to = EngineId(self.u16()?);
        let reason = match self.u8()? {
            1 => SwitchReason::Stall,
            2 => SwitchReason::ReturnToPrimary,
            _ => return Err(BftCodecError::Malformed("switch reason")),
        };
        Ok(SwitchProposal {
            sequence,
            from,
            to,
            reason,
            activation_height: Height(self.u64()?),
            last_finalized_height: Height(self.u64()?),
            last_finalized_time_secs: self.u64()?,
            proposed_at_secs: self.u64()?,
        })
    }
    fn finish(&self) -> Result<(), BftCodecError> {
        if self.at == self.b.len() {
            Ok(())
        } else {
            Err(BftCodecError::TrailingBytes)
        }
    }
}

fn put_switch_proposal(p: &SwitchProposal, out: &mut Vec<u8>) {
    out.extend_from_slice(&p.sequence.to_be_bytes());
    out.extend_from_slice(&p.from.0.to_be_bytes());
    out.extend_from_slice(&p.to.0.to_be_bytes());
    out.push(match p.reason {
        SwitchReason::Stall => 1,
        SwitchReason::ReturnToPrimary => 2,
    });
    out.extend_from_slice(&p.activation_height.0.to_be_bytes());
    out.extend_from_slice(&p.last_finalized_height.0.to_be_bytes());
    out.extend_from_slice(&p.last_finalized_time_secs.to_be_bytes());
    out.extend_from_slice(&p.proposed_at_secs.to_be_bytes());
}

fn frame(tag: u8, body: &[u8]) -> Result<Vec<u8>, BftCodecError> {
    let total = HEADER_BYTES + body.len() + CHECKSUM_BYTES;
    if total > MAX_BFT_FRAME_BYTES {
        return Err(BftCodecError::TooLarge(total));
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(BFT_NET_MAGIC);
    out.extend_from_slice(&BFT_NET_VERSION.to_be_bytes());
    out.push(tag);
    out.extend_from_slice(body);
    let sum = Sha256::digest(&out);
    out.extend_from_slice(&sum);
    Ok(out)
}

/// Encode a BFT network message into one frame.
pub fn encode_bft_message(msg: &BftNetMessage) -> Result<Vec<u8>, BftCodecError> {
    match msg {
        BftNetMessage::Engine { engine, message } => {
            if message.engine != *engine {
                return Err(BftCodecError::Malformed("engine tag mismatch"));
            }
            let body_msg = encode_engine_message(message).map_err(BftCodecError::EngineMessage)?;
            let mut body = Vec::with_capacity(2 + body_msg.len());
            body.extend_from_slice(&engine.0.to_be_bytes());
            body.extend_from_slice(&body_msg);
            frame(TAG_ENGINE_MESSAGE, &body)
        }
        BftNetMessage::Commit(cert) => {
            if cert.encoded_len() > CERTIFICATE_BUDGET_BYTES {
                return Err(BftCodecError::TooLarge(cert.encoded_len()));
            }
            if cert
                .signatures
                .iter()
                .any(|s| s.signature.len() != SIGNATURE_BYTES)
            {
                return Err(BftCodecError::Malformed("certificate signature length"));
            }
            frame(TAG_COMMIT_CERTIFICATE, &cert.encode())
        }
        BftNetMessage::SwitchProposal(p) => {
            let mut body = Vec::new();
            put_switch_proposal(p, &mut body);
            frame(TAG_SWITCH_PROPOSAL, &body)
        }
        BftNetMessage::SwitchCertificate(c) => {
            if c.signatures.len() > MAX_VALIDATORS {
                return Err(BftCodecError::TooLarge(c.signatures.len()));
            }
            let mut body = Vec::new();
            put_switch_proposal(&c.proposal, &mut body);
            body.extend_from_slice(&(c.signatures.len() as u16).to_be_bytes());
            for s in &c.signatures {
                if s.signature.len() != SIGNATURE_BYTES {
                    return Err(BftCodecError::Malformed("switch signature length"));
                }
                body.extend_from_slice(&s.validator.0);
                body.extend_from_slice(&s.signature);
            }
            frame(TAG_SWITCH_CERTIFICATE, &body)
        }
        BftNetMessage::Evidence(e) => {
            let mut body = Vec::new();
            match e {
                Misbehavior::Equivocation(q) => {
                    body.push(1);
                    put_signed_vote(&q.first, &mut body)?;
                    put_signed_vote(&q.second, &mut body)?;
                }
                Misbehavior::NullifyAndFinalize(q) => {
                    body.push(2);
                    put_signed_vote(&q.nullify, &mut body)?;
                    put_signed_vote(&q.finalize, &mut body)?;
                }
            }
            frame(TAG_EVIDENCE, &body)
        }
    }
}

/// Decode one frame. Rejects anything that is not exactly one canonical frame.
pub fn decode_bft_message(bytes: &[u8]) -> Result<BftNetMessage, BftCodecError> {
    if bytes.len() > MAX_BFT_FRAME_BYTES {
        return Err(BftCodecError::TooLarge(bytes.len()));
    }
    if bytes.len() < HEADER_BYTES + CHECKSUM_BYTES {
        return Err(BftCodecError::TooShort);
    }
    if &bytes[..8] != BFT_NET_MAGIC {
        return Err(BftCodecError::BadMagic);
    }
    let version = u16::from_be_bytes([bytes[8], bytes[9]]);
    if version != BFT_NET_VERSION {
        return Err(BftCodecError::UnknownVersion(version));
    }
    let (signed, checksum) = bytes.split_at(bytes.len() - CHECKSUM_BYTES);
    if Sha256::digest(signed).as_slice() != checksum {
        return Err(BftCodecError::ChecksumMismatch);
    }
    let tag = bytes[10];
    let body = &signed[HEADER_BYTES..];
    let mut r = Reader { b: body, at: 0 };
    let msg = match tag {
        TAG_ENGINE_MESSAGE => {
            let engine = EngineId(r.u16()?);
            let message = decode_engine_message(engine, &body[2.min(body.len())..])
                .map_err(BftCodecError::EngineMessage)?;
            r.at = body.len();
            BftNetMessage::Engine { engine, message }
        }
        TAG_COMMIT_CERTIFICATE => {
            if body.len() > CERTIFICATE_BUDGET_BYTES {
                return Err(BftCodecError::TooLarge(body.len()));
            }
            let cert = CommitCertificate::decode(body)
                .map_err(|_| BftCodecError::Malformed("commit certificate"))?;
            r.at = body.len();
            BftNetMessage::Commit(cert)
        }
        TAG_SWITCH_PROPOSAL => BftNetMessage::SwitchProposal(r.switch_proposal()?),
        TAG_SWITCH_CERTIFICATE => {
            let proposal = r.switch_proposal()?;
            let n = r.u16()? as usize;
            if n > MAX_VALIDATORS {
                return Err(BftCodecError::TooLarge(n));
            }
            let mut signatures = Vec::with_capacity(n);
            for _ in 0..n {
                let validator = ValidatorId(r.array::<20>()?);
                let signature = r.take(SIGNATURE_BYTES)?.to_vec();
                signatures.push(SwitchSignature {
                    validator,
                    signature,
                });
            }
            BftNetMessage::SwitchCertificate(SwitchCertificate {
                proposal,
                signatures,
            })
        }
        TAG_EVIDENCE => {
            let kind = r.u8()?;
            let a = r.signed_vote()?;
            let b = r.signed_vote()?;
            match kind {
                1 => BftNetMessage::Evidence(Misbehavior::Equivocation(EquivocationEvidence {
                    first: a,
                    second: b,
                })),
                2 => BftNetMessage::Evidence(Misbehavior::NullifyAndFinalize(
                    NullifyFinalizeEvidence {
                        nullify: a,
                        finalize: b,
                    },
                )),
                _ => return Err(BftCodecError::Malformed("evidence kind")),
            }
        }
        other => return Err(BftCodecError::UnknownTag(other)),
    };
    r.finish()?;
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use methalox_bft::{
        BlockId, ProposalHeader, Round, SignedProposal, SignedVote, Vote, VoteKind,
    };

    fn vote(kind: VoteKind, block: Option<BlockId>) -> SignedVote {
        SignedVote {
            vote: Vote {
                engine: EngineId::MALACHITE,
                kind,
                height: Height(7),
                round: Round(2),
                block,
                validator: ValidatorId([9; 20]),
            },
            signature: vec![0xAB; SIGNATURE_BYTES],
        }
    }

    fn proposal() -> SignedProposal {
        SignedProposal {
            header: ProposalHeader {
                engine: EngineId::MALACHITE,
                height: Height(7),
                round: Round(2),
                block: BlockId([3; 32]),
                pol_round: Some(Round(1)),
                proposer: ValidatorId([4; 20]),
            },
            signature: vec![0xCD; SIGNATURE_BYTES],
            payload: vec![5; 32],
        }
    }

    fn certificate() -> CommitCertificate {
        CommitCertificate {
            engine: EngineId::MALACHITE,
            height: Height(7),
            round: Round(0),
            block: BlockId([1; 32]),
            signatures: (0..3)
                .map(|i| methalox_bft::certificate::CommitSignature {
                    validator: ValidatorId([i; 20]),
                    signature: vec![i; SIGNATURE_BYTES],
                })
                .collect(),
        }
    }

    fn switch_proposal() -> SwitchProposal {
        SwitchProposal {
            sequence: 2,
            from: EngineId::MALACHITE,
            to: EngineId::COMMONWARE,
            reason: SwitchReason::Stall,
            activation_height: Height(9),
            last_finalized_height: Height(8),
            last_finalized_time_secs: 100,
            proposed_at_secs: 700,
        }
    }

    fn samples() -> Vec<BftNetMessage> {
        vec![
            BftNetMessage::Engine {
                engine: EngineId::MALACHITE,
                message: EngineMessage::new(
                    EngineId::MALACHITE,
                    vote(VoteKind::Prevote, Some(BlockId([2; 32]))),
                ),
            },
            BftNetMessage::Engine {
                engine: EngineId::MALACHITE,
                message: EngineMessage::new(EngineId::MALACHITE, vote(VoteKind::Precommit, None)),
            },
            BftNetMessage::Engine {
                engine: EngineId::MALACHITE,
                message: EngineMessage::new(EngineId::MALACHITE, proposal()),
            },
            BftNetMessage::Commit(certificate()),
            BftNetMessage::SwitchProposal(switch_proposal()),
            BftNetMessage::SwitchCertificate(SwitchCertificate {
                proposal: switch_proposal(),
                signatures: vec![SwitchSignature {
                    validator: ValidatorId([6; 20]),
                    signature: vec![7; SIGNATURE_BYTES],
                }],
            }),
            BftNetMessage::Evidence(Misbehavior::Equivocation(EquivocationEvidence {
                first: vote(VoteKind::Prevote, Some(BlockId([1; 32]))),
                second: vote(VoteKind::Prevote, None),
            })),
            BftNetMessage::Evidence(Misbehavior::NullifyAndFinalize(NullifyFinalizeEvidence {
                nullify: vote(VoteKind::Nullify, None),
                finalize: vote(VoteKind::Finalize, Some(BlockId([8; 32]))),
            })),
        ]
    }

    fn reseal(frame: &mut [u8]) {
        let cut = frame.len() - CHECKSUM_BYTES;
        let sum = Sha256::digest(&frame[..cut]);
        frame[cut..].copy_from_slice(&sum);
    }

    #[test]
    fn bft_codec_round_trips_every_message_kind_deterministically() {
        for msg in samples() {
            let a = encode_bft_message(&msg).unwrap();
            let b = encode_bft_message(&msg).unwrap();
            assert_eq!(a, b, "encoding must be deterministic");
            let decoded = decode_bft_message(&a).unwrap();
            assert_eq!(encode_bft_message(&decoded).unwrap(), a);
        }
    }

    #[test]
    fn bft_codec_rejects_oversize_frames() {
        let big = vec![0u8; MAX_BFT_FRAME_BYTES + 1];
        assert_eq!(
            decode_bft_message(&big).unwrap_err(),
            BftCodecError::TooLarge(big.len())
        );
        assert_eq!(
            decode_bft_message(&[]).unwrap_err(),
            BftCodecError::TooShort
        );
    }

    #[test]
    fn bft_codec_rejects_trailing_bytes_inside_body() {
        let mut frame =
            encode_bft_message(&BftNetMessage::SwitchProposal(switch_proposal())).unwrap();
        let cut = frame.len() - CHECKSUM_BYTES;
        frame.insert(cut, 0);
        reseal(&mut frame);
        assert_eq!(
            decode_bft_message(&frame).unwrap_err(),
            BftCodecError::TrailingBytes
        );
    }

    #[test]
    fn bft_codec_rejects_unknown_version_tag_and_magic() {
        let base = encode_bft_message(&BftNetMessage::Commit(certificate())).unwrap();
        let mut v = base.clone();
        v[9] = 2;
        reseal(&mut v);
        assert_eq!(
            decode_bft_message(&v).unwrap_err(),
            BftCodecError::UnknownVersion(2)
        );
        let mut t = base.clone();
        t[10] = 99;
        reseal(&mut t);
        assert_eq!(
            decode_bft_message(&t).unwrap_err(),
            BftCodecError::UnknownTag(99)
        );
        let mut m = base;
        m[0] ^= 1;
        assert_eq!(decode_bft_message(&m).unwrap_err(), BftCodecError::BadMagic);
    }

    #[test]
    fn bft_codec_rejects_every_single_bit_flip() {
        for msg in samples() {
            let frame = encode_bft_message(&msg).unwrap();
            for i in 0..frame.len() {
                for bit in 0..8 {
                    let mut bad = frame.clone();
                    bad[i] ^= 1 << bit;
                    assert!(
                        decode_bft_message(&bad).is_err(),
                        "bit flip at byte {i} bit {bit} was accepted"
                    );
                }
            }
        }
    }

    #[test]
    fn bft_codec_rejects_truncation() {
        let frame = encode_bft_message(&BftNetMessage::Commit(certificate())).unwrap();
        for n in 0..frame.len() {
            assert!(decode_bft_message(&frame[..n]).is_err());
        }
    }
}
// יְהֹוָה יִרְאֶה
