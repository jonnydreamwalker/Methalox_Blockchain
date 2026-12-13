// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Crash-safe vote write-ahead log.
//!
//! Every vote and every engine-switch signature is appended and flushed to disk (`sync_data`)
//! **before** the signature is released. After a crash the log is replayed, so the validator:
//! - returns the same signature for the same vote (re-broadcast, not a new vote);
//! - refuses a different vote for the same engine, height, round and kind (no double-sign);
//! - refuses a switch signature that would conflict with a precommit it already made, and after
//!   signing a switch refuses votes in the old engine at heights >= the activation height
//!   (the fence in [`crate::switch`]).
//!
//! Record format: `len u32 | body | SHA-256(body)`. A torn or corrupt tail (crash mid-write) is
//! cut off on open; earlier records are kept. Pruning old heights is a later item.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::signer::{SignMode, Signer};
use crate::switch::{decode_proposal, encode_proposal, Reader, SwitchProposal};
use crate::types::*;

const TAG_VOTE: u8 = 1;
const TAG_SWITCH: u8 = 2;
const TAG_ENGINE_BYTES: u8 = 3;
const MAX_RECORD: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalError {
    Io(String),
    /// A different vote for this slot was already signed.
    DoubleSign {
        existing: Vote,
    },
    /// A switch away from this engine at or below this height was signed.
    FencedBySwitch {
        activation_height: Height,
    },
    /// This validator already precommitted a block at or above the switch height.
    PrecommitConflict {
        height: Height,
    },
    /// A different switch proposal with the same sequence was already signed.
    ConflictingSwitch {
        sequence: u64,
    },
}

impl From<std::io::Error> for WalError {
    fn from(e: std::io::Error) -> Self {
        WalError::Io(e.to_string())
    }
}

type Slot = (EngineId, Height, Round, VoteKind);

#[derive(Clone, Debug)]
struct SwitchRecord {
    proposal: SwitchProposal,
    hash: [u8; 32],
    signature: Vec<u8>,
}

pub struct VoteWal {
    path: PathBuf,
    file: File,
    votes: BTreeMap<Slot, SignedVote>,
    switches: BTreeMap<u64, SwitchRecord>,
    engine_bytes: BTreeMap<Slot, ([u8; 32], Vec<u8>)>,
    /// Bytes cut off on open because of a torn tail.
    pub truncated_bytes: u64,
}

impl VoteWal {
    pub fn open(path: impl AsRef<Path>, domain: &Domain) -> Result<Self, WalError> {
        let path = path.as_ref().to_path_buf();
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(&path)?;
        let mut buf = Vec::new();
        file.seek(SeekFrom::Start(0))?;
        file.read_to_end(&mut buf)?;
        let mut wal = VoteWal {
            path,
            file,
            votes: BTreeMap::new(),
            switches: BTreeMap::new(),
            engine_bytes: BTreeMap::new(),
            truncated_bytes: 0,
        };
        let mut at = 0usize;
        while let Some((body, next)) = next_record(&buf, at) {
            if !wal.apply(body, domain) {
                break;
            }
            at = next;
        }
        if at < buf.len() {
            wal.truncated_bytes = (buf.len() - at) as u64;
            wal.file.set_len(at as u64)?;
            wal.file.sync_data()?;
        }
        Ok(wal)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn apply(&mut self, body: &[u8], domain: &Domain) -> bool {
        let mut r = Reader { b: body, at: 0 };
        let parsed = (|| -> Result<(), crate::switch::SwitchError> {
            match r.u8()? {
                TAG_VOTE => {
                    let engine = EngineId(r.u16()?);
                    let kind =
                        VoteKind::from_tag(r.u8()?).ok_or(crate::switch::SwitchError::Malformed)?;
                    let height = Height(r.u64()?);
                    let round = Round(r.u64()? as u32);
                    let block = match r.u8()? {
                        0 => None,
                        _ => {
                            let mut b = [0u8; 32];
                            b.copy_from_slice(r.take(32)?);
                            Some(BlockId(b))
                        }
                    };
                    let mut id = [0u8; 20];
                    id.copy_from_slice(r.take(20)?);
                    let len = r.u16()? as usize;
                    let signature = r.take(len)?.to_vec();
                    let vote = Vote {
                        engine,
                        kind,
                        height,
                        round,
                        block,
                        validator: ValidatorId(id),
                    };
                    self.votes.insert(
                        (engine, height, round, kind),
                        SignedVote { vote, signature },
                    );
                }
                TAG_ENGINE_BYTES => {
                    let engine = EngineId(r.u16()?);
                    let kind =
                        VoteKind::from_tag(r.u8()?).ok_or(crate::switch::SwitchError::Malformed)?;
                    let height = Height(r.u64()?);
                    let round = Round(r.u64()? as u32);
                    let mut h = [0u8; 32];
                    h.copy_from_slice(r.take(32)?);
                    let len = r.u16()? as usize;
                    let signature = r.take(len)?.to_vec();
                    self.engine_bytes
                        .insert((engine, height, round, kind), (h, signature));
                }
                TAG_SWITCH => {
                    let proposal = decode_proposal(&mut r)?;
                    let len = r.u16()? as usize;
                    let signature = r.take(len)?.to_vec();
                    let hash = proposal.hash(domain);
                    self.switches.insert(
                        proposal.sequence,
                        SwitchRecord {
                            proposal,
                            hash,
                            signature,
                        },
                    );
                }
                _ => return Err(crate::switch::SwitchError::Malformed),
            }
            Ok(())
        })();
        parsed.is_ok() && r.at == body.len()
    }

    fn append(&mut self, body: &[u8]) -> Result<(), WalError> {
        let mut rec = Vec::with_capacity(body.len() + 36);
        rec.extend_from_slice(&(body.len() as u32).to_be_bytes());
        rec.extend_from_slice(body);
        rec.extend_from_slice(&Sha256::digest(body));
        self.file.write_all(&rec)?;
        self.file.sync_data()?;
        Ok(())
    }

    /// Is a vote by this node for `engine` at `height` fenced by a signed switch?
    fn fence_for(&self, engine: EngineId, height: Height) -> Option<Height> {
        let mut fenced: Option<Height> = None;
        for s in self.switches.values() {
            let p = &s.proposal;
            if p.activation_height <= height {
                if p.from == engine {
                    fenced = Some(p.activation_height);
                } else if p.to == engine {
                    fenced = None;
                }
            }
        }
        fenced
    }

    /// Hedged signing of a neutral vote; see [`Self::sign_vote_mode`].
    pub fn sign_vote(
        &mut self,
        domain: &Domain,
        signer: &dyn Signer,
        vote: &Vote,
    ) -> Result<Vec<u8>, WalError> {
        self.sign_vote_mode(domain, signer, vote, SignMode::Hedged)
    }

    /// Sign the per-engine bytes for a slot. Identical bytes return the stored signature;
    /// different bytes for the same slot are refused, as is anything behind a switch fence.
    pub fn sign_engine_bytes(
        &mut self,
        signer: &dyn Signer,
        slot: &Vote,
        bytes: &[u8],
        mode: SignMode,
    ) -> Result<Vec<u8>, WalError> {
        let key = (slot.engine, slot.height, slot.round, slot.kind);
        let h: [u8; 32] = Sha256::digest(bytes).into();
        if let Some((prev, sig)) = self.engine_bytes.get(&key) {
            if *prev == h {
                return Ok(sig.clone());
            }
            return Err(WalError::DoubleSign {
                existing: slot.clone(),
            });
        }
        if let Some(fh) = self.fence_for(slot.engine, slot.height) {
            return Err(WalError::FencedBySwitch {
                activation_height: fh,
            });
        }
        let signature = signer.sign_with(mode, bytes);
        let mut body = vec![TAG_ENGINE_BYTES];
        body.extend_from_slice(&slot.engine.0.to_be_bytes());
        body.push(slot.kind.tag());
        body.extend_from_slice(&slot.height.0.to_be_bytes());
        body.extend_from_slice(&u64::from(slot.round.0).to_be_bytes());
        body.extend_from_slice(&h);
        body.extend_from_slice(&(signature.len() as u16).to_be_bytes());
        body.extend_from_slice(&signature);
        self.append(&body)?;
        self.engine_bytes.insert(key, (h, signature.clone()));
        Ok(signature)
    }

    /// Sign `vote` unless that would double-sign or cross a switch fence. An identical re-sign
    /// returns the stored signature (same bytes, in either mode). The record is on disk before
    /// the signature is returned.
    pub fn sign_vote_mode(
        &mut self,
        domain: &Domain,
        signer: &dyn Signer,
        vote: &Vote,
        mode: SignMode,
    ) -> Result<Vec<u8>, WalError> {
        let slot = (vote.engine, vote.height, vote.round, vote.kind);
        if let Some(prev) = self.votes.get(&slot) {
            if prev.vote == *vote {
                return Ok(prev.signature.clone());
            }
            return Err(WalError::DoubleSign {
                existing: prev.vote.clone(),
            });
        }
        if let Some(h) = self.fence_for(vote.engine, vote.height) {
            return Err(WalError::FencedBySwitch {
                activation_height: h,
            });
        }
        let signature = signer.sign_with(mode, &vote.signing_bytes(domain));
        let mut body = vec![TAG_VOTE];
        body.extend_from_slice(&vote.engine.0.to_be_bytes());
        body.push(vote.kind.tag());
        body.extend_from_slice(&vote.height.0.to_be_bytes());
        body.extend_from_slice(&u64::from(vote.round.0).to_be_bytes());
        match vote.block {
            None => body.push(0),
            Some(b) => {
                body.push(1);
                body.extend_from_slice(&b.0);
            }
        }
        body.extend_from_slice(&vote.validator.0);
        body.extend_from_slice(&(signature.len() as u16).to_be_bytes());
        body.extend_from_slice(&signature);
        self.append(&body)?;
        self.votes.insert(
            slot,
            SignedVote {
                vote: vote.clone(),
                signature: signature.clone(),
            },
        );
        Ok(signature)
    }

    /// Sign a switch proposal unless it conflicts with an earlier precommit or another
    /// proposal of the same sequence. On disk before the signature is returned.
    pub fn sign_switch(
        &mut self,
        domain: &Domain,
        signer: &dyn Signer,
        p: &SwitchProposal,
    ) -> Result<Vec<u8>, WalError> {
        let hash = p.hash(domain);
        if let Some(prev) = self.switches.get(&p.sequence) {
            if prev.hash == hash {
                return Ok(prev.signature.clone());
            }
            return Err(WalError::ConflictingSwitch {
                sequence: p.sequence,
            });
        }
        if let Some(((_, h, _, _), _)) = self.votes.iter().find(|((e, h, _, k), sv)| {
            *e == p.from
                && matches!(*k, VoteKind::Precommit | VoteKind::Finalize)
                && *h >= p.activation_height
                && sv.vote.block.is_some()
        }) {
            return Err(WalError::PrecommitConflict { height: *h });
        }
        let signature = signer.sign(&p.signing_bytes(domain));
        let mut body = vec![TAG_SWITCH];
        encode_proposal(p, &mut body);
        body.extend_from_slice(&(signature.len() as u16).to_be_bytes());
        body.extend_from_slice(&signature);
        self.append(&body)?;
        self.switches.insert(
            p.sequence,
            SwitchRecord {
                proposal: p.clone(),
                hash,
                signature: signature.clone(),
            },
        );
        Ok(signature)
    }

    pub fn vote_count(&self) -> usize {
        self.votes.len()
    }
}

fn next_record(buf: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let len_bytes = buf.get(at..at + 4)?;
    let len = u32::from_be_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
    if len == 0 || len > MAX_RECORD {
        return None;
    }
    let body = buf.get(at + 4..at + 4 + len)?;
    let sum = buf.get(at + 4 + len..at + 4 + len + 32)?;
    if Sha256::digest(body).as_slice() != sum {
        return None;
    }
    Some((body, at + 4 + len + 32))
}
// יְהֹוָה יִרְאֶה
