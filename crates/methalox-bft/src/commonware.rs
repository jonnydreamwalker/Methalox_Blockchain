// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Stake-weighted Commonware Simplex 2026.11.0 backup engine adapter (Phase 1, spec 5.2).
//!
//! **Private module:** no Commonware type appears in any public signature of `methalox-bft`.
//!
//! ## Stake weighting (DECIDED, founder, Dec 13 2026)
//! Commonware Simplex 2026.11.0 counts equal-weight participants (`N3f1`) out of the box.
//! This adapter enforces exact stake-weighted quorums (`ValidatorSet::is_quorum(power)`, i.e.
//! strictly more than 2/3 of total stake in integer arithmetic) in two places:
//! 1. [`MlDsaStakeScheme`] checks `ValidatorSet::is_quorum(signed_power)` in both `assemble`
//!    and `verify_certificate`, over engine-neutral Methalox [`Vote::signing_bytes`].
//! 2. [`StakeQuorumTracker`] collects verified votes, detects equivocation and
//!    nullify+finalize misbehavior, and assembles Commonware certificates strictly on stake
//!    quorum—never letting Simplex's equal-count batcher panic on a low-stake 2f+1 subset or
//!    stall on a high-stake minority-count subset.
//!
//! ## Two modes
//! - [`CommonwareEngine`] implements [`ConsensusEngine`] (step-driven) using Commonware's
//!   `RoundRobin` elector, `MlDsaStakeScheme`, `StakeQuorumTracker`, and Simplex `Vote` /
//!   `Certificate` types. Used for deterministic simulated-time switch tests with Malachite.
//! - [`CommonwareHostedEngine`] implements [`HostedEngine`] (engine-hosted async mode) and
//!   [`run_hosted_simulation`] drives the real async `commonware_consensus::simplex::Engine`
//!   over Commonware's deterministic runtime and simulated p2p network with stake-weighted
//!   channel filtering.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use bytes::BufMut;
use commonware_actor::{Feedback, Unreliable};
use commonware_codec::{
    Buf, Encode, EncodeSize, Error as CodecError, FixedSize, Read, ReadExt, ReadRangeExt, Write,
};
use commonware_consensus::simplex::elector::{Config as ElectorConfig, Elector, RoundRobin};
use commonware_consensus::simplex::scheme::Namespace;
use commonware_consensus::simplex::types::{
    Activity, Certificate as CwCertificate, Context as CwContext, Finalization, Finalize,
    Notarization, Notarize, Nullification, Nullify, Proposal as CwProposal, Subject,
    Vote as CwVote,
};
use commonware_consensus::simplex::{
    max_payload_size, Config as SimplexConfig, Engine as SimplexEngine, Floor, ForwardPolicy,
    Plan as SimplexPlan, SkipBudget, SkipPolicy,
};
use commonware_consensus::types::{Epoch, Participant, Round as CwRound, View, ViewDelta};
use commonware_consensus::{Automaton, CertifiableAutomaton, Relay, Reporter, Viewable};
use commonware_cryptography::certificate::{
    self, AssemblyError, Attestation, Membership, Namespace as _, Signers, Verification,
};
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_cryptography::{Digest, Sha256};
use commonware_p2p::simulated::{Config as NetConfig, Link, Network as SimNetwork};
use commonware_p2p::{
    max_message_size, CheckedSender, LimitedSender, Receiver as P2pReceiver, Recipients,
    Sender as P2pSender,
};
use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::buffer::paged::CacheRef;
use commonware_runtime::{
    deterministic, Clock, IoBuf, IoBufs, Quota, Runner, Spawner, Supervisor as _,
};
use commonware_utils::channel::fallible::OneshotExt;
use commonware_utils::channel::{mpsc as cw_mpsc, oneshot};
use commonware_utils::iter::NonEmpty;
use commonware_utils::ordered::{Quorum, Set};
use commonware_utils::{probability, Array, N3f1, NZDuration, NZUsize, Span, NZU16, NZU32};
use rand_core::CryptoRng;

use crate::certificate::{CommitCertificate, CommitSignature};
use crate::engine::{
    BlockService, ConsensusEngine, EngineError, EngineHost, EngineMessage, EngineOutput,
    FinalizedBlock, HeightStart, HostedContext, HostedEngine, TimerToken,
};
use crate::evidence::{EquivocationEvidence, Misbehavior, NullifyFinalizeEvidence, OffenceKey};
use crate::signer::{ConsensusSigner, SharedSigner, SignMode};
use crate::types::{
    verify_signature, BlockId, Domain, EngineId, Height, Round, SignedVote, ValidatorId,
    ValidatorSet, Vote, VoteKind, PUBLIC_KEY_BYTES, SIGNATURE_BYTES,
};

const CW: EngineId = EngineId::COMMONWARE;
const TIMER_LEADER: u64 = 1;
const TIMER_NULLIFY_RETRY: u64 = 2;
const CW_NAMESPACE: &[u8] = b"METHALOX-COMMONWARE-SIMPLEX-V1";

// ------------------------------------------------------------------ Commonware key & sig wrappers

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MlDsaPublicKey(Box<[u8; PUBLIC_KEY_BYTES]>);

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MlDsaSignature(Box<[u8; SIGNATURE_BYTES]>);

impl MlDsaPublicKey {
    fn from_slice(bytes: &[u8]) -> Option<Self> {
        let arr: [u8; PUBLIC_KEY_BYTES] = bytes.try_into().ok()?;
        Some(Self(Box::new(arr)))
    }
}

impl MlDsaSignature {
    fn from_slice(bytes: &[u8]) -> Option<Self> {
        let arr: [u8; SIGNATURE_BYTES] = bytes.try_into().ok()?;
        Some(Self(Box::new(arr)))
    }
}

impl commonware_cryptography::Verifier for MlDsaPublicKey {
    type Signature = MlDsaSignature;

    fn verify(&self, namespace: &[u8], msg: &[u8], sig: &Self::Signature) -> bool {
        let mut payload = Vec::with_capacity(namespace.len() + 4 + msg.len());
        payload.extend_from_slice(&(namespace.len() as u32).to_be_bytes());
        payload.extend_from_slice(namespace);
        payload.extend_from_slice(msg);
        verify_signature(&self.0[..], &payload, &sig.0[..])
    }
}

impl commonware_cryptography::PublicKey for MlDsaPublicKey {}
impl commonware_cryptography::Signature for MlDsaSignature {}

macro_rules! fixed_bytes_impls {
    ($t:ident, $n:expr, $label:literal) => {
        impl Write for $t {
            fn write(&self, buf: &mut impl BufMut) {
                buf.put_slice(&self.0[..]);
            }
        }
        impl Read for $t {
            type Cfg = ();
            fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
                let raw = <[u8; $n]>::read(buf)?;
                Ok(Self(Box::new(raw)))
            }
        }
        impl FixedSize for $t {
            const SIZE: usize = $n;
        }
        impl Span for $t {}
        impl Array for $t {}
        impl AsRef<[u8]> for $t {
            fn as_ref(&self) -> &[u8] {
                &self.0[..]
            }
        }
        impl Deref for $t {
            type Target = [u8];
            fn deref(&self) -> &[u8] {
                &self.0[..]
            }
        }
        impl fmt::Debug for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}(", $label)?;
                for b in &self.0[..6] {
                    write!(f, "{b:02x}")?;
                }
                write!(f, "..)")
            }
        }
        impl fmt::Display for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Debug::fmt(self, f)
            }
        }
    };
}

fixed_bytes_impls!(MlDsaPublicKey, PUBLIC_KEY_BYTES, "MlDsa44Pk");
fixed_bytes_impls!(MlDsaSignature, SIGNATURE_BYTES, "MlDsa44Sig");

/// Commonware certificate: signer bitmap + one ML-DSA-44 signature per signer, ordered by index.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct MlDsaCertificate {
    signers: Signers,
    signatures: Vec<MlDsaSignature>,
}

impl Write for MlDsaCertificate {
    fn write(&self, w: &mut impl BufMut) {
        self.signers.write(w);
        self.signatures.write(w);
    }
}

impl EncodeSize for MlDsaCertificate {
    fn encode_size(&self) -> usize {
        self.signers.encode_size() + self.signatures.encode_size()
    }
}

impl Read for MlDsaCertificate {
    type Cfg = usize;
    fn read_cfg(r: &mut impl Buf, participants: &usize) -> Result<Self, CodecError> {
        let signers = Signers::read_cfg(r, participants)?;
        if signers.count() == 0 {
            return Err(CodecError::Invalid("MlDsaCertificate", "no signers"));
        }
        let signatures = Vec::<MlDsaSignature>::read_range(r, ..=*participants)?;
        if signers.count() != signatures.len() {
            return Err(CodecError::Invalid(
                "MlDsaCertificate",
                "signer/signature count mismatch",
            ));
        }
        Ok(Self {
            signers,
            signatures,
        })
    }
}

// ------------------------------------------------------------------ Stake-weighted ML-DSA Scheme

fn digest_to_block_id<D: Digest>(d: &D) -> BlockId {
    let mut b = [0u8; 32];
    b.copy_from_slice(&d.as_ref()[..32]);
    BlockId(b)
}

fn block_id_to_digest(b: BlockId) -> Sha256Digest {
    Sha256Digest::from(b.0)
}

/// Attributable, stake-weighted Commonware certificate scheme over Methalox neutral vote bytes.
#[derive(Clone)]
struct MlDsaStakeScheme {
    domain: Domain,
    validators: ValidatorSet,
    participants: Set<MlDsaPublicKey>,
    /// Indexed by Commonware Participant index -> Methalox ValidatorId.
    participant_ids: Vec<ValidatorId>,
    /// Indexed by Commonware Participant index -> stake power.
    participant_powers: Vec<u64>,
    signer: Option<(Participant, SharedSigner)>,
    halted: Arc<AtomicBool>,
    namespace: Namespace,
    /// When `Some(h)` (step-driven per-height mode), `Vote::height = h` and `Vote::round = view`.
    /// When `None` (hosted global-view mode), `Vote::height = Height(view)` and `Vote::round = Round(0)`.
    vote_height_override: Option<Height>,
}

impl fmt::Debug for MlDsaStakeScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaStakeScheme")
            .field("participants", &self.participants.len())
            .field("total_power", &self.validators.total_power())
            .field("has_signer", &self.signer.is_some())
            .finish()
    }
}

impl MlDsaStakeScheme {
    fn build_participants(
        validators: &ValidatorSet,
    ) -> (Set<MlDsaPublicKey>, Vec<ValidatorId>, Vec<u64>) {
        let mut entries: Vec<(MlDsaPublicKey, ValidatorId, u64)> = validators
            .validators()
            .iter()
            .map(|v| {
                let pk = MlDsaPublicKey::from_slice(&v.public_key)
                    .expect("ValidatorSet validates ML-DSA-44 key length");
                (pk, v.id, v.power)
            })
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let pks: Vec<MlDsaPublicKey> = entries.iter().map(|e| e.0.clone()).collect();
        let ids: Vec<ValidatorId> = entries.iter().map(|e| e.1).collect();
        let powers: Vec<u64> = entries.iter().map(|e| e.2).collect();
        let set = Set::try_from(pks).expect("ValidatorSet enforces unique keys");
        (set, ids, powers)
    }

    fn new_verifier(
        domain: Domain,
        validators: ValidatorSet,
        vote_height_override: Option<Height>,
    ) -> Self {
        let (participants, participant_ids, participant_powers) =
            Self::build_participants(&validators);
        Self {
            domain,
            validators,
            participants,
            participant_ids,
            participant_powers,
            signer: None,
            halted: Arc::new(AtomicBool::new(false)),
            namespace: Namespace::derive(CW_NAMESPACE),
            vote_height_override,
        }
    }

    fn new_signer(
        domain: Domain,
        validators: ValidatorSet,
        signer: SharedSigner,
        halted: Arc<AtomicBool>,
        vote_height_override: Option<Height>,
    ) -> Option<Self> {
        let (participants, participant_ids, participant_powers) =
            Self::build_participants(&validators);
        let id = signer.validator_id();
        let idx = participant_ids.iter().position(|x| *x == id)?;
        Some(Self {
            domain,
            validators,
            participants,
            participant_ids,
            participant_powers,
            signer: Some((Participant::new(idx as u32), signer)),
            halted,
            namespace: Namespace::derive(CW_NAMESPACE),
            vote_height_override,
        })
    }

    fn participant_for_id(&self, id: &ValidatorId) -> Option<Participant> {
        self.participant_ids
            .iter()
            .position(|x| x == id)
            .map(|i| Participant::new(i as u32))
    }

    fn id_of(&self, p: Participant) -> Option<ValidatorId> {
        self.participant_ids.get(p.get() as usize).copied()
    }

    fn power_of(&self, p: Participant) -> Option<u64> {
        self.participant_powers.get(p.get() as usize).copied()
    }

    fn vote_for_subject<D: Digest>(
        &self,
        subject: &Subject<'_, D>,
        validator: ValidatorId,
    ) -> Vote {
        let (kind, view, block) = match subject {
            Subject::Notarize { proposal } => (
                VoteKind::Notarize,
                proposal.round.view().get(),
                Some(digest_to_block_id(&proposal.payload)),
            ),
            Subject::Nullify { round } => (VoteKind::Nullify, round.view().get(), None),
            Subject::Finalize { proposal } => (
                VoteKind::Finalize,
                proposal.round.view().get(),
                Some(digest_to_block_id(&proposal.payload)),
            ),
        };
        let (height, round) = match self.vote_height_override {
            Some(h) => (h, Round(view as u32)),
            None => (Height(view), Round(0)),
        };
        Vote {
            engine: CW,
            kind,
            height,
            round,
            block,
            validator,
        }
    }

    fn check_vote_sig<D: Digest>(
        &self,
        subject: &Subject<'_, D>,
        signer: Participant,
        sig: &MlDsaSignature,
    ) -> bool {
        let Some(id) = self.id_of(signer) else {
            return false;
        };
        let Some(v) = self.validators.get(&id) else {
            return false;
        };
        let vote = self.vote_for_subject(subject, id);
        verify_signature(&v.public_key, &vote.signing_bytes(&self.domain), &sig.0[..])
    }

    fn to_commit_certificate(
        &self,
        view: u64,
        block: BlockId,
        cert: &MlDsaCertificate,
    ) -> CommitCertificate {
        let (height, round) = match self.vote_height_override {
            Some(h) => (h, Round(view as u32)),
            None => (Height(view), Round(0)),
        };
        let signatures = cert
            .signers
            .iter()
            .zip(&cert.signatures)
            .filter_map(|(p, sig)| {
                let validator = self.id_of(p)?;
                Some(CommitSignature {
                    validator,
                    signature: sig.0.to_vec(),
                })
            })
            .collect();
        CommitCertificate {
            engine: CW,
            height,
            round,
            block,
            signatures,
        }
    }
}

impl certificate::Verifier for MlDsaStakeScheme {
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    type PublicKey = MlDsaPublicKey;
    type Certificate = MlDsaCertificate;

    fn verify_certificate<R: CryptoRng, D: Digest>(
        &self,
        _rng: &mut R,
        subject: Subject<'_, D>,
        cert: &MlDsaCertificate,
        _strategy: &impl Strategy,
    ) -> bool {
        if cert.signers.len() != self.participants.len()
            || cert.signers.count() != cert.signatures.len()
        {
            return false;
        }
        let mut signed_power: u64 = 0;
        for (p, sig) in cert.signers.iter().zip(&cert.signatures) {
            let Some(power) = self.power_of(p) else {
                return false;
            };
            if !self.check_vote_sig(&subject, p, sig) {
                return false;
            }
            signed_power = signed_power.saturating_add(power);
        }
        self.validators.is_quorum(signed_power)
    }

    fn is_batchable() -> bool {
        false
    }

    fn max_certificate_size(participants: u32) -> usize {
        let n = participants as usize;
        10 + n.div_ceil(8) + 10 + n * MlDsaSignature::SIZE
    }

    fn certificate_codec_config(&self) -> usize {
        self.participants.len()
    }

    fn certificate_codec_config_unbounded() -> usize {
        u32::MAX as usize
    }
}

impl certificate::Scheme for MlDsaStakeScheme {
    type Signature = MlDsaSignature;

    fn me(&self) -> Option<Membership> {
        self.signer.as_ref().map(|(i, _)| Membership::Signer(*i))
    }

    fn participants(&self) -> &Set<MlDsaPublicKey> {
        &self.participants
    }

    fn sign<D: Digest>(&self, subject: Subject<'_, D>) -> Option<Attestation<Self>> {
        if self.halted.load(Ordering::SeqCst) {
            return None;
        }
        let (index, signer) = self.signer.as_ref()?;
        let vote = self.vote_for_subject(&subject, signer.validator_id());
        // Deterministic ML-DSA-44 through the WAL; identical re-sign returns stored bytes,
        // conflicting vote or switch fence returns Err -> abstain (None).
        let raw = signer.sign_vote(&vote, SignMode::Deterministic).ok()?;
        let sig = MlDsaSignature::from_slice(&raw)?;
        Some(Attestation {
            signer: *index,
            signature: sig.into(),
        })
    }

    fn verify_attestation<R: CryptoRng, D: Digest>(
        &self,
        _rng: &mut R,
        subject: Subject<'_, D>,
        att: &Attestation<Self>,
        _strategy: &impl Strategy,
    ) -> bool {
        let Some(sig) = att.signature.get() else {
            return false;
        };
        self.check_vote_sig(&subject, att.signer, sig)
    }

    fn verify_attestations<R, D, I>(
        &self,
        _rng: &mut R,
        subject: Subject<'_, D>,
        attestations: I,
        _strategy: &impl Strategy,
    ) -> Verification<Self>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        I::IntoIter: Send,
    {
        let _ = &self.namespace;
        let mut invalid = BTreeSet::new();
        let mut verified = Vec::new();
        for att in attestations {
            let ok = att
                .signature
                .get()
                .is_some_and(|sig| self.check_vote_sig(&subject, att.signer, sig));
            if ok {
                verified.push(att);
            } else {
                invalid.insert(att.signer);
            }
        }
        Verification::new(verified, invalid.into_iter().collect())
    }

    fn optimistic_assemble<'a, R, D, I, J>(
        &self,
        rng: &mut R,
        subject: Subject<'_, D>,
        pending: I,
        verified: J,
        strategy: &impl Strategy,
    ) -> Result<MlDsaCertificate, Verification<Self>>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        I::IntoIter: ExactSizeIterator + Send,
        J: IntoIterator<Item = &'a Attestation<Self>>,
        J::IntoIter: Send,
    {
        certificate::verify_then_assemble::<Self, _, D, _, _>(
            self, rng, subject, pending, verified, strategy,
        )
    }

    fn assemble<I>(
        &self,
        attestations: NonEmpty<I>,
        _strategy: &impl Strategy,
    ) -> Result<MlDsaCertificate, AssemblyError>
    where
        I: Iterator<Item = Attestation<Self>> + Send,
    {
        let mut by_signer: BTreeMap<Participant, MlDsaSignature> = BTreeMap::new();
        for Attestation { signer, signature } in attestations {
            if self.participants.key(signer).is_none() {
                return Err(AssemblyError::UnknownSigner(signer));
            }
            let sig = signature
                .get()
                .cloned()
                .ok_or(AssemblyError::MalformedSignature(signer))?;
            by_signer.insert(signer, sig);
        }
        let signed_power: u64 = by_signer.keys().filter_map(|p| self.power_of(*p)).sum();
        if !self.validators.is_quorum(signed_power) {
            return Err(AssemblyError::InsufficientAttestations(
                self.validators.total_power().min(u64::from(u32::MAX)) as u32,
                signed_power.min(u64::from(u32::MAX)) as u32,
            ));
        }
        let (idx, signatures): (Vec<Participant>, Vec<MlDsaSignature>) =
            by_signer.into_iter().unzip();
        let signers = Signers::try_from((&self.participants, idx))?;
        Ok(MlDsaCertificate {
            signers,
            signatures,
        })
    }

    fn is_attributable() -> bool {
        true
    }
}

// ------------------------------------------------------------------ Stake-weighted quorum & evidence tracker

type CwVoteMsg = CwVote<MlDsaStakeScheme, Sha256Digest>;
type CwCertMsg = CwCertificate<MlDsaStakeScheme, Sha256Digest>;

#[derive(Default, Debug)]
struct ViewVotes {
    /// validator -> first verified Notarize SignedVote (for equivocation detection).
    notarize_by_val: BTreeMap<ValidatorId, SignedVote>,
    /// proposal -> (Participant -> Attestation)
    notarize_atts:
        BTreeMap<CwProposal<Sha256Digest>, BTreeMap<Participant, Attestation<MlDsaStakeScheme>>>,
    notarized: bool,

    /// validator -> verified Nullify SignedVote (for NullifyFinalize detection).
    nullify_by_val: BTreeMap<ValidatorId, SignedVote>,
    nullify_atts: BTreeMap<Participant, Attestation<MlDsaStakeScheme>>,
    nullified: bool,

    /// validator -> first verified Finalize SignedVote (for equivocation & NullifyFinalize detection).
    finalize_by_val: BTreeMap<ValidatorId, SignedVote>,
    finalize_atts:
        BTreeMap<CwProposal<Sha256Digest>, BTreeMap<Participant, Attestation<MlDsaStakeScheme>>>,
    finalized: bool,
}

#[derive(Debug)]
struct StakeQuorumTracker {
    scheme: MlDsaStakeScheme,
    views: BTreeMap<u64, ViewVotes>,
    emitted_offences: BTreeSet<OffenceKey>,
}

impl StakeQuorumTracker {
    fn new(scheme: MlDsaStakeScheme) -> Self {
        Self {
            scheme,
            views: BTreeMap::new(),
            emitted_offences: BTreeSet::new(),
        }
    }

    fn mark_cert_seen(&mut self, cert: &CwCertMsg) {
        let vv = self.views.entry(cert.view().get()).or_default();
        match cert {
            CwCertificate::Notarization(_) => vv.notarized = true,
            CwCertificate::Nullification(_) => vv.nullified = true,
            CwCertificate::Finalization(_) => vv.finalized = true,
        }
    }

    fn record_evidence(&mut self, m: Misbehavior, out: &mut Vec<Misbehavior>) {
        if self.emitted_offences.insert(m.offence_key()) {
            out.push(m);
        }
    }

    /// Verify a Commonware vote, emit any Equivocation / NullifyAndFinalize evidence, and
    /// return a stake-weighted Commonware Certificate if >2/3 of stake has now voted.
    fn ingest_vote(&mut self, vote: &CwVoteMsg) -> (bool, Option<CwCertMsg>, Vec<Misbehavior>) {
        let mut evidence = Vec::new();
        let (subject, signer, att) = match vote {
            CwVote::Notarize(n) => (
                Subject::Notarize {
                    proposal: &n.proposal,
                },
                n.attestation.signer,
                &n.attestation,
            ),
            CwVote::Nullify(n) => (
                Subject::Nullify { round: n.round },
                n.attestation.signer,
                &n.attestation,
            ),
            CwVote::Finalize(f) => (
                Subject::Finalize {
                    proposal: &f.proposal,
                },
                f.attestation.signer,
                &f.attestation,
            ),
        };
        let Some(sig) = att.signature.get() else {
            return (false, None, evidence);
        };
        if !self.scheme.check_vote_sig(&subject, signer, sig) {
            return (false, None, evidence);
        }
        let Some(val_id) = self.scheme.id_of(signer) else {
            return (false, None, evidence);
        };
        let neutral = SignedVote {
            vote: self.scheme.vote_for_subject(&subject, val_id),
            signature: sig.0.to_vec(),
        };
        let view = vote.view().get();
        let mut cert_out = None;

        match vote {
            CwVote::Notarize(n) => {
                let mut equiv = None;
                {
                    let vv = self.views.entry(view).or_default();
                    if let Some(prev) = vv.notarize_by_val.get(&val_id) {
                        if prev.vote.block != neutral.vote.block {
                            equiv = Some(Misbehavior::Equivocation(EquivocationEvidence {
                                first: prev.clone(),
                                second: neutral.clone(),
                            }));
                        }
                    } else {
                        vv.notarize_by_val.insert(val_id, neutral);
                    }
                    let bucket = vv.notarize_atts.entry(n.proposal.clone()).or_default();
                    bucket.insert(signer, att.clone());
                    if !vv.notarized {
                        let power: u64 =
                            bucket.keys().filter_map(|p| self.scheme.power_of(*p)).sum();
                        if self.scheme.validators.is_quorum(power) {
                            let atts: Vec<_> = bucket.values().cloned().collect();
                            if let Some(ne) = NonEmpty::try_new(atts.into_iter()) {
                                if let Ok(cert) =
                                    certificate::Scheme::assemble(&self.scheme, ne, &Sequential)
                                {
                                    vv.notarized = true;
                                    cert_out = Some(CwCertificate::Notarization(Notarization {
                                        proposal: n.proposal.clone(),
                                        certificate: cert,
                                    }));
                                }
                            }
                        }
                    }
                }
                if let Some(m) = equiv {
                    self.record_evidence(m, &mut evidence);
                }
            }
            CwVote::Nullify(n) => {
                let mut nf = None;
                {
                    let vv = self.views.entry(view).or_default();
                    vv.nullify_by_val
                        .entry(val_id)
                        .or_insert_with(|| neutral.clone());
                    if let Some(fin) = vv.finalize_by_val.get(&val_id) {
                        nf = Some(Misbehavior::NullifyAndFinalize(NullifyFinalizeEvidence {
                            nullify: neutral,
                            finalize: fin.clone(),
                        }));
                    }
                    vv.nullify_atts.insert(signer, att.clone());
                    if !vv.nullified {
                        let power: u64 = vv
                            .nullify_atts
                            .keys()
                            .filter_map(|p| self.scheme.power_of(*p))
                            .sum();
                        if self.scheme.validators.is_quorum(power) {
                            let atts: Vec<_> = vv.nullify_atts.values().cloned().collect();
                            if let Some(ne) = NonEmpty::try_new(atts.into_iter()) {
                                if let Ok(cert) =
                                    certificate::Scheme::assemble(&self.scheme, ne, &Sequential)
                                {
                                    vv.nullified = true;
                                    cert_out = Some(CwCertificate::Nullification(Nullification {
                                        round: n.round,
                                        certificate: cert,
                                    }));
                                }
                            }
                        }
                    }
                }
                if let Some(m) = nf {
                    self.record_evidence(m, &mut evidence);
                }
            }
            CwVote::Finalize(f) => {
                let mut equiv = None;
                let mut nf = None;
                {
                    let vv = self.views.entry(view).or_default();
                    if let Some(prev) = vv.finalize_by_val.get(&val_id) {
                        if prev.vote.block != neutral.vote.block {
                            equiv = Some(Misbehavior::Equivocation(EquivocationEvidence {
                                first: prev.clone(),
                                second: neutral.clone(),
                            }));
                        }
                    } else {
                        vv.finalize_by_val.insert(val_id, neutral.clone());
                    }
                    if let Some(nul) = vv.nullify_by_val.get(&val_id) {
                        nf = Some(Misbehavior::NullifyAndFinalize(NullifyFinalizeEvidence {
                            nullify: nul.clone(),
                            finalize: neutral,
                        }));
                    }
                    let bucket = vv.finalize_atts.entry(f.proposal.clone()).or_default();
                    bucket.insert(signer, att.clone());
                    if !vv.finalized {
                        let power: u64 =
                            bucket.keys().filter_map(|p| self.scheme.power_of(*p)).sum();
                        if self.scheme.validators.is_quorum(power) {
                            let atts: Vec<_> = bucket.values().cloned().collect();
                            if let Some(ne) = NonEmpty::try_new(atts.into_iter()) {
                                if let Ok(cert) =
                                    certificate::Scheme::assemble(&self.scheme, ne, &Sequential)
                                {
                                    vv.finalized = true;
                                    cert_out = Some(CwCertificate::Finalization(Finalization {
                                        proposal: f.proposal.clone(),
                                        certificate: cert,
                                    }));
                                }
                            }
                        }
                    }
                }
                if let Some(m) = equiv {
                    self.record_evidence(m, &mut evidence);
                }
                if let Some(m) = nf {
                    self.record_evidence(m, &mut evidence);
                }
            }
        }

        (true, cert_out, evidence)
    }

    /// Also verify a raw neutral `SignedVote` (used when equivocation or nullify+finalize
    /// evidence arrives as a neutral `SignedVote` message).
    fn ingest_neutral_vote(&mut self, sv: &SignedVote) -> Option<CwVoteMsg> {
        if sv.vote.engine != CW {
            return None;
        }
        let signer = self.scheme.participant_for_id(&sv.vote.validator)?;
        let sig = MlDsaSignature::from_slice(&sv.signature)?;
        let view = match self.scheme.vote_height_override {
            Some(h) if sv.vote.height == h => u64::from(sv.vote.round.0),
            Some(_) => return None,
            None => sv.vote.height.0,
        };
        let round = CwRound::new(Epoch::new(0), View::new(view));
        let att = Attestation {
            signer,
            signature: sig.into(),
        };
        match sv.vote.kind {
            VoteKind::Notarize => {
                let b = sv.vote.block?;
                Some(CwVote::Notarize(Notarize {
                    proposal: CwProposal::new(round, View::zero(), block_id_to_digest(b)),
                    attestation: att,
                }))
            }
            VoteKind::Nullify => {
                if sv.vote.block.is_some() {
                    return None;
                }
                Some(CwVote::Nullify(Nullify {
                    round,
                    attestation: att,
                }))
            }
            VoteKind::Finalize => {
                let b = sv.vote.block?;
                Some(CwVote::Finalize(Finalize {
                    proposal: CwProposal::new(round, View::zero(), block_id_to_digest(b)),
                    attestation: att,
                }))
            }
            _ => None,
        }
    }
}

// ------------------------------------------------------------------ Step-driven CommonwareEngine

#[derive(Clone, Debug)]
pub struct CommonwareConfig {
    pub leader_timeout: Duration,
    pub nullify_retry: Duration,
    pub epoch: u64,
}

impl Default for CommonwareConfig {
    fn default() -> Self {
        Self {
            leader_timeout: Duration::from_secs(1),
            nullify_retry: Duration::from_secs(2),
            epoch: 1,
        }
    }
}

#[derive(Clone)]
enum CwWire {
    Proposal {
        height: Height,
        payload: Vec<u8>,
        vote: CwVoteMsg,
    },
    Vote {
        height: Height,
        vote: CwVoteMsg,
    },
    Cert {
        height: Height,
        cert: CwCertMsg,
        payload: Option<Vec<u8>>,
    },
}

/// Step-driven stake-weighted Commonware Simplex adapter implementing [`ConsensusEngine`].
pub struct CommonwareEngine {
    domain: Domain,
    own: ValidatorId,
    config: CommonwareConfig,
    height: Option<Height>,
    view: u64,
    tracker: Option<StakeQuorumTracker>,
    payloads: BTreeMap<BlockId, Vec<u8>>,
    validated: BTreeMap<BlockId, bool>,
    notarized_views: BTreeSet<u64>,
    nullified_views: BTreeSet<u64>,
    finalized_views: BTreeSet<u64>,
    broadcasted_certs: BTreeSet<(u64, u8)>,
    pending_finalization: Option<Finalization<MlDsaStakeScheme, Sha256Digest>>,
    committed: bool,
    future: Vec<EngineMessage>,
    halted: bool,
}

impl CommonwareEngine {
    pub fn new(domain: Domain, own: ValidatorId, config: CommonwareConfig) -> Self {
        Self {
            domain,
            own,
            config,
            height: None,
            view: 0,
            tracker: None,
            payloads: BTreeMap::new(),
            validated: BTreeMap::new(),
            notarized_views: BTreeSet::new(),
            nullified_views: BTreeSet::new(),
            finalized_views: BTreeSet::new(),
            broadcasted_certs: BTreeSet::new(),
            pending_finalization: None,
            committed: false,
            future: Vec::new(),
            halted: false,
        }
    }

    fn leader_for(&self, view: u64) -> Option<ValidatorId> {
        let scheme = &self.tracker.as_ref()?.scheme;
        let elector = ElectorConfig::<MlDsaStakeScheme>::build(
            RoundRobin::<Sha256>::default(),
            &scheme.participants,
        );
        let round = CwRound::new(Epoch::new(self.config.epoch), View::new(view));
        let p = elector.elect(round, ());
        scheme.id_of(p)
    }

    fn own_participant(&self) -> Option<Participant> {
        self.tracker.as_ref()?.scheme.participant_for_id(&self.own)
    }

    fn enter_view(&mut self, host: &mut dyn EngineHost, view: u64, out: &mut Vec<EngineOutput>) {
        if self.committed || self.halted {
            return;
        }
        self.view = view;
        out.push(EngineOutput::CancelAllTimers);
        out.push(EngineOutput::ScheduleTimer {
            token: TimerToken((view << 2) | TIMER_LEADER),
            after: self.config.leader_timeout,
        });

        let Some(height) = self.height else {
            return;
        };
        if self.leader_for(view) == Some(self.own) {
            let payload = host.build_block(height, Round(view as u32));
            let block = BlockId::of(height, &payload);
            self.payloads.insert(block, payload.clone());
            self.validated.insert(block, true);
            if let Some(vote) = self.sign_notarize(host, height, view, block) {
                self.notarized_views.insert(view);
                out.push(EngineOutput::Broadcast(EngineMessage::new(
                    CW,
                    CwWire::Proposal {
                        height,
                        payload,
                        vote: vote.clone(),
                    },
                )));
                self.process_vote(host, height, &vote, out);
            }
        }
    }

    fn sign_notarize(
        &self,
        host: &mut dyn EngineHost,
        height: Height,
        view: u64,
        block: BlockId,
    ) -> Option<CwVoteMsg> {
        let p = self.own_participant()?;
        let vote = Vote {
            engine: CW,
            kind: VoteKind::Notarize,
            height,
            round: Round(view as u32),
            block: Some(block),
            validator: self.own,
        };
        let raw = host.sign_vote_deterministic(&vote)?;
        let sig = MlDsaSignature::from_slice(&raw)?;
        let round = CwRound::new(Epoch::new(self.config.epoch), View::new(view));
        Some(CwVote::Notarize(Notarize {
            proposal: CwProposal::new(round, View::zero(), block_id_to_digest(block)),
            attestation: Attestation {
                signer: p,
                signature: sig.into(),
            },
        }))
    }

    fn sign_nullify(
        &self,
        host: &mut dyn EngineHost,
        height: Height,
        view: u64,
    ) -> Option<CwVoteMsg> {
        let p = self.own_participant()?;
        let vote = Vote {
            engine: CW,
            kind: VoteKind::Nullify,
            height,
            round: Round(view as u32),
            block: None,
            validator: self.own,
        };
        let raw = host.sign_vote_deterministic(&vote)?;
        let sig = MlDsaSignature::from_slice(&raw)?;
        let round = CwRound::new(Epoch::new(self.config.epoch), View::new(view));
        Some(CwVote::Nullify(Nullify {
            round,
            attestation: Attestation {
                signer: p,
                signature: sig.into(),
            },
        }))
    }

    fn sign_finalize(
        &self,
        host: &mut dyn EngineHost,
        height: Height,
        view: u64,
        block: BlockId,
    ) -> Option<CwVoteMsg> {
        let p = self.own_participant()?;
        let vote = Vote {
            engine: CW,
            kind: VoteKind::Finalize,
            height,
            round: Round(view as u32),
            block: Some(block),
            validator: self.own,
        };
        let raw = host.sign_vote_deterministic(&vote)?;
        let sig = MlDsaSignature::from_slice(&raw)?;
        let round = CwRound::new(Epoch::new(self.config.epoch), View::new(view));
        Some(CwVote::Finalize(Finalize {
            proposal: CwProposal::new(round, View::zero(), block_id_to_digest(block)),
            attestation: Attestation {
                signer: p,
                signature: sig.into(),
            },
        }))
    }

    fn process_vote(
        &mut self,
        host: &mut dyn EngineHost,
        height: Height,
        vote: &CwVoteMsg,
        out: &mut Vec<EngineOutput>,
    ) {
        let Some(tracker) = self.tracker.as_mut() else {
            return;
        };
        let (ok, assembled, evidence) = tracker.ingest_vote(vote);
        for m in evidence {
            out.push(EngineOutput::Evidence(m));
        }
        if !ok {
            return;
        }
        if let Some(cert) = assembled {
            self.on_verified_cert(host, height, cert, None, out);
        }
    }

    fn on_verified_cert(
        &mut self,
        host: &mut dyn EngineHost,
        height: Height,
        cert: CwCertMsg,
        payload: Option<Vec<u8>>,
        out: &mut Vec<EngineOutput>,
    ) {
        if let Some(tracker) = self.tracker.as_mut() {
            tracker.mark_cert_seen(&cert);
        }
        match cert {
            CwCertificate::Notarization(n) => {
                let v = n.view().get();
                let block = digest_to_block_id(&n.proposal.payload);
                if self.broadcasted_certs.insert((v, 1)) {
                    out.push(EngineOutput::Broadcast(EngineMessage::new(
                        CW,
                        CwWire::Cert {
                            height,
                            cert: CwCertificate::Notarization(n.clone()),
                            payload: self.payloads.get(&block).cloned(),
                        },
                    )));
                }
                if let Some(p) = payload {
                    if BlockId::of(height, &p) == block {
                        self.payloads.entry(block).or_insert(p);
                    }
                }
                if !self.committed
                    && !self.nullified_views.contains(&v)
                    && !self.finalized_views.contains(&v)
                {
                    let valid = if let Some(&ok) = self.validated.get(&block) {
                        ok
                    } else if let Some(p) = self.payloads.get(&block).cloned() {
                        let ok = host.validate_block(height, &p);
                        self.validated.insert(block, ok);
                        ok
                    } else {
                        false
                    };
                    if valid {
                        if let Some(fin_vote) = self.sign_finalize(host, height, v, block) {
                            self.finalized_views.insert(v);
                            out.push(EngineOutput::Broadcast(EngineMessage::new(
                                CW,
                                CwWire::Vote {
                                    height,
                                    vote: fin_vote.clone(),
                                },
                            )));
                            self.process_vote(host, height, &fin_vote, out);
                        }
                    }
                }
            }
            CwCertificate::Nullification(n) => {
                let v = n.view().get();
                if self.broadcasted_certs.insert((v, 2)) {
                    out.push(EngineOutput::Broadcast(EngineMessage::new(
                        CW,
                        CwWire::Cert {
                            height,
                            cert: CwCertificate::Nullification(n),
                            payload: None,
                        },
                    )));
                }
                if !self.committed && v >= self.view {
                    self.enter_view(host, v + 1, out);
                }
            }
            CwCertificate::Finalization(f) => {
                let v = f.view().get();
                let block = digest_to_block_id(&f.proposal.payload);
                if let Some(p) = payload {
                    if BlockId::of(height, &p) == block {
                        self.payloads.entry(block).or_insert(p);
                    }
                }
                if self.broadcasted_certs.insert((v, 3)) {
                    out.push(EngineOutput::Broadcast(EngineMessage::new(
                        CW,
                        CwWire::Cert {
                            height,
                            cert: CwCertificate::Finalization(f.clone()),
                            payload: self.payloads.get(&block).cloned(),
                        },
                    )));
                }
                self.pending_finalization = Some(f);
                self.try_emit_commit(height, out);
            }
        }
    }

    fn try_emit_commit(&mut self, height: Height, out: &mut Vec<EngineOutput>) {
        if self.committed {
            return;
        }
        let Some(f) = self.pending_finalization.as_ref() else {
            return;
        };
        let block = digest_to_block_id(&f.proposal.payload);
        let Some(payload) = self.payloads.get(&block).cloned() else {
            return;
        };
        let Some(tracker) = self.tracker.as_ref() else {
            return;
        };
        let certificate =
            tracker
                .scheme
                .to_commit_certificate(f.view().get(), block, &f.certificate);
        if certificate
            .verify(&self.domain, &tracker.scheme.validators)
            .is_err()
        {
            return;
        }
        self.committed = true;
        out.push(EngineOutput::CancelAllTimers);
        out.push(EngineOutput::Committed(FinalizedBlock {
            height,
            block,
            payload,
            certificate,
        }));
    }

    fn handle_message(
        &mut self,
        host: &mut dyn EngineHost,
        msg: &EngineMessage,
    ) -> Vec<EngineOutput> {
        let mut out = Vec::new();
        let Some(cur_h) = self.height else {
            return out;
        };
        if let Some(wire) = msg.payload::<CwWire>(CW) {
            let msg_h = match wire {
                CwWire::Proposal { height, .. }
                | CwWire::Vote { height, .. }
                | CwWire::Cert { height, .. } => *height,
            };
            if msg_h > cur_h {
                self.future.push(msg.clone());
                return out;
            }
            if msg_h < cur_h {
                return out;
            }
            match wire {
                CwWire::Proposal {
                    height,
                    payload,
                    vote,
                } => {
                    if let CwVote::Notarize(n) = vote {
                        let block = digest_to_block_id(&n.proposal.payload);
                        if BlockId::of(*height, payload) != block {
                            return out;
                        }
                        self.payloads
                            .entry(block)
                            .or_insert_with(|| payload.clone());
                        let v = n.view().get();
                        let sender_id = self
                            .tracker
                            .as_ref()
                            .and_then(|t| t.scheme.id_of(n.attestation.signer));
                        self.process_vote(host, *height, vote, &mut out);
                        if !self.committed
                            && v == self.view
                            && sender_id == self.leader_for(v)
                            && !self.notarized_views.contains(&v)
                            && !self.nullified_views.contains(&v)
                        {
                            let valid = host.validate_block(*height, payload);
                            self.validated.insert(block, valid);
                            if valid {
                                if let Some(my_vote) = self.sign_notarize(host, *height, v, block) {
                                    self.notarized_views.insert(v);
                                    out.push(EngineOutput::Broadcast(EngineMessage::new(
                                        CW,
                                        CwWire::Vote {
                                            height: *height,
                                            vote: my_vote.clone(),
                                        },
                                    )));
                                    self.process_vote(host, *height, &my_vote, &mut out);
                                }
                            }
                        }
                        self.try_emit_commit(*height, &mut out);
                    }
                }
                CwWire::Vote { height, vote } => {
                    self.process_vote(host, *height, vote, &mut out);
                }
                CwWire::Cert {
                    height,
                    cert,
                    payload,
                } => {
                    let valid = self.tracker.as_ref().is_some_and(|t| {
                        let mut rng = NullRng;
                        match cert {
                            CwCertificate::Notarization(n) => {
                                certificate::Verifier::verify_certificate(
                                    &t.scheme,
                                    &mut rng,
                                    Subject::Notarize {
                                        proposal: &n.proposal,
                                    },
                                    &n.certificate,
                                    &Sequential,
                                )
                            }
                            CwCertificate::Nullification(n) => {
                                certificate::Verifier::verify_certificate::<_, Sha256Digest>(
                                    &t.scheme,
                                    &mut rng,
                                    Subject::Nullify { round: n.round },
                                    &n.certificate,
                                    &Sequential,
                                )
                            }
                            CwCertificate::Finalization(f) => {
                                certificate::Verifier::verify_certificate(
                                    &t.scheme,
                                    &mut rng,
                                    Subject::Finalize {
                                        proposal: &f.proposal,
                                    },
                                    &f.certificate,
                                    &Sequential,
                                )
                            }
                        }
                    });
                    if valid {
                        self.on_verified_cert(
                            host,
                            *height,
                            cert.clone(),
                            payload.clone(),
                            &mut out,
                        );
                    }
                }
            }
        } else if let Some(sv) = msg.payload::<SignedVote>(CW) {
            if sv.vote.height > cur_h {
                self.future.push(msg.clone());
                return out;
            }
            if sv.vote.height == cur_h {
                let cw_vote = self
                    .tracker
                    .as_mut()
                    .and_then(|t| t.ingest_neutral_vote(sv));
                if let Some(v) = cw_vote {
                    self.process_vote(host, cur_h, &v, &mut out);
                }
            }
        }
        out
    }
}

/// `MlDsaStakeScheme::verify_certificate` is deterministic and never draws randomness.
struct NullRng;
impl rand_core::TryRng for NullRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(0)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(0)
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        dst.fill(0);
        Ok(())
    }
}
impl rand_core::TryCryptoRng for NullRng {}

impl ConsensusEngine for CommonwareEngine {
    fn engine_id(&self) -> EngineId {
        CW
    }

    fn start_height(&mut self, host: &mut dyn EngineHost, start: HeightStart) -> Vec<EngineOutput> {
        if self.halted {
            return Vec::new();
        }
        self.height = Some(start.height);
        self.view = 0;
        self.payloads.clear();
        self.validated.clear();
        self.notarized_views.clear();
        self.nullified_views.clear();
        self.finalized_views.clear();
        self.broadcasted_certs.clear();
        self.pending_finalization = None;
        self.committed = false;

        let scheme = MlDsaStakeScheme::new_verifier(
            self.domain.clone(),
            start.validators,
            Some(start.height),
        );
        self.tracker = Some(StakeQuorumTracker::new(scheme));

        let mut out = Vec::new();
        self.enter_view(host, 0, &mut out);
        let buffered = std::mem::take(&mut self.future);
        for m in buffered {
            out.extend(self.handle_message(host, &m));
        }
        out
    }

    fn on_message(&mut self, host: &mut dyn EngineHost, msg: &EngineMessage) -> Vec<EngineOutput> {
        if self.halted {
            return Vec::new();
        }
        self.handle_message(host, msg)
    }

    fn on_timer(&mut self, host: &mut dyn EngineHost, token: TimerToken) -> Vec<EngineOutput> {
        if self.halted || self.committed {
            return Vec::new();
        }
        let Some(height) = self.height else {
            return Vec::new();
        };
        let view = token.0 >> 2;
        let kind = token.0 & 0b11;
        if view != self.view {
            return Vec::new();
        }
        let mut out = Vec::new();
        match kind {
            TIMER_LEADER | TIMER_NULLIFY_RETRY if !self.finalized_views.contains(&view) => {
                if let Some(vote) = self.sign_nullify(host, height, view) {
                    self.nullified_views.insert(view);
                    out.push(EngineOutput::Broadcast(EngineMessage::new(
                        CW,
                        CwWire::Vote {
                            height,
                            vote: vote.clone(),
                        },
                    )));
                    self.process_vote(host, height, &vote, &mut out);
                }
                if !self.committed && self.view == view {
                    out.push(EngineOutput::ScheduleTimer {
                        token: TimerToken((view << 2) | TIMER_NULLIFY_RETRY),
                        after: self.config.nullify_retry,
                    });
                }
            }
            _ => {}
        }
        out
    }

    fn current_height(&self) -> Option<Height> {
        if self.halted {
            None
        } else {
            self.height
        }
    }

    fn halt(&mut self) {
        self.halted = true;
    }
}

// ------------------------------------------------------------------ Engine-hosted async Commonware Simplex

#[derive(Clone, Debug)]
pub struct CommonwareHostedConfig {
    pub epoch: u64,
    pub leader_timeout: Duration,
    pub certification_timeout: Duration,
    pub timeout_retry: Duration,
    pub fetch_timeout: Duration,
    pub partition_prefix: String,
}

impl Default for CommonwareHostedConfig {
    fn default() -> Self {
        Self {
            epoch: 333,
            leader_timeout: Duration::from_secs(1),
            certification_timeout: Duration::from_secs(2),
            timeout_retry: Duration::from_secs(5),
            fetch_timeout: Duration::from_secs(1),
            partition_prefix: "methalox-cw".to_string(),
        }
    }
}

/// Engine-hosted async Commonware Simplex adapter implementing [`HostedEngine`].
///
/// Holds no Commonware types in its public API. When launched standalone (without an external
/// p2p transport, which is a later milestone), it validates the configuration and marks itself
/// running; multi-validator hosted runs use [`run_hosted_simulation`] over Commonware's
/// deterministic runtime and simulated p2p network.
pub struct CommonwareHostedEngine {
    config: CommonwareHostedConfig,
    halted: Arc<AtomicBool>,
    launched: bool,
}

impl CommonwareHostedEngine {
    pub fn new(config: CommonwareHostedConfig) -> Self {
        Self {
            config,
            halted: Arc::new(AtomicBool::new(false)),
            launched: false,
        }
    }

    pub fn config(&self) -> &CommonwareHostedConfig {
        &self.config
    }
}

impl HostedEngine for CommonwareHostedEngine {
    fn engine_id(&self) -> EngineId {
        CW
    }

    fn launch(&mut self, ctx: HostedContext) -> Result<(), EngineError> {
        if self.halted.load(Ordering::SeqCst) {
            return Err(EngineError::Start("engine already halted".to_string()));
        }
        let Some(_scheme) = MlDsaStakeScheme::new_signer(
            ctx.domain.clone(),
            ctx.start.validators.clone(),
            ctx.signer.clone(),
            self.halted.clone(),
            None,
        ) else {
            return Err(EngineError::Start(
                "local signer is not in the validator set".to_string(),
            ));
        };
        self.launched = true;
        Ok(())
    }

    fn halt(&mut self) {
        self.halted.store(true, Ordering::SeqCst);
        self.launched = false;
    }
}

// ------------------------------------------------------------------ Hosted Simplex stake-weighted p2p channel wrappers

type RelayStore = Arc<Mutex<HashMap<Sha256Digest, (Height, Vec<u8>)>>>;

#[derive(Clone)]
struct SharedBlockRelay {
    /// digest -> (chain_height, payload)
    store: RelayStore,
    start_height: Height,
}

impl SharedBlockRelay {
    fn new(start_height: Height) -> Self {
        Self {
            store: Arc::new(Mutex::new(HashMap::new())),
            start_height,
        }
    }

    fn height_for_parent(&self, parent: (View, Sha256Digest)) -> Height {
        if parent.0 == View::zero() {
            return self.start_height;
        }
        let g = self.store.lock().unwrap();
        g.get(&parent.1)
            .map(|(h, _)| Height(h.0 + 1))
            .unwrap_or(self.start_height)
    }

    fn insert(&self, digest: Sha256Digest, height: Height, payload: Vec<u8>) {
        self.store.lock().unwrap().insert(digest, (height, payload));
    }

    fn get(&self, digest: &Sha256Digest) -> Option<(Height, Vec<u8>)> {
        self.store.lock().unwrap().get(digest).cloned()
    }
}

#[derive(Clone)]
struct MethaloxAutomaton {
    blocks: Arc<dyn BlockService>,
    relay: SharedBlockRelay,
}

impl Automaton for MethaloxAutomaton {
    type Context = CwContext<Sha256Digest, MlDsaPublicKey>;
    type Digest = Sha256Digest;

    async fn propose(&mut self, context: Self::Context) -> oneshot::Receiver<Self::Digest> {
        let h = self.relay.height_for_parent(context.parent);
        let payload = self
            .blocks
            .build_block(h, Round(context.round.view().get() as u32));
        let block_id = BlockId::of(h, &payload);
        let digest = block_id_to_digest(block_id);
        self.relay.insert(digest, h, payload);
        let (tx, rx) = oneshot::channel();
        tx.send_lossy(digest);
        rx
    }

    async fn verify(
        &mut self,
        context: Self::Context,
        payload: Self::Digest,
    ) -> oneshot::Receiver<bool> {
        let expected_h = self.relay.height_for_parent(context.parent);
        let ok = match self.relay.get(&payload) {
            Some((h, bytes)) => {
                h == expected_h
                    && BlockId::of(h, &bytes).0 == payload.0
                    && self.blocks.validate_block(h, &bytes)
            }
            None => false,
        };
        let (tx, rx) = oneshot::channel();
        tx.send_lossy(ok);
        rx
    }
}

impl CertifiableAutomaton for MethaloxAutomaton {}

impl Relay for MethaloxAutomaton {
    type Digest = Sha256Digest;
    type PublicKey = MlDsaPublicKey;
    type Plan = SimplexPlan<MlDsaPublicKey>;

    fn broadcast(&mut self, _payload: Self::Digest, _plan: Self::Plan) -> Feedback {
        Feedback::Ok
    }
}

#[derive(Clone)]
struct MethaloxReporter {
    scheme: MlDsaStakeScheme,
    relay: SharedBlockRelay,
    outputs: std::sync::mpsc::Sender<EngineOutput>,
    halted: Arc<AtomicBool>,
    clock: Arc<deterministic::Context>,
    timings: Arc<Mutex<Vec<(u64, Duration, usize)>>>,
    view_starts: Arc<Mutex<BTreeMap<u64, SystemTime>>>,
}

impl Reporter for MethaloxReporter {
    type Activity = Activity<MlDsaStakeScheme, Sha256Digest>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if self.halted.load(Ordering::SeqCst) {
            return Feedback::Ok;
        }
        let now = self.clock.current();
        match activity {
            Activity::Notarize(n) => {
                self.view_starts
                    .lock()
                    .unwrap()
                    .entry(n.view().get())
                    .or_insert(now);
            }
            Activity::Finalization(f) => {
                let view = f.view().get();
                let block = digest_to_block_id(&f.proposal.payload);
                if let Some((height, payload)) = self.relay.get(&f.proposal.payload) {
                    let certificate =
                        self.scheme
                            .to_commit_certificate(view, block, &f.certificate);
                    let cert_bytes = certificate.encoded_len();
                    let elapsed = self
                        .view_starts
                        .lock()
                        .unwrap()
                        .get(&view)
                        .and_then(|s| now.duration_since(*s).ok())
                        .unwrap_or_default();
                    self.timings
                        .lock()
                        .unwrap()
                        .push((view, elapsed, cert_bytes));
                    let _ = self.outputs.send(EngineOutput::Committed(FinalizedBlock {
                        height,
                        block,
                        payload,
                        certificate,
                    }));
                }
            }
            _ => {}
        }
        Feedback::Ok
    }
}

/// Intercepts outbound votes from `simplex::Engine`, feeds them into `StakeQuorumTracker`,
/// and injects any resulting stake-weighted certificate into the local `cert_in` channel and
/// broadcasts it on `cert_out`.
#[derive(Clone)]
struct StakeVoteSender<S, CS> {
    inner: S,
    cert_out: CS,
    cert_in: cw_mpsc::UnboundedSender<(MlDsaPublicKey, IoBuf)>,
    own_pk: MlDsaPublicKey,
    tracker: Arc<Mutex<StakeQuorumTracker>>,
    outputs: std::sync::mpsc::Sender<EngineOutput>,
}

struct StakeCheckedSender<C, CS> {
    inner: C,
    cert_out: CS,
    cert_in: cw_mpsc::UnboundedSender<(MlDsaPublicKey, IoBuf)>,
    own_pk: MlDsaPublicKey,
    tracker: Arc<Mutex<StakeQuorumTracker>>,
    outputs: std::sync::mpsc::Sender<EngineOutput>,
}

impl<S, CS> LimitedSender for StakeVoteSender<S, CS>
where
    S: LimitedSender<PublicKey = MlDsaPublicKey>,
    CS: P2pSender<PublicKey = MlDsaPublicKey>,
{
    type PublicKey = MlDsaPublicKey;
    type Checked<'a> = StakeCheckedSender<S::Checked<'a>, CS>;

    fn check(
        &mut self,
        recipients: Recipients<Self::PublicKey>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        let checked = self.inner.check(recipients)?;
        Ok(StakeCheckedSender {
            inner: checked,
            cert_out: self.cert_out.clone(),
            cert_in: self.cert_in.clone(),
            own_pk: self.own_pk.clone(),
            tracker: self.tracker.clone(),
            outputs: self.outputs.clone(),
        })
    }
}

impl<C, CS> CheckedSender for StakeCheckedSender<C, CS>
where
    C: CheckedSender<PublicKey = MlDsaPublicKey>,
    CS: P2pSender<PublicKey = MlDsaPublicKey>,
{
    type PublicKey = MlDsaPublicKey;

    fn recipients(&self) -> Vec<Self::PublicKey> {
        self.inner.recipients()
    }

    fn send(mut self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        let bufs: IoBufs = message.into();
        let bytes = bufs.coalesce();
        let mut cursor = bytes.clone();
        if let Ok(vote) = CwVoteMsg::read(&mut cursor) {
            let (_ok, cert, evidence) = self.tracker.lock().unwrap().ingest_vote(&vote);
            for m in evidence {
                let _ = self.outputs.send(EngineOutput::Evidence(m));
            }
            if let Some(c) = cert {
                let encoded = IoBuf::from(c.encode());
                let _ = self.cert_in.send((self.own_pk.clone(), encoded.clone()));
                self.cert_out.send(Recipients::All, encoded, true);
            }
        }
        self.inner.send(bytes, priority)
    }
}

/// Filters inbound votes before `simplex::Engine`'s equal-count batcher sees them:
/// - Every vote is verified and counted by exact stake in `StakeQuorumTracker`.
/// - When >2/3 of stake is reached, a real Commonware `Certificate` is assembled and injected
///   into `cert_in` (and broadcast on `cert_out`).
/// - Only the view leader's first valid `Notarize` vote is forwarded to `simplex::Engine`'s
///   vote channel (for proposal discovery), so the equal-count batcher never panics on a
///   low-stake 2f+1 subset and never stalls on a high-stake minority-count subset.
#[derive(Debug)]
struct StakeVoteReceiver<R, CS> {
    inner: R,
    cert_out: CS,
    cert_in: cw_mpsc::UnboundedSender<(MlDsaPublicKey, IoBuf)>,
    own_pk: MlDsaPublicKey,
    scheme: MlDsaStakeScheme,
    tracker: Arc<Mutex<StakeQuorumTracker>>,
    outputs: std::sync::mpsc::Sender<EngineOutput>,
    forwarded_leader_views: BTreeSet<u64>,
    epoch: u64,
}

impl<R, CS> P2pReceiver for StakeVoteReceiver<R, CS>
where
    R: P2pReceiver<PublicKey = MlDsaPublicKey>,
    CS: P2pSender<PublicKey = MlDsaPublicKey> + fmt::Debug,
{
    type Error = R::Error;
    type PublicKey = MlDsaPublicKey;

    async fn recv(&mut self) -> Result<(Self::PublicKey, IoBuf), Self::Error> {
        loop {
            let (sender, buf) = self.inner.recv().await?;
            let mut cursor = buf.clone();
            let Ok(vote) = CwVoteMsg::read(&mut cursor) else {
                continue;
            };
            let (ok, cert, evidence) = self.tracker.lock().unwrap().ingest_vote(&vote);
            for m in evidence {
                let _ = self.outputs.send(EngineOutput::Evidence(m));
            }
            if !ok {
                continue;
            }
            if let Some(c) = cert {
                let encoded = IoBuf::from(c.encode());
                let _ = self.cert_in.send((self.own_pk.clone(), encoded.clone()));
                self.cert_out.send(Recipients::All, encoded, true);
            }
            // Forward only the leader's first Notarize vote per view so Simplex's voter
            // receives the proposal and calls Automaton::verify.
            if let CwVote::Notarize(n) = &vote {
                let view = n.view().get();
                let elector = ElectorConfig::<MlDsaStakeScheme>::build(
                    RoundRobin::<Sha256>::default(),
                    &self.scheme.participants,
                );
                let round = CwRound::new(Epoch::new(self.epoch), View::new(view));
                let leader = elector.elect(round, ());
                if n.attestation.signer == leader && self.forwarded_leader_views.insert(view) {
                    return Ok((sender, buf));
                }
            }
        }
    }

    fn capacity(&self) -> std::num::NonZeroUsize {
        self.inner.capacity()
    }
}

/// Merges network certificates and locally-assembled stake-weighted certificates into
/// `simplex::Engine`'s certificate receiver.
#[derive(Debug)]
struct MergedCertReceiver {
    rx: cw_mpsc::UnboundedReceiver<(MlDsaPublicKey, IoBuf)>,
}

#[derive(Debug)]
struct ClosedError;
impl fmt::Display for ClosedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("certificate channel closed")
    }
}
impl std::error::Error for ClosedError {}

impl P2pReceiver for MergedCertReceiver {
    type Error = ClosedError;
    type PublicKey = MlDsaPublicKey;

    async fn recv(&mut self) -> Result<(Self::PublicKey, IoBuf), Self::Error> {
        self.rx.recv().await.ok_or(ClosedError)
    }

    fn capacity(&self) -> std::num::NonZeroUsize {
        NZUsize!(1024)
    }
}

// ------------------------------------------------------------------ Hosted deterministic simulation runner

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostedNodeBehavior {
    Honest,
    /// Registered in the validator set, engine never started (offline).
    Offline,
}

pub struct HostedSimConfig {
    pub domain: Domain,
    pub validators: ValidatorSet,
    pub signers: Vec<SharedSigner>,
    pub behaviors: Vec<HostedNodeBehavior>,
    pub blocks: Arc<dyn BlockService>,
    pub start_height: Height,
    pub target_finalized_blocks: usize,
    pub link_latency: Duration,
    pub max_sim: Duration,
    pub seed: u64,
}

pub struct HostedSimResult {
    /// Per-node finalized blocks (indexed by `validators` order).
    pub finalized: Vec<Vec<FinalizedBlock>>,
    /// Per-node emitted misbehavior evidence.
    pub evidence: Vec<Vec<Misbehavior>>,
    /// Per-node (view, sim_latency_from_notarize_to_finalize, encoded_cert_bytes).
    pub measurements: Vec<Vec<(u64, Duration, usize)>>,
    pub sim_elapsed: Duration,
    pub wall_elapsed: Duration,
}

/// Run real async `commonware_consensus::simplex::Engine` instances on Commonware's
/// deterministic runtime and simulated p2p network, with exact stake-weighted quorums enforced
/// over the vote and certificate channels.
pub fn run_hosted_simulation(cfg: HostedSimConfig) -> HostedSimResult {
    let wall_start = Instant::now();
    let n = cfg.validators.len();
    assert_eq!(cfg.signers.len(), n);
    assert_eq!(cfg.behaviors.len(), n);

    let base_scheme =
        MlDsaStakeScheme::new_verifier(cfg.domain.clone(), cfg.validators.clone(), None);
    let pks: Vec<MlDsaPublicKey> = base_scheme.participants.iter().cloned().collect();

    // Map ValidatorSet order -> Commonware Participant order by ValidatorId.
    let mut signer_by_id: BTreeMap<ValidatorId, (SharedSigner, HostedNodeBehavior, usize)> =
        BTreeMap::new();
    for (orig_idx, (s, b)) in cfg.signers.into_iter().zip(cfg.behaviors).enumerate() {
        signer_by_id.insert(s.validator_id(), (s, b, orig_idx));
    }

    let mut out_txs = Vec::with_capacity(n);
    let mut out_rxs = Vec::with_capacity(n);
    let mut timings_per_node = Vec::with_capacity(n);
    for _ in 0..n {
        let (tx, rx) = std::sync::mpsc::channel();
        out_txs.push(tx);
        out_rxs.push(rx);
        timings_per_node.push(Arc::new(Mutex::new(Vec::new())));
    }

    let finalized_counts: Vec<Arc<Mutex<usize>>> =
        (0..n).map(|_| Arc::new(Mutex::new(0))).collect();
    let finalized_store: Vec<Arc<Mutex<Vec<FinalizedBlock>>>> =
        (0..n).map(|_| Arc::new(Mutex::new(Vec::new()))).collect();
    let evidence_store: Vec<Arc<Mutex<Vec<Misbehavior>>>> =
        (0..n).map(|_| Arc::new(Mutex::new(Vec::new()))).collect();

    let executor = deterministic::Runner::new(
        deterministic::Config::new()
            .with_seed(cfg.seed)
            .with_timeout(Some(cfg.max_sim + Duration::from_secs(60))),
    );

    let relay = SharedBlockRelay::new(cfg.start_height);
    let hosted_cfg = CommonwareHostedConfig::default();
    let epoch = hosted_cfg.epoch;
    let timings_clone = timings_per_node.clone();
    let finalized_counts_c = finalized_counts.clone();
    let finalized_store_c = finalized_store.clone();
    let evidence_store_c = evidence_store.clone();

    let sim_elapsed = executor.start(|context| async move {
        let start = context.current();
        let (network, oracle) = SimNetwork::new_with_peers(
            context.child("network"),
            NetConfig {
                max_size: max_message_size([max_payload_size::<MlDsaStakeScheme, Sha256Digest>(
                    n as u32,
                )]),
                max_peers_per_set: NZUsize!(n + 1),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
            pks.clone(),
        )
        .await;
        network.start();

        let quota = Quota::per_second(NZU32!(1_024));
        let mut channels = Vec::with_capacity(n);
        for pk in &pks {
            let control = oracle.control(pk.clone());
            let v = control.register(0, quota).await.unwrap();
            let c = control.register(1, quota).await.unwrap();
            let r = control.register(2, quota).await.unwrap();
            channels.push(Some((v, c, r)));
        }
        for a in &pks {
            for b in &pks {
                if a != b {
                    let link = Link {
                        latency: cfg.link_latency,
                        jitter: Duration::ZERO,
                        success_rate: probability!(1.0),
                    };
                    oracle.add_link(a.clone(), b.clone(), link).await.unwrap();
                }
            }
        }

        let elector = RoundRobin::<Sha256>::default();
        let mut honest_indices = Vec::new();
        for (p_idx, pk) in pks.iter().enumerate() {
            let val_id = base_scheme.participant_ids[p_idx];
            let (signer, behavior, orig_idx) = signer_by_id.remove(&val_id).unwrap();
            let ((vote_tx, vote_rx), (cert_tx, mut cert_rx), resolver) =
                channels[p_idx].take().unwrap();
            if behavior == HostedNodeBehavior::Offline {
                continue;
            }
            honest_indices.push(orig_idx);

            let halted = Arc::new(AtomicBool::new(false));
            let scheme = MlDsaStakeScheme::new_signer(
                cfg.domain.clone(),
                cfg.validators.clone(),
                signer,
                halted.clone(),
                None,
            )
            .expect("member");
            let tracker = Arc::new(Mutex::new(StakeQuorumTracker::new(scheme.clone())));
            let (merged_cert_tx, merged_cert_rx) = cw_mpsc::unbounded_channel();

            // Forward network certificates into merged_cert_tx.
            let fwd_tx = merged_cert_tx.clone();
            let fwd_tracker = tracker.clone();
            context
                .child("cert_fwd")
                .with_attribute("index", orig_idx)
                .spawn(move |_| async move {
                    while let Ok((sender, buf)) = cert_rx.recv().await {
                        let mut cursor = buf.clone();
                        if let Ok(c) = CwCertMsg::read_cfg(&mut cursor, &n) {
                            fwd_tracker.lock().unwrap().mark_cert_seen(&c);
                        }
                        if fwd_tx.send((sender, buf)).is_err() {
                            break;
                        }
                    }
                });

            let wrapped_vote_tx = StakeVoteSender {
                inner: vote_tx,
                cert_out: cert_tx.clone(),
                cert_in: merged_cert_tx.clone(),
                own_pk: pk.clone(),
                tracker: tracker.clone(),
                outputs: out_txs[orig_idx].clone(),
            };
            let wrapped_vote_rx = StakeVoteReceiver {
                inner: vote_rx,
                cert_out: cert_tx.clone(),
                cert_in: merged_cert_tx,
                own_pk: pk.clone(),
                scheme: scheme.clone(),
                tracker,
                outputs: out_txs[orig_idx].clone(),
                forwarded_leader_views: BTreeSet::new(),
                epoch,
            };
            let wrapped_cert_rx = MergedCertReceiver { rx: merged_cert_rx };

            let ctx = context.child("validator").with_attribute("index", orig_idx);
            let automaton = MethaloxAutomaton {
                blocks: cfg.blocks.clone(),
                relay: relay.clone(),
            };
            let reporter = MethaloxReporter {
                scheme: scheme.clone(),
                relay: relay.clone(),
                outputs: out_txs[orig_idx].clone(),
                halted,
                clock: Arc::new(ctx.child("reporter")),
                timings: timings_clone[orig_idx].clone(),
                view_starts: Arc::new(Mutex::new(BTreeMap::new())),
            };
            let genesis_digest = block_id_to_digest(BlockId::of(Height(0), b"genesis"));
            let engine_cfg = SimplexConfig {
                scheme,
                elector: elector.clone(),
                blocker: oracle.control(pk.clone()),
                automaton: automaton.clone(),
                relay: automaton,
                reporter,
                strategy: Sequential,
                partition: format!("{}-{orig_idx}", hosted_cfg.partition_prefix),
                mailbox_size: NZUsize!(1024),
                epoch: Epoch::new(epoch),
                floor: Floor::Genesis(genesis_digest),
                leader_timeout: hosted_cfg.leader_timeout,
                certification_timeout: hosted_cfg.certification_timeout,
                timeout_retry: hosted_cfg.timeout_retry,
                fetch_timeout: NZDuration!(hosted_cfg.fetch_timeout),
                fetch_retry_delay: Duration::from_millis(100),
                view_retention: ViewDelta::new(10),
                skip: SkipPolicy::Enabled {
                    timeout: Duration::from_secs(10),
                    budget: SkipBudget::Participants,
                },
                replay_buffer: NZUsize!(1024 * 1024),
                write_buffer: NZUsize!(1024 * 1024),
                page_cache: CacheRef::new(NZU16!(1024), NZUsize!(10)),
                forward: ForwardPolicy::Disabled,
                track_historical_votes: true,
            };
            SimplexEngine::new(ctx.child("engine"), engine_cfg).start(
                (wrapped_vote_tx, wrapped_vote_rx),
                (cert_tx, wrapped_cert_rx),
                resolver,
            );
        }

        loop {
            context.sleep(Duration::from_millis(20)).await;
            for i in 0..n {
                while let Ok(ev) = out_rxs[i].try_recv() {
                    match ev {
                        EngineOutput::Committed(fb) => {
                            let mut fs = finalized_store_c[i].lock().unwrap();
                            fs.push(fb);
                            *finalized_counts_c[i].lock().unwrap() = fs.len();
                        }
                        EngineOutput::Evidence(m) => {
                            evidence_store_c[i].lock().unwrap().push(m);
                        }
                        _ => {}
                    }
                }
            }
            let elapsed = context.current().duration_since(start).unwrap_or_default();
            let done = !honest_indices.is_empty()
                && honest_indices.iter().all(|&i| {
                    *finalized_counts_c[i].lock().unwrap() >= cfg.target_finalized_blocks
                });
            if done || elapsed >= cfg.max_sim {
                break;
            }
        }
        context.current().duration_since(start).unwrap_or_default()
    });

    HostedSimResult {
        finalized: finalized_store
            .into_iter()
            .map(|m| std::mem::take(&mut *m.lock().unwrap()))
            .collect(),
        evidence: evidence_store
            .into_iter()
            .map(|m| std::mem::take(&mut *m.lock().unwrap()))
            .collect(),
        measurements: timings_per_node
            .into_iter()
            .map(|m| std::mem::take(&mut *m.lock().unwrap()))
            .collect(),
        sim_elapsed,
        wall_elapsed: wall_start.elapsed(),
    }
}

/// Wire form of the private Commonware step messages. Layout: one kind byte (1 proposal,
/// 2 vote, 3 certificate), the chain height, then the Commonware canonical encoding of the
/// vote or certificate (and the proposal payload). Decoding is strict about trailing bytes.
pub(crate) fn encode_cw_wire(msg: &EngineMessage) -> Option<Vec<u8>> {
    let wire = msg.payload::<CwWire>(CW)?;
    let mut out = Vec::new();
    match wire {
        CwWire::Proposal {
            height,
            payload,
            vote,
        } => {
            out.push(1);
            out.extend_from_slice(&height.0.to_be_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            out.extend_from_slice(payload);
            out.extend_from_slice(&vote.encode());
        }
        CwWire::Vote { height, vote } => {
            out.push(2);
            out.extend_from_slice(&height.0.to_be_bytes());
            out.extend_from_slice(&vote.encode());
        }
        CwWire::Cert {
            height,
            cert,
            payload,
        } => {
            out.push(3);
            out.extend_from_slice(&height.0.to_be_bytes());
            match payload {
                None => out.push(0),
                Some(p) => {
                    out.push(1);
                    out.extend_from_slice(&(p.len() as u32).to_be_bytes());
                    out.extend_from_slice(p);
                }
            }
            out.extend_from_slice(&cert.encode());
        }
    }
    Some(out)
}

fn cw_read_exact<T>(bytes: &[u8], cfg: &T::Cfg) -> Option<T>
where
    T: commonware_codec::Read,
{
    let mut buf = bytes::Bytes::copy_from_slice(bytes);
    let v = T::read_cfg(&mut buf, cfg).ok()?;
    if bytes::Buf::remaining(&buf) != 0 {
        return None;
    }
    Some(v)
}

pub(crate) fn decode_cw_wire(bytes: &[u8]) -> Option<EngineMessage> {
    let mut r = crate::wire::Reader::new(bytes);
    let kind = r.u8().ok()?;
    let height = Height(r.u64().ok()?);
    let rest_start = bytes.len() - r.remaining_len();
    let wire = match kind {
        1 => {
            let payload = r.blob(crate::wire::MAX_WIRE_PAYLOAD_BYTES).ok()?.to_vec();
            let at = bytes.len() - r.remaining_len();
            let vote: CwVoteMsg = cw_read_exact(&bytes[at..], &())?;
            CwWire::Proposal {
                height,
                payload,
                vote,
            }
        }
        2 => {
            let vote: CwVoteMsg = cw_read_exact(&bytes[rest_start..], &())?;
            CwWire::Vote { height, vote }
        }
        3 => {
            let payload = match r.u8().ok()? {
                0 => None,
                1 => Some(r.blob(crate::wire::MAX_WIRE_PAYLOAD_BYTES).ok()?.to_vec()),
                _ => return None,
            };
            let at = bytes.len() - r.remaining_len();
            let participants = crate::types::MAX_VALIDATORS;
            let cert: CwCertMsg = cw_read_exact(&bytes[at..], &participants)?;
            CwWire::Cert {
                height,
                cert,
                payload,
            }
        }
        _ => return None,
    };
    Some(EngineMessage::new(CW, wire))
}

// יְהֹוָה יִרְאֶה
