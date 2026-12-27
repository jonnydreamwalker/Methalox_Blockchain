// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Crown Lock: the Demiurge state machine (spec 6.1, 6.3, 6.5).
//!
//! Four states exactly, moving only forward:
//! BUILDING (sub-status FILLING, then FILLED) -> SEALED -> CROWNED -> WITNESSED.
//! SEALED is either full (Methalox plus all 7 lamps) or "awaiting crown" (Methalox plus exactly
//! 6 lamps after the missing lamp's wait window W_l expired). A dispute is a flag plus a log
//! entry, never a fifth state, and never rewrites the record or its state.
//!
//! Seal rule (spec O3, 6.3): wait for all 7 lamps plus Methalox. When exactly one lamp has no
//! valid stamp after its W_l, seal as awaiting crown. With 2 or more lamps missing, sealing
//! stops and waits. Sealing needs lit lamps.
//!
//! Every decision is a deterministic function of on-chain data and block heights (assumption A4).

use crate::config::LogosParams;
use crate::event_log::{EventKind, EventLog};
use crate::record::DemiurgeRecord;
use crate::Hash32;
use methalox_lampstand::{LampId, LampSet, LampStamp, Lampstand, StampRejection, StampTarget};
use std::fmt;

/// The four states.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DemiurgeState {
    /// Avatars are being added, or the record is full and waiting for lamps.
    Building,
    /// Frozen and approved.
    Sealed,
    /// All 7 lamps approved.
    Crowned,
    /// Both witnesses signed.
    Witnessed,
}

impl DemiurgeState {
    /// Forward rank, 0 to 3.
    pub const fn rank(self) -> u8 {
        match self {
            DemiurgeState::Building => 0,
            DemiurgeState::Sealed => 1,
            DemiurgeState::Crowned => 2,
            DemiurgeState::Witnessed => 3,
        }
    }
}

impl fmt::Display for DemiurgeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DemiurgeState::Building => "BUILDING",
            DemiurgeState::Sealed => "SEALED",
            DemiurgeState::Crowned => "CROWNED",
            DemiurgeState::Witnessed => "WITNESSED",
        })
    }
}

/// Sub-status of BUILDING.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuildStatus {
    /// Fewer than the Demiurge size of Avatars.
    Filling,
    /// Exactly the Demiurge size; root fixed; waiting for lamps.
    Filled,
}

/// How a record was sealed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealKind {
    /// Methalox plus all 7 lamps.
    Full,
    /// Methalox plus exactly 6 lamps, after the missing lamp's W_l expired.
    AwaitingCrown {
        /// The lamp whose stamp is still missing.
        missing: LampId,
    },
}

/// Why an operation was refused. A refusal never changes the state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LockError {
    /// The parameters are invalid.
    BadParams,
    /// The operation needs the record to be FILLED first.
    NotFilled,
    /// The record is already filled.
    AlreadyFilled,
    /// The operation is not allowed in the current state.
    WrongState(DemiurgeState),
    /// The Methalox commit names a different root.
    MethaloxRootMismatch,
    /// The stamp failed its lampstand check.
    StampRejected(StampRejection),
    /// The stamp is for a different Demiurge index.
    StampWrongIndex,
    /// The stamp names a different root: equivocation, recorded, not a crown.
    Equivocation {
        /// Lamp that equivocated.
        lamp: LampId,
    },
    /// The lamp is not lit.
    LampNotLit(LampId),
    /// The previous record is not SEALED (Silver Cord rule I3).
    PreviousNotSealed,
    /// Not enough valid stamps yet; the record waits.
    WaitingForStamps {
        /// Valid stamps of the committed root from lit lamps.
        have: u32,
    },
    /// Exactly 6 stamps, but the missing lamp's W_l has not expired.
    WindowNotExpired {
        /// The missing lamp.
        missing: LampId,
        /// Height at which its window expires.
        expires_at: u64,
    },
    /// Both Seraphim checks are required before CROWNED.
    SeraphimChecksMissing,
    /// Both witness receipts are required for WITNESSED.
    WitnessReceiptsMissing,
    /// A sealed record is never rewritten.
    SealedRecordNeverRewritten,
    /// Block height went backwards.
    HeightWentBackwards,
}

/// Outcome of offering a lamp stamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StampOutcome {
    /// New valid stamp of the committed root recorded.
    Accepted,
    /// The same stamp was already recorded.
    Duplicate,
}

/// Crown Lock for one Demiurge.
#[derive(Clone, Debug)]
pub struct CrownLock {
    index: u64,
    chain_id: String,
    params: LogosParams,
    state: DemiurgeState,
    build: BuildStatus,
    record: Option<DemiurgeRecord>,
    filled_height: Option<u64>,
    methalox_commit: Option<Hash32>,
    stamps: [Option<Hash32>; 7],
    seal_kind: Option<SealKind>,
    awaiting_crown: bool,
    disputed: bool,
    seraphim: [bool; 2],
    witnesses: [bool; 2],
    previous_sealed: bool,
    last_height: u64,
    log: EventLog,
}

impl CrownLock {
    /// Start BUILDING/FILLING Demiurge `index`. `previous_sealed` is true for index 0 or when
    /// record index-1 is SEALED or later.
    pub fn new(
        index: u64,
        chain_id: &str,
        params: LogosParams,
        previous_sealed: bool,
        height: u64,
    ) -> Result<Self, LockError> {
        params.validate().map_err(|_| LockError::BadParams)?;
        let mut log = EventLog::new();
        log.append(
            height,
            EventKind::BuildingStarted,
            index.to_le_bytes().to_vec(),
        );
        Ok(CrownLock {
            index,
            chain_id: chain_id.to_string(),
            params,
            state: DemiurgeState::Building,
            build: BuildStatus::Filling,
            record: None,
            filled_height: None,
            methalox_commit: None,
            stamps: [None; 7],
            seal_kind: None,
            awaiting_crown: false,
            disputed: false,
            seraphim: [false; 2],
            witnesses: [false; 2],
            previous_sealed: index == 0 || previous_sealed,
            last_height: height,
            log,
        })
    }

    /// Demiurge index.
    pub fn index(&self) -> u64 {
        self.index
    }
    /// Current state.
    pub fn state(&self) -> DemiurgeState {
        self.state
    }
    /// BUILDING sub-status (meaningful while BUILDING).
    pub fn build_status(&self) -> BuildStatus {
        self.build
    }
    /// The filled record, once FILLED.
    pub fn record(&self) -> Option<&DemiurgeRecord> {
        self.record.as_ref()
    }
    /// How the record was sealed, once SEALED.
    pub fn seal_kind(&self) -> Option<SealKind> {
        self.seal_kind
    }
    /// SEALED awaiting-crown flag.
    pub fn awaiting_crown(&self) -> bool {
        self.awaiting_crown
    }
    /// DISPUTED flag.
    pub fn disputed(&self) -> bool {
        self.disputed
    }
    /// Event log.
    pub fn log(&self) -> &EventLog {
        &self.log
    }
    /// Lamps with a valid stamp of the committed root.
    pub fn stamped_lamps(&self) -> LampSet {
        let mut s = LampSet::EMPTY;
        if let Some(r) = self.record.as_ref() {
            for l in LampId::ALL {
                if self.stamps[l.index()] == Some(r.root) {
                    s = s.with(l);
                }
            }
        }
        s
    }

    fn check_height(&mut self, height: u64) -> Result<(), LockError> {
        if height < self.last_height {
            return Err(LockError::HeightWentBackwards);
        }
        self.last_height = height;
        Ok(())
    }

    /// Mark the record FILLED with its fixed content. The record index must match.
    pub fn mark_filled(&mut self, record: DemiurgeRecord, height: u64) -> Result<(), LockError> {
        if self.build == BuildStatus::Filled {
            return Err(LockError::AlreadyFilled);
        }
        if record.index != self.index {
            return Err(LockError::StampWrongIndex);
        }
        record
            .check_structure()
            .map_err(|_| LockError::SealedRecordNeverRewritten)?;
        self.check_height(height)?;
        self.record = Some(record);
        self.build = BuildStatus::Filled;
        self.filled_height = Some(height);
        self.log
            .append(height, EventKind::Filled, self.index.to_le_bytes().to_vec());
        Ok(())
    }

    /// Record Methalox's own commit for root `root`.
    pub fn record_methalox_commit(&mut self, root: Hash32, height: u64) -> Result<(), LockError> {
        let rec = self.record.as_ref().ok_or(LockError::NotFilled)?;
        if root != rec.root {
            return Err(LockError::MethaloxRootMismatch);
        }
        self.check_height(height)?;
        self.methalox_commit = Some(root);
        self.log
            .append(height, EventKind::MethaloxCommitted, root.to_vec());
        Ok(())
    }

    /// Offer a lamp stamp, checked by `lampstand`. `lit` is the set of lit lamps at `height`.
    pub fn offer_stamp<L: Lampstand + ?Sized>(
        &mut self,
        lampstand: &L,
        stamp: &LampStamp,
        lit: LampSet,
        height: u64,
    ) -> Result<StampOutcome, LockError> {
        let rec = self.record.as_ref().ok_or(LockError::NotFilled)?.clone();
        if stamp.demiurge_index != self.index {
            return Err(LockError::StampWrongIndex);
        }
        let lamp = lampstand.lamp();
        if !lit.contains(lamp) {
            return Err(LockError::LampNotLit(lamp));
        }
        // Check everything except the root first, so a stamp for another root from the right
        // lamp is recognised as equivocation rather than a plain rejection.
        let mut probe = stamp.clone();
        probe.root = rec.root;
        let target = StampTarget {
            chain_id: self.chain_id.clone(),
            demiurge_index: self.index,
            root: rec.root,
            commit_cert_hash: rec.commit_cert_hash,
        };
        lampstand
            .verify_stamp(&probe, &target)
            .map_err(LockError::StampRejected)?;
        if stamp.lamp != lamp {
            return Err(LockError::StampRejected(StampRejection::WrongLamp));
        }
        self.check_height(height)?;
        let li = lamp.index();
        if stamp.root != rec.root {
            self.disputed = true;
            let mut p = vec![li as u8];
            p.extend_from_slice(&stamp.root);
            self.log.append(height, EventKind::Equivocation, p);
            return Err(LockError::Equivocation { lamp });
        }
        if let Some(prev) = self.stamps[li] {
            if prev == rec.root {
                return Ok(StampOutcome::Duplicate);
            }
        }
        self.stamps[li] = Some(rec.root);
        let mut p = vec![li as u8];
        p.extend_from_slice(&rec.root);
        self.log.append(height, EventKind::StampAccepted, p);
        Ok(StampOutcome::Accepted)
    }

    /// Record one Seraphim check (0 or 1).
    pub fn record_seraphim_check(&mut self, which: usize, height: u64) -> Result<(), LockError> {
        if which > 1 {
            return Err(LockError::SeraphimChecksMissing);
        }
        self.check_height(height)?;
        self.seraphim[which] = true;
        Ok(())
    }

    fn valid_stamp_count(&self, lit: LampSet) -> (u32, LampSet) {
        let mut set = LampSet::EMPTY;
        let Some(rec) = self.record.as_ref() else {
            return (0, set);
        };
        for l in LampId::ALL {
            if lit.contains(l) && self.stamps[l.index()] == Some(rec.root) {
                set = set.with(l);
            }
        }
        (set.count(), set)
    }

    /// Try to seal at `height` with the lamps `lit` at that height.
    pub fn try_seal(&mut self, lit: LampSet, height: u64) -> Result<SealKind, LockError> {
        if self.state != DemiurgeState::Building {
            return Err(LockError::WrongState(self.state));
        }
        if self.build != BuildStatus::Filled {
            return Err(LockError::NotFilled);
        }
        if !self.previous_sealed {
            return Err(LockError::PreviousNotSealed);
        }
        let rec = self.record.clone().ok_or(LockError::NotFilled)?;
        if self.methalox_commit != Some(rec.root) {
            return Err(LockError::WaitingForStamps { have: 0 });
        }
        if height < self.last_height {
            return Err(LockError::HeightWentBackwards);
        }
        let (count, set) = self.valid_stamp_count(lit);
        let kind = if count == 7 {
            SealKind::Full
        } else if count == 6 {
            let missing = LampId::ALL
                .into_iter()
                .find(|l| !set.contains(*l))
                .ok_or(LockError::WaitingForStamps { have: count })?;
            let filled = self.filled_height.unwrap_or(height);
            let expires_at = filled.saturating_add(self.params.wait_window(missing));
            if height < expires_at {
                return Err(LockError::WindowNotExpired {
                    missing,
                    expires_at,
                });
            }
            SealKind::AwaitingCrown { missing }
        } else {
            return Err(LockError::WaitingForStamps { have: count });
        };
        self.last_height = height;
        self.state = DemiurgeState::Sealed;
        self.seal_kind = Some(kind);
        self.awaiting_crown = matches!(kind, SealKind::AwaitingCrown { .. });
        let mut p = rec.record_hash().to_vec();
        p.push(match kind {
            SealKind::Full => 0,
            SealKind::AwaitingCrown { missing } => 1 + missing.index() as u8,
        });
        self.log.append(height, EventKind::Sealed, p);
        Ok(kind)
    }

    /// Try to crown. Needs SEALED, valid stamps of the same root from all 7 lamps, and both
    /// Seraphim checks.
    pub fn try_crown(&mut self, lit: LampSet, height: u64) -> Result<(), LockError> {
        if self.state != DemiurgeState::Sealed {
            return Err(LockError::WrongState(self.state));
        }
        let (count, _) = self.valid_stamp_count(lit);
        if count != 7 {
            return Err(LockError::WaitingForStamps { have: count });
        }
        if !(self.seraphim[0] && self.seraphim[1]) {
            return Err(LockError::SeraphimChecksMissing);
        }
        self.check_height(height)?;
        self.state = DemiurgeState::Crowned;
        self.awaiting_crown = false;
        let h = self
            .record
            .as_ref()
            .map(|r| r.record_hash())
            .unwrap_or([0; 32]);
        self.log.append(height, EventKind::Crowned, h.to_vec());
        Ok(())
    }

    /// Record one witness opening receipt (0 = Enoch, 1 = Elijah). Receipt verification itself
    /// belongs to the scroll crate (Phase 3); the caller passes a verified receipt.
    pub fn record_witness_receipt(&mut self, which: usize, height: u64) -> Result<(), LockError> {
        if which > 1 {
            return Err(LockError::WitnessReceiptsMissing);
        }
        if self.state.rank() < DemiurgeState::Crowned.rank() {
            return Err(LockError::WrongState(self.state));
        }
        self.check_height(height)?;
        self.witnesses[which] = true;
        Ok(())
    }

    /// Move CROWNED to WITNESSED once both receipts are recorded.
    pub fn try_witness(&mut self, height: u64) -> Result<(), LockError> {
        if self.state != DemiurgeState::Crowned {
            return Err(LockError::WrongState(self.state));
        }
        if !(self.witnesses[0] && self.witnesses[1]) {
            return Err(LockError::WitnessReceiptsMissing);
        }
        self.check_height(height)?;
        self.state = DemiurgeState::Witnessed;
        let h = self
            .record
            .as_ref()
            .map(|r| r.record_hash())
            .unwrap_or([0; 32]);
        self.log.append(height, EventKind::Witnessed, h.to_vec());
        Ok(())
    }

    /// Raise a dispute: sets the DISPUTED flag and appends a log entry. State is unchanged.
    pub fn dispute(&mut self, reason: Vec<u8>, height: u64) -> Result<(), LockError> {
        self.check_height(height)?;
        self.disputed = true;
        self.log.append(height, EventKind::Dispute, reason);
        Ok(())
    }

    /// Append a correction. The record and its state are never rewritten.
    pub fn append_correction(&mut self, correction: Vec<u8>, height: u64) -> Result<(), LockError> {
        self.check_height(height)?;
        self.log.append(height, EventKind::Correction, correction);
        Ok(())
    }

    /// Any attempt to replace the record content. Always refused once FILLED.
    pub fn replace_record(&mut self, _new: DemiurgeRecord) -> Result<(), LockError> {
        Err(LockError::SealedRecordNeverRewritten)
    }
}
// יְהֹוָה יִרְאֶה
