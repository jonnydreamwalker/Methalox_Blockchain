// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Lamp-side Crown Lock (spec 6.5).
//!
//! Before a lamp operator signs or posts an approval of record R at position P, it writes
//! (P, R) to durable storage and flushes it. Afterwards it refuses to approve any different
//! record at P, including after a restart. The lock is keyed on position (Demiurge index,
//! checkpoint number), not on BFT round or view.
//!
//! Write-then-post: a crash can only leave "written, not posted"; on restart the operator posts
//! the same R or nothing. If durable storage was lost or rolled back, the operator reconciles
//! with its own chain's history of prior stamps and refuses to sign positions it can't reconcile.

use crate::{Hash32, Position};
use std::collections::BTreeMap;

/// Durable storage of lock entries. `write_and_flush` must be durable before it returns.
pub trait DurableLockStore {
    /// Read the root locked at `p`, if any.
    fn read(&self, p: &Position) -> Option<Hash32>;
    /// Write and flush (p, root).
    fn write_and_flush(&mut self, p: Position, root: Hash32);
    /// Whether (p, root) was posted.
    fn is_posted(&self, p: &Position) -> bool;
    /// Mark (p) as posted.
    fn mark_posted(&mut self, p: Position);
    /// All stored positions.
    fn positions(&self) -> Vec<Position>;
}

/// In-memory store for tests, with snapshot and rollback to simulate lost or rolled-back storage.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemoryLockStore {
    entries: BTreeMap<(u64, u64), (Hash32, bool)>,
}

impl MemoryLockStore {
    /// Snapshot of the store.
    pub fn snapshot(&self) -> MemoryLockStore {
        self.clone()
    }

    /// Restore a snapshot (simulates a rollback).
    pub fn restore(&mut self, snap: &MemoryLockStore) {
        *self = snap.clone();
    }
}

impl DurableLockStore for MemoryLockStore {
    fn read(&self, p: &Position) -> Option<Hash32> {
        self.entries
            .get(&(p.demiurge_index, p.checkpoint))
            .map(|e| e.0)
    }
    fn write_and_flush(&mut self, p: Position, root: Hash32) {
        self.entries
            .entry((p.demiurge_index, p.checkpoint))
            .or_insert((root, false));
    }
    fn is_posted(&self, p: &Position) -> bool {
        self.entries
            .get(&(p.demiurge_index, p.checkpoint))
            .map(|e| e.1)
            .unwrap_or(false)
    }
    fn mark_posted(&mut self, p: Position) {
        if let Some(e) = self.entries.get_mut(&(p.demiurge_index, p.checkpoint)) {
            e.1 = true;
        }
    }
    fn positions(&self) -> Vec<Position> {
        self.entries
            .keys()
            .map(|(i, k)| Position {
                demiurge_index: *i,
                checkpoint: *k,
            })
            .collect()
    }
}

/// What the operator should do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockDecision {
    /// Written now; post this root.
    Post(Hash32),
    /// Already written and posted; nothing new to post.
    AlreadyPosted(Hash32),
}

/// Why the lock refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockRefusal {
    /// A different root is already locked at this position.
    DifferentRootLocked {
        /// Root already locked.
        locked: Hash32,
    },
    /// Storage disagrees with the lamp's own chain history, or history shows a stamp storage lost.
    CannotReconcile(Position),
}

/// A stamp this lamp posted on its own chain, as read back from chain history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HistoryStamp {
    /// Position.
    pub position: Position,
    /// Root stamped.
    pub root: Hash32,
}

/// The lamp-side lock.
#[derive(Clone, Debug)]
pub struct LampCrownLock<S: DurableLockStore> {
    store: S,
    reconciled: bool,
}

impl<S: DurableLockStore> LampCrownLock<S> {
    /// Open the lock over `store`. Signing is refused until [`LampCrownLock::reconcile`] succeeds.
    pub fn open(store: S) -> Self {
        LampCrownLock {
            store,
            reconciled: false,
        }
    }

    /// The store.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Reconcile storage with the lamp's own chain history. Every stamp in history must be
    /// present in storage with the same root; otherwise the operator refuses to sign.
    /// Storage entries that were written but never posted are fine.
    pub fn reconcile(&mut self, history: &[HistoryStamp]) -> Result<(), LockRefusal> {
        self.reconciled = false;
        for h in history {
            match self.store.read(&h.position) {
                Some(r) if r == h.root && self.store.is_posted(&h.position) => {}
                _ => return Err(LockRefusal::CannotReconcile(h.position)),
            }
        }
        self.reconciled = true;
        Ok(())
    }

    /// Approve `root` at `position`. `view` is the BFT round or view and is deliberately ignored:
    /// the lock is keyed on position only. Writes and flushes before returning a Post decision.
    pub fn approve(
        &mut self,
        position: Position,
        root: Hash32,
        _view: u64,
    ) -> Result<LockDecision, LockRefusal> {
        if !self.reconciled {
            return Err(LockRefusal::CannotReconcile(position));
        }
        match self.store.read(&position) {
            Some(locked) if locked != root => Err(LockRefusal::DifferentRootLocked { locked }),
            Some(locked) => {
                if self.store.is_posted(&position) {
                    Ok(LockDecision::AlreadyPosted(locked))
                } else {
                    // Written before a crash, not posted: re-post the same root.
                    Ok(LockDecision::Post(locked))
                }
            }
            None => {
                self.store.write_and_flush(position, root);
                Ok(LockDecision::Post(root))
            }
        }
    }

    /// Record that the approval at `position` was posted.
    pub fn confirm_posted(&mut self, position: Position) {
        self.store.mark_posted(position);
    }

    /// Entries written but not yet posted; after a restart these are re-posted with the same root.
    pub fn pending_posts(&self) -> Vec<(Position, Hash32)> {
        self.store
            .positions()
            .into_iter()
            .filter(|p| !self.store.is_posted(p))
            .filter_map(|p| self.store.read(&p).map(|r| (p, r)))
            .collect()
    }
}
// יְהֹוָה יִרְאֶה
