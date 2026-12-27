// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
// Copyright (c) 2026 Jonathan B. Roberts. All rights reserved.
// Licensed under BUSL-1.1. See LICENSE and NOTICE in the repository root.

use crate::config::ReserveConfig;
use crate::error::ReserveError;

/// Audit event kind recorded whenever a governed config proposal changes state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ChangeEvent {
    Proposed = 0,
    Activated = 1,
    Cancelled = 2,
    Superseded = 3,
}

/// A pending configuration change waiting for its notice block height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingConfigChange {
    pub id: u64,
    pub proposed_at_block: u64,
    pub activates_at_block: u64,
    pub reason_code: u16,
    pub new_config: ReserveConfig,
    pub config_fingerprint: [u8; 32],
}

/// Immutable audit record of a governance notice-rule event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangeAuditEntry {
    pub proposal_id: u64,
    pub event: ChangeEvent,
    pub at_block: u64,
    pub activates_at_block: u64,
    pub reason_code: u16,
    pub config_fingerprint: [u8; 32],
}

/// Notice-rule state machine governing changes to `ReserveConfig`.
///
/// Every proposed configuration is validated immediately at proposal time and must wait the
/// **currently active** `notice.notice_blocks` delay before activation. Proposing a shorter
/// `notice_blocks` cannot bypass the currently active delay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernedReserveConfig {
    active: ReserveConfig,
    pending: Option<PendingConfigChange>,
    next_proposal_id: u64,
    history: Vec<ChangeAuditEntry>,
}

impl GovernedReserveConfig {
    /// Creates a new governed config holder after validating `initial`.
    pub fn new(initial: ReserveConfig) -> Result<Self, ReserveError> {
        initial.validate()?;
        Ok(Self {
            active: initial,
            pending: None,
            next_proposal_id: 1,
            history: Vec::new(),
        })
    }

    pub fn active(&self) -> &ReserveConfig {
        &self.active
    }

    pub fn pending(&self) -> Option<&PendingConfigChange> {
        self.pending.as_ref()
    }

    pub fn history(&self) -> &[ChangeAuditEntry] {
        &self.history
    }

    /// Submits a new configuration proposal. Fails if one is already pending or if
    /// `new_config` is invalid.
    pub fn propose(
        &mut self,
        new_config: ReserveConfig,
        proposed_at_block: u64,
        reason_code: u16,
    ) -> Result<&PendingConfigChange, ReserveError> {
        if let Some(existing) = &self.pending {
            return Err(ReserveError::ProposalAlreadyPending {
                activates_at_block: existing.activates_at_block,
            });
        }
        self.install_proposal(new_config, proposed_at_block, reason_code)
    }

    /// Supersedes any pending proposal with a new validated proposal, restarting a full
    /// `active.notice.notice_blocks` delay from `proposed_at_block`.
    pub fn supersede(
        &mut self,
        new_config: ReserveConfig,
        proposed_at_block: u64,
        reason_code: u16,
    ) -> Result<&PendingConfigChange, ReserveError> {
        // Validate and compute fingerprint/activation before mutating existing pending state.
        let fingerprint = new_config.fingerprint()?;
        let activates_at_block = proposed_at_block
            .checked_add(self.active.notice.notice_blocks)
            .ok_or(ReserveError::Overflow)?;
        if let Some(old) = self.pending.take() {
            self.history.push(ChangeAuditEntry {
                proposal_id: old.id,
                event: ChangeEvent::Superseded,
                at_block: proposed_at_block,
                activates_at_block: old.activates_at_block,
                reason_code: old.reason_code,
                config_fingerprint: old.config_fingerprint,
            });
        }
        let id = self.next_proposal_id;
        self.next_proposal_id = self
            .next_proposal_id
            .checked_add(1)
            .ok_or(ReserveError::Overflow)?;
        let change = PendingConfigChange {
            id,
            proposed_at_block,
            activates_at_block,
            reason_code,
            new_config,
            config_fingerprint: fingerprint,
        };
        self.history.push(ChangeAuditEntry {
            proposal_id: change.id,
            event: ChangeEvent::Proposed,
            at_block: proposed_at_block,
            activates_at_block: change.activates_at_block,
            reason_code: change.reason_code,
            config_fingerprint: change.config_fingerprint,
        });
        self.pending = Some(change);
        Ok(self.pending.as_ref().expect("just inserted"))
    }

    /// Cancels the currently pending proposal, recording a `Cancelled` audit entry.
    pub fn cancel(&mut self, at_block: u64) -> Result<PendingConfigChange, ReserveError> {
        let old = self.pending.take().ok_or(ReserveError::NoPendingProposal)?;
        self.history.push(ChangeAuditEntry {
            proposal_id: old.id,
            event: ChangeEvent::Cancelled,
            at_block,
            activates_at_block: old.activates_at_block,
            reason_code: old.reason_code,
            config_fingerprint: old.config_fingerprint,
        });
        Ok(old)
    }

    /// Activates the pending proposal at `current_block`. Returns an error if no proposal is
    /// pending or if `current_block < activates_at_block`.
    pub fn activate(&mut self, current_block: u64) -> Result<ReserveConfig, ReserveError> {
        let pending = self
            .pending
            .as_ref()
            .ok_or(ReserveError::NoPendingProposal)?;
        if current_block < pending.activates_at_block {
            return Err(ReserveError::ProposalNotReady {
                current_block,
                activates_at_block: pending.activates_at_block,
            });
        }
        pending.new_config.validate()?;
        let pending = self.pending.take().expect("checked above");
        self.active = pending.new_config;
        self.history.push(ChangeAuditEntry {
            proposal_id: pending.id,
            event: ChangeEvent::Activated,
            at_block: current_block,
            activates_at_block: pending.activates_at_block,
            reason_code: pending.reason_code,
            config_fingerprint: pending.config_fingerprint,
        });
        Ok(self.active)
    }

    /// Block-loop helper: activates the pending proposal if and only if it exists and is due.
    pub fn maybe_activate(
        &mut self,
        current_block: u64,
    ) -> Result<Option<ReserveConfig>, ReserveError> {
        match &self.pending {
            Some(p) if current_block >= p.activates_at_block => {
                Ok(Some(self.activate(current_block)?))
            }
            _ => Ok(None),
        }
    }

    fn install_proposal(
        &mut self,
        new_config: ReserveConfig,
        proposed_at_block: u64,
        reason_code: u16,
    ) -> Result<&PendingConfigChange, ReserveError> {
        let fingerprint = new_config.fingerprint()?;
        let activates_at_block = proposed_at_block
            .checked_add(self.active.notice.notice_blocks)
            .ok_or(ReserveError::Overflow)?;
        let id = self.next_proposal_id;
        self.next_proposal_id = self
            .next_proposal_id
            .checked_add(1)
            .ok_or(ReserveError::Overflow)?;
        let change = PendingConfigChange {
            id,
            proposed_at_block,
            activates_at_block,
            reason_code,
            new_config,
            config_fingerprint: fingerprint,
        };
        self.history.push(ChangeAuditEntry {
            proposal_id: change.id,
            event: ChangeEvent::Proposed,
            at_block: proposed_at_block,
            activates_at_block: change.activates_at_block,
            reason_code: change.reason_code,
            config_fingerprint: change.config_fingerprint,
        });
        self.pending = Some(change);
        Ok(self.pending.as_ref().expect("just inserted"))
    }
}
// יְהֹוָה יִרְאֶה
