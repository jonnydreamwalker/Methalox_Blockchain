// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Lamp switches (spec 6.2).
//!
//! Each lamp has a runtime switch, OFF until built, tested and funded. A change activates at a
//! block height with at least 10,000 blocks of notice, so no node can fork the network alone.
//! The switch state at a height is a deterministic function of the scheduled changes.

use crate::config::LAMP_SWITCH_NOTICE_BLOCKS;
use methalox_lampstand::{LampId, LampSet, LampStatus, LAMP_COUNT};

/// A scheduled switch change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScheduledChange {
    /// Lamp.
    pub lamp: LampId,
    /// New switch position.
    pub on: bool,
    /// Height at which the change was announced.
    pub announced_at: u64,
    /// Height at which the change activates.
    pub activates_at: u64,
}

/// Why a switch change was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchError {
    /// Activation is less than 10,000 blocks after the announcement.
    NoticeTooShort {
        /// Earliest allowed activation height.
        earliest: u64,
    },
    /// The announcement is older than the latest announcement already scheduled.
    AnnouncedOutOfOrder,
    /// The lamp already has a pending change.
    ChangeAlreadyPending(LampId),
    /// The change would not alter the switch.
    NoChange(LampId),
}

/// The seven lamp switches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LampSwitches {
    notice: u64,
    changes: Vec<ScheduledChange>,
    disputed: LampSet,
    lagging: LampSet,
}

impl Default for LampSwitches {
    fn default() -> Self {
        Self::new()
    }
}

impl LampSwitches {
    /// All switches OFF, with the 10,000-block notice rule.
    pub fn new() -> Self {
        LampSwitches {
            notice: LAMP_SWITCH_NOTICE_BLOCKS,
            changes: Vec::new(),
            disputed: LampSet::EMPTY,
            lagging: LampSet::EMPTY,
        }
    }

    /// Scheduled changes, in announcement order.
    pub fn changes(&self) -> &[ScheduledChange] {
        &self.changes
    }

    /// Switch position of `lamp` at `height`.
    pub fn is_on(&self, lamp: LampId, height: u64) -> bool {
        let mut on = false;
        for c in &self.changes {
            if c.lamp == lamp && c.activates_at <= height {
                on = c.on;
            }
        }
        on
    }

    /// Lamps switched on at `height`.
    pub fn on_at(&self, height: u64) -> LampSet {
        let mut s = LampSet::EMPTY;
        for l in LampId::ALL {
            if self.is_on(l, height) {
                s = s.with(l);
            }
        }
        s
    }

    /// Schedule a change announced at `announced_at` to activate at `activates_at`.
    pub fn schedule(
        &mut self,
        lamp: LampId,
        on: bool,
        announced_at: u64,
        activates_at: u64,
    ) -> Result<ScheduledChange, SwitchError> {
        if let Some(last) = self.changes.last() {
            if announced_at < last.announced_at {
                return Err(SwitchError::AnnouncedOutOfOrder);
            }
        }
        let earliest = announced_at.saturating_add(self.notice);
        if activates_at < earliest {
            return Err(SwitchError::NoticeTooShort { earliest });
        }
        if self
            .changes
            .iter()
            .any(|c| c.lamp == lamp && c.activates_at > announced_at)
        {
            return Err(SwitchError::ChangeAlreadyPending(lamp));
        }
        // Latest scheduled position of this lamp (all earlier changes have activated by now,
        // because a pending change is refused above). Default is OFF.
        let current = self
            .changes
            .iter()
            .rfind(|c| c.lamp == lamp)
            .map(|c| c.on)
            .unwrap_or(false);
        if current == on {
            return Err(SwitchError::NoChange(lamp));
        }
        let c = ScheduledChange {
            lamp,
            on,
            announced_at,
            activates_at,
        };
        self.changes.push(c);
        Ok(c)
    }

    /// Mark or clear a lamp's DISPUTED status.
    pub fn set_disputed(&mut self, lamp: LampId, disputed: bool) {
        self.disputed = if disputed {
            self.disputed.with(lamp)
        } else {
            self.disputed.without(lamp)
        };
    }

    /// Mark or clear a lamp's LAGGING status.
    pub fn set_lagging(&mut self, lamp: LampId, lagging: bool) {
        self.lagging = if lagging {
            self.lagging.with(lamp)
        } else {
            self.lagging.without(lamp)
        };
    }

    /// Status shown for `lamp` at `height`: DISPUTED, then DARK (off), then LAGGING, else LIT.
    pub fn status(&self, lamp: LampId, height: u64) -> LampStatus {
        if self.disputed.contains(lamp) {
            LampStatus::Disputed
        } else if !self.is_on(lamp, height) {
            LampStatus::Dark
        } else if self.lagging.contains(lamp) {
            LampStatus::Lagging
        } else {
            LampStatus::Lit
        }
    }

    /// Lamps whose status is LIT at `height`. Sealing counts only these.
    pub fn lit_at(&self, height: u64) -> LampSet {
        let mut s = LampSet::EMPTY;
        for l in LampId::ALL {
            if self.status(l, height) == LampStatus::Lit {
                s = s.with(l);
            }
        }
        s
    }

    /// Status of all lamps at `height`, in lamp order.
    pub fn statuses(&self, height: u64) -> [LampStatus; LAMP_COUNT] {
        let mut out = [LampStatus::Dark; LAMP_COUNT];
        for l in LampId::ALL {
            out[l.index()] = self.status(l, height);
        }
        out
    }
}
// יְהֹוָה יִרְאֶה
